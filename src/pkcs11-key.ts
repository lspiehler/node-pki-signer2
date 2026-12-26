// Keys on a PKCS#11 token (YubiKey, SoftHSM), signing with pkcs11js (ADR 0002). Each module is loaded once per
// process and each token keeps one logged-in session between signatures; every signature opens its own session,
// which shares that login, and looks the key up again.
import { createHash, createPublicKey, timingSafeEqual, type KeyObject } from 'node:crypto';
import { realpath } from 'node:fs/promises';
import { constants, endianness } from 'node:os';
import { PUBLIC_KEY_OIDS, type Hash, type SignatureChoice } from 'node-pki-schema';
import { SIGNING_CURVE_OIDS } from 'node-pki-schema/internal';
import type * as Pkcs11js from 'pkcs11js';
import { signingKey } from './backend.ts';
import { ecdsaSignature, element, oid, sequence } from './der-writer.ts';
import { Signer2Error } from './errors.ts';
import { content as contentOf, onlyTlv } from './parse/der.ts';
import { SEVERAL_KEYS, SEVERAL_TOKENS, checkPkcs11Uri } from './pkcs11-uri.ts';
import { readPublicKey } from './read-public-key.ts';
import type { SigningKey } from './signing-key.ts';

type Pkcs11Module = typeof Pkcs11js;

// what RSASSA-PKCS1-v1_5 puts before the digest (RFC 8017 section 9.2)
/** The choices the pkcs11 backend signs: what tokens were tested with (SoftHSM, YubiKey) */
const pkcs11Signs = (choice: SignatureChoice): choice is Extract<SignatureChoice, { scheme: 'pkcs1' | 'ecdsa' }> =>
  choice.scheme === 'pkcs1' || choice.scheme === 'ecdsa';

function pkcs11CantSign(choice: SignatureChoice): Signer2Error {
  return new Signer2Error(
    'UNSUPPORTED',
    'PKCS#11 sign',
    `the pkcs11 backend signs only RSA with PKCS #1 v1.5 padding and ECDSA so far, and this asks for ${choice.scheme === 'pss' ? 'PSS' : 'a key that signs without a separate hash'}; use an RSA key without signature.padding 'pss', or an EC key`,
  );
}

/** The refusal of a choice the pkcs11 backend can't sign, or undefined: checked before the token is logged in to */
export const pkcs11Refusal = (choice: SignatureChoice): Signer2Error | undefined =>
  pkcs11Signs(choice) ? undefined : pkcs11CantSign(choice);

const DIGEST_INFO: Readonly<Record<Hash, string>> = {
  sha256: '3031300d060960864801650304020105000420',
  sha384: '3041300d060960864801650304020205000430',
  sha512: '3051300d060960864801650304020305000440',
};

// C_SignInit's answers that mean the token can't sign this way, rather than that something went wrong
const CANT_SIGN_THIS_WAY = [
  'CKR_MECHANISM_INVALID',
  'CKR_MECHANISM_PARAM_INVALID',
  'CKR_KEY_TYPE_INCONSISTENT',
  'CKR_KEY_FUNCTION_NOT_PERMITTED',
  'CKR_FUNCTION_NOT_SUPPORTED',
];

// C_Login's answers that mean the PIN itself is wrong, so it is never tried again
const WRONG_PIN = ['CKR_PIN_INCORRECT', 'CKR_PIN_INVALID', 'CKR_PIN_LEN_RANGE'];

// a PKCS#11 error's CKR_ name, without the native stack
const ckr = (error: unknown) =>
  /CKR_[A-Z_]+/.exec(error instanceof Error ? error.message : String(error))?.[0] ?? 'error';

/** A private key on a PKCS#11 token, with its URI already checked (checkPkcs11Uri) */
export interface TokenKey {
  uri: string;
  pin?: string;
  module: string;
}

/**
 * A signature that may have failed because the token forgot the login, which another process using a YubiKey
 * resets; `epoch` is the login it was made under
 */
class MaybeLoggedOut extends Signer2Error {
  readonly epoch: number;

  constructor(epoch: number, step: string, message: string) {
    super('KEY_BACKEND_FAILED', step, message);
    this.epoch = epoch;
  }
}

interface Token {
  session: Buffer;
  /** SHA-256 of the PIN it logged in with */
  pin: Buffer;
  /** which login this is: a signature that fails under an older one doesn't log out the newer */
  epoch: number;
}

interface LoadedModule {
  pkcs11: Pkcs11js.PKCS11;
  /** false when something else in the process had initialized it, so this process doesn't finalize it */
  initializedHere: boolean;
  /** the Pkcs11Sessions using it; the last to close unloads it */
  users: number;
  /** by slot handle, hex */
  tokens: Map<string, Token>;
  /** the last PIN each token refused, until the token changes or REFUSED_PIN_MEMORY_MS is over; kept after close() */
  refusedPins: RefusedPin[];
  /** signatures running, which close() waits for before it unloads the module */
  running: number;
  idle: (() => void)[];
  /** set while the last Pkcs11Sessions using it closes it; opening waits for it, then loads the module afresh */
  closing?: Promise<void>;
}

interface RefusedPin {
  /** the slot the token was in: tokens can be alike in everything else, their serial number and label too */
  slot: Buffer;
  /** the token's manufacturer, model, serial number and label */
  name: string;
  /** its flags right after the refusal; they count wrong PINs, so a login or PIN reset since then shows */
  flags: number;
  /** SHA-256 of the PIN */
  hash: Buffer;
  at: number;
}

/** How long a refused PIN is refused without asking the token: long enough for a retry loop, short enough for an operator who reset the PIN */
export const REFUSED_PIN_MEMORY_MS = 10 * 60 * 1000;

// one per module path for the whole process: PKCS#11 allows one C_Initialize per process
const MODULES = new Map<string, LoadedModule>();
// by module path, for the whole process: a token counts wrong PINs whether or not the module was closed between them
const REFUSED_PINS = new Map<string, RefusedPin[]>();
let library: Pkcs11Module | undefined;
let epochs = 0;

/** Opens a key on a token for signing; not exported from the package, so every key is checked first (key-reference.ts) */
export let pkcs11Key: (
  sessions: Pkcs11Sessions,
  ref: TokenKey,
  publicKey: KeyObject,
  fix: string,
) => Promise<SigningKey>;

/** Reads the public key of a key on a token, from the public key object with its CKA_ID; not exported either */
export let pkcs11PublicKey: (sessions: Pkcs11Sessions, ref: TokenKey) => Promise<KeyObject>;

/** What a session on the token is used for: the private key found in it, and the login it was opened under */
type UseKey<T> = (session: Buffer, key: Buffer, epoch: number) => T | Promise<T>;

/** A key's token, logged in to */
interface OpenToken {
  lib: Pkcs11Module;
  pkcs11: Pkcs11js.PKCS11;
  /**
   * after a failure (e.g. the token was unplugged), the next use logs in again; a failure under an older login leaves
   * a newer one alone
   */
  reset: (epoch: number) => void;
  /** Uses the key in a session of its own, at `step`; logs in again once where the token forgot the login */
  withKey: <T>(step: string, use: UseKey<T>) => Promise<T>;
}

/**
 * The loaded PKCS#11 modules and logged-in tokens. Make one per process and close it before the process exits or
 * something else changes a token, such as ykman; keys opened with it can't sign after that.
 */
export class Pkcs11Sessions {
  #paths = new Set<string>();
  #closed = false;

  static {
    pkcs11Key = (sessions, ref, publicKey, fix) => sessions.#key(ref, publicKey, fix);
    pkcs11PublicKey = (sessions, ref) => sessions.#publicKey(ref);
  }

  #refuseClosed(step: string): void {
    if (this.#closed) {
      throw new Signer2Error(
        'KEY_BACKEND_FAILED',
        step,
        'these Pkcs11Sessions were closed; open the key again with new Pkcs11Sessions',
      );
    }
  }

  async #module(path: string): Promise<{ lib: Pkcs11Module; module: LoadedModule }> {
    const step = 'load PKCS#11 module';
    this.#refuseClosed(step);
    if (!library) {
      try {
        library = ((await import('pkcs11js')) as { default: Pkcs11Module }).default;
      } catch {
        throw new Signer2Error(
          'UNSUPPORTED',
          step,
          'pkcs11js is not installed; install it beside node-pki-signer2, or allow the openssl-pkcs11 backend',
        );
      }
    }
    const lib = library;
    // closing may have started while pkcs11js loaded
    this.#refuseClosed(step);
    let module = MODULES.get(path);
    while (module?.closing) {
      await module.closing;
      this.#refuseClosed(step);
      module = MODULES.get(path);
    }
    if (!module) {
      keepLoaded(path);
      const pkcs11 = new lib.PKCS11();
      try {
        pkcs11.load(path);
      } catch (error) {
        // pkcs11js can't use it; openssl may
        throw new Signer2Error(
          'UNSUPPORTED',
          step,
          `${path}: ${ckr(error)}; check the module path, or allow the openssl-pkcs11 backend`,
        );
      }
      let initializedHere = true;
      try {
        pkcs11.C_Initialize({ flags: lib.CKF_OS_LOCKING_OK });
      } catch (error) {
        // another library in this process already initialized it: it is shared, and left for that one to finalize
        if (ckr(error) === 'CKR_CRYPTOKI_ALREADY_INITIALIZED') initializedHere = false;
        else {
          try {
            pkcs11.close();
          } catch {
            // nothing more to release
          }
          throw new Signer2Error(
            'UNSUPPORTED',
            step,
            `${path}: ${ckr(error)}; check the module, or allow the openssl-pkcs11 backend`,
          );
        }
      }
      module = {
        pkcs11,
        initializedHere,
        users: 0,
        tokens: new Map(),
        refusedPins: REFUSED_PINS.get(path) ?? [],
        running: 0,
        idle: [],
      };
      MODULES.set(path, module);
    }
    if (!this.#paths.has(path)) {
      this.#paths.add(path);
      module.users++;
    }
    return { lib, module };
  }

  /** The slots whose token matches the URI, matched as pkcs11-provider matches them; at least one */
  #slots(lib: Pkcs11Module, pkcs11: Pkcs11js.PKCS11, uri: ReadonlyMap<string, Buffer>): [Buffer, ...Buffer[]] {
    const id = uri.get('slot-id')?.toString();
    const matches = (value: Buffer | undefined, field: string) =>
      value === undefined || value.toString('utf8') === fieldText(field);
    const step = 'find PKCS#11 token';
    let unreadable: unknown;
    let slots: Buffer[];
    try {
      slots = pkcs11.C_GetSlotList(true).filter((slot) => {
        if (id !== undefined && BigInt(id) !== ulong(slot)) return false;
        try {
          const token = pkcs11.C_GetTokenInfo(slot);
          const { slotDescription, manufacturerID } = pkcs11.C_GetSlotInfo(slot);
          return (
            (token.flags & lib.CKF_TOKEN_INITIALIZED) !== 0 &&
            matches(uri.get('serial'), token.serialNumber) &&
            matches(uri.get('token'), token.label) &&
            matches(uri.get('manufacturer'), token.manufacturerID) &&
            matches(uri.get('model'), token.model) &&
            matches(uri.get('slot-description'), slotDescription) &&
            matches(uri.get('slot-manufacturer'), manufacturerID)
          );
        } catch (error) {
          // one token that can't be read doesn't hide the others
          unreadable ??= error;
          return false;
        }
      });
    } catch (error) {
      throw new Signer2Error('KEY_BACKEND_FAILED', step, `${ckr(error)}; check the token`);
    }
    const [first, ...others] = slots;
    if (first !== undefined) return [first, ...others];
    throw new Signer2Error(
      'KEY_BACKEND_FAILED',
      step,
      unreadable === undefined
        ? 'no token matches; name the token in the URI by token (its label), serial or slot-id'
        : `${ckr(unreadable)}; check the token`,
    );
  }

  /**
   * The one slot of several whose token has the key, where there is no PIN: each token is searched, without a login
   * and in a session of its own, and exactly one key must match in all of them
   */
  #slotWithKey(lib: Pkcs11Module, pkcs11: Pkcs11js.PKCS11, slots: Buffer[], template: Pkcs11js.Template): Buffer {
    const step = 'find PKCS#11 key';
    const found = slots.flatMap((slot) => {
      try {
        const session = pkcs11.C_OpenSession(slot, lib.CKF_SERIAL_SESSION);
        try {
          return findObjects(pkcs11, session, template).map(() => slot);
        } finally {
          pkcs11.C_CloseSession(session);
        }
      } catch (error) {
        // it could hold the key too
        throw new Signer2Error(
          'KEY_BACKEND_FAILED',
          step,
          `${ckr(error)} from one of the ${slots.length} tokens that match; check them, or name one in the URI by token or slot-id`,
        );
      }
    });
    const [slot] = found;
    if (slot === undefined) throw new Signer2Error('KEY_BACKEND_FAILED', step, noKey(undefined));
    if (found.length > 1) throw new Signer2Error('KEY_BACKEND_FAILED', step, SEVERAL_KEYS);
    return slot;
  }

  /**
   * Logs in once per token, again only when the PIN changes or `again` says the token forgot the login. A PIN the
   * token refused is refused here without asking the token again, since a YubiKey counts each wrong PIN against its
   * retries, and the working login stays. Returns the login's epoch.
   */
  #login(lib: Pkcs11Module, module: LoadedModule, slot: Buffer, pin: string | undefined, again = false): number {
    const step = 'PKCS#11 login';
    const id = slot.toString('hex');
    const token = module.tokens.get(id);
    const tokenInfo = (of = slot) => {
      try {
        const info = module.pkcs11.C_GetTokenInfo(of);
        const name = [info.manufacturerID, info.model, info.serialNumber, info.label].map(fieldText).join('\0');
        return { name, flags: info.flags };
      } catch (error) {
        throw new Signer2Error('KEY_BACKEND_FAILED', 'find PKCS#11 token', `${ckr(error)}; check the token`);
      }
    };
    const hash = createHash('sha256')
      .update(pin ?? '')
      .digest();
    if (token && !again && timingSafeEqual(token.pin, hash)) return token.epoch;
    const current = tokenInfo();
    const own = (entry: RefusedPin) => entry.name === current.name && entry.slot.equals(slot);
    // the token was moved here where the slot it was in no longer has it; one alike that is still there is another token
    const moved = (entry: RefusedPin) => {
      if (entry.name !== current.name || entry.slot.equals(slot)) return false;
      try {
        return tokenInfo(entry.slot).name !== entry.name;
      } catch {
        return true;
      }
    };
    module.refusedPins = module.refusedPins.filter((entry) => Date.now() - entry.at <= REFUSED_PIN_MEMORY_MS);
    const refused = module.refusedPins.some(
      (entry) => entry.flags === current.flags && timingSafeEqual(entry.hash, hash) && (own(entry) || moved(entry)),
    );
    if (pin !== undefined && refused) {
      throw new Signer2Error(
        'KEY_BACKEND_FAILED',
        step,
        "the token refused this PIN before, so it isn't tried again; give the right PIN",
      );
    }
    if (token) this.#logout(module, id);
    const { pkcs11 } = module;
    let session: Buffer;
    try {
      session = pkcs11.C_OpenSession(slot, lib.CKF_SERIAL_SESSION);
    } catch (error) {
      throw new Signer2Error('KEY_BACKEND_FAILED', 'open PKCS#11 session', `${ckr(error)}; check the token`);
    }
    if (pin !== undefined) {
      try {
        pkcs11.C_Login(session, lib.CKU_USER, pin);
      } catch (error) {
        const code = ckr(error);
        if (code !== 'CKR_USER_ALREADY_LOGGED_IN') {
          try {
            pkcs11.C_CloseSession(session);
          } catch {
            // the token is gone
          }
          if (WRONG_PIN.includes(code)) {
            // read after the refusal, since the token's flags count it
            let after = current;
            try {
              after = tokenInfo();
            } catch {
              // the token is gone; the next login asks it again
            }
            module.refusedPins = module.refusedPins.filter((entry) => !own(entry));
            module.refusedPins.push({ slot, ...after, hash, at: Date.now() });
          }
          throw new Signer2Error('KEY_BACKEND_FAILED', step, `${code}; check the PIN`);
        }
      }
    }
    const epoch = ++epochs;
    module.tokens.set(id, { session, pin: hash, epoch });
    return epoch;
  }

  #logout(module: LoadedModule, id: string): void {
    const token = module.tokens.get(id);
    module.tokens.delete(id);
    if (!token) return;
    try {
      module.pkcs11.C_Logout(token.session);
    } catch {
      // not logged in, or the token is gone
    }
    try {
      module.pkcs11.C_CloseSession(token.session);
    } catch {
      // the token is gone
    }
  }

  /** The token `ref` names, logged in to, and how to use its private key */
  async #open(ref: TokenKey): Promise<OpenToken> {
    const uri = checkPkcs11Uri('load key', 'the PKCS#11 URI', ref.uri).attributes;
    // one entry per module file, however its path is spelt (a symlink, ..)
    const path = await realpath(ref.module).catch(() => ref.module);
    const { lib, module } = await this.#module(path);
    const { pkcs11 } = module;
    const template: Pkcs11js.Template = [{ type: lib.CKA_CLASS, value: lib.CKO_PRIVATE_KEY }];
    const label = uri.get('object');
    const keyId = uri.get('id');
    if (label) template.push({ type: lib.CKA_LABEL, value: label.toString('utf8') });
    if (keyId) template.push({ type: lib.CKA_ID, value: keyId });
    const findSlot = () => {
      const slots = this.#slots(lib, pkcs11, uri);
      if (slots.length === 1) return slots[0];
      if (ref.pin !== undefined) throw new Signer2Error('KEY_BACKEND_FAILED', 'find PKCS#11 token', SEVERAL_TOKENS);
      return this.#slotWithKey(lib, pkcs11, slots, template);
    };
    const slot = findSlot();
    const id = slot.toString('hex');
    // the slot can hold another token by the time a key that stays open logs in again, and the PIN isn't for that one
    const loginAgain = () => {
      if (!findSlot().equals(slot)) {
        throw new Signer2Error(
          'KEY_BACKEND_FAILED',
          'find PKCS#11 token',
          'the token is in another slot since the key was opened; open the key again',
        );
      }
      return this.#login(lib, module, slot, ref.pin, true);
    };
    const reset = (epoch: number) => {
      if (module.tokens.get(id)?.epoch === epoch) this.#logout(module, id);
    };
    this.#login(lib, module, slot, ref.pin);

    const once = async <T>(step: string, use: UseKey<T>): Promise<T> => {
      this.#refuseClosed(step);
      const epoch = module.tokens.get(id)?.epoch ?? loginAgain();
      let session: Buffer;
      try {
        session = pkcs11.C_OpenSession(slot, lib.CKF_SERIAL_SESSION);
      } catch (error) {
        reset(epoch);
        throw new Signer2Error('KEY_BACKEND_FAILED', 'open PKCS#11 session', `${ckr(error)}; check the token`);
      }
      module.running++;
      try {
        let keys: Buffer[];
        try {
          keys = findObjects(pkcs11, session, template);
        } catch (error) {
          reset(epoch);
          throw new Signer2Error('KEY_BACKEND_FAILED', 'find PKCS#11 key', `${ckr(error)}; check the token`);
        }
        if (keys.length > 1) {
          throw new Signer2Error('KEY_BACKEND_FAILED', 'find PKCS#11 key', SEVERAL_KEYS);
        }
        const [found] = keys;
        if (found === undefined) {
          throw new MaybeLoggedOut(epoch, 'find PKCS#11 key', noKey(ref.pin));
        }
        return await use(session, found, epoch);
      } finally {
        try {
          pkcs11.C_CloseSession(session);
        } catch {
          // the token is gone
        }
        module.running--;
        if (module.running === 0) for (const resolve of module.idle.splice(0)) resolve();
      }
    };

    return {
      lib,
      pkcs11,
      reset,
      async withKey(step, use) {
        try {
          return await once(step, use);
        } catch (error) {
          // another process using a YubiKey resets its login, which hides the private keys from this one until it
          // logs in again (node-pki-signer ADR 0003); a wrong PIN fails in login() and is never tried twice. When
          // another signature already logged in again since, this one only tries once more.
          if (!(error instanceof MaybeLoggedOut)) throw error;
          if (module.tokens.get(id)?.epoch === error.epoch) loginAgain();
          return once(step, use);
        }
      },
    };
  }

  /** A SigningKey for an RSA or EC key on a token, verifying every signature against `publicKey` */
  async #key(ref: TokenKey, publicKey: KeyObject, fix: string): Promise<SigningKey> {
    const { lib, pkcs11, reset, withKey } = await this.#open(ref);

    const signWith =
      (input: Buffer, rsa: boolean): UseKey<Uint8Array> =>
      async (session, key, epoch) => {
        try {
          pkcs11.C_SignInit(session, { mechanism: rsa ? lib.CKM_RSA_PKCS : lib.CKM_ECDSA }, key);
        } catch (error) {
          const code = ckr(error);
          if (code === 'CKR_USER_NOT_LOGGED_IN') {
            throw new MaybeLoggedOut(epoch, 'PKCS#11 sign', `${code}; check the PIN`);
          }
          if (CANT_SIGN_THIS_WAY.includes(code)) {
            throw new Signer2Error(
              'UNSUPPORTED',
              'PKCS#11 sign',
              `the token can't sign this way (${code}); use the openssl-pkcs11 backend or another key`,
            );
          }
          reset(epoch);
          throw new Signer2Error('KEY_BACKEND_FAILED', 'PKCS#11 sign', `${code}; check the token`);
        }
        const failed = (error: unknown) => {
          if (ckr(error) === 'CKR_USER_NOT_LOGGED_IN') {
            return new MaybeLoggedOut(epoch, 'PKCS#11 sign', 'CKR_USER_NOT_LOGGED_IN; check the PIN');
          }
          reset(epoch);
          return new Signer2Error('KEY_BACKEND_FAILED', 'PKCS#11 sign', `${ckr(error)}; check the token`);
        };
        const signature = await new Promise<Buffer>((resolve, reject) => {
          try {
            pkcs11.C_Sign(session, input, Buffer.alloc(2048), (error: Error | null, data: Buffer) => {
              if (error) reject(failed(error));
              else resolve(data);
            });
          } catch (error) {
            // pkcs11js throws at once for a bad session or arguments, before the native call starts
            reject(failed(error));
          }
        });
        return rsa ? new Uint8Array(signature) : ecdsaSignature(signature);
      };

    return signingKey({
      backend: 'pkcs11',
      publicKey,
      verify: { fix },
      async sign(data, choice) {
        if (!pkcs11Signs(choice)) throw pkcs11CantSign(choice);
        const rsa = choice.scheme === 'pkcs1';
        // the hash is made here, so tokens need only the most widely supported mechanisms
        const digest = createHash(choice.hash).update(data).digest();
        const input = rsa ? Buffer.concat([Buffer.from(DIGEST_INFO[choice.hash], 'hex'), digest]) : digest;
        return withKey('PKCS#11 sign', signWith(input, rsa));
      },
    });
  }

  /**
   * The public key of an RSA or EC key on a token: the public key object with the private key's CKA_ID, which is how
   * PKCS#11 pairs them. An EC private key object doesn't hold its point, so it alone isn't enough.
   */
  async #publicKey(ref: TokenKey): Promise<KeyObject> {
    const step = 'read PKCS#11 public key';
    const { lib, pkcs11, reset, withKey } = await this.#open(ref);
    return withKey(step, (session, key, epoch) => {
      const attributes = (object: Buffer, ...types: number[]): Buffer[] =>
        pkcs11
          .C_GetAttributeValue(
            session,
            object,
            types.map((type) => ({ type })),
          )
          .map(({ value }) => value);
      let load: (() => KeyObject) | undefined;
      try {
        const [id] = attributes(key, lib.CKA_ID) as [Buffer];
        const [object, second] = findObjects(pkcs11, session, [
          { type: lib.CKA_CLASS, value: lib.CKO_PUBLIC_KEY },
          { type: lib.CKA_ID, value: id },
        ]);
        if (id.length > 0 && object !== undefined && second === undefined) {
          const [type] = attributes(object, lib.CKA_KEY_TYPE) as [Buffer];
          if (ulong(type) === BigInt(lib.CKK_RSA)) {
            const [modulus, exponent] = attributes(object, lib.CKA_MODULUS, lib.CKA_PUBLIC_EXPONENT) as [
              Buffer,
              Buffer,
            ];
            load = () => rsaPublicKey(modulus, exponent);
          } else if (ulong(type) === BigInt(lib.CKK_EC)) {
            const [parameters, point] = attributes(object, lib.CKA_EC_PARAMS, lib.CKA_EC_POINT) as [Buffer, Buffer];
            load = () => ecPublicKey(step, parameters, point);
          }
        }
      } catch (error) {
        const code = ckr(error);
        // an attribute the token doesn't have or give is a key it can't be read from, not a broken session
        if (!code.startsWith('CKR_ATTRIBUTE_')) {
          reset(epoch);
          throw new Signer2Error('KEY_BACKEND_FAILED', step, `${code}; check the token`);
        }
      }
      if (load === undefined) {
        // openssl may find it another way, such as in a certificate on the token
        throw new Signer2Error(
          'UNSUPPORTED',
          step,
          "the token has no one RSA or EC public key object with the private key's CKA_ID; put the public key on the token with the same CKA_ID, or allow the openssl-pkcs11 backend",
        );
      }
      return readPublicKey(step, load);
    });
  }

  /**
   * Waits for the signatures running, then logs out of every token and unloads the modules this instance loaded,
   * unless another Pkcs11Sessions still uses them. Keys opened with it refuse to sign afterwards.
   */
  async close(): Promise<void> {
    this.#closed = true;
    const closing: Promise<void>[] = [];
    for (const path of this.#paths) {
      const module = MODULES.get(path);
      if (!module) continue;
      module.users--;
      if (module.users > 0) continue;
      // the entry stays until the module is unloaded, so an open meanwhile waits instead of sharing a module about to
      // be finalized
      module.closing = unload(module).finally(() => {
        REFUSED_PINS.set(path, module.refusedPins);
        if (MODULES.get(path) === module) MODULES.delete(path);
      });
      closing.push(module.closing);
    }
    this.#paths.clear();
    await Promise.all(closing);
  }
}

// not in os.constants; the same in glibc and musl
const RTLD_NODELETE = 0x1000;

/**
 * Loads the module so that it stays in memory until the process ends. A module can have threads that still run after
 * C_Finalize, as libkmsp11's gRPC threads do, and the process crashes when their code is unloaded under them. pkcs11js
 * unloads it in close() and again as the process exits. process.dlopen is Node's way to load with a flag. It is meant
 * for addons, so it always throws here, after a module that can be loaded is. Why a module can't be is pkcs11js's to
 * say: it loads the same path next.
 */
function keepLoaded(path: string): void {
  if (process.platform !== 'linux') return;
  try {
    process.dlopen({ exports: {} }, path, constants.dlopen.RTLD_NOW | RTLD_NODELETE);
  } catch {
    // no addon, or no module that can be loaded
  }
}

/** Waits for the signatures running, then logs out, finalizes the module if this process initialized it, and unloads it */
async function unload(module: LoadedModule): Promise<void> {
  if (module.running > 0) await new Promise<void>((resolve) => module.idle.push(resolve));
  for (const token of module.tokens.values()) {
    try {
      module.pkcs11.C_Logout(token.session);
    } catch {
      // not logged in, or the token is gone
    }
    try {
      module.pkcs11.C_CloseSession(token.session);
    } catch {
      // the token is gone
    }
  }
  module.tokens.clear();
  try {
    if (module.initializedHere) module.pkcs11.C_Finalize();
  } catch {
    // already finalized
  }
  try {
    module.pkcs11.close();
  } catch {
    // already unloaded
  }
}

/** A text field of a token or slot, without the spaces PKCS#11 pads it with, or the NULs some modules do */
const fieldText = (field: string): string => field.replace(/ +$/, '').replace(/\0.*$/s, '');

/** The refusal where no private key matches */
const noKey = (pin: string | undefined): string =>
  `no private key matches; check the id or object in the URI${pin === undefined ? ', and give the PIN if the token needs one to show its private keys' : ''}`;

/** The first two objects that match, which is enough to tell one from more */
function findObjects(pkcs11: Pkcs11js.PKCS11, session: Buffer, template: Pkcs11js.Template): Buffer[] {
  pkcs11.C_FindObjectsInit(session, template);
  const objects = pkcs11.C_FindObjects(session, 2);
  pkcs11.C_FindObjectsFinal(session);
  return objects;
}

function rsaPublicKey(modulus: Buffer, exponent: Buffer): KeyObject {
  const jwk = { kty: 'RSA', n: modulus.toString('base64url'), e: exponent.toString('base64url') };
  return createPublicKey({ key: jwk, format: 'jwk' });
}

/** A CK_ULONG a token gives, 4 or 8 octets in the host's byte order; -1 where it gives none */
function ulong(bytes: Buffer): bigint {
  const octets = endianness() === 'LE' ? Buffer.from(bytes).reverse() : bytes;
  return octets.length === 0 ? -1n : BigInt(`0x${octets.toString('hex')}`);
}

/** The octets of an uncompressed point, 04 || X || Y (65 on P-256), by the curve's CKA_EC_PARAMS in hex */
const POINT_OCTETS: ReadonlyMap<string, number> = new Map(
  Object.entries(SIGNING_CURVE_OIDS).map(([curve, id]) => [
    Buffer.from(oid(id)).toString('hex'),
    1 + 2 * Math.ceil(Number(curve.slice('P-'.length)) / 8),
  ]),
);

/**
 * The point in CKA_EC_POINT, which PKCS#11 has in an OCTET STRING. Some tokens give the point itself. One as long as
 * its curve's uncompressed point is read so first: in an OCTET STRING no point of that curve has that length, though
 * the first octets of X can look like an OCTET STRING's. Anything else is UNSUPPORTED, so openssl may still read it.
 */
function ecPoint(step: string, parameters: Buffer, given: Buffer): Uint8Array {
  if (given[0] === 0x04 && given.length === POINT_OCTETS.get(parameters.toString('hex'))) return given;
  try {
    return contentOf(given, onlyTlv(given), 0x04);
  } catch {
    throw new Signer2Error(
      'UNSUPPORTED',
      step,
      "the token's CKA_EC_POINT is neither an OCTET STRING nor the uncompressed point of a named curve, so the pkcs11 backend can't read it; allow the openssl-pkcs11 backend",
    );
  }
}

/** An EC key from CKA_EC_PARAMS, the curve as DER, and CKA_EC_POINT */
function ecPublicKey(step: string, parameters: Buffer, given: Buffer): KeyObject {
  const bits = ecPoint(step, parameters, given);
  const spki = sequence(sequence(oid(PUBLIC_KEY_OIDS.EC), parameters), element(0x03, Uint8Array.of(0), bits));
  return createPublicKey({ key: Buffer.from(spki), format: 'der', type: 'spki' });
}
