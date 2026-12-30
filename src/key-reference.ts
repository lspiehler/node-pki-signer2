// Which backend signs with a key (ADR 0002, ADR 0003): the backends that can reach it, in order of preference,
// limited by the caller's settings. Each kind of key has its own file, with its checks and backends, and is listed here
// once. The reference, the settings and the expected key are each read once, so a value that changes between reads (a
// getter) can't get past a check.
import { KeyObject } from 'node:crypto';
import { type KeyReference, type SignatureChoice } from 'node-pki-schema';
import { checkFields, checkText } from 'node-pki-schema/internal';
import { azureKeyVaultKeys, type AzureKeyVaultClient, type AzureKeyVaultKey } from './azure-key-vault-key.ts';
import { Signer2Error, withSigner2Errors } from './errors.ts';
import { googleKmsKeys, type GoogleKmsClient, type GoogleKmsKey } from './google-kms-key.ts';
import {
  invalid,
  type Assert,
  type Candidate,
  type ExpectedKey,
  type OpenKey,
  type ReferenceOf,
  type Same,
  type SettingsOf,
  type SharedSettings,
} from './key-kind.ts';
import { checkOpenSSLRun } from './openssl-key.ts';
import { checkPemReference } from './pem-key.ts';
import type { Pkcs11Sessions } from './pkcs11-key.ts';
import { pkcs11Keys, type Pkcs11Key } from './pkcs11-reference.ts';
import { UnusableKey } from './read-public-key.ts';
import { BACKENDS, type Backend, type SigningKey } from './signing-key.ts';

/** Every kind of key but a PEM, in the order their settings are checked. The checks below follow this list */
const KEY_KINDS = [pkcs11Keys, googleKmsKeys, azureKeyVaultKeys] as const;

type Kind = (typeof KEY_KINDS)[number];

/**
 * A private key to sign with: a PEM (node-pki-schema's KeyReference, the one cert3 takes too), a key on a PKCS#11
 * token, or a key version in Google Cloud KMS or Azure Key Vault (ADR 0003).
 */
export type SignerKeyReference =
  KeyReference | { pkcs11: Pkcs11Key } | { googleKms: GoogleKmsKey } | { azureKeyVault: AzureKeyVaultKey };

export interface KeySettings {
  /** the backends that may sign, such as ['openssl-pkcs11'] to keep pkcs11js's long-lived login off a YubiKey; all by default */
  backends?: readonly Backend[];
  /** the process-wide PKCS#11 modules and logins, for the pkcs11 backend */
  pkcs11?: Pkcs11Sessions;
  /**
   * returns the process-wide Google Cloud KMS client, for the google-kms backend. It is called each time a key is
   * loaded, so it must return the same client each time, as `() => createGoogleKmsClient()` does
   */
  googleKms?: () => Promise<GoogleKmsClient>;
  /**
   * returns the Azure Key Vault client, for the azure-key-vault backend. It is called each time a key is loaded, so it
   * must return the same client each time, as `() => createAzureKeyVaultClient(credential)` does with one credential
   */
  azureKeyVault?: () => Promise<AzureKeyVaultClient>;
  /** the openssl binary of the openssl backends; default `openssl` on the PATH */
  openssl?: string;
  /**
   * milliseconds each run of openssl, request to Google Cloud KMS or Azure Key Vault and start of their clients may
   * take; default 30000. pkcs11js can't be stopped once it signs
   */
  timeout?: number;
  /**
   * variables openssl gets besides PATH, such as SOFTHSM2_CONF for a PKCS#11 module that reads one; the caller's
   * other variables never reach it
   */
  environment?: Readonly<Record<string, string>>;
}

/** The two types above are written out for the reader. A kind of key they leave out, or have otherwise, fails to compile here */
export type WrittenOut = [
  Assert<Same<SignerKeyReference, KeyReference | ReferenceOf<Kind>>>,
  Assert<Same<Omit<KeySettings, 'backends' | 'openssl' | 'timeout' | 'environment'>, SettingsOf<Kind>>>,
];

const SETTINGS = ['backends', ...KEY_KINDS.map(({ name }) => name), 'openssl', 'timeout', 'environment'];

/** The settings as checked, each read once */
type Checked = SettingsOf<Kind> & SharedSettings & { backends: readonly Backend[] };

/**
 * The key to sign with, from the first allowed backend that can load it. A backend that can't load because a package
 * or module it needs is missing (UNSUPPORTED) gives way to the next; any other failure is the caller's. Keys only a
 * token or KMS holds need `expected`, the public key to check every signature against; for a PEM key it is checked
 * once, here. Every backend but software verifies each signature before it is returned.
 */
export const openSigningKey = withSigner2Errors(
  async (
    step: string,
    path: string,
    reference: SignerKeyReference,
    settings: KeySettings = {},
    expected?: ExpectedKey,
  ): Promise<SigningKey> => {
    const checked = checkSigningKey(step, path, reference, settings);
    const expectedKey = expected === undefined ? undefined : checkExpected(step, expected);
    return prepareSigningKey(step, path, checked).select(undefined, expectedKey)(undefined);
  },
);

/** A key reference and the settings, checked: nothing decrypted, nothing logged in to or started */
export interface CheckedSigningKey {
  settings: Checked;
  open: OpenKey<SettingsOf<Kind>>;
}

/**
 * The key reference and settings checked, before anything is opened: certificate.sign checks them where
 * node-openssl-cert3 checks its key reference, so a mistake in either is refused before the content
 */
export function checkSigningKey(
  step: string,
  path: string,
  reference: unknown,
  settings: KeySettings = {},
): CheckedSigningKey {
  const checkedSettings = checkSettings(step, settings);
  let copy: unknown;
  try {
    // one read of everything the caller gave; a getter runs once
    copy = structuredClone(reference);
  } catch {
    // the clone error describes the value, so it isn't kept
    throw new Signer2Error('INVALID_OPTION', step, `${path} must be plain data (strings and objects)`);
  }
  const kind = KEY_KINDS.find(({ name }) => has(copy, name));
  const open = kind === undefined ? checkPemReference(step, path, copy) : kind.checkReference(step, path, copy);
  return { settings: checkedSettings, open };
}

/** Whether a key reference is of the kind with this name; one that is of none is checked as a PEM */
const has = (reference: unknown, name: string): boolean =>
  typeof reference === 'object' &&
  reference !== null &&
  Object.hasOwn(reference, name) &&
  (reference as Record<string, unknown>)[name] !== undefined;

/** Loads the key to sign with; `signal` stops a KMS client that is still starting */
export type LoadKey = (signal: AbortSignal | undefined) => Promise<SigningKey>;

/** A checked key, a PEM one decrypted in memory, and how to pick its backend */
export interface PreparedKey {
  /** the public key, where signer2 holds the private key (a PEM); undefined for a key on a token or in KMS */
  publicKey: KeyObject | undefined;
  /**
   * The public key of a key on a token or in KMS, from the first allowed backend that can read it: it logs in or
   * starts the KMS client. It isn't proof of anything by itself; the signatures verified with it are.
   */
  readPublicKey(signal: AbortSignal | undefined): Promise<ExpectedKey>;
  /**
   * The backend that signs: the first the settings allow that can sign `choice`, when it is given. Refuses, before
   * anything is logged in to or started, a key that isn't `expected`'s (a PEM key) or a choice no allowed backend
   * signs. The result loads the key, giving way to the next backend where one can't load (UNSUPPORTED).
   */
  select(choice: SignatureChoice | undefined, expected: ExpectedKey | undefined): LoadKey;
}

/** The checked key, with a PEM key decrypted, which runs its KDF: certificate.sign does this where cert3 does */
export function prepareSigningKey(step: string, path: string, checked: CheckedSigningKey): PreparedKey {
  const { settings } = checked;
  const { publicKey, readers, candidates } = checked.open(settings);
  return {
    publicKey,
    async readPublicKey(signal) {
      if (readers === undefined) return { publicKey, from: path };
      const usable = allowedBackends(step, path, readers, settings);
      const reads = usable.map(([, read]) => read);
      return { publicKey: await firstLoaded(reads, signal), from: 'the public key the token or KMS pairs with it' };
    },
    select: (choice, expected) => selectBackend(step, path, candidates(expected), settings, choice),
  };
}

/** The backends the settings allow, refusing a key none of them can reach */
function allowedBackends<T extends readonly [Backend, ...unknown[]]>(
  step: string,
  path: string,
  candidates: readonly T[],
  settings: Checked,
): [T, ...T[]] {
  const [first, ...others] = candidates.filter(([backend]) => settings.backends.includes(backend));
  if (first !== undefined) return [first, ...others];
  throw new Signer2Error(
    'UNSUPPORTED',
    step,
    `${path} can be signed only by the ${candidates.map(([backend]) => backend).join(' or ')} backend, and settings.backends allows ${settings.backends.join(', ') || 'none'}; allow one of them`,
  );
}

/**
 * The first that loads, giving way to the next where one can't (UNSUPPORTED), such as pkcs11js not installed. A key
 * one of them read and signer2 can't use is the same key in the next, which would only log in to the token again.
 */
async function firstLoaded<T>(
  loads: readonly ((signal: AbortSignal | undefined) => T | Promise<T>)[],
  signal: AbortSignal | undefined,
): Promise<T> {
  let unsupported: unknown;
  for (const load of loads) {
    try {
      return await load(signal);
    } catch (error) {
      if (!(error instanceof Signer2Error) || error.code !== 'UNSUPPORTED' || error instanceof UnusableKey) throw error;
      unsupported ??= error;
    }
  }
  throw unsupported;
}

/** The first allowed backend that signs `choice`, loaded when the result is called */
function selectBackend(
  step: string,
  path: string,
  candidates: Candidate[],
  settings: Checked,
  choice: SignatureChoice | undefined,
): LoadKey {
  const usable = allowedBackends(step, path, candidates, settings);
  let signing: Candidate[] = usable;
  if (choice !== undefined) {
    signing = usable.filter(([, , refuse]) => refuse?.(choice) === undefined);
    // none signs it: the first backend's refusal, as signing with it would give
    const refusal = signing.length === 0 ? usable[0][2]?.(choice) : undefined;
    if (refusal !== undefined) throw refusal;
  }
  const loads = signing.map(([, load]) => load);
  return (signal) => firstLoaded(loads, signal);
}

function checkSettings(step: string, settings: unknown): Checked {
  const fields = checkFields(step, 'settings', settings, SETTINGS);
  // every setting is read once, in this order, before the first is checked
  const given = Object.fromEntries(SETTINGS.map((name) => [name, fields[name]]));
  const { backends } = given;
  let allowed: readonly Backend[] = BACKENDS;
  if (backends !== undefined) {
    const list = Array.isArray(backends) ? Array.from(backends as unknown[]) : undefined;
    if (list === undefined || list.some((backend) => !BACKENDS.includes(backend as Backend))) {
      throw invalid(step, `settings.backends must be a list of ${BACKENDS.join(', ')}; leave it out to allow them all`);
    }
    allowed = list as Backend[];
  }
  let kinds = {};
  for (const kind of KEY_KINDS) kinds = { ...kinds, ...kind.checkSetting(step, given[kind.name]) };
  const run = checkOpenSSLRun(step, given);
  return { ...(kinds as SettingsOf<Kind>), backends: allowed, timeout: run.timeout, run };
}

function checkExpected(step: string, expected: unknown): ExpectedKey {
  const fields = checkFields(step, 'expected', expected, ['publicKey', 'from']);
  const { publicKey, from } = fields;
  if (!(publicKey instanceof KeyObject) || publicKey.type !== 'public') {
    throw invalid(
      step,
      "expected.publicKey must be a public KeyObject, such as the certificate's X509Certificate.publicKey",
    );
  }
  checkText(step, 'expected.from', from);
  return { publicKey, from };
}
