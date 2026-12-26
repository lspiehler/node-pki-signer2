// key.generate and key.publicKey: node-openssl-cert3's options, refusals and PEM output, made with node:crypto
// (ADR 0004). The private key exists only in memory and in the PEM returned to the caller; nothing is written to disk.
import { generateKeyPair, type KeyObject } from 'node:crypto';
import {
  checkKeyReference,
  openCheckedKey,
  type GenerateKeyOptions,
  type KeyAlgorithm,
  type PublicKeyOptions,
} from 'node-pki-schema';
import { checkFields, checkKeyAlgorithm, checkPassphrase, errorCode, snapshot } from 'node-pki-schema/internal';
import { aborted, stopIfAborted } from './aborted.ts';
import { Signer2Error, withSigner2Errors } from './errors.ts';
import { publicKeyOf, writePublicKey } from './software-key.ts';

export interface KeyPair {
  /** PKCS#8 PEM, encrypted (PBES2, PBKDF2 with HMAC-SHA256, AES-256-CBC) when a passphrase was given */
  privateKey: string;
  /** SubjectPublicKeyInfo PEM */
  publicKey: string;
}

export interface Keys {
  generate(options: GenerateKeyOptions): Promise<KeyPair>;
  /** The public key of a private key */
  publicKey(options: PublicKeyOptions): Promise<{ publicKey: string }>;
}

export interface Encodings {
  publicKeyEncoding: { type: 'spki'; format: 'pem' };
  privateKeyEncoding: { type: 'pkcs8'; format: 'pem'; cipher?: string; passphrase?: string };
}

/** Makes a key pair: node:crypto's generateKeyPair, or a stand-in in tests */
export type Generator = (algorithm: KeyAlgorithm, encodings: Encodings) => Promise<KeyPair>;

/** OpenSSL encrypts a key with AES-256-CBC when genpkey gets -aes-256-cbc, as cert3 asks */
const CIPHER = 'aes-256-cbc';

/**
 * RSA keys made at once. Each takes a thread of libuv's pool (4 by default) until it is done, which for 16384 bits
 * can be minutes, and node:crypto can't stop one. Without a limit a few large keys would hold every thread, and the
 * process's file, DNS and crypto work would wait behind them. The other key types take milliseconds.
 */
export const RSA_AT_ONCE = 2;

/* eslint-disable @typescript-eslint/unbound-method -- only ever called with .call on a checked AbortSignal */
const ADD_LISTENER = AbortSignal.prototype.addEventListener;
const REMOVE_LISTENER = AbortSignal.prototype.removeEventListener;
/* eslint-enable @typescript-eslint/unbound-method */

/** Places for work that can't be stopped once it starts; a caller still waiting when its signal aborts leaves the line */
class Queue {
  #free: number;
  readonly #waiting: (() => void)[] = [];

  constructor(places: number) {
    this.#free = places;
  }

  /** Waits for a place, and returns the function that gives it back; ABORTED if the signal stops the wait */
  take(step: string, signal: AbortSignal | undefined): Promise<() => void> {
    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      const next = this.#waiting.shift();
      if (next === undefined) this.#free++;
      else next();
    };
    if (this.#free > 0) {
      this.#free--;
      return Promise.resolve(release);
    }
    return new Promise((resolve, reject) => {
      const onAbort = () => {
        const at = this.#waiting.indexOf(start);
        if (at !== -1) this.#waiting.splice(at, 1);
        if (signal !== undefined) reject(aborted(step, signal));
      };
      const start = () => {
        if (signal !== undefined) REMOVE_LISTENER.call(signal, 'abort', onAbort);
        resolve(release);
      };
      // AbortSignal's own methods, called before the place is taken: an own addEventListener that throws or does
      // nothing can't leave a waiting entry no abort removes
      if (signal !== undefined) ADD_LISTENER.call(signal, 'abort', onAbort, { once: true });
      this.#waiting.push(start);
    });
  }
}

/** The key functions with their own RSA queue, making keys with `generator` */
export function keysWith(generator: Generator): Keys {
  const rsa = new Queue(RSA_AT_ONCE);
  return {
    generate: withSigner2Errors(async (given: GenerateKeyOptions) => {
      const step = 'generate key';
      const options = snapshot(step, given);
      const algorithm = checkKeyAlgorithm(step, options);
      const { passphrase, signal } = options;
      if (passphrase !== undefined) checkPassphrase(step, 'passphrase', passphrase);
      stopIfAborted(step, signal);
      const encodings: Encodings = {
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: {
          type: 'pkcs8',
          format: 'pem',
          ...(passphrase === undefined ? {} : { cipher: CIPHER, passphrase }),
        },
      };
      const make = () => made(step, algorithm, () => generator(algorithm, encodings));
      if (algorithm.algorithm !== 'RSA') return untilAborted(step, make(), signal);
      const release = await rsa.take(step, signal);
      const work = make();
      // the place is held until the key is done, aborted or not: until then its thread is busy
      work.then(release, release);
      return untilAborted(step, work, signal);
    }),

    publicKey: withSigner2Errors((given: PublicKeyOptions) => {
      const step = 'read public key';
      const options = snapshot(step, given);
      checkFields(step, 'options', options, ['key', 'signal']);
      // node-pki-schema refuses a key whose KDF would take too long, before anything decrypts it
      const checked = checkKeyReference(step, 'key', options.key);
      stopIfAborted(step, options.signal);
      // decrypted, written as PKCS#8 and checked again by node-pki-schema, with its refusals, as cert3 opens it
      const privateKey = openCheckedKey(step, 'key', checked);
      // nothing here waits: withSigner2Errors turns a refusal thrown before this into a rejection
      return Promise.resolve({ publicKey: publicKeyPem(step, privateKey) });
    }),
  };
}

export const key: Keys = keysWith(generate);

/**
 * The key's public key as SPKI PEM. node:crypto not giving the public key is cert3's refusal, as there; not writing it
 * is KEY_BACKEND_FAILED (cert3 has openssl pkey write it), each with node:crypto's error code only
 */
function publicKeyPem(step: string, privateKey: KeyObject): string {
  return writePublicKey(step, publicKeyOf(step, 'key', privateKey), 'pem');
}

/**
 * The pair, or KEY_BACKEND_FAILED when node:crypto couldn't make it. Only the error's code is kept: its message
 * could quote the options, and they hold the passphrase.
 */
async function made(step: string, algorithm: KeyAlgorithm, work: () => Promise<KeyPair>): Promise<KeyPair> {
  try {
    return await work();
  } catch (error) {
    throw new Signer2Error(
      'KEY_BACKEND_FAILED',
      step,
      `node:crypto couldn't generate the key (${errorCode(error)}); check that this Node.js build supports ${algorithm.algorithm} keys`,
    );
  }
}

/** node:crypto's key type and parameters for each algorithm, with the public exponent and curve OpenSSL uses */
function generate(algorithm: KeyAlgorithm, encodings: Encodings): Promise<KeyPair> {
  return new Promise((resolve, reject) => {
    const done = (error: Error | null, publicKey: string, privateKey: string) => {
      if (error) reject(error);
      else resolve({ privateKey, publicKey });
    };
    switch (algorithm.algorithm) {
      case 'RSA':
        generateKeyPair('rsa', { modulusLength: algorithm.bits, publicExponent: 0x10001, ...encodings }, done);
        return;
      case 'EC':
        generateKeyPair('ec', { namedCurve: algorithm.curve, paramEncoding: 'named', ...encodings }, done);
        return;
      case 'ED25519':
        generateKeyPair('ed25519', encodings, done);
        return;
      case 'ML-DSA-44':
        generateKeyPair('ml-dsa-44', encodings, done);
        return;
      case 'ML-DSA-65':
        generateKeyPair('ml-dsa-65', encodings, done);
        return;
      case 'ML-DSA-87':
        generateKeyPair('ml-dsa-87', encodings, done);
        return;
    }
  });
}

/**
 * The work, or ABORTED as soon as the caller's signal stops it. node:crypto can't stop a key it is making, so the
 * work goes on in the thread pool and its result is dropped.
 */
function untilAborted<T>(step: string, work: Promise<T>, signal: AbortSignal | undefined): Promise<T> {
  if (signal === undefined) return work;
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      reject(aborted(step, signal));
    };
    if (signal.aborted) {
      onAbort();
      // the work's own failure is dropped with it
      work.catch(() => undefined);
      return;
    }
    signal.addEventListener('abort', onAbort, { once: true });
    work.then(resolve, reject).finally(() => {
      signal.removeEventListener('abort', onAbort);
    });
  });
}
