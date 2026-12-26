// Stand-ins for a host OpenSSL configuration that refuses what node-pki-schema's plain write passed: node:crypto calls
// replaced for the length of one callback, each throwing with a message that must never be shown and the code given.
// They reach signer2's and cert3's ESM imports of node:crypto too (syncBuiltinESMExports), as cert3's tests do.
import crypto, { createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';

/** The message every stand-in throws with: a refusal that showed it would leak what node:crypto wrote */
export const LEAK = 'MIGHT QUOTE THE KEY';

function refusal(code: unknown): Error {
  return Object.assign(new Error(LEAK), { code });
}

interface Exporting {
  export: (this: unknown, options?: { cipher?: string }) => unknown;
}

const sample = generateKeyPairSync('ed25519').privateKey;
const PRIVATE = Object.getPrototypeOf(createPrivateKey(sample.export({ type: 'pkcs8', format: 'pem' }))) as Exporting;
const PUBLIC = Object.getPrototypeOf(createPublicKey(sample)) as Exporting;

async function replacing<T>(
  prototype: Exporting,
  refuses: (options?: { cipher?: string }) => boolean,
  code: unknown,
  run: () => Promise<T>,
): Promise<T> {
  const original = prototype.export;
  prototype.export = function (this: unknown, options?: { cipher?: string }) {
    if (refuses(options)) throw refusal(code);
    return original.call(this, options);
  };
  try {
    return await run();
  } finally {
    prototype.export = original;
  }
}

/** A private key written with a cipher, as both libraries write one for openssl, is refused */
export function encryptedWriteRefused<T>(code: unknown, run: () => Promise<T>): Promise<T> {
  return replacing(PRIVATE, (options) => options?.cipher !== undefined, code, run);
}

/** Every public key write (SPKI) is refused */
export function publicWriteRefused<T>(code: unknown, run: () => Promise<T>): Promise<T> {
  return replacing(PUBLIC, () => true, code, run);
}

/** createPublicKey is refused */
export async function publicKeyRefused<T>(code: unknown, run: () => Promise<T>): Promise<T> {
  const original = crypto.createPublicKey;
  crypto.createPublicKey = () => {
    throw refusal(code);
  };
  syncBuiltinESMExports();
  try {
    return await run();
  } finally {
    crypto.createPublicKey = original;
    syncBuiltinESMExports();
  }
}

/** node:crypto codes as given, and as both libraries show them: only a code as node:crypto writes one */
export const CODES: readonly [given: unknown, shown: string][] = [
  ['ERR_OSSL_EVP_UNSUPPORTED', 'ERR_OSSL_EVP_UNSUPPORTED'],
  ['x\ny', 'error'],
  ['ERR_OSSL_EVP_UNSUPPORTED\n', 'error'],
  [undefined, 'error'],
];
