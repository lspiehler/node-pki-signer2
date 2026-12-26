// A key held in memory (a PEM the caller gave), signing with node:crypto. The key never leaves the process.
import { createPublicKey, type KeyObject } from 'node:crypto';
import { Refusal } from 'node-pki-schema';
import { errorCode, SUPPORTED_KEYS } from 'node-pki-schema/internal';
import { signingKey } from './backend.ts';
import { Signer2Error } from './errors.ts';
import { signWithNode } from './signature.ts';
import type { SigningKey } from './signing-key.ts';

/**
 * cert3's refusal when node:crypto opened a key but the host's OpenSSL won't write it again, encrypted for OpenSSL,
 * or won't give its public key: node:crypto's code only, and no cause, since its message can quote the key
 */
export function cantWriteAgain(step: string, path: string, cause: unknown): Refusal {
  return new Refusal(
    step,
    `node:crypto opened ${path}.pem but couldn't write its key again for OpenSSL (${errorCode(cause)}); ${SUPPORTED_KEYS} as OpenSSL writes it`,
  );
}

/** The public key of a key node-pki-schema opened, or cert3's refusal where node:crypto can't give it */
export function publicKeyOf(step: string, path: string, privateKey: KeyObject): KeyObject {
  try {
    return createPublicKey(privateKey);
  } catch (cause) {
    throw cantWriteAgain(step, path, cause);
  }
}

/**
 * The public key as SPKI, or KEY_BACKEND_FAILED where node:crypto won't write a key it loaded, with its code only
 * (cert3 has openssl write it)
 */
export function writePublicKey(step: string, publicKey: KeyObject, format: 'pem'): string;
export function writePublicKey(step: string, publicKey: KeyObject, format: 'der'): Uint8Array;
export function writePublicKey(step: string, publicKey: KeyObject, format: 'pem' | 'der'): string | Uint8Array {
  try {
    return format === 'pem'
      ? publicKey.export({ type: 'spki', format })
      : new Uint8Array(publicKey.export({ type: 'spki', format }));
  } catch (error) {
    throw new Signer2Error(
      'KEY_BACKEND_FAILED',
      step,
      `node:crypto couldn't write the public key (${errorCode(error)}); check that this Node.js build supports ${publicKey.asymmetricKeyType ?? 'this'} keys`,
    );
  }
}

export function softwareKey(privateKey: KeyObject, publicKey: KeyObject): SigningKey {
  return signingKey({
    backend: 'software',
    publicKey,
    async sign(data, choice) {
      try {
        return await signWithNode(data, choice, privateKey);
      } catch (error) {
        // the code only, and no cause: node:crypto's message and the error itself can quote what was signed
        throw new Signer2Error(
          'KEY_BACKEND_FAILED',
          'sign with node:crypto',
          `node:crypto couldn't sign (${errorCode(error)}); check that the key can sign this way`,
        );
      }
    },
  });
}
