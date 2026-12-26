import { constants, sign, verify, type KeyObject } from 'node:crypto';
import { type SignatureChoice } from 'node-pki-schema';
import { errorCode } from 'node-pki-schema/internal';
import { Signer2Error } from './errors.ts';

/**
 * A signature as node:crypto makes or checks it: a SignatureChoice, or the algorithm of a CSR signed with a hash
 * signer2 doesn't sign with (SHA-1, MD5, SHA-3), by a key it doesn't sign with (DSA), or with a PSS salt of another
 * length
 */
export type NodeSignature =
  | { scheme: 'pkcs1' | 'ecdsa' | 'dsa'; hash: string }
  | { scheme: 'pss'; hash: string; saltLength?: number }
  | { scheme: 'pure'; type: string | undefined };

/** node:crypto's arguments for a signature: the hash (null where the key signs the message itself) and padding */
export function nodeSignature(choice: NodeSignature): {
  hash: string | null;
  options: { padding?: number; saltLength?: number };
} {
  switch (choice.scheme) {
    case 'pkcs1':
      return { hash: choice.hash, options: { padding: constants.RSA_PKCS1_PADDING } };
    case 'ecdsa':
    case 'dsa':
      return { hash: choice.hash, options: {} };
    case 'pss':
      // MGF1 uses the same hash in node:crypto; the salt is as long as the hash (node-pki-schema's chooseSignature)
      // unless a CSR's parameters say otherwise
      return {
        hash: choice.hash,
        options: {
          padding: constants.RSA_PKCS1_PSS_PADDING,
          saltLength:
            'saltLength' in choice
              ? (choice.saltLength ?? constants.RSA_PSS_SALTLEN_DIGEST)
              : constants.RSA_PSS_SALTLEN_DIGEST,
        },
      };
    case 'pure':
      return { hash: null, options: {} };
  }
}

/** Signs with a key node:crypto holds */
export function signWithNode(data: Uint8Array, choice: SignatureChoice, key: KeyObject): Promise<Uint8Array> {
  const { hash, options } = nodeSignature(choice);
  return new Promise((resolve, reject) => {
    sign(hash, data, { key, ...options }, (error, signature) => {
      if (error) reject(error);
      else resolve(new Uint8Array(signature));
    });
  });
}

/** Whether the signature over `data` verifies with the public key, made the way `choice` says */
export function verifySignature(
  data: Uint8Array,
  signature: Uint8Array,
  choice: NodeSignature,
  publicKey: KeyObject,
): Promise<boolean> {
  const { hash, options } = nodeSignature(choice);
  return new Promise((resolve, reject) => {
    verify(hash, data, { key: publicKey, ...options }, signature, (error, verified) => {
      if (error) reject(error);
      else resolve(verified);
    });
  });
}

/**
 * The signature, after checking it verifies with the public key it should belong to. A token, KMS or openssl signs
 * with a key signer2 never sees, so this is the only proof that the key is the one the caller meant (ADR 0002).
 */
export async function checkedSignature(
  backend: string,
  data: Uint8Array,
  signature: Uint8Array,
  choice: SignatureChoice,
  publicKey: KeyObject,
  fix: string,
): Promise<Uint8Array> {
  let verified: boolean;
  try {
    verified = await verifySignature(data, signature, choice, publicKey);
  } catch (cause) {
    // the code only, and no cause: node:crypto's message and the error itself can quote what was signed
    throw new Signer2Error(
      'SIGNATURE_MISMATCH',
      'verify signature',
      `the ${backend} key's signature couldn't be checked (${errorCode(cause)}); ${fix}`,
    );
  }
  if (!verified) {
    throw new Signer2Error(
      'SIGNATURE_MISMATCH',
      'verify signature',
      `the ${backend} key's signature doesn't verify with the expected public key; ${fix}`,
    );
  }
  return signature;
}
