import type { KeyObject } from 'node:crypto';
import type { SignatureChoice } from 'node-pki-schema';

// where a private key lives and what signs with it (ADR 0002)
const NAMES = [
  // a PEM key in memory, signed by node:crypto
  'software',
  // a PEM key signed by `openssl dgst`, the key on a pipe
  'openssl',
  // a key on a PKCS#11 token, signed through pkcs11js
  'pkcs11',
  // a key on a PKCS#11 token, signed by `openssl dgst` through pkcs11-provider
  'openssl-pkcs11',
  // a Google Cloud KMS key version, signed by its API
  'google-kms',
  // an Azure Key Vault key version, signed by its API
  'azure-key-vault',
] as const;

/** What signs with a key: `software`, `openssl`, `pkcs11`, `openssl-pkcs11` or a cloud key service, such as `google-kms` */
export type Backend = (typeof NAMES)[number];

/** Every backend, in the order they are preferred for a key they can all reach */
export const BACKENDS: readonly Backend[] = NAMES;

/**
 * A private key to sign with. Building a certificate, CSR or CRL needs only the signer's public key and a signature
 * over the to-be-signed bytes, so every key custody is one implementation of this, and building never depends on
 * where the key lives.
 */
export interface SigningKey {
  readonly backend: Backend;
  /** the public key every signature must verify with */
  readonly publicKey: KeyObject;
  /**
   * The signature over `data`, as it goes in the BIT STRING, made the way node-pki-schema's chooseSignature decided
   * for this key. Rejects with UNSUPPORTED, before anything is signed, when the backend can't sign that way or the
   * choice doesn't fit the key. Every backend but software verifies the signature before it is returned.
   */
  sign(data: Uint8Array, choice: SignatureChoice, options?: SignCallOptions): Promise<Uint8Array>;
}

export interface SignCallOptions {
  /**
   * stops the signature (ABORTED): an openssl child is killed, a request to Azure Key Vault ended and a call to Google
   * Cloud KMS abandoned. A signature by node:crypto or through pkcs11js can't be stopped once it started, and is dropped
   * when it is made.
   */
  signal?: AbortSignal;
}
