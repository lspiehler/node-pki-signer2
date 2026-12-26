// A stand-in for createAzureKeyVaultClient's client, holding test keys. It refuses what Azure refuses (an algorithm that
// isn't the key's type or curve), signs the digest it is given, and answers as Azure does: r and s one after the other
// for an EC key, and a public key as a JSON Web Key of bytes. docs/live-tests.md has what proves Azure itself.
import { createPublicKey, type KeyObject } from 'node:crypto';
import type { AzureKeyVaultAlgorithm, AzureKeyVaultClient, AzureKeyVaultPublicKey } from '../../src/index.ts';
import { signDigest } from './sign-digest.ts';

const CURVES: Record<string, string> = { ES256: 'prime256v1', ES384: 'secp384r1', ES512: 'secp521r1' };

/** An error as @azure/keyvault-keys gives the service's refusals */
export const restError = (statusCode: number | undefined, message: string): Error =>
  Object.assign(new Error(message), { name: 'RestError', statusCode });

/** r and s of an ECDSA signature in DER, each as long as the curve's numbers */
function rawSignature(der: Uint8Array, size: number): Uint8Array {
  // SEQUENCE { INTEGER r, INTEGER s }: P-521's sequence has a length of two bytes
  let at = der[1] === 0x81 ? 3 : 2;
  const numbers = [0, 1].map(() => {
    const length = der[at + 1] ?? 0;
    const bytes = Buffer.from(der.subarray(at + 2, at + 2 + length));
    at += 2 + length;
    const number = bytes.subarray(Math.max(0, bytes.length - size));
    return Buffer.concat([Buffer.alloc(size - number.length), number]);
  });
  return Buffer.concat(numbers);
}

export class FakeAzureKeyVault implements AzureKeyVaultClient {
  #keys = new Map<string, KeyObject>();
  requests: { keyId: string; algorithm: AzureKeyVaultAlgorithm; bytes: number }[] = [];
  /** The key identifiers whose public key was asked for */
  read: string[] = [];

  /** Adds a private key and returns its key identifier */
  add(key: KeyObject): string {
    const version = String(this.#keys.size + 1).padStart(32, '0');
    const keyId = `https://signer2-test.vault.azure.net/keys/ca/${version}`;
    this.#keys.set(keyId, key);
    return keyId;
  }

  #key(keyId: string): KeyObject {
    const key = this.#keys.get(keyId);
    if (!key) throw restError(404, `A key with (name/id) ${keyId} was not found in this key vault.`);
    return key;
  }

  async sign(keyId: string, algorithm: AzureKeyVaultAlgorithm, digest: Uint8Array): Promise<Uint8Array> {
    const key = this.#key(keyId);
    this.requests.push({ keyId, algorithm, bytes: digest.length });
    const { asymmetricKeyType: type, asymmetricKeyDetails: details } = key;
    if (algorithm.startsWith('ES') ? details?.namedCurve !== CURVES[algorithm] : type !== 'rsa') {
      throw restError(400, `Key and signing algorithm are incompatible.`);
    }
    const hash = `sha${algorithm.slice(2)}`;
    const pss = ['rsa_padding_mode:pss', 'rsa_pss_saltlen:digest', `rsa_mgf1_md:${hash}`];
    const signature = await signDigest(key, hash, digest, algorithm.startsWith('PS') ? pss : []);
    if (!algorithm.startsWith('ES')) return signature;
    return rawSignature(signature, { ES256: 32, ES384: 48 }[algorithm as string] ?? 66);
  }

  getPublicKey(keyId: string): Promise<AzureKeyVaultPublicKey> {
    this.read.push(keyId);
    return Promise.resolve().then(() => azurePublicKey(createPublicKey(this.#key(keyId))));
  }
}

/** A public key as @azure/keyvault-keys gives it */
export function azurePublicKey(key: KeyObject): AzureKeyVaultPublicKey {
  const { kty, crv, ...numbers } = key.export({ format: 'jwk' });
  const bytes = Object.entries(numbers).map(([name, value]) => [name, Buffer.from(String(value), 'base64url')]);
  return { kty, ...(crv === undefined ? {} : { crv }), ...Object.fromEntries(bytes) } as AzureKeyVaultPublicKey;
}
