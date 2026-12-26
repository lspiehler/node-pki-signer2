// A stand-in for Google Cloud KMS's asymmetricSign and getPublicKey (copied from node-pki-signer), holding test keys. It refuses what KMS
// refuses (a digest for PQC keys, data for RSA and EC keys, a digest that isn't the key's) and signs
// a digest the way KMS does, with `openssl pkeyutl` on the digest itself.
import { createPublicKey, sign, type KeyObject } from 'node:crypto';
import type { GoogleKmsClient } from '../../src/google-kms-key.ts';
import { signDigest } from './sign-digest.ts';

// the digest each KMS EC key signs; RSA PKCS#1 keys come with SHA-256 or SHA-512
const ecDigests: Record<string, string> = { prime256v1: 'sha256', secp384r1: 'sha384' };
const pqc = new Set(['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87', 'slh-dsa-sha2-128s']);

/** Which key types and hashes KMS can sign */
export function googleKmsSupports(type: string, curve: string | undefined, hash: string | null): boolean {
  if (type === 'rsa') return hash === 'sha256' || hash === 'sha512';
  if (type === 'ec') return curve !== undefined && ecDigests[curve] === hash;
  return pqc.has(type) && hash === null;
}

export class FakeGoogleKms implements GoogleKmsClient {
  #keys = new Map<string, KeyObject>();
  requests: { name: string; digest?: string; data?: boolean }[] = [];

  /** Adds a private key and returns its key version name */
  add(key: KeyObject): string {
    const name = `projects/p/locations/global/keyRings/r/cryptoKeys/ca${this.#keys.size + 1}/cryptoKeyVersions/1`;
    this.#keys.set(name, key);
    return name;
  }

  /** The key version names whose public key was asked for */
  read: string[] = [];

  getPublicKey(request: { name: string }): Promise<[{ pem: string }]> {
    this.read.push(request.name);
    const key = this.#keys.get(request.name);
    if (!key) return Promise.reject(new Error(`5 NOT_FOUND: ${request.name}`));
    return Promise.resolve([{ pem: createPublicKey(key).export({ type: 'spki', format: 'pem' }) as string }]);
  }

  async asymmetricSign(request: Parameters<GoogleKmsClient['asymmetricSign']>[0]) {
    const key = this.#keys.get(request.name);
    if (!key) throw new Error(`5 NOT_FOUND: ${request.name}`);
    const [hash, digest] = Object.entries(request.digest ?? {})[0] ?? [];
    this.requests.push({
      name: request.name,
      ...(hash ? { digest: hash } : {}),
      ...(request.data ? { data: true } : {}),
    });
    const type = key.asymmetricKeyType ?? '';
    if (!googleKmsSupports(type, key.asymmetricKeyDetails?.namedCurve, hash ?? null)) {
      throw new Error(`3 INVALID_ARGUMENT: the key can't sign ${hash ?? 'data'}`);
    }
    if (hash && digest) return [{ signature: await signDigest(key, hash, digest) }] as [{ signature: Uint8Array }];
    if (!request.data) throw new Error('3 INVALID_ARGUMENT: no data');
    return [{ signature: new Uint8Array(sign(null, request.data, key)) }] as [{ signature: Uint8Array }];
  }
}
