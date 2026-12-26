// A private key given as a PEM, decrypted in memory, and the backends that sign with it: node:crypto, then openssl.
// The reference is node-pki-schema's, checked by its checkKeyReference as node-openssl-cert3 checks it (ADR 0003).
import { randomBytes, type KeyObject } from 'node:crypto';
import { checkKeyReference, openCheckedKey } from 'node-pki-schema';
import { fixFor, invalid, type Candidate, type ExpectedKey, type OpenKey } from './key-kind.ts';
import { opensslKey, opensslRefusal, refuseOnWindows, type OpenSSLKeySource, type OpenSSLRun } from './openssl-key.ts';
import { cantWriteAgain, publicKeyOf, softwareKey } from './software-key.ts';

/** The PEM key reference, checked; opening it decrypts the key, which runs its KDF */
export function checkPemReference(step: string, path: string, reference: unknown): OpenKey<unknown> {
  const checked = checkKeyReference(step, path, reference);
  return ({ run }) => {
    // decrypted, written as PKCS#8 and checked again by node-pki-schema, with its refusals, as cert3 opens it
    const privateKey = openCheckedKey(step, path, checked);
    const pem = { privateKey, publicKey: publicKeyOf(step, path, privateKey) };
    return {
      publicKey: pem.publicKey,
      candidates: (expected) => pemCandidates(step, path, pem, run, expected),
    };
  };
}

/** A PEM key decrypted in memory, and its public key */
interface PemKey {
  privateKey: KeyObject;
  publicKey: KeyObject;
}

function pemCandidates(
  step: string,
  path: string,
  { privateKey, publicKey }: PemKey,
  run: OpenSSLRun,
  expected: ExpectedKey | undefined,
): Candidate[] {
  if (expected !== undefined && !sameKey(publicKey, expected.publicKey)) {
    throw invalid(
      step,
      `${path} isn't the private key of the public key in ${expected.from}; give the key that belongs to it`,
    );
  }
  return [
    ['software', () => softwareKey(privateKey, publicKey)],
    [
      'openssl',
      () => {
        refuseOnWindows(false);
        return opensslKey(opensslSource(step, path, privateKey), publicKey, fixFor(path, expected), run);
      },
      (choice) => opensslRefusal(choice, false),
    ],
  ];
}

/**
 * Whether two public keys are the same. Node's KeyObject.equals leaves an OpenSSL error queued for keys of different
 * types (ERR_OSSL_EVP_DIFFERENT_KEY_TYPES, Node 24.24), and the next key node:crypto reads in this thread then fails
 * with it, so the types are compared first
 */
function sameKey(a: KeyObject, b: KeyObject): boolean {
  return a.asymmetricKeyType === b.asymmetricKeyType && a.equals(b);
}

/**
 * The key openssl signs with: written here from the key node:crypto opened, encrypted with a passphrase made for it,
 * so openssl never decrypts or reads the caller's text (ADR 0004) and the key is never held unencrypted as PEM
 */
function opensslSource(step: string, path: string, privateKey: KeyObject): OpenSSLKeySource {
  const passphrase = randomBytes(32).toString('base64url');
  try {
    const pem = privateKey.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase }) as string;
    return { pem, passphrase };
  } catch (cause) {
    // the host's OpenSSL configuration can refuse this write, which the plain one node-pki-schema made passed
    throw cantWriteAgain(step, path, cause);
  }
}
