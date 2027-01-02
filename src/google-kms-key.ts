// Keys in Google Cloud KMS, signing with the API's asymmetricSign (ADR 0002): one long-lived client per process,
// one RPC per signature.
import { createHash, createPublicKey, type KeyObject } from 'node:crypto';
import { type SignatureChoice } from 'node-pki-schema';
import { checkFields, checkText } from 'node-pki-schema/internal';
import { signingKey } from './backend.ts';
import { checkClientSetting, cloudClient, type CloudService } from './cloud-client.ts';
import { Signer2Error } from './errors.ts';
import { fixFor, invalid, needExpected, type KeyKind } from './key-kind.ts';
import { readPublicKey } from './read-public-key.ts';
import type { SigningKey } from './signing-key.ts';
import { stoppable } from './stoppable.ts';

/** A Google Cloud KMS key version */
export interface GoogleKmsKey {
  /** `projects/…/locations/…/keyRings/…/cryptoKeys/…/cryptoKeyVersions/N` */
  keyVersion: string;
}

/**
 * The forms Google Cloud KMS gives the public key of a signing key in: PEM, DER, and for post-quantum keys NIST_PQC, the
 * bytes FIPS 204 and FIPS 205 define
 */
export type GoogleKmsPublicKeyFormat = 'PEM' | 'DER' | 'NIST_PQC';

/** The part of @google-cloud/kms's KeyManagementServiceClient the backend uses */
export interface GoogleKmsClient {
  asymmetricSign(
    request: {
      name: string;
      digest?: Record<string, Uint8Array>;
      data?: Uint8Array;
    },
    /** gax call options: `timeout` is the gRPC deadline in milliseconds */
    options?: { timeout?: number },
  ): Promise<[{ signature?: Uint8Array | string | null }, ...unknown[]]>;
  /** for csr.create and selfSign, whose public key comes from KMS */
  getPublicKey(
    request: {
      name: string;
      /**
       * The form the key is asked for in, given back in `publicKey` and not in `pem`. Google Cloud KMS gives a
       * post-quantum key only when it is asked for in one. signer2 asks for none yet: it gets the PEM of an RSA key.
       */
      publicKeyFormat?: GoogleKmsPublicKeyFormat;
    },
    options?: { timeout?: number },
  ): Promise<[{ pem?: string | null; publicKey?: { data?: Uint8Array | string | null } | null }, ...unknown[]]>;
}

/** What a Google Cloud KMS key needs of KeySettings, which documents it */
export interface GoogleKmsSettings {
  googleKms?: () => Promise<GoogleKmsClient>;
}

const SERVICE: CloudService = {
  service: 'Google Cloud KMS',
  backend: 'google-kms',
  setting: 'googleKms',
  factory: 'createGoogleKmsClient()',
};

/** A Google Cloud KMS key as a kind of key reference */
export const googleKmsKeys: KeyKind<{ googleKms: GoogleKmsKey }, GoogleKmsSettings> = {
  name: 'googleKms',

  checkSetting(step, given) {
    checkClientSetting(SERVICE, step, given);
    return { googleKms: given as GoogleKmsSettings['googleKms'] };
  },

  checkReference(step, path, reference) {
    const keyVersion = checkKeyVersion(step, path, reference);
    return ({ googleKms, timeout }) => {
      const client = (signal: AbortSignal | undefined) => cloudClient(SERVICE, googleKms, timeout, signal);
      return {
        readers: [
          ['google-kms', async (signal) => googleKmsPublicKey(await client(signal), keyVersion, timeout, signal)],
        ],
        candidates(expectedKey) {
          const expected = needExpected(step, path, expectedKey);
          const fix = fixFor(path, expected);
          return [
            [
              'google-kms',
              async (signal) => googleKmsKey(await client(signal), keyVersion, expected.publicKey, fix, timeout),
              (choice) => googleKmsRefusal(choice),
            ],
          ];
        },
      };
    };
  },
};

const KEY_VERSION = /^projects\/[^/]+\/locations\/[^/]+\/keyRings\/[^/]+\/cryptoKeys\/[^/]+\/cryptoKeyVersions\/[^/]+$/;

function checkKeyVersion(step: string, path: string, reference: unknown): string {
  const fields = checkFields(step, path, reference, ['googleKms']);
  const { keyVersion } = checkFields(step, `${path}.googleKms`, fields.googleKms, ['keyVersion']);
  checkText(step, `${path}.googleKms.keyVersion`, keyVersion);
  if (!KEY_VERSION.test(keyVersion)) {
    throw invalid(
      step,
      `${path}.googleKms.keyVersion must name a key version, projects/…/locations/…/keyRings/…/cryptoKeys/…/cryptoKeyVersions/N`,
    );
  }
  return keyVersion;
}

const SIGN = 'Google Cloud KMS asymmetricSign';

/** Whether a signature choice is one KMS keys may sign: a test against Google's service has to pass for it first */
export type GoogleKmsProven = (choice: SignatureChoice) => boolean;

/**
 * What a test against Google's service passed (node-pki-signer ADR 0003): sha256 with
 * PKCS #1 v1.5 RSA. Other kinds of KMS key are added after the live test passes with one (docs/live-tests.md).
 */
export const GOOGLE_KMS_PROVEN: GoogleKmsProven = (choice) => choice.scheme === 'pkcs1' && choice.hash === 'sha256';

/** The refusal of a choice KMS keys don't sign yet, or undefined: checked before the KMS client is started */
export function googleKmsRefusal(choice: SignatureChoice, proven = GOOGLE_KMS_PROVEN): Signer2Error | undefined {
  if (proven(choice) && choice.scheme !== 'pss') return undefined;
  return new Signer2Error(
    'UNSUPPORTED',
    SIGN,
    "Google Cloud KMS keys sign only sha256 with PKCS #1 v1.5 RSA so far, the one kind tested against Google's service; use an RSA key with signature.hash 'sha256'",
  );
}

const noAnswer = (timeout: number): string =>
  `Google Cloud KMS didn't answer within ${timeout} ms; try again, or raise settings.timeout`;

let client: Promise<GoogleKmsClient> | undefined;

/**
 * The process's KeyManagementServiceClient, with Application Default Credentials: made by the first call, and the same
 * one returned by every later call. After a failure the next call tries again.
 */
export function createGoogleKmsClient(): Promise<GoogleKmsClient> {
  client ??= startClient().catch((error: unknown) => {
    client = undefined;
    throw error;
  });
  return client;
}

async function startClient(): Promise<GoogleKmsClient> {
  let kms: { KeyManagementServiceClient: new () => GoogleKmsClient };
  try {
    kms = await import('@google-cloud/kms');
  } catch {
    throw new Signer2Error(
      'UNSUPPORTED',
      'load Google Cloud KMS client',
      '@google-cloud/kms is not installed; install it beside node-pki-signer2',
    );
  }
  try {
    return new kms.KeyManagementServiceClient();
  } catch (error) {
    throw new Signer2Error(
      'KEY_BACKEND_FAILED',
      'load Google Cloud KMS client',
      `${(error as Error).message}; check the Application Default Credentials`,
    );
  }
}

/**
 * A SigningKey for a KMS CryptoKeyVersion (`projects/…/cryptoKeyVersions/N`). KMS checks the request against the
 * key's own algorithm, and each signature is verified against `publicKey`; `fix` ends the message when one doesn't.
 */
export function googleKmsKey(
  client: Pick<GoogleKmsClient, 'asymmetricSign'>,
  keyVersion: string,
  publicKey: KeyObject,
  fix: string,
  timeout: number,
  proven = GOOGLE_KMS_PROVEN,
): SigningKey {
  const step = SIGN;
  return signingKey({
    backend: 'google-kms',
    publicKey,
    verify: { fix },
    async sign(data, choice, signal) {
      // KMS signs a digest for RSA PKCS #1 and ECDSA keys, and the message itself for ML-DSA
      const refusal = googleKmsRefusal(choice, proven);
      if (refusal !== undefined) throw refusal;
      const request =
        choice.scheme === 'pure'
          ? { name: keyVersion, data }
          : { name: keyVersion, digest: { [choice.hash]: createHash(choice.hash).update(data).digest() } };
      let signature: Uint8Array | string | null | undefined;
      try {
        [{ signature }] = await stoppable(
          step,
          () => client.asymmetricSign(request, { timeout }),
          noAnswer,
          timeout,
          signal,
        );
      } catch (error) {
        throw googleKmsFailure(step, error);
      }
      if (!signature?.length) {
        throw new Signer2Error('KEY_BACKEND_FAILED', step, 'Google Cloud KMS returned no signature; try again');
      }
      return typeof signature === 'string' ? new Uint8Array(Buffer.from(signature, 'base64')) : signature;
    },
  });
}

/** The public key of a KMS CryptoKeyVersion, as KMS gives it */
export async function googleKmsPublicKey(
  client: Pick<GoogleKmsClient, 'getPublicKey'>,
  keyVersion: string,
  timeout: number,
  signal: AbortSignal | undefined,
): Promise<KeyObject> {
  const step = 'Google Cloud KMS getPublicKey';
  let pem: string | null | undefined;
  try {
    [{ pem }] = await stoppable(
      step,
      () => client.getPublicKey({ name: keyVersion }, { timeout }),
      noAnswer,
      timeout,
      signal,
    );
  } catch (error) {
    throw googleKmsFailure(step, error);
  }
  return readPublicKey(step, () => createPublicKey(pem ?? ''));
}

function googleKmsFailure(step: string, error: unknown): Signer2Error {
  if (error instanceof Signer2Error) return error;
  // gRPC errors name the status and the key, never credentials
  return new Signer2Error(
    'KEY_BACKEND_FAILED',
    step,
    `${error instanceof Error ? error.message : String(error)}; check the key version and its algorithm`,
  );
}
