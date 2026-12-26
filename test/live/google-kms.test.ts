// The google-kms backend against Google Cloud KMS itself, which the stand-in client in
// test/differential/fake-google-kms.ts can't prove. Skipped unless LIVE_KMS_KEY_VERSION is set. docs/live-tests.md
// says how to run it.
//
//   LIVE_KMS_KEY_VERSION  projects/…/locations/…/keyRings/…/cryptoKeys/…/cryptoKeyVersions/N, which the Application
//                         Default Credentials may read the public key of and sign with
//   LIVE_KMS_MAX_SIGNS    the most signatures the run may ask KMS for (8 by default). Google bills each
//
// Signatures, by the key version's algorithm:
//   7  RSA_SIGN_PKCS1_*_SHA256, the kind the backend takes: certificate.sign, csr.create, crl.create, one with the
//      wrong CA certificate, and three timed
//   1  RSA_SIGN_PKCS1_*_SHA512, EC_SIGN_P256_SHA256 and EC_SIGN_P384_SHA384, which the backend doesn't take yet: what
//      it would send for one is sent past that refusal, to learn whether the kind can be added
// Any other algorithm is refused before anything is signed. With a lower cap, each test that needs more than is left
// is skipped.
//
// The key can be a production CA's: issuer.ts says what is signed. Only counts, times and results are printed, and the
// key version's name is taken out of Google's error messages.
import assert from 'node:assert/strict';
import { createPublicKey, type KeyObject } from 'node:crypto';
import { before, describe, test, type TestContext } from 'node:test';
import { chooseSignature } from 'node-pki-schema';
import { createGoogleKmsClient, type GoogleKmsClient, type Hash, type KeySettings } from '../../src/index.ts';
import { googleKmsKey } from '../../src/google-kms-key.ts';
import { rejectsWith } from '../differential/refusals.ts';
import { LiveIssuer, SignatureCap, countFrom, milliseconds, timed } from './issuer.ts';

const keyVersion = process.env.LIVE_KMS_KEY_VERSION ?? '';
const TIMEOUT = 30_000;

/** Google's client, with the signatures counted and capped, and the key's name kept out of its errors */
class CappedClient implements GoogleKmsClient {
  readonly #client: GoogleKmsClient;
  readonly #cap: SignatureCap;

  constructor(client: GoogleKmsClient, cap: SignatureCap) {
    this.#client = client;
    this.#cap = cap;
  }

  asymmetricSign(...args: Parameters<GoogleKmsClient['asymmetricSign']>) {
    this.#cap.spend();
    return this.#client.asymmetricSign(...args).catch(withoutName);
  }

  getPublicKey(...args: Parameters<GoogleKmsClient['getPublicKey']>) {
    return this.#client.getPublicKey(...args).catch(withoutName);
  }
}

/** Throws the error again without any resource name, such as the project's */
function withoutName(error: unknown): never {
  const message = error instanceof Error ? error.message : String(error);
  throw new Error(message.replace(/projects\/[^\s'",;]+/g, 'projects/…'));
}

describe('live: a key in Google Cloud KMS', { skip: keyVersion === '' && 'needs LIVE_KMS_KEY_VERSION' }, () => {
  const cap = new SignatureCap(countFrom('LIVE_KMS_MAX_SIGNS', 8));
  let client: CappedClient;
  let publicKey: KeyObject;
  let issuer: LiveIssuer;
  /** the hash the key version signs with, and whether the backend takes its kind of key */
  let hash: Hash;
  let taken: boolean;

  const key = { googleKms: { keyVersion } };
  const settings = (): KeySettings => ({ googleKms: () => Promise.resolve(client), timeout: TIMEOUT });

  before(async () => {
    client = new CappedClient(await createGoogleKmsClient(), cap);
    const [answer] = await client.getPublicKey({ name: keyVersion }, { timeout: TIMEOUT });
    const { algorithm } = answer as { algorithm?: unknown };
    const kind = /^(?:(RSA_SIGN_PKCS1)_\d+|EC_SIGN_P(?:256|384))_(SHA\d+)$/.exec(String(algorithm));
    assert.ok(kind, `the test takes an RSA_SIGN_PKCS1 or EC_SIGN_P256 or P384 key, not ${String(algorithm)}`);
    hash = kind[2]!.toLowerCase() as Hash;
    taken = kind[1] !== undefined && hash === 'sha256';
    publicKey = createPublicKey(answer.pem ?? '');
    issuer = await LiveIssuer.create(publicKey);
  });

  /** A test that asks KMS for this many signatures, for a key of a kind the backend takes or doesn't take yet */
  function signing(
    name: string,
    kind: 'taken' | 'not yet',
    signatures: number,
    run: (t: TestContext) => Promise<void>,
  ) {
    test(`${name} (${signatures})`, async (t) => {
      const why =
        taken === (kind === 'taken')
          ? cap.short(signatures)
          : `for a key of a kind the backend ${taken ? "doesn't take yet" : 'takes'}`;
      if (why !== false) {
        t.skip(why);
        return;
      }
      const made = cap.made;
      await run(t);
      assert.equal(cap.made - made, signatures, 'the signatures asked for');
    });
  }

  signing('certificate.sign', 'taken', 1, () => issuer.sign(key, settings(), { hash }));
  signing('csr.create, with the public key from KMS', 'taken', 1, () => issuer.csr(key, settings(), { hash }));
  signing('crl.create', 'taken', 1, () => issuer.crl(key, settings(), { hash }));

  signing("refuses a CA certificate whose key isn't the KMS key", 'taken', 1, () =>
    assert.rejects(
      issuer.issue(key, settings(), { hash }, issuer.otherCertificate),
      rejectsWith('SIGNATURE_MISMATCH', 'verify signature', /check that ca\.key is the key of ca\.certificate/),
    ),
  );

  signing('signs within the latency budget', 'taken', 3, async (t) => {
    const times: number[] = [];
    const issued: string[] = [];
    for (let i = 0; i < 3; i++) {
      times.push(await timed(async () => issued.push(await issuer.issue(key, settings(), { hash }))));
    }
    for (const certificate of issued) await issuer.assertCertificate(certificate, { hash });
    t.diagnostic(`certificate.sign ms: ${milliseconds(times)}`);
    assert.ok(Math.min(...times) < 1000, 'the fastest takes less than a second');
  });

  signing('a kind of key the backend refuses signs as it would ask for it', 'not yet', 1, async () => {
    const made = cap.made;
    await assert.rejects(
      issuer.issue(key, settings(), { hash }),
      rejectsWith('UNSUPPORTED', 'Google Cloud KMS asymmetricSign'),
    );
    assert.equal(cap.made, made, 'refused without asking KMS');
    const details = { type: publicKey.asymmetricKeyType, details: publicKey.asymmetricKeyDetails ?? {} };
    const choice = chooseSignature('live test', { hash }, details);
    const direct = googleKmsKey(client, keyVersion, publicKey, 'check the key version', TIMEOUT, () => true);
    await issuer.signDirectly({ hash }, (tbs) => direct.sign(tbs, choice));
  });

  test('getPublicKey, and no more signatures than the cap', async (t) => {
    const time = await timed(() => client.getPublicKey({ name: keyVersion }, { timeout: TIMEOUT }));
    t.diagnostic(`getPublicKey ms: ${milliseconds([time])}; signatures: ${cap.made} of at most ${cap.max}`);
    assert.ok(cap.made <= cap.max);
  });
});
