// The azure-key-vault backend against Azure Key Vault itself, which the stand-in client in
// test/differential/fake-azure-key-vault.ts can't prove. Skipped unless LIVE_AZURE_KEY_ID is set. docs/live-tests.md
// says how to run it.
//
//   LIVE_AZURE_KEY_ID     https://VAULT.vault.azure.net/keys/NAME/VERSION, an RSA or EC key the login may get and sign
//                         with
//   AZURE_TENANT_ID, AZURE_CLIENT_ID and AZURE_CLIENT_CERTIFICATE_PATH (or AZURE_CLIENT_SECRET)
//                         the login: EnvironmentCredential of @azure/identity, so never an `az login` of this machine
//   LIVE_AZURE_MAX_SIGNS  the most signatures the run may ask Azure for (20 by default). Azure bills each
//
// Signatures: 9 with an EC key, and 19 with an RSA key, which signs with three hashes and two paddings. With a lower cap,
// each test that needs more than is left is skipped.
//
// The key can be a production CA's: issuer.ts says what is signed. Only counts, times and results are printed, and the
// key's vault and name, the subscription and the login's ids are taken out of Azure's error messages.
import assert from 'node:assert/strict';
import type { KeyObject } from 'node:crypto';
import { before, describe, test, type TestContext } from 'node:test';
import { EnvironmentCredential } from '@azure/identity';
import {
  createAzureKeyVaultClient,
  type AzureKeyVaultClient,
  type KeySettings,
  type SignatureOptions,
} from '../../src/index.ts';
import { azureKeyVaultPublicKey } from '../../src/azure-key-vault-key.ts';
import { rejectsWith } from '../differential/refusals.ts';
import { LiveIssuer, SignatureCap, countFrom, milliseconds, timed } from './issuer.ts';

const keyId = process.env.LIVE_AZURE_KEY_ID ?? '';
const TIMEOUT = 30_000;
const CURVE_HASHES: Record<string, 'sha256' | 'sha384' | 'sha512'> = {
  prime256v1: 'sha256',
  secp384r1: 'sha384',
  secp521r1: 'sha512',
};

/** Throws the error again without the vault or the key's name */
function withoutName(error: unknown): never {
  const { hostname, pathname } = new URL(keyId);
  if (error instanceof Error) {
    for (const [name, shown] of [
      [hostname, 'VAULT'],
      [hostname.split('.')[0] ?? hostname, 'VAULT'],
      [pathname.split('/').slice(2).join('/'), 'NAME/VERSION'],
    ] as const) {
      error.message = error.message.replaceAll(name, shown);
    }
    // a refusal for want of a permission names these too
    error.message = error.message
      .replace(/\/subscriptions\/[^\s']+/g, '/subscriptions/…')
      .replace(/=[\da-f-]{36}/g, '=…');
  }
  throw error;
}

describe('live: a key in Azure Key Vault', { skip: keyId === '' && 'needs LIVE_AZURE_KEY_ID' }, () => {
  const cap = new SignatureCap(countFrom('LIVE_AZURE_MAX_SIGNS', 20));
  let client: AzureKeyVaultClient;
  let publicKey: KeyObject;
  let issuer: LiveIssuer;
  let main: SignatureOptions;
  let others: SignatureOptions[];

  const key = { azureKeyVault: { keyId } };
  const settings = (timeout = TIMEOUT): KeySettings => ({ azureKeyVault: () => Promise.resolve(client), timeout });

  before(async () => {
    const azure = await createAzureKeyVaultClient(new EnvironmentCredential());
    client = {
      sign: (...args) => {
        cap.spend();
        return azure.sign(...args).catch(withoutName);
      },
      getPublicKey: (...args) => azure.getPublicKey(...args).catch(withoutName),
    };
    publicKey = await azureKeyVaultPublicKey(client, keyId, TIMEOUT, undefined);
    const { namedCurve } = publicKey.asymmetricKeyDetails ?? {};
    const hash = namedCurve === undefined ? 'sha256' : CURVE_HASHES[namedCurve];
    assert.ok(hash, `the test takes an RSA key or one on P-256, P-384 or P-521, not on ${namedCurve}`);
    main = { hash };
    others =
      namedCurve === undefined
        ? [
            { hash: 'sha384' },
            { hash: 'sha512' },
            { hash: 'sha256', padding: 'pss' },
            { hash: 'sha384', padding: 'pss' },
            { hash: 'sha512', padding: 'pss' },
          ]
        : [];
    issuer = await LiveIssuer.create(publicKey);
  });

  /** Runs a test's part that asks Azure for this many signatures, or skips the test where the cap leaves fewer */
  async function signing(t: TestContext, signatures: number, run: () => Promise<void>) {
    const short = cap.short(signatures);
    if (short !== false) {
      t.skip(short);
      return;
    }
    const made = cap.made;
    await run();
    assert.equal(cap.made - made, signatures, 'the signatures asked for');
  }

  test('certificate.sign', (t) => signing(t, 1, () => issuer.sign(key, settings(), main)));
  test('csr.create, with the public key from the vault', (t) => signing(t, 1, () => issuer.csr(key, settings(), main)));
  test('crl.create', (t) => signing(t, 1, () => issuer.crl(key, settings(), main)));

  test('every other hash and padding, for certificates and CSRs', async (t) => {
    if (others.length === 0) {
      t.skip('an EC key signs with one hash');
      return;
    }
    await signing(t, 2 * others.length, async () => {
      for (const signature of others) {
        await issuer.sign(key, settings(), signature);
        await issuer.csr(key, settings(), signature);
      }
    });
  });

  test("refuses a CA certificate whose key isn't the vault's", (t) =>
    signing(t, 1, () =>
      assert.rejects(
        issuer.issue(key, settings(), main, issuer.otherCertificate),
        rejectsWith('SIGNATURE_MISMATCH', 'verify signature', /check that ca\.key is the key of ca\.certificate/),
      ),
    ));

  test("a hash Azure doesn't sign with for the key's curve is refused without asking", async (t) => {
    if (others.length > 0) {
      t.skip('an RSA key signs with every hash');
      return;
    }
    const made = cap.made;
    const hash = main.hash === 'sha512' ? 'sha256' : 'sha512';
    await assert.rejects(issuer.issue(key, settings(), { hash }), rejectsWith('UNSUPPORTED', 'Azure Key Vault sign'));
    assert.equal(cap.made, made);
  });

  test("a key version the vault doesn't have", async () => {
    const missing = { azureKeyVault: { keyId: keyId.replace(/[^/]+$/, '0'.repeat(32)) } };
    await assert.rejects(
      azureKeyVaultPublicKey(client, missing.azureKeyVault.keyId, TIMEOUT, undefined),
      rejectsWith('KEY_BACKEND_FAILED', 'Azure Key Vault getKey', /was not found in this key vault.*; check the key/),
    );
  });

  test('stops a request that takes too long', (t) =>
    signing(t, 1, () =>
      assert.rejects(issuer.issue(key, settings(1), main), rejectsWith('TIMEOUT', 'Azure Key Vault sign')),
    ));

  test('signs at the same time, and within the latency budget', (t) =>
    signing(t, 4, async () => {
      const issued: string[] = [];
      const issue = () => timed(async () => issued.push(await issuer.issue(key, settings(), main)));
      const alone = [await issue()];
      const together = await Promise.all([issue(), issue(), issue()]);
      for (const certificate of issued) await issuer.assertCertificate(certificate, main);
      t.diagnostic(`certificate.sign ms: ${milliseconds(alone)}; three at once: ${milliseconds(together)}`);
      assert.ok(Math.min(...alone, ...together) < 1000, 'the fastest takes less than a second');
    }));

  test('no more signatures than the cap', (t) => {
    t.diagnostic(`signatures: ${cap.made} of at most ${cap.max}`);
    assert.ok(cap.made <= cap.max);
  });
});
