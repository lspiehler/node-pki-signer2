import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { describe, test } from 'node:test';
import { signingKey } from './backend.ts';
import { Signer2Error } from './errors.ts';
import { openSigningKey } from './key-reference.ts';
import { checkedSignature } from './signature.ts';

const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
const data = Buffer.from('to be signed');

const refused = (code: string, message: RegExp) => (error: unknown) => {
  assert.ok(error instanceof Signer2Error, String(error));
  assert.equal(error.code, code, error.message);
  assert.match(error.message, message);
  return true;
};

describe('sign() checks its own arguments', () => {
  const backends = process.platform === 'win32' ? (['software'] as const) : (['software', 'openssl'] as const);
  for (const backend of backends) {
    test(`${backend}: a choice that chooseSignature can't make, bad data or a bad signal is refused`, async () => {
      const key = await openSigningKey('test', 'key', { pem }, { backends: [backend] });
      const cases: [unknown, unknown, unknown, RegExp][] = [
        [data, { scheme: 'ecdsa', hash: 'md5' }, undefined, /choice\.hash must be one of sha256, sha384, sha512/],
        [data, { scheme: 'ecdsa', hash: 'out' }, undefined, /choice\.hash must be one of/],
        [data, { scheme: 'ecdsa', hash: '-engine' }, undefined, /choice\.hash must be one of/],
        [data, { scheme: 'rsa' }, undefined, /choice\.scheme must be one of pkcs1, ecdsa, pss, pure/],
        [data, null, undefined, /choice must be/],
        [data, { scheme: 'ecdsa', hash: 'sha256', extra: 1 }, undefined, /choice has no option "extra"/],
        [data, { scheme: 'pss', hash: 'sha256', key: 'other' }, undefined, /choice\.key must be one of/],
        [data, { scheme: 'pure', type: '-x y' }, undefined, /choice\.type must name the key type/],
        ['text', { scheme: 'ecdsa', hash: 'sha256' }, undefined, /data must be a Uint8Array or Buffer/],
        [data, { scheme: 'ecdsa', hash: 'sha256' }, { signal: 'stop' }, /signal must be an AbortSignal/],
        [data, { scheme: 'ecdsa', hash: 'sha256' }, { timeout: 1 }, /options has no option "timeout"/],
      ];
      for (const [bytes, choice, options, message] of cases) {
        await assert.rejects(
          key.sign(bytes as Uint8Array, choice as never, options as never),
          refused('INVALID_OPTION', message),
          String(message),
        );
      }
      // a valid choice still signs
      const signature = await key.sign(data, { scheme: 'ecdsa', hash: 'sha256', hashGiven: false });
      assert.ok(signature.length > 0);
      assert.ok(publicKey);
    });
  }
});

describe('a signal aborted while the backend signs', () => {
  const reason = new Error('enough');
  const choice = { scheme: 'ecdsa', hash: 'sha256', hashGiven: false } as const;
  for (const verified of [true, false]) {
    test(`the signature is dropped, ${verified ? 'verified' : 'and not verified'}`, async () => {
      const controller = new AbortController();
      const key = signingKey({
        backend: verified ? 'google-kms' : 'software',
        publicKey,
        ...(verified && { verify: { fix: 'fix' } }),
        sign: (bytes) => {
          controller.abort(reason);
          return Promise.resolve(sign('sha256', bytes, privateKey));
        },
      });
      await assert.rejects(key.sign(data, choice, { signal: controller.signal }), (error: unknown) => {
        refused('ABORTED', /stopped by the caller/)(error);
        assert.equal((error as Error).cause, reason);
        return true;
      });
    });
  }
});

describe('settings.googleKms', () => {
  test('a factory that throws is KEY_BACKEND_FAILED without its message', async () => {
    const keyVersion = 'projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1';
    const key = openSigningKey(
      'test',
      'ca.key',
      { googleKms: { keyVersion } },
      { googleKms: () => Promise.reject(new Error('credentials at /secret/sa.json')) },
      { publicKey, from: 'ca.certificate' },
    );
    await assert.rejects(key, (error) => {
      refused('KEY_BACKEND_FAILED', /settings\.googleKms failed to return the Google Cloud KMS client/)(error);
      assert.equal((error as Signer2Error).step, 'load Google Cloud KMS client');
      assert.ok(!(error as Error).message.includes('secret'));
      return true;
    });
  });
});

describe('checking a signature', () => {
  test("one node:crypto can't check is SIGNATURE_MISMATCH with its code only, and no cause", async () => {
    // a PKCS #1 check with an Ed25519 public key, which node:crypto refuses to try
    const ed25519 = generateKeyPairSync('ed25519').publicKey;
    const error = await checkedSignature(
      'openssl',
      data,
      new Uint8Array(64),
      { scheme: 'pkcs1', hash: 'sha256', hashGiven: true, paddingGiven: false },
      ed25519,
      'check the key',
    ).then(
      () => assert.fail('expected a refusal'),
      (caught: unknown) => caught,
    );
    assert.ok(error instanceof Signer2Error);
    assert.equal(error.code, 'SIGNATURE_MISMATCH');
    assert.match(
      error.message,
      /^verify signature: the openssl key's signature couldn't be checked \(([A-Z0-9_]+|error)\); check the key$/,
    );
    assert.equal(error.cause, undefined);
  });
});
