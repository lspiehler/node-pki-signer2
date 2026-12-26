import assert from 'node:assert/strict';
import { createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto';
import { describe, test } from 'node:test';
import type { GenerateKeyOptions, KeyAlgorithm } from 'node-pki-schema';
import { CODES, LEAK, publicKeyRefused, publicWriteRefused } from '../test/differential/host-refusals.ts';
import { Signer2Error } from './errors.ts';
import { key } from './key.ts';

/**
 * An EC P-256 key encrypted with `right`, fixed so that `wrong` always fails the same way: a wrong passphrase leaves
 * valid CBC padding about one time in 300 with a key made fresh, and then fails with another code
 */
const FIXTURE = {
  pem: `-----BEGIN ENCRYPTED PRIVATE KEY-----
MIH0MF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBC6+O1p18RuqxpuXCf3
zXECAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQFpT8Tm7T+yHdIIZ+
A5n6mwSBkIUtwNEjj4SVhDzBUO3EAXVgUqO2ED+hNo5pTJeog1vlbZiDTUTRfZHl
c4Zz6UZ7GKsyCfL5yEvEATU7hw4UeFafKpA3fe5kpU2GG+xffYxrzwdjPfpd6LfB
kRy9Le19OerD6b4gjoQ0/71ATXMgbV0Q9KZFAwrmaARit/3yW1SJgAwUOEi8lZj0
vD0FVmU4yQ==
-----END ENCRYPTED PRIVATE KEY-----
`,
  right: 'the right passphrase',
  wrong: 'the wrong passphrase',
};

async function rejectsWith(promise: Promise<unknown>, code: string, message?: RegExp): Promise<Signer2Error> {
  const error = await promise.then(
    () => assert.fail(`expected ${code}`),
    (caught: unknown) => caught,
  );
  assert.ok(error instanceof Signer2Error, String(error));
  assert.equal(error.code, code, error.message);
  if (message !== undefined) assert.match(error.message, message);
  return error;
}

const cases: [KeyAlgorithm, string, Record<string, unknown>][] = [
  [{ algorithm: 'RSA', bits: 2048 }, 'rsa', { modulusLength: 2048, publicExponent: 65537n }],
  [{ algorithm: 'EC', curve: 'P-256' }, 'ec', { namedCurve: 'prime256v1' }],
  [{ algorithm: 'EC', curve: 'P-384' }, 'ec', { namedCurve: 'secp384r1' }],
  [{ algorithm: 'EC', curve: 'P-521' }, 'ec', { namedCurve: 'secp521r1' }],
  [{ algorithm: 'ED25519' }, 'ed25519', {}],
  [{ algorithm: 'ML-DSA-44' }, 'ml-dsa-44', {}],
  [{ algorithm: 'ML-DSA-65' }, 'ml-dsa-65', {}],
  [{ algorithm: 'ML-DSA-87' }, 'ml-dsa-87', {}],
];

describe('key.generate', () => {
  for (const [algorithm, type, details] of cases) {
    test(`makes ${JSON.stringify(algorithm)}`, async () => {
      const pair = await key.generate(algorithm);
      assert.match(pair.privateKey, /^-----BEGIN PRIVATE KEY-----\n/);
      assert.match(pair.publicKey, /^-----BEGIN PUBLIC KEY-----\n/);
      const publicKey = createPublicKey(pair.publicKey);
      assert.equal(publicKey.asymmetricKeyType, type);
      assert.deepEqual(publicKey.asymmetricKeyDetails, details);
      assert.deepEqual(Object.keys(pair).sort(), ['privateKey', 'publicKey']);
      assert.equal((await key.publicKey({ key: { pem: pair.privateKey } })).publicKey, pair.publicKey);
    });
  }

  test('makes RSA keys of the size asked for', async () => {
    const pair = await key.generate({ algorithm: 'RSA', bits: 3072 });
    assert.equal(createPublicKey(pair.publicKey).asymmetricKeyDetails?.modulusLength, 3072);
  });

  test('encrypts the private key with a passphrase', async () => {
    const passphrase = 'pass phrase $HOME "quoted" \u00e9\u{1f511}';
    const pair = await key.generate({ algorithm: 'EC', curve: 'P-256', passphrase });
    assert.match(pair.privateKey, /^-----BEGIN ENCRYPTED PRIVATE KEY-----\n/);
    assert.throws(() => createPrivateKey(pair.privateKey));
    const { publicKey } = await key.publicKey({ key: { pem: pair.privateKey, passphrase } });
    assert.equal(publicKey, pair.publicKey);
  });

  test('says when the passphrase is wrong, without repeating it', async () => {
    await key.publicKey({ key: { pem: FIXTURE.pem, passphrase: FIXTURE.right } });
    const error = await rejectsWith(
      key.publicKey({ key: { pem: FIXTURE.pem, passphrase: FIXTURE.wrong } }),
      'INVALID_OPTION',
    );
    assert.equal(
      error.message,
      "read public key: key.pem couldn't be read with key.passphrase (ERR_OSSL_BAD_DECRYPT); check the passphrase, and give an RSA, EC, Ed25519, Ed448, ML-DSA or SLH-DSA key",
    );
    assert.equal(error.cause, undefined);
  });

  test('refuses options it does not support, naming them', async () => {
    await rejectsWith(key.generate({ algorithm: 'RSA', bits: 1024 }), 'INVALID_OPTION', /2048 to 16384/);
    await rejectsWith(
      key.generate({ algorithm: 'EC', curve: 'secp256k1' } as unknown as KeyAlgorithm),
      'INVALID_OPTION',
      /P-256, P-384, P-521/,
    );
    await rejectsWith(
      key.generate({ algorithm: 'DSA' } as unknown as KeyAlgorithm),
      'INVALID_OPTION',
      /"DSA" isn't supported/,
    );
    await rejectsWith(
      key.generate({ algorithm: 'ED25519', bits: 256 } as unknown as KeyAlgorithm),
      'INVALID_OPTION',
      /bits doesn't apply to ED25519/,
    );
    await rejectsWith(
      key.generate({ algorithm: 'ED25519', passwrd: 'x' } as unknown as KeyAlgorithm),
      'INVALID_OPTION',
      /no option "passwrd"/,
    );
    await rejectsWith(key.generate({ algorithm: 'ED25519', passphrase: '' }), 'INVALID_OPTION', /non-empty/);
    await rejectsWith(key.publicKey({ key: { pem: 'not a key' } }), 'INVALID_OPTION', /PEM/);
  });

  test('refuses a passphrase longer than OpenSSL reads, and accepts the longest it does', async () => {
    await rejectsWith(
      key.generate({ algorithm: 'ED25519', passphrase: 'x'.repeat(1025) }),
      'INVALID_OPTION',
      /longer than 1024 bytes/,
    );
    const passphrase = '\u00e9'.repeat(512);
    const pair = await key.generate({ algorithm: 'ED25519', passphrase });
    assert.equal((await key.publicKey({ key: { pem: pair.privateKey, passphrase } })).publicKey, pair.publicKey);
  });

  test('refuses options whose getter throws, with the typed error', async () => {
    const options = {
      get algorithm(): never {
        throw new Error('boom');
      },
    };
    await rejectsWith(key.generate(options), 'INVALID_OPTION', /plain data/);
  });

  test('never changes the options it is given', async () => {
    const options = { algorithm: 'EC', curve: 'P-256', passphrase: 'kept' } as const;
    const before = structuredClone(options);
    await key.generate(options);
    assert.deepEqual(options, before);
    const reference = { key: { pem: (await key.generate({ algorithm: 'ED25519' })).privateKey } };
    const given = structuredClone(reference);
    await key.publicKey(reference);
    assert.deepEqual(reference, given);
  });

  test("stops with cert3's ABORTED when the signal is already aborted, keeping its reason", async () => {
    const reason = new Error('the caller gave up');
    const signal = AbortSignal.abort(reason);
    const before = await rejectsWith(key.generate({ algorithm: 'ED25519', signal }), 'ABORTED');
    assert.equal(before.message, 'generate key: stopped by the caller');
    assert.equal(before.cause, reason);
    // the options are checked first
    await rejectsWith(key.publicKey({ key: { pem: 'not a key' }, signal }), 'INVALID_OPTION');
    const { privateKey } = await key.generate({ algorithm: 'ED25519' });
    const read = await rejectsWith(key.publicKey({ key: { pem: privateKey }, signal }), 'ABORTED');
    assert.equal(read.message, 'read public key: stopped by the caller');
    assert.equal(read.cause, reason);
  });

  test('refuses a signal that is not an AbortSignal', async () => {
    await rejectsWith(
      key.generate({ algorithm: 'ED25519', signal: 'soon' } as unknown as GenerateKeyOptions),
      'INVALID_OPTION',
      /signal must be an AbortSignal/,
    );
  });
});

describe('key.publicKey', () => {
  test("node:crypto not giving the public key is cert3's refusal; not writing it is KEY_BACKEND_FAILED, code only", async () => {
    const { privateKey } = await key.generate({ algorithm: 'ED25519' });
    for (const [given, shown] of CODES) {
      const unopened = await publicKeyRefused(given, () =>
        rejectsWith(key.publicKey({ key: { pem: privateKey } }), 'INVALID_OPTION'),
      );
      assert.equal(
        unopened.message,
        `read public key: node:crypto opened key.pem but couldn't write its key again for OpenSSL (${shown}); give an RSA, EC, Ed25519, Ed448, ML-DSA or SLH-DSA key as OpenSSL writes it`,
      );
      assert.equal(unopened.cause, undefined);
      const unwritten = await publicWriteRefused(given, () =>
        rejectsWith(key.publicKey({ key: { pem: privateKey } }), 'KEY_BACKEND_FAILED'),
      );
      assert.equal(
        unwritten.message,
        `read public key: node:crypto couldn't write the public key (${shown}); check that this Node.js build supports ed25519 keys`,
      );
      assert.equal(unwritten.cause, undefined);
      assert.ok(!unwritten.message.includes(LEAK));
    }
  });

  test('refuses a passphrase for a key that is not encrypted, and a missing one for a key that is', async () => {
    const plain = await key.generate({ algorithm: 'ED25519' });
    await rejectsWith(
      key.publicKey({ key: { pem: plain.privateKey, passphrase: 'x' } }),
      'INVALID_OPTION',
      /isn't encrypted; leave key\.passphrase out/,
    );
    const encrypted = await key.generate({ algorithm: 'ED25519', passphrase: 'secret' });
    await rejectsWith(
      key.publicKey({ key: { pem: encrypted.privateKey } }),
      'INVALID_OPTION',
      /is encrypted; give its passphrase/,
    );
  });

  test('reads legacy keys, encrypted whatever the spacing of their Proc-Type header', async () => {
    const passphrase = 'legacy pass';
    const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const spki = publicKey.export({ type: 'spki', format: 'pem' }) as string;
    const legacy = privateKey.export({ type: 'pkcs1', format: 'pem', cipher: 'aes-256-cbc', passphrase }) as string;
    assert.match(legacy, /^Proc-Type: 4,ENCRYPTED$/m);
    for (const header of ['Proc-Type: 4,ENCRYPTED', 'Proc-Type:4,ENCRYPTED', 'Proc-Type:  4, ENCRYPTED']) {
      const spaced = legacy.replace('Proc-Type: 4,ENCRYPTED', header);
      assert.equal((await key.publicKey({ key: { pem: spaced, passphrase } })).publicKey, spki);
    }
    const plain = privateKey.export({ type: 'pkcs1', format: 'pem' }) as string;
    assert.equal((await key.publicKey({ key: { pem: plain } })).publicKey, spki);
  });

  test('reads the public key of an RSA-PSS key with its parameters', async () => {
    const { privateKey, publicKey } = generateKeyPairSync('rsa-pss', {
      modulusLength: 2048,
      hashAlgorithm: 'sha384',
      mgf1HashAlgorithm: 'sha384',
    });
    const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
    assert.equal((await key.publicKey({ key: { pem } })).publicKey, publicKey.export({ type: 'spki', format: 'pem' }));
  });

  test('refuses a PEM with more than one private key, and a key it cannot read', async () => {
    const { privateKey } = await key.generate({ algorithm: 'ED25519' });
    await rejectsWith(
      key.publicKey({ key: { pem: privateKey + privateKey } }),
      'INVALID_OPTION',
      /holds 2 private keys/,
    );
    // base64 that isn't DER, DER that isn't a PrivateKeyInfo, one of an algorithm that can't sign here, and an Ed25519
    // key whose private key node:crypto can't read (node-pki-schema's texts)
    const notDer = '-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----\n';
    await rejectsWith(key.publicKey({ key: { pem: notDer } }), 'INVALID_OPTION', /bytes aren't one whole DER value/);
    const notInfo = '-----BEGIN PRIVATE KEY-----\nMAMCAQA=\n-----END PRIVATE KEY-----\n';
    await rejectsWith(key.publicKey({ key: { pem: notInfo } }), 'INVALID_OPTION', /bytes aren't a PrivateKeyInfo/);
    const notSigning = '-----BEGIN PRIVATE KEY-----\nMAsCAQAwBAYCKgMEAA==\n-----END PRIVATE KEY-----\n';
    await rejectsWith(
      key.publicKey({ key: { pem: notSigning } }),
      'INVALID_OPTION',
      /holds a key of algorithm 1\.2\.3, which can't be used here/,
    );
    const notKey = '-----BEGIN PRIVATE KEY-----\nMA8CAQAwBQYDK2VwBAMEAao=\n-----END PRIVATE KEY-----\n';
    const error = await rejectsWith(key.publicKey({ key: { pem: notKey } }), 'INVALID_OPTION');
    assert.equal(
      error.message,
      "read public key: key.pem couldn't be read as a private key (ERR_OSSL_UNSUPPORTED); give one private key in PEM form",
    );
    assert.equal(error.cause, undefined);
  });

  test('refuses options it does not have', async () => {
    const { privateKey } = await key.generate({ algorithm: 'ED25519' });
    await rejectsWith(
      key.publicKey({ key: { pem: privateKey }, format: 'der' } as unknown as Parameters<typeof key.publicKey>[0]),
      'INVALID_OPTION',
      /no option "format"; the options are key, signal/,
    );
  });
});
