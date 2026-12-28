// csr.create on its own: signer2's own refusals, what stays out of them, and when a key is opened.
// test/differential/csr.test.ts compares the rest with cert3 byte for byte.
import assert from 'node:assert/strict';
import { createPublicKey, generateKeyPairSync, sign as nodeSign, type KeyObject } from 'node:crypto';
import { createRequire, syncBuiltinESMExports } from 'node:module';
import { describe, test } from 'node:test';
import { inspect } from 'node:util';
import { CODES, LEAK, publicWriteRefused } from '../test/differential/host-refusals.ts';
import { rejects } from '../test/differential/refusals.ts';
import { csr, type CreateCsrOptions } from './csr.ts';
import { Signer2Error } from './errors.ts';
import type { KeySettings } from './key-reference.ts';
import type { GoogleKmsClient } from './google-kms-key.ts';
import { readPublicKey } from './read-public-key.ts';

const ed = generateKeyPairSync('ed25519').privateKey;
const key = { pem: ed.export({ type: 'pkcs8', format: 'pem' }) as string };
const CHALLENGE = 'the challenge';

const request = (changes: Partial<CreateCsrOptions> = {}): CreateCsrOptions => ({
  key,
  subject: [[{ type: 'commonName', value: 'host01.example.com' }]],
  attributes: { challengePassword: CHALLENGE },
  ...changes,
});

describe('csr.create', () => {
  test('never changes the caller’s options', async () => {
    const options = request({ extensions: [{ name: 'keyUsage', usages: ['digitalSignature'] }], subject: [] });
    const copy = structuredClone(options);
    await csr.create(options);
    assert.deepEqual(options, copy);
  });

  test('no refusal holds the challenge password, the passphrase or the key', async () => {
    const passphrase = 'open sesame';
    const encrypted = ed.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'right' }) as string;
    const kms = () => Promise.reject(new Error(CHALLENGE));
    const keyVersion = 'projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1';
    const refused: [CreateCsrOptions, KeySettings?][] = [
      [request({ attributes: { challengePassword: `${CHALLENGE}\n` } })],
      [request({ attributes: { challengePassword: CHALLENGE.repeat(2000) } })],
      [request({ attributes: { challengePassword: `${CHALLENGE}é`, challengePasswordEncoding: 'ia5' } })],
      [request({ attributes: { challengePassword: [CHALLENGE] as unknown as string } })],
      [request({ attributes: { challengePassword: CHALLENGE, other: CHALLENGE } as never })],
      [request({ key: { pem: encrypted, passphrase } })],
      [request({ signature: { hash: 'sha256' } })],
      [request({ subject: [[{ type: '2.5.4.99', value: 'ab' }]] })],
      [request({ signal: AbortSignal.abort() })],
      [request({ key: { googleKms: { keyVersion } } }), { googleKms: kms }],
      [request(), { backends: ['openssl'], openssl: '/nonexistent/openssl' }],
    ];
    for (const [options, settings] of refused) {
      const error = await csr.create(options, settings).then(
        () => assert.fail('made'),
        (reason: unknown) => reason,
      );
      assert.ok(error instanceof Signer2Error, String(error));
      const shown = inspect(error, { depth: Infinity });
      for (const secret of [CHALLENGE, passphrase, encrypted.slice(100, 140), key.pem.slice(40, 80)]) {
        assert.ok(!shown.includes(secret), shown);
      }
    }
  });

  test('checks its settings, and a key reference before the content', async () => {
    await assert.rejects(
      csr.create(request(), { backends: ['nothing'] } as never),
      rejects('INVALID_OPTION', /settings\.backends must be a list/),
    );
    for (const [reference, pattern] of [
      [{ pkcs11: 'garbage' }, /^create CSR: key\.pkcs11 /],
      [{ googleKms: { keyVersion: 'projects/p' } }, /^create CSR: key\.googleKms\.keyVersion must name a key version/],
    ] as const) {
      await assert.rejects(
        csr.create(request({ key: reference as never, subject: [[]] })),
        rejects('INVALID_OPTION', pattern),
      );
    }
  });

  test('opens a key on a token or in KMS only for a CSR it can write', async () => {
    let opened = 0;
    const kms = () => {
      opened++;
      return Promise.reject(new Error('the stand-in client is never used'));
    };
    const keyVersion = 'projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1';
    const creating = (changes: Partial<CreateCsrOptions>, settings: KeySettings = { googleKms: kms }) =>
      csr.create(request({ key: { googleKms: { keyVersion } }, ...changes }), settings);
    await assert.rejects(creating({ subject: [[]] }), rejects('INVALID_OPTION', /subject\[0\]/));
    await assert.rejects(
      creating({ attributes: { challengePassword: '' } }),
      rejects('INVALID_OPTION', /attributes\.challengePassword/),
    );
    await assert.rejects(creating({ signal: AbortSignal.abort() }), rejects('ABORTED', /stopped by the caller/));
    await assert.rejects(
      creating({ subject: [[{ type: '2.5.4.99', value: 'ab' }]] }),
      rejects('INVALID_OPTION', /^create CSR: subject\[0\]\[0\]\.value is 2 characters, and OpenSSL's string table/),
    );
    await assert.rejects(
      creating({}, { googleKms: kms, backends: ['software', 'pkcs11'] }),
      rejects(
        'UNSUPPORTED',
        /^create CSR: key can be signed only by the google-kms backend, and settings\.backends allows/,
      ),
    );
    assert.equal(opened, 0);
    await assert.rejects(
      creating({}),
      rejects('KEY_BACKEND_FAILED', /settings\.googleKms failed to return the Google Cloud KMS client/),
    );
    assert.equal(opened, 1);
  });

  test('without PKCS#11 sessions or a module, the pkcs11 backend’s refusal when only it is allowed', async () => {
    const token = { pkcs11: { uri: 'pkcs11:token=t;object=k;type=private', module: '/nonexistent/module.so' } };
    await assert.rejects(
      csr.create(request({ key: token }), { backends: ['pkcs11'] }),
      rejects('UNSUPPORTED', /settings\.pkcs11, the process-wide Pkcs11Sessions/),
    );
    // it gives way to openssl, which isn't here
    if (process.platform === 'win32') return;
    await assert.rejects(
      csr.create(request({ key: token }), { openssl: '/nonexistent/openssl' }),
      rejects('OPENSSL_NOT_FOUND', /^read public key with openssl: /),
    );
  });

  test('a signal aborted while node:crypto signs: ABORTED with cert3’s message', async () => {
    // replaced for this test, as in certificate.test.ts: it aborts the caller's signal, then signs
    const crypto = createRequire(import.meta.url)('node:crypto') as { sign: typeof nodeSign };
    const original = crypto.sign;
    const controller = new AbortController();
    crypto.sign = ((...args: Parameters<typeof nodeSign>) => {
      controller.abort(new Error('later'));
      original(...args);
    }) as typeof nodeSign;
    syncBuiltinESMExports();
    try {
      await assert.rejects(csr.create(request({ signal: controller.signal })), (error: unknown) => {
        rejects('ABORTED', /^create CSR: stopped by the caller$/)(error);
        assert.equal(((error as Error).cause as Error).message, 'later');
        return true;
      });
    } finally {
      crypto.sign = original;
      syncBuiltinESMExports();
    }
  });

  test('node:crypto not writing the public key: KEY_BACKEND_FAILED with its code only', async () => {
    for (const [given, shown] of CODES) {
      const error = await publicWriteRefused(given, () =>
        csr.create(request()).then(
          () => assert.fail('made'),
          (refused: unknown) => refused,
        ),
      );
      rejects('KEY_BACKEND_FAILED', /^create CSR: node:crypto couldn't write the public key/)(error);
      assert.ok((error as Error).message.includes(`(${shown})`));
      assert.equal((error as Error).cause, undefined);
      assert.ok(!(error as Error).message.includes(LEAK));
    }
  });
});

describe('a KMS client that is still starting', () => {
  /** What the call settles to, or a failure after a second: nothing else ends a test whose wait nothing ends */
  async function settled<T>(call: Promise<T>): Promise<T> {
    let timer: NodeJS.Timeout | undefined;
    const late = new Promise<never>((_, reject) => {
      const fail = () => {
        reject(new assert.AssertionError({ message: 'still waiting after a second' }));
      };
      timer = setTimeout(fail, 1000);
    });
    try {
      return await Promise.race([call, late]);
    } finally {
      clearTimeout(timer);
    }
  }

  const keyVersion = 'projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1';
  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const reading: GoogleKmsClient = {
    getPublicKey: () => Promise.resolve([{ pem: rsa.publicKey.export({ type: 'spki', format: 'pem' }) as string }]),
    asymmetricSign: () => Promise.reject(new Error('never asked')),
  };

  test('an abort stops the wait, for the public key and for the signature', async () => {
    for (const starts of [1, 2]) {
      const controller = new AbortController();
      let started = 0;
      const kms = () => {
        if (++started < starts) return Promise.resolve(reading);
        controller.abort(new Error('the reason'));
        return new Promise<GoogleKmsClient>(() => undefined);
      };
      const options = request({ key: { googleKms: { keyVersion } }, signal: controller.signal });
      // the limit only keeps a wait the abort doesn't end from holding the process for the default 30 seconds
      await assert.rejects(settled(csr.create(options, { googleKms: kms, timeout: 2000 })), (error: unknown) => {
        rejects('ABORTED', /^create CSR: stopped by the caller$/)(error);
        assert.equal(((error as Error).cause as Error).message, 'the reason');
        return true;
      });
      assert.equal(started, starts);
    }
  });

  test('settings.timeout ends it', async () => {
    await assert.rejects(
      settled(
        csr.create(request({ key: { googleKms: { keyVersion } } }), {
          googleKms: () => new Promise(() => undefined),
          timeout: 20,
        }),
      ),
      rejects(
        'TIMEOUT',
        /^load Google Cloud KMS client: settings\.googleKms didn't return the Google Cloud KMS client within 20 ms; .*settings\.timeout$/,
      ),
    );
  });
});

describe('the public key a backend gives', () => {
  const spki = (publicKey: KeyObject) => publicKey.export({ type: 'spki', format: 'der' }).toString('hex');

  test('an EC key with its curve’s numbers comes back with the curve’s name', () => {
    for (const namedCurve of ['prime256v1', 'secp384r1', 'secp521r1']) {
      const pair = generateKeyPairSync('ec', { namedCurve });
      const numbers = generateKeyPairSync('ec', { namedCurve, paramEncoding: 'explicit' }).publicKey;
      assert.ok(spki(numbers).length > 400, 'node:crypto keeps the numbers');
      const named = readPublicKey('read', () => createPublicKey(numbers.export({ type: 'spki', format: 'pem' })));
      assert.ok(named.equals(numbers));
      assert.equal(spki(named).length, spki(pair.publicKey).length);
    }
  });

  test('an EC key on a curve without a name is refused as the others are', () => {
    // P-256's numbers with another point of the curve as the generator: a group OpenSSL loads and has no name for
    const generate = () => generateKeyPairSync('ec', { namedCurve: 'prime256v1', paramEncoding: 'explicit' }).publicKey;
    const { x, y } = generate().export({ format: 'jwk' }) as { x: string; y: string };
    const numbers = generate().export({ type: 'spki', format: 'der' });
    const generator = numbers.indexOf('046b17d1f2e12c4247', 0, 'hex');
    assert.ok(generator > 0);
    Buffer.concat([Buffer.from(x, 'base64url'), Buffer.from(y, 'base64url')]).copy(numbers, generator + 1);
    assert.throws(
      () => readPublicKey('read', () => createPublicKey({ key: numbers, format: 'der', type: 'spki' })),
      rejects('UNSUPPORTED', /^read: the key is an EC key on a curve without a name, .*use a key on P-256/),
    );
  });

  test('refuses an EC key on another curve, and bytes that are no key', () => {
    for (const namedCurve of ['secp256k1', 'brainpoolP256r1']) {
      assert.throws(
        () => readPublicKey('read', () => generateKeyPairSync('ec', { namedCurve }).publicKey),
        rejects('UNSUPPORTED', new RegExp(`^read: the key is an EC key on ${namedCurve}, .*use a key on P-256`)),
      );
    }
    assert.throws(
      () => readPublicKey('read', () => createPublicKey('garbage')),
      rejects('KEY_BACKEND_FAILED', /^read: node:crypto couldn't read the public key it gave \(\w+\); check the key$/),
    );
  });
});
