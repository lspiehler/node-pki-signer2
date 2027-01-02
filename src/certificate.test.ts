// certificate.sign and selfSign on their own: what cert3 doesn't write (some raw signing forms) and signer2's own
// refusals. test/differential/certificate.test.ts compares the
// rest with cert3 byte for byte.
import assert from 'node:assert/strict';
import { X509Certificate, createPrivateKey, generateKeyPairSync, sign as nodeSign } from 'node:crypto';
import { createRequire, syncBuiltinESMExports } from 'node:module';
import { describe, test } from 'node:test';
import type { Extension } from 'node-pki-schema';
import { CODES, LEAK, publicWriteRefused } from '../test/differential/host-refusals.ts';
import { rejects } from '../test/differential/refusals.ts';
import { certificate, type SelfSignOptions } from './certificate.ts';
import { Signer2Error } from './errors.ts';
import type { GoogleKmsClient } from './google-kms-key.ts';

const ed = generateKeyPairSync('ed25519').privateKey;
const key = { pem: ed.export({ type: 'pkcs8', format: 'pem' }) as string };
const VALIDITY = { notBefore: '2026-12-17T18:00:00Z', notAfter: '2027-12-17T18:00:00Z' };

const root = (changes: Partial<SelfSignOptions> = {}): SelfSignOptions => ({
  key,
  subject: [[{ type: 'commonName', value: 'Root' }]],
  validity: VALIDITY,
  serialNumber: '01',
  ...changes,
});

describe('certificate.selfSign', () => {
  test('never changes the caller’s options', async () => {
    const options = root({ extensions: [{ name: 'subjectKeyIdentifier' }, { name: 'authorityKeyIdentifier' }] });
    const copy = structuredClone(options);
    await certificate.selfSign(options);
    assert.deepEqual(options, copy);
  });

  test('writes the CA constraints, critical by default', async () => {
    const { certificate: issued } = await certificate.selfSign(
      root({
        extensions: [
          { name: 'inhibitAnyPolicy', skipCerts: 128 },
          {
            name: 'nameConstraints',
            permitted: [{ type: 'dns', value: 'a' }],
            excluded: [{ type: 'ip', value: '::/0' }],
          },
          { name: 'policyConstraints', requireExplicitPolicy: 0, inhibitPolicyMapping: 1 },
          { name: 'basicConstraints', ca: true },
        ],
      }),
    );
    const der = Buffer.from(new X509Certificate(issued).raw).toString('hex');
    // in the recommended order, after basicConstraints
    const policy = '30120603551d240101ff04083006800100810101';
    const any = '300e0603551d360101ff040402020080';
    const names = `30390603551d1e0101ff042f302da0053003820161a12430228720${'00'.repeat(32)}`;
    assert.ok(der.includes(policy + any + names), der);
  });

  test('writes the raw signing forms byte for byte', async () => {
    const { certificate: issued } = await certificate.selfSign(
      root({
        subject: [[{ type: 'commonName', der: '1e020041' }], [{ type: '1.2.3.4', der: '300302012a' }]],
        extensions: [
          { oid: '2.5.29.17', critical: true, der: '300d820b6578616d706c652e636f6d' },
          { oid: '2.5.29.19', critical: true, der: '30030101ff' },
          { oid: '1.2.3.5', critical: false, der: '0500' },
        ],
      }),
    );
    const x509 = new X509Certificate(issued);
    assert.equal(x509.subjectAltName, 'DNS:example.com');
    assert.ok(x509.ca);
    const der = Buffer.from(x509.raw).toString('hex');
    assert.ok(der.includes('300906035504031e020041'), 'the attribute as given');
    assert.ok(der.includes('300a06032a0304300302012a'), 'a SEQUENCE value as given');
    // a named extension given as der takes its name's place: subjectAltName after basicConstraints, custom ones last
    const order = [...der.matchAll(/0603551d(13|11)|06032a0305/g)].map(([match]) => match);
    assert.deepEqual(order, ['0603551d13', '0603551d11', '06032a0305']);
  });

  test('an authorityKeyIdentifier copies a subjectKeyIdentifier given as DER, as OpenSSL does in its own certificate', async () => {
    const { certificate: issued } = await certificate.selfSign(
      root({
        extensions: [{ oid: '2.5.29.14', critical: false, der: '0402aabb' }, { name: 'authorityKeyIdentifier' }],
      }),
    );
    // the extension: its identifier, then extnValue OCTET STRING { SEQUENCE { [0] aabb } }
    assert.ok(Buffer.from(new X509Certificate(issued).raw).toString('hex').includes('0603551d23040630048002aabb'));
  });

  test('refuses to copy a subjectKeyIdentifier given as DER that isn’t an OCTET STRING, as node-openssl-cert3', async () => {
    for (const der of ['0500', '30030101ff', '0c0161']) {
      await assert.rejects(
        certificate.selfSign(
          root({ extensions: [{ oid: '2.5.29.14', critical: false, der }, { name: 'authorityKeyIdentifier' }] }),
        ),
        (error: unknown) => {
          assert.ok(error instanceof Signer2Error);
          assert.equal(error.code, 'INVALID_OPTION');
          assert.equal(
            error.message,
            "self-sign certificate: authorityKeyIdentifier repeats the subjectKeyIdentifier in a self-signed certificate, and the subjectKeyIdentifier given as der isn't an OCTET STRING OpenSSL can copy; give authorityKeyIdentifier a keyIdentifier, or as der",
          );
          return true;
        },
      );
      // with its own keyIdentifier, or without authorityKeyIdentifier, there is nothing to copy
      await certificate.selfSign(
        root({
          extensions: [
            { oid: '2.5.29.14', critical: false, der },
            { name: 'authorityKeyIdentifier', keyIdentifier: 'aabb' },
          ],
        }),
      );
      await certificate.selfSign(root({ extensions: [{ oid: '2.5.29.14', critical: false, der }] }));
    }
  });

  test('copies an empty subjectKeyIdentifier given as DER as the key’s hash', async () => {
    const authority = async (extensions: Extension[]) => {
      const { certificate: issued } = await certificate.selfSign(root({ extensions }));
      const der = Buffer.from(new X509Certificate(issued).raw).toString('hex');
      return /0603551d23(04.*)$/.exec(der)?.[1]?.slice(0, 52);
    };
    const hashed = await authority([{ name: 'subjectKeyIdentifier' }, { name: 'authorityKeyIdentifier' }]);
    assert.ok(hashed !== undefined);
    assert.equal(
      await authority([{ oid: '2.5.29.14', critical: false, der: '0400' }, { name: 'authorityKeyIdentifier' }]),
      hashed,
    );
  });

  test('can be stopped, and checks its settings', async () => {
    const controller = new AbortController();
    controller.abort(new Error('the reason'));
    await assert.rejects(certificate.selfSign(root({ signal: controller.signal })), (error: unknown) => {
      assert.ok(error instanceof Signer2Error);
      assert.equal(error.code, 'ABORTED');
      assert.equal(error.message, 'self-sign certificate: stopped by the caller');
      assert.equal((error.cause as Error).message, 'the reason');
      return true;
    });
    await assert.rejects(
      certificate.selfSign(root(), { backends: ['nothing'] } as never),
      rejects('INVALID_OPTION', /settings\.backends must be a list/),
    );
  });

  test('a signal aborted while node:crypto signs: ABORTED with cert3’s message, whether it signs or fails', async () => {
    // node:crypto's sign, replaced for this test (syncBuiltinESMExports updates the binding src/signature.ts imports):
    // it aborts the caller's signal, then signs or fails, as a signature that ends after the caller stopped does
    const crypto = createRequire(import.meta.url)('node:crypto') as { sign: typeof nodeSign };
    const original = crypto.sign;
    const late = async (fails: boolean) => {
      const controller = new AbortController();
      crypto.sign = ((...args: Parameters<typeof nodeSign>) => {
        controller.abort(new Error('later'));
        const callback = args[3] as unknown as (error: Error | null, signature?: Buffer) => void;
        if (fails) callback(new Error('the backend failed'));
        else original(args[0], args[1], args[2], callback as never);
      }) as typeof nodeSign;
      syncBuiltinESMExports();
      try {
        await assert.rejects(certificate.selfSign(root({ signal: controller.signal })), (error: unknown) => {
          assert.ok(error instanceof Signer2Error, String(error));
          assert.equal(error.code, 'ABORTED');
          assert.equal(error.step, 'self-sign certificate');
          assert.equal(error.message, 'self-sign certificate: stopped by the caller');
          assert.equal((error.cause as Error).message, 'later');
          return true;
        });
      } finally {
        crypto.sign = original;
        syncBuiltinESMExports();
      }
    };
    // signed after all: the signature is dropped
    await late(false);
    // failed: the abort, not the backend's error
    await late(true);
  });

  test('node:crypto not writing the public key: KEY_BACKEND_FAILED with its code only', async () => {
    for (const [given, shown] of CODES) {
      const error = await publicWriteRefused(given, () =>
        certificate.selfSign(root()).then(
          () => assert.fail('issued'),
          (refused: unknown) => refused,
        ),
      );
      assert.ok(error instanceof Signer2Error, String(error));
      assert.equal(error.code, 'KEY_BACKEND_FAILED');
      assert.equal(
        error.message,
        `self-sign certificate: node:crypto couldn't write the public key (${shown}); check that this Node.js build supports ed25519 keys`,
      );
      assert.equal(error.cause, undefined);
      assert.ok(!error.message.includes(LEAK));
    }
  });

  test('opens a key on a token or in KMS only for a certificate it can write', async () => {
    let opened = 0;
    const kms = () => {
      opened++;
      return Promise.reject(new Error('the stand-in client is never used'));
    };
    const key = { googleKms: { keyVersion: 'projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1' } };
    const signing = (changes: Partial<SelfSignOptions>) =>
      certificate.selfSign(root({ key, ...changes }), { googleKms: kms });
    for (const [changes, code, pattern] of [
      [{ subject: [[]] }, 'INVALID_OPTION', /subject\[0\]/],
      [{ serialNumber: 'zz' }, 'INVALID_OPTION', /serialNumber/],
      [{ signal: AbortSignal.abort() }, 'ABORTED', /stopped by the caller/],
      // found only as the certificate is written
      [{ subject: [[{ type: '2.5.4.99', value: 'ab' }]] }, 'INVALID_OPTION', /value is 2 characters/],
    ] as [Partial<SelfSignOptions>, string, RegExp][]) {
      await assert.rejects(signing(changes), rejects(code, pattern));
    }
    assert.equal(opened, 0);
    await assert.rejects(signing({}), rejects('KEY_BACKEND_FAILED', /settings\.googleKms failed to return/));
    assert.equal(opened, 1);
  });

  // the limit: a wait the abort doesn't end fails instead of hanging
  test('an abort stops the wait for the public key and for the signature', { timeout: 10_000 }, async () => {
    const pair = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const publicPem = pair.publicKey.export({ type: 'spki', format: 'pem' }) as string;
    const key = { googleKms: { keyVersion: 'projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1' } };
    for (const hanging of ['public key', 'signature']) {
      const controller = new AbortController();
      const asked: string[] = [];
      const answer = <T>(what: string, value: T): Promise<T> => {
        asked.push(what);
        if (what !== hanging) return Promise.resolve(value);
        setImmediate(() => {
          controller.abort(new Error('the reason'));
        });
        return new Promise<T>(() => undefined);
      };
      const client: GoogleKmsClient = {
        getPublicKey: () => answer('public key', [{ pem: publicPem }]),
        asymmetricSign: () => answer('signature', [{}]),
      };
      await assert.rejects(
        certificate.selfSign(root({ key, signal: controller.signal }), { googleKms: () => Promise.resolve(client) }),
        (error: unknown) => {
          rejects('ABORTED', /^self-sign certificate: stopped by the caller$/)(error);
          assert.equal(((error as Error).cause as Error).message, 'the reason');
          return true;
        },
      );
      assert.equal(asked.at(-1), hanging);
    }
  });

  test('refuses a key reference that isn’t right with INVALID_OPTION, before the content', async () => {
    for (const [reference, pattern] of [
      [{ pkcs11: 'garbage' }, /^self-sign certificate: key\.pkcs11 /],
      [{ googleKms: 123 }, /^self-sign certificate: key\.googleKms /],
      [{ googleKms: { keyVersion: 'projects/p' } }, /key\.googleKms\.keyVersion must name a key version/],
      [{ pkcs11: { uri: 'pkcs11:object=k', module: '/m.so', extra: 1 } }, /extra/],
    ] as const) {
      await assert.rejects(
        certificate.selfSign(root({ key: reference as never, serialNumber: 'zz' })),
        rejects('INVALID_OPTION', pattern),
      );
    }
  });
});

describe('certificate.sign', () => {
  const ca = async () =>
    (await certificate.selfSign(root({ extensions: [{ name: 'basicConstraints', ca: true }] }))).certificate;
  const leaf = generateKeyPairSync('rsa', { modulusLength: 2048 });

  /** A CSR made by hand: subject empty, no attributes, signed as asked */
  function csr(algorithm: string, sign: (data: Buffer) => Buffer): string {
    const spki = leaf.publicKey.export({ type: 'spki', format: 'der' });
    const body = Buffer.concat([
      Buffer.from('020100', 'hex'),
      Buffer.from('3000', 'hex'),
      spki,
      Buffer.from('a000', 'hex'),
    ]);
    const info = Buffer.concat([Buffer.from([0x30, 0x82, body.length >> 8, body.length & 0xff]), body]);
    const signature = sign(info);
    const bits = Buffer.concat([
      Buffer.from([0x03, 0x82, (signature.length + 1) >> 8, (signature.length + 1) & 0xff, 0]),
      signature,
    ]);
    const alg = Buffer.from(algorithm, 'hex');
    const all = Buffer.concat([info, alg, bits]);
    const der = Buffer.concat([Buffer.from([0x30, 0x82, all.length >> 8, all.length & 0xff]), all]);
    const lines = der.toString('base64').replace(/.{64}(?!$)/g, '$&\n');
    return `-----BEGIN CERTIFICATE REQUEST-----\n${lines}\n-----END CERTIFICATE REQUEST-----\n`;
  }
  const SHA256_RSA = '300d06092a864886f70d01010b0500';
  const SHA1_RSA = '300d06092a864886f70d0101050500';

  test('reads the CSR’s key after checking its signature, older algorithms included', async () => {
    const certificateOfCa = await ca();
    for (const [algorithm, hash] of [
      [SHA256_RSA, 'sha256'],
      [SHA1_RSA, 'sha1'],
    ] as const) {
      const request = csr(algorithm, (data) => nodeSign(hash, data, leaf.privateKey));
      const { certificate: issued } = await certificate.sign({
        csr: request,
        ca: { certificate: certificateOfCa, key },
        subject: [],
        validity: VALIDITY,
      });
      assert.ok(new X509Certificate(issued).publicKey.equals(leaf.publicKey));
    }
  });

  test('refuses a CSR it can’t read, can’t check or that doesn’t verify', async () => {
    const certificateOfCa = await ca();
    const signing = (request: string) =>
      certificate.sign({ csr: request, ca: { certificate: certificateOfCa, key }, subject: [], validity: VALIDITY });
    await assert.rejects(
      signing(csr(SHA256_RSA, (data) => nodeSign('sha512', data, leaf.privateKey))),
      rejects('CSR_SIGNATURE_INVALID', /Create a new CSR/),
    );
    // RSA-PSS with SHA-256 and MGF1 with SHA-1: OpenSSL checks it, node:crypto can't
    const mgf1Sha1 =
      '303606092a864886f70d01010a3029a00f300d06096086480165030402010500a116301406092a864886f70d010108300706052b0e03021a';
    await assert.rejects(
      signing(csr(mgf1Sha1, (data) => nodeSign('sha256', data, leaf.privateKey))),
      rejects('UNSUPPORTED', /signed with an algorithm OpenSSL verifies and node-pki-signer2 doesn't check yet/),
    );
    // an algorithm OpenSSL doesn't verify (sm3WithRSAEncryption), or a key it can't load: as OpenSSL refuses them
    await assert.rejects(
      signing(csr('300a06082a811ccf55018378', (data) => nodeSign('sha256', data, leaf.privateKey))),
      rejects('CSR_SIGNATURE_INVALID', /Create a new CSR/),
    );
    const garbage = '-----BEGIN CERTIFICATE REQUEST-----\nMAA=\n-----END CERTIFICATE REQUEST-----\n';
    await assert.rejects(
      signing(garbage),
      rejects(
        'UNREADABLE_INPUT',
        /^sign certificate: csr: the CSR can't be read \(.*\): it is damaged or not a CSR; create a new one$/,
      ),
    );
    const notBase64 = '-----BEGIN CERTIFICATE REQUEST-----\nMA*A\n-----END CERTIFICATE REQUEST-----\n';
    await assert.rejects(signing(notBase64), rejects('UNREADABLE_INPUT', /^sign certificate: csr: /));
    // the reader's refusal keeps no cause: the CSR it failed on can hold a challenge password
    await assert.rejects(signing(garbage), (error: unknown) => {
      assert.ok(error instanceof Signer2Error && error.code === 'UNREADABLE_INPUT', String(error));
      assert.equal(error.cause, undefined);
      return true;
    });
  });

  test('a CA key of another type than the certificate’s leaves nothing behind for the next key node:crypto reads', async () => {
    const certificateOfCa = await ca();
    const rsaKey = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
    await assert.rejects(
      certificate.sign({
        csr: csr(SHA256_RSA, (data) => nodeSign('sha256', data, leaf.privateKey)),
        ca: { certificate: certificateOfCa, key: { pem: rsaKey.export({ type: 'pkcs8', format: 'pem' }) as string } },
        subject: [],
        validity: VALIDITY,
      }),
      rejects('INVALID_OPTION', /isn't the private key of the public key in ca\.certificate/),
    );
    // KeyObject.equals across key types leaves an OpenSSL error that the next read would fail with
    assert.doesNotThrow(() => createPrivateKey(key.pem));
  });

  test('refuses a signature a token can’t make before it logs in', async () => {
    const rsaKey = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
    const { certificate: certificateOfCa } = await certificate.selfSign(
      root({ key: { pem: rsaKey.export({ type: 'pkcs8', format: 'pem' }) as string } }),
    );
    // no module at this path: a login would fail with another message
    const token = { pkcs11: { uri: 'pkcs11:token=t;object=k;type=private', module: '/nonexistent/module.so' } };
    await assert.rejects(
      certificate.sign({
        csr: csr(SHA256_RSA, (data) => nodeSign('sha512', data, leaf.privateKey)),
        ca: { certificate: certificateOfCa, key: token },
        subject: [],
        validity: VALIDITY,
        signature: { padding: 'pss' },
      }),
      rejects('UNSUPPORTED', /the pkcs11 backend signs only RSA with PKCS #1 v1\.5 padding and ECDSA so far/),
    );
  });

  test('opens a CA key on a token or in KMS only for a request it will sign', async () => {
    const rsaKey = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
    const { certificate: certificateOfCa } = await certificate.selfSign(
      root({ key: { pem: rsaKey.export({ type: 'pkcs8', format: 'pem' }) as string } }),
    );
    let opened = 0;
    const settings = {
      googleKms: () => {
        opened++;
        return Promise.reject(new Error('the stand-in client is never used'));
      },
    };
    const kmsKey = { googleKms: { keyVersion: 'projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1' } };
    const good = csr(SHA256_RSA, (data) => nodeSign('sha256', data, leaf.privateKey));
    const changed = csr(SHA256_RSA, (data) => nodeSign('sha512', data, leaf.privateKey));
    const signing = (changes: Record<string, unknown>, given: Record<string, unknown> = settings) =>
      certificate.sign(
        { csr: good, ca: { certificate: certificateOfCa, key: kmsKey }, subject: [], validity: VALIDITY, ...changes },
        given,
      );
    await assert.rejects(signing({ csr: changed }), rejects('CSR_SIGNATURE_INVALID', /Create a new CSR/));
    await assert.rejects(signing({ signal: AbortSignal.abort() }), rejects('ABORTED', /stopped by the caller/));
    await assert.rejects(
      signing({ subject: [[{ type: '2.5.4.99', value: 'ab' }]] }),
      rejects('INVALID_OPTION', /OpenSSL's string table/),
    );
    await assert.rejects(
      signing({ extensions: [{ name: 'authorityKeyIdentifier' }] }),
      rejects('INVALID_OPTION', /has no subjectKeyIdentifier/),
    );
    // a signature KMS keys don't make yet, before the CSR is checked
    await assert.rejects(
      signing({ csr: changed, signature: { padding: 'pss' } }),
      rejects('UNSUPPORTED', /Google Cloud KMS keys sign only sha256/),
    );
    // a key reference or settings that aren't right, before the content
    await assert.rejects(
      signing({ ca: { certificate: certificateOfCa, key: { googleKms: 123 } }, serialNumber: 'zz' }),
      rejects('INVALID_OPTION', /^sign certificate: ca\.key\.googleKms /),
    );
    await assert.rejects(
      signing({ serialNumber: 'zz' }, { ...settings, timeout: 0 }),
      rejects('INVALID_OPTION', /settings\.timeout/),
    );
    // aborted once the CSR is checked, which the key is opened after: ABORTED, never opened
    const controller = new AbortController();
    const started = signing({ signal: controller.signal });
    controller.abort(new Error('the reason'));
    await assert.rejects(started, (error: unknown) => {
      assert.ok(error instanceof Signer2Error && error.code === 'ABORTED', String(error));
      assert.equal((error.cause as Error).message, 'the reason');
      return true;
    });
    assert.equal(opened, 0);
    // a request it would sign opens the key
    await assert.rejects(signing({}));
    assert.equal(opened, 1);
  });

  test('refuses a CA certificate it can’t read', async () => {
    const request = csr(SHA256_RSA, (data) => nodeSign('sha256', data, leaf.privateKey));
    await assert.rejects(
      certificate.sign({
        csr: request,
        ca: { certificate: '-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n', key },
        subject: [],
        validity: VALIDITY,
      }),
      rejects(
        'UNREADABLE_INPUT',
        /^sign certificate: ca\.certificate: the certificate can't be read \(.*\): it is damaged or not a certificate; give it as OpenSSL writes it, .*, or get a fresh copy from its issuer$/,
      ),
    );
  });
});
