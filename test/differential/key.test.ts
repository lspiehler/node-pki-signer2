// key.generate and key.publicKey against cert3's, which runs openssl genpkey and openssl pkey. Keys are random, so
// their structure is compared: the PEM framing, the PKCS#8 and SubjectPublicKeyInfo shapes with every algorithm
// identifier and parameter, and the encryption scheme with its KDF, PRF, iteration count, salt and IV lengths. Then
// each library reads the other's keys, OpenSSL reads and signs with signer2's, and both refuse the same options.
import assert from 'node:assert/strict';
import crypto, { X509Certificate, createDecipheriv, createPrivateKey, createPublicKey, pbkdf2Sync } from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
import { describe, mock, test } from 'node:test';
import { Cert3Error, createOpenSSL } from 'node-openssl-cert3';
import type { GenerateKeyOptions, KeyAlgorithm, PublicKeyOptions } from 'node-pki-schema';
import { Signer2Error, key } from '../../src/index.ts';
import { openssl as runOpenssl } from '../parse/helpers.ts';
import { craftedKeys } from './crafted-keys.ts';
import { children, pemToDer, readTlv, type Tlv } from './der.ts';
import { CODES, encryptedWriteRefused, publicKeyRefused, publicWriteRefused } from './host-refusals.ts';
import { DIFFERENCES } from './differences.ts';
import { seeded, type Random } from './random.ts';

const openssl = await createOpenSSL();

const ALGORITHMS: readonly KeyAlgorithm[] = [
  { algorithm: 'RSA', bits: 2048 },
  { algorithm: 'EC', curve: 'P-256' },
  { algorithm: 'EC', curve: 'P-384' },
  { algorithm: 'EC', curve: 'P-521' },
  { algorithm: 'ED25519' },
  { algorithm: 'ML-DSA-44' },
  { algorithm: 'ML-DSA-65' },
  { algorithm: 'ML-DSA-87' },
];

const ML_DSA = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'];

/** The generated options that must make keys, per algorithm with and without a passphrase */
const MIN_ACCEPTED = 2;

// cert3 gives openssl on Windows a passphrase that isn't ASCII on stdin, as one line of at most 1023 bytes, so there it
// refuses one with a control character, or of exactly 1024 bytes (both refuse more), which signer2 takes
// (DIFFERENCES.windowsNonAsciiPassphrase). The generated passphrases are ASCII on Windows for that reason.
const WINDOWS = process.platform === 'win32';

/** A DER element as its shape: tags, OIDs and small integers as they are, other values by their length only */
type Shape = string | Shape[];

function oid(content: Uint8Array): string {
  const arcs: number[] = [];
  let value = 0;
  for (const byte of content) {
    value = value * 128 + (byte & 0x7f);
    if (!(byte & 0x80)) {
      arcs.push(value);
      value = 0;
    }
  }
  const first = arcs.shift() ?? 0;
  return [...(first < 80 ? [Math.floor(first / 40), first % 40] : [2, first - 80]), ...arcs].join('.');
}

function integer(content: Uint8Array): number {
  return content.reduce((value, byte) => value * 256 + byte, 0);
}

function shape(tlv: Tlv): Shape {
  const tag = tlv.tag.toString(16).padStart(2, '0');
  if (tlv.tag & 0x20) return [tag, ...children(tlv.content).map(shape)];
  if (tlv.tag === 0x06) return `oid ${oid(tlv.content)}`;
  // RSA's private integers change length by a byte from key to key; versions, exponents and counts don't
  if (tlv.tag === 0x02) return tlv.content.length <= 4 ? `int ${integer(tlv.content)}` : 'int';
  return `${tag} (${tlv.content.length})`;
}

/** A PKCS#8 PrivateKeyInfo's shape, with the private key inside its OCTET STRING taken apart too */
function pkcs8Shape(der: Uint8Array): Shape {
  const outer = readTlv(der);
  assert.equal(outer.bytes.length, der.length, 'one DER element');
  const fields = children(outer.content);
  return ['30', ...fields.map((field, index) => (index === 2 ? ['04', shape(readTlv(field.content))] : shape(field)))];
}

function spkiShape(pem: string): Shape {
  return shape(readTlv(pemToDer(pem)));
}

/** Whether the PEM is exactly one block with this label, 64-character base64 lines and LF endings, as OpenSSL writes */
function framed(pem: string, label: string): boolean {
  const body = Buffer.from(pemToDer(pem)).toString('base64');
  const lines = body.match(/.{1,64}/g) ?? [];
  return pem === `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

/**
 * An encrypted PKCS#8 key taken apart: the shape of its encryption AlgorithmIdentifier (PBES2: the KDF with its
 * salt, iteration count and PRF, the cipher with its IV), and the PrivateKeyInfo decrypted here with node:crypto
 */
function decrypt(pem: string, passphrase: Uint8Array): { scheme: Shape; inner: Uint8Array } {
  const [algorithm, data] = children(readTlv(pemToDer(pem)).content);
  assert.ok(algorithm !== undefined && data !== undefined);
  const [, parameters] = children(algorithm.content);
  const [kdf, cipher] = children(parameters?.content ?? new Uint8Array());
  const [, kdfParameters] = children(kdf?.content ?? new Uint8Array());
  const [salt, count] = children(kdfParameters?.content ?? new Uint8Array());
  const [, iv] = children(cipher?.content ?? new Uint8Array());
  assert.ok(salt !== undefined && count !== undefined && iv !== undefined);
  const secret = pbkdf2Sync(passphrase, salt.content, integer(count.content), 32, 'sha256');
  const decipher = createDecipheriv('aes-256-cbc', secret, iv.content);
  const inner = new Uint8Array(Buffer.concat([decipher.update(data.content), decipher.final()]));
  return { scheme: shape(algorithm), inner };
}

const PBES2_AES256_SHA256: Shape = [
  '30',
  'oid 1.2.840.113549.1.5.13',
  [
    '30',
    ['30', 'oid 1.2.840.113549.1.5.12', ['30', '04 (16)', 'int 2048', ['30', 'oid 1.2.840.113549.2.9', '05 (0)']]],
    ['30', 'oid 2.16.840.1.101.3.4.1.42', '04 (16)'],
  ],
];

const utf8 = (text: string) => new Uint8Array(Buffer.from(text, 'utf8'));

/** The public key of a decrypted PrivateKeyInfo, as SubjectPublicKeyInfo PEM */
function publicKeyOf(inner: Uint8Array): string {
  const privateKey = createPrivateKey({ key: Buffer.from(inner), format: 'der', type: 'pkcs8' });
  return createPublicKey(privateKey).export({ type: 'spki', format: 'pem' }) as string;
}

/**
 * A PrivateKeyInfo shape taken apart: its version and algorithm identifier, and the private key's own shape. A
 * PrivateKeyInfo with attributes or a public key after the private key fails here instead of passing unseen.
 */
function pkcs8Parts(inner: Shape): { head: Shape[]; privateKey: Shape } {
  assert.ok(Array.isArray(inner) && inner.length === 4, `a PrivateKeyInfo of three fields: ${JSON.stringify(inner)}`);
  const privateKey = inner[3];
  assert.ok(Array.isArray(privateKey) && privateKey.length === 2);
  return { head: inner.slice(0, 3), privateKey: privateKey[1] ?? '' };
}

/** The ML-DSA private keys of both libraries against the recorded difference (ADR 0004) */
function assertMlDsaForms(algorithm: string, mine: Shape, theirs: Shape): void {
  const [myParts, theirParts] = [pkcs8Parts(mine), pkcs8Parts(theirs)];
  assert.deepEqual(myParts.head, theirParts.head, 'the same version and algorithm identifier');
  const { observed } = DIFFERENCES.mlDsaPrivateKey;
  assert.deepEqual(
    { cert3: theirParts.privateKey, signer2: myParts.privateKey },
    { cert3: observed.cert3[algorithm as keyof typeof observed.cert3], signer2: observed.signer2 },
  );
}

/** `openssl pkey -pubout`, run here directly: the key on stdin, the passphrase in an environment variable */
function opensslPublicKey(pem: string, passphrase?: string): Promise<string> {
  if (passphrase === undefined) return runOpenssl(['pkey', '-pubout'], pem);
  const args = ['pkey', '-pubout', '-passin', 'env:SIGNER2_TEST_PASSPHRASE'];
  return runOpenssl(args, pem, { SIGNER2_TEST_PASSPHRASE: passphrase });
}

const subject = [[{ type: 'commonName', value: 'signer2 key' }]] as const;
const validity = { notBefore: '2026-12-24T00:00:00Z', notAfter: '2027-12-24T00:00:00Z' };

/** cert3 signs a certificate with the key, and the certificate holds its public key and verifies with it */
async function signsThroughCert3(privateKey: string, publicKey: string, passphrase?: string): Promise<void> {
  const reference = passphrase === undefined ? { pem: privateKey } : { pem: privateKey, passphrase };
  const { certificate } = await openssl.certificate.selfSign({
    key: reference,
    subject: [[...subject[0]]],
    validity,
  });
  const x509 = new X509Certificate(certificate);
  assert.equal(x509.publicKey.export({ type: 'spki', format: 'pem' }), publicKey);
  assert.ok(x509.verify(createPublicKey(publicKey)));
}

describe('key.generate against cert3', () => {
  for (const algorithm of ALGORITHMS) {
    const name = JSON.stringify(algorithm);
    const mlDsa = ML_DSA.includes(algorithm.algorithm);

    test(`${name}: the same PEM framing and PKCS#8 and SubjectPublicKeyInfo structure`, async () => {
      const [mine, theirs] = await Promise.all([key.generate(algorithm), openssl.key.generate(algorithm)]);
      assert.ok(framed(mine.privateKey, 'PRIVATE KEY') && framed(theirs.privateKey, 'PRIVATE KEY'));
      assert.ok(framed(mine.publicKey, 'PUBLIC KEY') && framed(theirs.publicKey, 'PUBLIC KEY'));
      assert.deepEqual(spkiShape(mine.publicKey), spkiShape(theirs.publicKey));
      const [myShape, theirShape] = [pkcs8Shape(pemToDer(mine.privateKey)), pkcs8Shape(pemToDer(theirs.privateKey))];
      if (mlDsa) assertMlDsaForms(algorithm.algorithm, myShape, theirShape);
      else assert.deepEqual(myShape, theirShape);
    });

    test(`${name}: with a passphrase, the same encryption scheme and parameters as openssl genpkey`, async () => {
      const passphrase = `pass ${algorithm.algorithm} \u00e9`;
      const [mine, theirs] = await Promise.all([
        key.generate({ ...algorithm, passphrase }),
        openssl.key.generate({ ...algorithm, passphrase }),
      ]);
      assert.ok(framed(mine.privateKey, 'ENCRYPTED PRIVATE KEY') && framed(theirs.privateKey, 'ENCRYPTED PRIVATE KEY'));
      const [myKey, theirKey] = [
        decrypt(mine.privateKey, utf8(passphrase)),
        decrypt(theirs.privateKey, utf8(passphrase)),
      ];
      assert.deepEqual(myKey.scheme, PBES2_AES256_SHA256);
      assert.deepEqual(theirKey.scheme, PBES2_AES256_SHA256);
      const [myShape, theirShape] = [pkcs8Shape(myKey.inner), pkcs8Shape(theirKey.inner)];
      if (mlDsa) assertMlDsaForms(algorithm.algorithm, myShape, theirShape);
      else assert.deepEqual(myShape, theirShape);
      // what was encrypted is the key whose public key came with it
      assert.equal(publicKeyOf(myKey.inner), mine.publicKey);
      assert.equal(publicKeyOf(theirKey.inner), theirs.publicKey);
    });

    test(`${name}: OpenSSL and cert3 read signer2's key, and sign with it`, async () => {
      for (const passphrase of [undefined, 'cert3 reads it']) {
        const mine = await key.generate(passphrase === undefined ? algorithm : { ...algorithm, passphrase });
        assert.equal(await opensslPublicKey(mine.privateKey, passphrase), mine.publicKey);
        const reference = passphrase === undefined ? { pem: mine.privateKey } : { pem: mine.privateKey, passphrase };
        assert.equal((await openssl.key.publicKey({ key: reference })).publicKey, mine.publicKey);
        await signsThroughCert3(mine.privateKey, mine.publicKey, passphrase);
      }
    });

    test(`${name}: signer2 reads cert3's key, and gives the public key openssl pkey gives`, async () => {
      for (const passphrase of [undefined, 'signer2 reads it']) {
        const theirs = await openssl.key.generate(passphrase === undefined ? algorithm : { ...algorithm, passphrase });
        const reference =
          passphrase === undefined ? { pem: theirs.privateKey } : { pem: theirs.privateKey, passphrase };
        const { publicKey } = await key.publicKey({ key: reference });
        assert.equal(publicKey, theirs.publicKey);
        assert.equal(publicKey, await opensslPublicKey(theirs.privateKey, passphrase));
        assert.equal(publicKey, (await openssl.key.publicKey({ key: reference })).publicKey);
      }
    });
  }

  test('the results hold the same fields, but for the recipe signer2 has no use for', async () => {
    const [mine, theirs] = await Promise.all([
      key.generate({ algorithm: 'ED25519' }),
      openssl.key.generate({ algorithm: 'ED25519' }),
    ]);
    assert.deepEqual(
      { cert3: Object.keys(theirs).sort(), signer2: Object.keys(mine).sort() },
      DIFFERENCES.generateResult.observed,
    );
    const reference = { key: { pem: mine.privateKey } };
    const [myRead, theirRead] = [await key.publicKey(reference), await openssl.key.publicKey(reference)];
    assert.deepEqual(
      { cert3: Object.keys(theirRead).sort(), signer2: Object.keys(myRead).sort() },
      DIFFERENCES.publicKeyResult.observed,
    );
  });
});

describe('keys read the other way round', () => {
  test("signer2 reads OpenSSL's legacy and RSA-PSS keys as openssl pkey does", async () => {
    const passphrase = 'legacy pass';
    const rsa = await openssl.key.generate({ algorithm: 'RSA', bits: 2048 });
    const legacy = await openssl.run('legacy key', {
      args: ['pkey', '-traditional', '-aes256', '-passout', 'env:P'],
      stdin: { content: rsa.privateKey, secret: 'private key' },
      env: { P: { value: passphrase, secret: 'key passphrase' } },
    });
    const legacyPem = legacy.stdout.toString('utf8');
    assert.match(legacyPem, /^Proc-Type: 4,ENCRYPTED$/m);
    assert.equal((await key.publicKey({ key: { pem: legacyPem, passphrase } })).publicKey, rsa.publicKey);
    const pss = await openssl.run('RSA-PSS key', {
      args: [
        'genpkey',
        '-algorithm',
        'RSA-PSS',
        '-pkeyopt',
        'rsa_keygen_bits:2048',
        '-pkeyopt',
        'rsa_pss_keygen_md:sha384',
        '-pkeyopt',
        'rsa_pss_keygen_mgf1_md:sha384',
        '-pkeyopt',
        'rsa_pss_keygen_saltlen:48',
      ],
    });
    const pssPem = pss.stdout.toString('utf8').replace(/\r\n/g, '\n');
    const { publicKey } = await key.publicKey({ key: { pem: pssPem } });
    assert.equal(publicKey, await opensslPublicKey(pssPem));
    assert.equal(publicKey, (await openssl.key.publicKey({ key: { pem: pssPem } })).publicKey);
  });
});

/**
 * A seeded passphrase: printable ASCII, the characters shells and quoting care about, and unless `ascii` is set,
 * accents, CJK and emoji
 */
function passphraseFrom(random: Random, ascii: boolean): string {
  const pools = [
    'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789',
    ' !"#$%&\'()*+,-./:;<=>?@[\\]^_`{|}~\t\n',
    '\u00e9\u00fc\u00df\u00f1\u0107\u03a9\u0436',
    '\u4e2d\u6587\u5bc6\u7801',
    '\u{1f511}\u{1f512}\u{1f600}',
  ]
    .slice(0, ascii ? 2 : undefined)
    .map((pool) => Array.from(pool));
  const length = 1 + random.int(random.bool() ? 16 : 300);
  let text = '';
  for (let i = 0; i < length; i++) {
    const next = random.pick(random.pick(pools));
    if (Buffer.byteLength(text + next) > 1024) break;
    text += next;
  }
  return text;
}

describe('generated passphrases', () => {
  const random = seeded('signer2 key passphrases');
  // ASCII on Windows: there cert3 refuses a non-ASCII passphrase with a tab or a line break, or of exactly 1024 UTF-8
  // bytes (both refuse more), which OpenSSL reads from stdin as one line (an OpenSSL-only refusal)
  const passphrases = Array.from({ length: 24 }, (_, index) => passphraseFrom(random.fork(index), WINDOWS));
  passphrases.push(WINDOWS ? '~'.repeat(1024) : '\u{1f511}'.repeat(256));

  test('a key either library encrypts, the other opens, and OpenSSL too', async () => {
    for (const [index, passphrase] of passphrases.entries()) {
      const algorithm: KeyAlgorithm = index % 2 === 0 ? { algorithm: 'ED25519' } : { algorithm: 'EC', curve: 'P-256' };
      const mine = await key.generate({ ...algorithm, passphrase });
      assert.equal(
        (await openssl.key.publicKey({ key: { pem: mine.privateKey, passphrase } })).publicKey,
        mine.publicKey,
        `passphrase ${index}`,
      );
      assert.equal(await opensslPublicKey(mine.privateKey, passphrase), mine.publicKey, `passphrase ${index}`);
      const theirs = await openssl.key.generate({ ...algorithm, passphrase });
      assert.equal(
        (await key.publicKey({ key: { pem: theirs.privateKey, passphrase } })).publicKey,
        theirs.publicKey,
        `passphrase ${index}`,
      );
    }
  });

  test("a non-ASCII passphrase OpenSSL on Windows can't read: cert3 refuses it there, signer2 never", async () => {
    const recorded = DIFFERENCES.windowsNonAsciiPassphrase.observed;
    for (const passphrase of ['tab\t\u00e9', 'line\n\u00e9', '\u00e9'.repeat(512)]) {
      const { mine, theirs } = await both('generate', { algorithm: 'ED25519', passphrase });
      const seen = { cert3: theirs.ok ? 'made' : theirs.code, signer2: mine.ok ? 'made' : mine.code };
      assert.deepEqual(seen, WINDOWS ? recorded : { cert3: 'made', signer2: 'made' }, JSON.stringify(passphrase));
    }
    // over 1024 bytes, node-pki-schema refuses it in both, on every platform
    const { mine, theirs } = await both('generate', { algorithm: 'ED25519', passphrase: '\u00e9'.repeat(513) });
    assert.equal(mine.code, 'INVALID_OPTION');
    assert.deepEqual(mine, theirs);
  });

  test('a key cert3 encrypts with a non-ASCII passphrase opens in signer2, on every platform', async () => {
    // cert3 gives OpenSSL on Windows such a passphrase on stdin, so it encrypts with the UTF-8 bytes as signer2 does
    const passphrase = 'pass \u00e9';
    const theirs = await openssl.key.generate({ algorithm: 'ED25519', passphrase });
    assert.equal((await key.publicKey({ key: { pem: theirs.privateKey, passphrase } })).publicKey, theirs.publicKey);
    const utf8bytes = new Uint8Array(Buffer.from(passphrase, 'utf8'));
    assert.equal(publicKeyOf(decrypt(theirs.privateKey, utf8bytes).inner), theirs.publicKey);
  });
});

interface Outcome {
  ok: boolean;
  code?: string;
  message?: string;
  /** whether the error has a cause: one read from the caller's input could hold a key or a passphrase */
  cause?: boolean;
}

async function outcome(call: () => Promise<unknown>): Promise<Outcome> {
  try {
    await call();
    return { ok: true };
  } catch (error) {
    if (error instanceof Signer2Error || error instanceof Cert3Error) {
      return { ok: false, code: error.code, message: error.message, cause: error.cause !== undefined };
    }
    throw error;
  }
}

/** Both libraries' outcome for the same options */
async function both(
  operation: 'generate' | 'publicKey',
  options: unknown,
): Promise<{ mine: Outcome; theirs: Outcome }> {
  if (operation === 'generate') {
    return {
      mine: await outcome(() => key.generate(options as GenerateKeyOptions)),
      theirs: await outcome(() => openssl.key.generate(options as GenerateKeyOptions)),
    };
  }
  return {
    mine: await outcome(() => key.publicKey(options as PublicKeyOptions)),
    theirs: await outcome(() => openssl.key.publicKey(options as PublicKeyOptions)),
  };
}

describe('the same refusals as cert3', () => {
  const throwing = {
    get algorithm(): never {
      throw new Error('boom');
    },
  };
  const generateCases: [string, unknown][] = [
    ['options not an object', 'RSA'],
    ['options null', null],
    ['options a list', [{ algorithm: 'RSA' }]],
    ['a getter that throws', throwing],
    ['a function inside', { algorithm: 'ED25519', passphrase: () => 'x' }],
    ['no algorithm', {}],
    ['an unknown algorithm', { algorithm: 'DSA' }],
    ['a lower-case algorithm', { algorithm: 'rsa', bits: 2048 }],
    ['an algorithm not a string', { algorithm: 7 }],
    ['an unknown option', { algorithm: 'ED25519', passwrd: 'x' }],
    ['RSA without bits', { algorithm: 'RSA' }],
    ['RSA bits too small', { algorithm: 'RSA', bits: 1024 }],
    ['RSA bits one too small', { algorithm: 'RSA', bits: 2047 }],
    ['RSA bits too large', { algorithm: 'RSA', bits: 16385 }],
    ['RSA bits a fraction', { algorithm: 'RSA', bits: 2048.5 }],
    ['RSA bits a string', { algorithm: 'RSA', bits: '2048' }],
    ['RSA bits not a number', { algorithm: 'RSA', bits: Number.NaN }],
    ['RSA with a curve', { algorithm: 'RSA', bits: 2048, curve: 'P-256' }],
    ['EC without a curve', { algorithm: 'EC' }],
    ['EC with an unknown curve', { algorithm: 'EC', curve: 'secp256k1' }],
    ['EC with an OpenSSL curve name', { algorithm: 'EC', curve: 'prime256v1' }],
    ['EC with bits', { algorithm: 'EC', curve: 'P-256', bits: 256 }],
    ['ED25519 with bits', { algorithm: 'ED25519', bits: 256 }],
    ['ED25519 with a curve', { algorithm: 'ED25519', curve: 'P-256' }],
    ['ML-DSA with bits', { algorithm: 'ML-DSA-65', bits: 2048 }],
    ['an empty passphrase', { algorithm: 'ED25519', passphrase: '' }],
    ['a passphrase not a string', { algorithm: 'ED25519', passphrase: 1234 }],
    ['a passphrase with NUL', { algorithm: 'ED25519', passphrase: 'a\0b' }],
    ['a passphrase with a lone surrogate', { algorithm: 'ED25519', passphrase: 'a\ud800b' }],
    ['a passphrase over 1024 bytes', { algorithm: 'ED25519', passphrase: '\u00e9'.repeat(513) }],
    ['a signal that is not an AbortSignal', { algorithm: 'ED25519', signal: 'soon' }],
    // eslint-disable-next-line no-sparse-arrays -- the hole is the point
    ['a list with a hole', { algorithm: 'ED25519', passphrase: [, 'x'] }],
  ];

  test('key.generate refuses every bad option with the same code and text', async () => {
    for (const [name, options] of generateCases) {
      const { mine, theirs } = await both('generate', options);
      assert.equal(theirs.ok, false, `${name}: cert3 refuses it`);
      assert.deepEqual(mine, theirs, name);
    }
  });

  test('key.publicKey refuses every bad key with the same code and text', async () => {
    const plain = (await openssl.key.generate({ algorithm: 'ED25519' })).privateKey;
    const encrypted = (await openssl.key.generate({ algorithm: 'ED25519', passphrase: 'pass phrase' })).privateKey;
    const begin = encrypted.split('\n').slice(0, 2).join('\n');
    const cases: [string, unknown][] = [
      ['options not an object', 'key'],
      ['an unknown option', { key: { pem: plain }, format: 'der' }],
      ['no key', {}],
      ['a key not an object', { key: plain }],
      ['a key with an unknown field', { key: { pem: plain, password: 'x' } }],
      ['no pem', { key: {} }],
      ['a pem not a string', { key: { pem: 7 } }],
      ['a pem with no BEGIN line', { key: { pem: 'not a key' } }],
      [
        'a pem that does not read',
        { key: { pem: '-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----\n' } },
      ],
      ['two keys', { key: { pem: plain + plain } }],
      ['an encrypted key and a plain one', { key: { pem: encrypted + plain, passphrase: 'pass phrase' } }],
      ['a passphrase for a plain key', { key: { pem: plain, passphrase: 'x' } }],
      ['an encrypted key without its passphrase', { key: { pem: encrypted } }],
      ['an encrypted key without an END line', { key: { pem: begin, passphrase: 'pass phrase' } }],
      ['an empty passphrase', { key: { pem: encrypted, passphrase: '' } }],
      ['a passphrase over 1024 bytes', { key: { pem: encrypted, passphrase: 'x'.repeat(1025) } }],
      ['a signal that is not an AbortSignal', { key: { pem: plain }, signal: {} }],
    ];
    for (const [name, options] of cases) {
      const { mine, theirs } = await both('publicKey', options);
      assert.equal(theirs.ok, false, `${name}: cert3 refuses it`);
      assert.deepEqual(mine, theirs, name);
    }
  });

  test('a wrong passphrase: the same refusal in both, before anything runs', async () => {
    const encrypted = (await openssl.key.generate({ algorithm: 'ED25519', passphrase: 'pass phrase' })).privateKey;
    const given = 'not the passphrase';
    const { mine, theirs } = await both('publicKey', { key: { pem: encrypted, passphrase: given } });
    // both decrypt the same bytes with node:crypto, so even the code matches
    assert.deepEqual(mine, theirs);
    assert.match(
      mine.message ?? '',
      /^read public key: key\.pem couldn't be read with key\.passphrase \(.+\); check the passphrase/,
    );
    assert.ok(!(mine.message ?? '').includes(given));
  });

  test("an encrypted key that isn't one: node-pki-schema's refusal, in both", async () => {
    const encrypted = (await openssl.key.generate({ algorithm: 'ED25519', passphrase: 'pass phrase' })).privateKey;
    const lines = encrypted.split('\n');
    // a body that is base64 but not an EncryptedPrivateKeyInfo
    const garbled = [lines[0], 'bm90IGFuIGVuY3J5cHRlZCBrZXk=', lines.at(-2), ''].join('\n');
    const { mine, theirs } = await both('publicKey', { key: { pem: garbled, passphrase: 'pass phrase' } });
    assert.equal(
      mine.message,
      "read public key: key.pem's private key isn't PEM as OpenSSL writes it: its bytes aren't one whole DER value; re-export it with openssl pkcs8 -topk8 -v2 aes-256-cbc, or with -nocrypt for a key without a passphrase",
    );
    assert.deepEqual(mine, theirs);
  });

  test('a key whose KDF would block the event loop, or that hides one, is refused without being decrypted', async () => {
    // openssl writes 65,536 iterations as 0x010000; the same three bytes then ask for 8,388,607
    const made = await openssl.run('costly key', {
      args: ['pkcs8', '-topk8', '-v2', 'aes-256-cbc', '-iter', '65536', '-passout', 'env:P', '-outform', 'DER'],
      stdin: { content: (await openssl.key.generate({ algorithm: 'ED25519' })).privateKey, secret: 'private key' },
      env: { P: { value: 'x', secret: 'key passphrase' } },
    });
    const der = made.stdout.toString('hex');
    assert.equal(der.split('0203010000').length, 2, 'one iteration count');
    const costly = Buffer.from(der.replace('0203010000', '02037fffff'), 'hex').toString('base64');
    const body = costly.match(/.{1,64}/g) ?? [];
    const armoured = (...lines: string[]) =>
      ['-----BEGIN ENCRYPTED PRIVATE KEY-----', ...lines, '-----END ENCRYPTED PRIVATE KEY-----', ''].join('\n');
    // every decryption is counted: node:crypto's named exports follow its CommonJS object once synced
    const decrypt = mock.method(crypto, 'createPrivateKey');
    syncBuiltinESMExports();
    try {
      const refused = await outcome(() => key.publicKey({ key: { pem: armoured(...body), passphrase: 'x' } }));
      assert.equal(
        refused.message,
        "read public key: key.pem's encryption asks for 8,388,607 iterations, more than the 2,000,000 that can be read in reasonable time; re-encrypt it with openssl pkcs8 -topk8 -v2 aes-256-cbc",
      );
      // a header line holding a cheap key in front of the costly one
      const hidden = await outcome(() =>
        key.publicKey({ key: { pem: armoured('.:MBcwEwYJKoZIhvcNAQUDMAYEAQACAQEEAA==', ...body), passphrase: 'x' } }),
      );
      assert.match(hidden.message ?? '', /isn't PEM as OpenSSL writes it: a PKCS#8 key has no header lines/);
      assert.equal(decrypt.mock.callCount(), 0);
      // both open a good key the same way, in this process, with node-pki-schema's openCheckedKey: it decrypts once,
      // then opens again what it wrote and checked
      const encrypted = (await openssl.key.generate({ algorithm: 'ED25519', passphrase: 'x' })).privateKey;
      await key.publicKey({ key: { pem: encrypted, passphrase: 'x' } });
      const signer2 = decrypt.mock.callCount();
      await openssl.key.publicKey({ key: { pem: encrypted, passphrase: 'x' } });
      const cert3 = decrypt.mock.callCount() - signer2;
      assert.deepEqual({ cert3, signer2 }, { cert3: 2, signer2: 2 });
    } finally {
      decrypt.mock.restore();
      syncBuiltinESMExports();
    }
  });

  test('crafted keys: the same refusal in both, or the same public key, plain and encrypted', async () => {
    // keys node:crypto opens but can't write, EC private keys outside 1..n-1 or longer than their curve's, and keys
    // that can't sign here: before both opened keys with node-pki-schema's openCheckedKey, signer2 gave
    // KEY_BACKEND_FAILED for the first where cert3 gave INVALID_OPTION, and read a 64-byte P-256 private key
    const keys = craftedKeys('crafted pass');
    let read = 0;
    for (const { name, key: given, refused } of keys) {
      const { mine, theirs } = await both('publicKey', { key: given });
      assert.deepEqual(mine, theirs, name);
      if (refused === undefined) {
        assert.equal(mine.ok, true, `${name}: ${mine.message ?? ''}`);
        const [signer2, cert3] = await Promise.all([
          key.publicKey({ key: given }),
          openssl.key.publicKey({ key: given }),
        ]);
        assert.equal(signer2.publicKey, cert3.publicKey, name);
        read++;
      } else {
        assert.equal(mine.code, 'INVALID_OPTION', name);
        assert.ok(mine.message?.includes(refused), `${name}: ${mine.message ?? ''}`);
        assert.equal(mine.cause, false, name);
      }
    }
    // the largest key on each curve, and the same with two leading zeros, in four forms
    assert.equal(read, 3 * 2 * 4);
  });

  test("a host OpenSSL that won't give a key's public key: the same refusal in both; the writes each library makes, as listed", async () => {
    const plain = (await openssl.key.generate({ algorithm: 'ED25519' })).privateKey;
    const options = { key: { pem: plain } };
    const seen = ({ ok, code }: Outcome) => (ok ? 'made' : code);
    for (const [given] of CODES) {
      // createPublicKey: both call it, and refuse alike
      const shared = await publicKeyRefused(given, () => both('publicKey', options));
      assert.equal(shared.mine.code, 'INVALID_OPTION');
      assert.equal(shared.mine.cause, false);
      assert.deepEqual(shared.mine, shared.theirs);
      // the key written again, encrypted: only cert3 writes it
      const again = await encryptedWriteRefused(given, () => both('publicKey', options));
      assert.deepEqual(
        { cert3: seen(again.theirs), signer2: seen(again.mine) },
        DIFFERENCES.publicKeyNotWrittenAgain.observed,
      );
      assert.equal(again.theirs.cause, false);
      // the public key written: only signer2 writes it with node:crypto
      const written = await publicWriteRefused(given, () => both('publicKey', options));
      assert.deepEqual(
        { cert3: seen(written.theirs), signer2: seen(written.mine) },
        DIFFERENCES.publicKeyWrite.observed,
      );
      assert.equal(written.mine.cause, false);
    }
  });

  test("an aborted signal stops both before anything is made, with cert3's message and the signal's reason", async () => {
    const reason = new Error('given up');
    const signal = AbortSignal.abort(reason);
    const plain = (await openssl.key.generate({ algorithm: 'ED25519' })).privateKey;
    for (const [operation, options] of [
      ['generate', { algorithm: 'ED25519', signal }],
      ['publicKey', { key: { pem: plain }, signal }],
    ] as const) {
      const { mine, theirs } = await both(operation, options);
      assert.equal(theirs.code, 'ABORTED');
      assert.deepEqual(mine, theirs, operation);
      const causes = await Promise.all([
        (operation === 'generate'
          ? key.generate(options as GenerateKeyOptions)
          : key.publicKey(options as PublicKeyOptions)
        ).catch((error: unknown) => (error as Error).cause),
        (operation === 'generate'
          ? openssl.key.generate(options as GenerateKeyOptions)
          : openssl.key.publicKey(options as PublicKeyOptions)
        ).catch((error: unknown) => (error as Error).cause),
      ]);
      assert.deepEqual(causes, [reason, reason]);
    }
  });

  test('generated options: the same outcome, and the same refusal text', async () => {
    const random = seeded('signer2 key options');
    const fields = {
      algorithm: [undefined, 'RSA', 'EC', 'ED25519', 'ML-DSA-44', 'ML-DSA-87', 'Ed25519', 'X25519', '', 0, null],
      bits: [undefined, undefined, 2048, 1024, 16385, 2048.5, '2048', -1, null, Number.POSITIVE_INFINITY],
      curve: [undefined, undefined, 'P-256', 'P-521', 'p-256', 'secp384r1', '', 256, null],
      passphrase: [undefined, undefined, 'x', '', 'a\0', 'x'.repeat(1025), 5],
    } as const;
    const accepted = new Map<string, number>();
    for (let index = 0; index < 300; index++) {
      const item = random.fork(index);
      const options: Record<string, unknown> = {};
      const algorithm = item.pick<unknown>(fields.algorithm);
      if (algorithm !== undefined || item.bool()) options.algorithm = algorithm;
      // half the time a field is what the algorithm takes, so that many of the options make keys
      const fitting: Record<string, unknown> = {
        bits: algorithm === 'RSA' ? 2048 : undefined,
        curve: algorithm === 'EC' ? item.pick(['P-256', 'P-521']) : undefined,
        passphrase: item.bool() ? 'x' : undefined,
      };
      for (const field of ['bits', 'curve', 'passphrase'] as const) {
        const value = item.bool() ? fitting[field] : item.pick<unknown>(fields[field]);
        // a field left undefined is one the caller didn't give
        if (value !== undefined || item.int(4) === 0) options[field] = value;
      }
      const { mine, theirs } = await both('generate', options);
      assert.deepEqual(mine, theirs, `options ${index}: ${JSON.stringify(options)}`);
      if (mine.ok) {
        const kind = `${String(options.algorithm)}${options.passphrase === undefined ? '' : ' with a passphrase'}`;
        accepted.set(kind, (accepted.get(kind) ?? 0) + 1);
      }
    }
    // every algorithm makes keys, with and without a passphrase, so the corpus reaches past the checks
    for (const algorithm of ['RSA', 'EC', 'ED25519', 'ML-DSA-44', 'ML-DSA-87']) {
      for (const kind of [algorithm, `${algorithm} with a passphrase`]) {
        assert.ok((accepted.get(kind) ?? 0) >= MIN_ACCEPTED, `${kind}: ${String(accepted.get(kind) ?? 0)} accepted`);
      }
    }
  });
});
