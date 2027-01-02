// certificate.sign and certificate.selfSign against node-openssl-cert3, the reference (ADR 0001, ADR 0006). Each case
// signs the same options with the same key, serial and dates in both libraries: the TBSCertificate must be the same
// bytes, the whole certificate too where the signature is deterministic, and otherwise signer2's signature must verify
// with the issuer's key. Refusals must have the same code and message, apart from the asserted list of differences.
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import {
  X509Certificate,
  constants,
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  privateEncrypt,
  randomBytes,
  sign as nodeSign,
  verify as nodeVerify,
  type KeyObject,
} from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { after, before, describe, test } from 'node:test';
import { createOpenSSL } from 'node-openssl-cert3';
import {
  CRL_REASONS,
  EXTENSION_OIDS,
  orderSubject,
  signOptionsFrom,
  type AccessDescription,
  type Attribute,
  type AttributeEncoding,
  type CertificatePolicy,
  type DistributionPoint,
  type Extension,
  type GeneralName,
  type NameConstraint,
  type NameConstraints,
  type OtherNameValue,
  type PolicyQualifier,
  type SelfSignOptions as Cert3SelfSignOptions,
  type SignOptions as Cert3SignOptions,
  type SignatureOptions,
  type StringEncoding,
  type Subject,
} from 'node-pki-schema';
import { oid as oidDer } from '../../src/der-writer.ts';
import {
  Pkcs11Sessions,
  Signer2Error,
  certificate,
  parseCertificate,
  type Backend,
  type KeySettings,
  type SignerKeyReference,
} from '../../src/index.ts';
import { UNPADDED_CIPHERS } from '../../src/parse/openssl-ciphers.ts';
import { assertAsAsked } from './as-asked.ts';
import { assertMatchesReference, keyHash } from './compare.ts';
import { children, pemToDer, readTlv, signedParts, type Tlv } from './der.ts';
import { DIFFERENCES } from './differences.ts';
import { expectedName, expectedValue, isNaming, type Issue } from './expected-names.ts';
import {
  COPY_AND_MOVE,
  EDI_PARTY_NAME,
  NOTHING_LEFT,
  POLICIES_AND_LOCATIONS,
  SUBJECTS,
  UNDEFINED_FIELDS,
  UNREADABLE_VALUES,
  cn,
  constrain,
  inEveryPlace,
  inParallel,
  randomCaConstraints,
  randomExtensions,
  randomGeneralNames,
  randomPolicyOrLocation,
  randomSubject,
  withoutUndefined,
} from './inputs.ts';
import { KEY_IDENTIFIERS } from './key-identifiers.ts';
import { FakeAzureKeyVault } from './fake-azure-key-vault.ts';
import { FakeGoogleKms } from './fake-google-kms.ts';
import { SIGNING_CASES, choiceFor, otherKey, pem, testKey, unusableKeys } from './keys.ts';
import { damageCaPem } from './ca-pem.ts';
import { pssCase } from './pss-parameters.ts';
import { seeded } from './random.ts';
import {
  GENERAL_NAME_CONFIG,
  ONE_TYPE_TWO_WAYS,
  STRING_TABLE_FAILURE,
  assertTableRefuses,
  attempt,
  openSslErrors,
  tableRefusal,
  type Refusal,
} from './refusals.ts';
import { createToken, findSoftHSM, type Token } from './softhsm.ts';
import { HEADERS, damagedBlock, withHeader } from '../parse/encryption-headers.ts';
import {
  encryptedPem,
  openssl as runOpenssl,
  opensslRead,
  refusedForZeroLongForm,
  refusesZeroLongForm,
} from '../parse/helpers.ts';

const openssl = await createOpenSSL();
const cert3 = {
  sign: (options: Cert3SignOptions) => openssl.certificate.sign(options),
  selfSign: (options: Cert3SelfSignOptions) => openssl.certificate.selfSign(options),
  csr: (options: Parameters<typeof openssl.csr.create>[0]) => openssl.csr.create(options),
};
const posix = process.platform !== 'win32';

const VALIDITY = { notBefore: '2026-12-17T18:00:00Z', notAfter: '2027-12-17T18:00:00Z' };
const CA_VALIDITY = { notBefore: '2026-01-01T00:00:00Z', notAfter: '2036-01-01T00:00:00Z' };
/** The fixtures every group uses: CAs made by cert3, and a CSR */
interface Fixture {
  ecKey: KeyObject;
  ecCa: string;
  edKey: KeyObject;
  edCa: string;
  csr: string;
}
let fixture: Fixture;

before(async () => {
  const ecKey = await testKey('EC-P256');
  const edKey = await testKey('ED25519');
  const ca = async (key: KeyObject, name: string) =>
    (
      await cert3.selfSign({
        key: { pem: pem(key) },
        subject: cn(name),
        validity: CA_VALIDITY,
        serialNumber: '01',
        extensions: [{ name: 'basicConstraints', ca: true }, { name: 'subjectKeyIdentifier' }],
      })
    ).certificate;
  const leaf = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey;
  const { csr } = await cert3.csr({
    key: { pem: pem(leaf) },
    subject: cn('from the CSR'),
    attributes: { challengePassword: 'the challenge' },
  });
  fixture = { ecKey, ecCa: await ca(ecKey, 'EC CA'), edKey, edCa: await ca(edKey, 'Ed25519 CA'), csr };
});

type Outcome = { certificate: string } | Refusal;

const outcome = (run: () => Promise<{ certificate: string }>): Promise<Outcome> =>
  attempt(async () => ({ certificate: (await run()).certificate }));

/** Options for sign, with a fixed serial so both libraries issue the same TBSCertificate */
function signOptions(changes: Partial<Cert3SignOptions> = {}, ca: 'ec' | 'ed' = 'ed'): Cert3SignOptions {
  return {
    csr: fixture.csr,
    ca: {
      certificate: ca === 'ec' ? fixture.ecCa : fixture.edCa,
      key: { pem: pem(ca === 'ec' ? fixture.ecKey : fixture.edKey) },
    },
    subject: cn('host01.example.com'),
    validity: VALIDITY,
    serialNumber: '0a1b2c',
    ...changes,
  };
}

function selfSignOptions(changes: Partial<Cert3SelfSignOptions> = {}, key?: KeyObject): Cert3SelfSignOptions {
  return {
    key: { pem: pem(key ?? fixture.edKey) },
    subject: cn('Root'),
    validity: CA_VALIDITY,
    serialNumber: '0a1b2c',
    ...changes,
  };
}

/** Both libraries' outcomes for the same options */
async function bothSign(options: Cert3SignOptions, settings?: KeySettings): Promise<[Outcome, Outcome]> {
  return Promise.all([outcome(() => cert3.sign(options)), outcome(() => certificate.sign(options, settings))]);
}

async function bothSelfSign(options: Cert3SelfSignOptions): Promise<[Outcome, Outcome]> {
  return Promise.all([outcome(() => cert3.selfSign(options)), outcome(() => certificate.selfSign(options))]);
}

const issuerOf = (options: Cert3SignOptions): KeyObject => new X509Certificate(options.ca.certificate).publicKey;
const keyOf = (pemKey: string): KeyObject => createPublicKey(createPrivateKey(pemKey));

/** Fails unless both issued the same certificate as the harness defines it, or both refused alike */
function assertSame(
  [reference, mine]: [Outcome, Outcome],
  issuer: KeyObject,
  signature: SignatureOptions | undefined,
  label: string,
): void {
  if ('certificate' in reference && 'certificate' in mine) {
    assertMatchesReference(reference.certificate, mine.certificate, issuer, choiceFor(issuer, signature ?? {}));
    return;
  }
  assert.deepEqual(mine, reference, `${label}: both refuse with the same code and message`);
}

/** Fails unless the PEM is one certificate, in 64-character lines, whose signature the issuer's key verifies */
function assertIssued(issued: string, issuer: KeyObject, label: string): void {
  assert.match(
    issued,
    /^-----BEGIN CERTIFICATE-----\n([A-Za-z0-9+/=]{64}\n)*[A-Za-z0-9+/=]{1,64}\n-----END CERTIFICATE-----\n$/,
  );
  assert.ok(new X509Certificate(issued).verify(issuer), `${label}: signer2's certificate verifies`);
}

async function sameSign(changes: Partial<Cert3SignOptions>, label = JSON.stringify(changes), ca: 'ec' | 'ed' = 'ed') {
  const options = signOptions(changes, ca);
  const results = await bothSign(options);
  assert.ok('certificate' in results[0], `${label}: cert3 issues it (${JSON.stringify(results[0])})`);
  assertSame(results, issuerOf(options), options.signature, label);
}

async function sameSelfSign(changes: Partial<Cert3SelfSignOptions>, label = JSON.stringify(changes), key?: KeyObject) {
  const options = selfSignOptions(changes, key);
  const results = await bothSelfSign(options);
  assert.ok('certificate' in results[0], `${label}: cert3 issues it (${JSON.stringify(results[0])})`);
  assertSame(results, keyOf((options.key as { pem: string }).pem), options.signature, label);
}

/** A list whose first item is missing */
const hole = <T>(item: T): T[] => Object.assign([] as T[], { 1: item });

describe('signing keys', () => {
  for (const c of SIGNING_CASES) {
    test(`${c.name}: a root, then a certificate it signs`, async () => {
      const key = await testKey(c.kind);
      const root = selfSignOptions(
        {
          subject: cn(c.name),
          signature: c.signature,
          extensions: [
            { name: 'basicConstraints', ca: true, pathLength: 0 },
            { name: 'keyUsage', usages: ['keyCertSign', 'cRLSign'] },
            { name: 'subjectKeyIdentifier' },
            { name: 'authorityKeyIdentifier' },
          ],
        },
        key,
      );
      const [reference, mine] = await bothSelfSign(root);
      assertSame([reference, mine], createPublicKey(key), c.signature, c.name);
      assert.ok('certificate' in reference);
      const options = signOptions({
        ca: { certificate: reference.certificate, key: { pem: pem(key) } },
        signature: c.signature,
        extensions: [{ name: 'authorityKeyIdentifier' }, { name: 'subjectKeyIdentifier' }],
      });
      const leaf = await bothSign(options);
      assert.ok('certificate' in leaf[0], `${c.name}: cert3 issues the leaf (${JSON.stringify(leaf[0])})`);
      assertSame(leaf, createPublicKey(key), c.signature, c.name);
    });
  }
});

describe('subjects', () => {
  for (const [name, subject] of Object.entries(SUBJECTS)) {
    for (const ordering of ['recommended', 'asGiven'] as const) {
      for (const stringEncoding of ['default', 'printableWherePossible'] as const) {
        test(`${name}, ${ordering}, ${stringEncoding}`, async () => {
          const changes = { subject, ordering, stringEncoding };
          await sameSign(changes, name);
          await sameSelfSign(changes, name);
        });
      }
    }
  }
});

describe('validity and serial number', () => {
  test('UTCTime from 1950 to 2049, GeneralizedTime before and after', async () => {
    for (const validity of [
      { notBefore: '2049-12-31T23:59:59Z', notAfter: '2050-01-01T00:00:00Z' },
      { notBefore: '1949-12-31T23:59:59Z', notAfter: '1950-01-01T00:00:00Z' },
      { notBefore: '0001-01-01T00:00:00Z', notAfter: '9999-12-31T23:59:59Z' },
      { notBefore: '2028-02-29T12:00:00Z', notAfter: '2028-03-01T00:00:00Z' },
    ]) {
      await sameSign({ validity });
      await sameSelfSign({ validity });
    }
  });

  test('the serial number given, without leading zero octets, and a zero octet before a high bit', async () => {
    for (const serialNumber of ['01', '0000a1ff', '7F', 'ff', '80', '7f'.repeat(20), `00${'7f'.repeat(20)}`]) {
      await sameSign({ serialNumber });
      await sameSelfSign({ serialNumber });
    }
  });

  test('otherwise 20 random bytes, positive, as node-pki-schema draws them for both', async () => {
    const serials = await Promise.all(
      [1, 2, 3].map(async () => {
        const options: Partial<Cert3SignOptions> = signOptions();
        delete options.serialNumber;
        const { certificate: issued } = await certificate.sign(options as Cert3SignOptions);
        return new X509Certificate(issued).serialNumber.toLowerCase();
      }),
    );
    // cert3 draws its serial with the same node-pki-schema rule
    const options: Partial<Cert3SignOptions> = signOptions();
    delete options.serialNumber;
    const { certificate: reference } = await cert3.sign(options as Cert3SignOptions);
    assert.match(new X509Certificate(reference).serialNumber.toLowerCase(), /^[4-7][0-9a-f]{39}$/);
    assert.ok(
      serials.every((serial) => /^[4-7][0-9a-f]{39}$/.test(serial)),
      serials.join(' '),
    );
    assert.equal(new Set(serials).size, 3);
  });
});

const KEY_USAGE: Extension = { name: 'keyUsage', usages: ['digitalSignature', 'keyEncipherment'] };

// each extension, and the forms each takes
const EXTENSIONS: Record<string, Extension[]> = {
  'no extensions': [],
  'computed key identifiers': [{ name: 'subjectKeyIdentifier' }, { name: 'authorityKeyIdentifier' }],
  'given key identifiers': [
    { name: 'subjectKeyIdentifier', keyIdentifier: '0102ff' },
    { name: 'authorityKeyIdentifier', keyIdentifier: 'ab'.repeat(64) },
  ],
  'critical key identifiers': [
    { name: 'subjectKeyIdentifier', critical: true },
    { name: 'authorityKeyIdentifier', critical: true },
  ],
  'a subject key identifier alone': [{ name: 'subjectKeyIdentifier' }],
  'basicConstraints, not a CA': [{ name: 'basicConstraints', ca: false }],
  'basicConstraints, a CA': [{ name: 'basicConstraints', ca: true }],
  'basicConstraints, path lengths': [{ name: 'basicConstraints', ca: true, pathLength: 0 }],
  'basicConstraints, a long path length': [{ name: 'basicConstraints', ca: true, pathLength: 2 ** 40 + 255 }],
  'basicConstraints, critical flags turned around': [{ name: 'basicConstraints', ca: true, critical: false }],
  'basicConstraints, critical without a CA': [{ name: 'basicConstraints', ca: false, critical: true }],
  'every key usage': [
    {
      name: 'keyUsage',
      usages: [
        'digitalSignature',
        'nonRepudiation',
        'keyEncipherment',
        'dataEncipherment',
        'keyAgreement',
        'keyCertSign',
        'cRLSign',
        'encipherOnly',
        'decipherOnly',
      ],
    },
  ],
  'key usage, not critical': [{ ...KEY_USAGE, critical: false }],
  'extended key usages by name and identifier': [
    {
      name: 'extendedKeyUsage',
      usages: ['serverAuth', 'clientAuth', 'msSmartcardLogin', '1.3.6.1.4.1.311.20.2.2.9', 'anyExtendedKeyUsage'],
      critical: true,
    },
  ],
  custom: [
    { oid: '1.2.3.4', critical: false, der: '0500' },
    { oid: '1.3.6.1.4.1.311.21.7', critical: true, der: `300b06032a0304020101020100` },
    { oid: '2.999.5', critical: false, der: `04820100${'ab'.repeat(256)}` },
  ],
  'the recommended order': [
    { oid: '1.2.3.4', critical: false, der: '0500' },
    { name: 'extendedKeyUsage', usages: ['serverAuth'] },
    KEY_USAGE,
    { name: 'basicConstraints', ca: false },
    { name: 'subjectKeyIdentifier' },
    { name: 'authorityKeyIdentifier' },
  ],
};

describe('extensions', () => {
  for (const [name, extensions] of Object.entries(EXTENSIONS)) {
    for (const ordering of ['recommended', 'asGiven'] as const) {
      test(`${name}, ${ordering}`, async () => {
        await sameSign({ extensions, ordering }, name, 'ec');
        await sameSelfSign({ extensions, ordering }, name);
        // an empty subject changes nothing here: only subjectAltName's default depends on it (general names below)
        await sameSign({ extensions, ordering, subject: [] }, name);
      });
    }
  }

  test('a self-signed authorityKeyIdentifier copies the subjectKeyIdentifier, as OpenSSL', async () => {
    const AKI: Extension = { name: 'authorityKeyIdentifier' };
    for (const subjectKeyIdentifier of [
      { name: 'subjectKeyIdentifier' },
      { name: 'subjectKeyIdentifier', keyIdentifier: 'a1b2c3' },
      { oid: '2.5.29.14', critical: false, der: '0403a1b2c3' },
    ] as Extension[]) {
      await sameSelfSign({ extensions: [subjectKeyIdentifier, AKI] }, JSON.stringify(subjectKeyIdentifier));
    }
  });

  test('each key usage alone', async () => {
    for (const usage of [
      'digitalSignature',
      'nonRepudiation',
      'keyEncipherment',
      'dataEncipherment',
      'keyAgreement',
      'keyCertSign',
      'cRLSign',
      'encipherOnly',
      'decipherOnly',
    ] as const) {
      await sameSign({ extensions: [{ name: 'keyUsage', usages: [usage] }] }, usage);
    }
  });
});

// subjectAltName: every general name form cert3's config writes, the edge cases of each, and cert3's refusals
const UPN = '1.3.6.1.4.1.311.20.2.3';
const san = (names: GeneralName[], critical?: boolean): Extension =>
  critical === undefined ? { name: 'subjectAltName', names } : { name: 'subjectAltName', critical, names };
const dns = (value: string): GeneralName => ({ type: 'dns', value });
const ip = (value: string): GeneralName => ({ type: 'ip', value });
const other = (oid: string, value: OtherNameValue): GeneralName => ({ type: 'otherName', oid, value });
/** A NULL inside this many SEQUENCEs, in hex */
const nested = (depth: number): string =>
  Buffer.from(Array.from({ length: depth }).reduce<Buffer>((inner) => tlv(0x30, inner), Buffer.from([5, 0]))).toString(
    'hex',
  );

const GENERAL_NAMES: Record<string, GeneralName[]> = {
  'every name form': [
    dns('host01.example.com'),
    ip('192.0.2.1'),
    ip('2001:db8::1'),
    { type: 'email', value: 'user@example.com' },
    { type: 'uri', value: 'https://example.com/' },
    { type: 'registeredId', value: '1.2.3.4' },
    { type: 'dirName', value: [[{ type: 'commonName', value: 'dir' }], [{ type: 'organizationName', value: 'org' }]] },
    other(UPN, { utf8: 'user@example.com' }),
  ],
  'DNS names with the characters a config quotes, spaces and case': [
    dns(' a"b\\c$d#e;f,g=h@i '),
    dns('HOST.Example.COM'),
    dns('*.example.com'),
    dns('example.com.'),
    dns('_sip._tcp.example.com'),
    dns('a'),
    dns('${HOME}'),
    dns("!#%&'()*+,-./:;<=>?@[]^`{|}~"),
  ],
  'an internationalized domain name in its xn-- form': [dns('xn--bcher-kva.example'), dns('xn--fiq228c.xn--fiqs8s')],
  'long names': [
    dns(`${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(63)}.${'d'.repeat(61)}`),
    dns('x'.repeat(70000)),
  ],
  'duplicates, kept as given': [dns('a.example'), dns('a.example'), ip('192.0.2.1'), ip('192.0.2.1')],
  'IPv4 forms': [ip('0.0.0.0'), ip('255.255.255.255'), ip('10.0.0.1')],
  'IPv6 forms': [
    ip('::'),
    ip('::1'),
    ip('1::'),
    ip('2001:DB8::1'),
    ip('2001:0db8:0000:0000:0000:0000:0000:0001'),
    ip('fe80::1:2'),
    ip('FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF'),
    ip('::ffff:192.0.2.1'),
    ip('::192.0.2.1'),
    ip('64:ff9b::192.0.2.33'),
    ip('1:2:3:4:5:6:7::'),
    ip('::1:2:3:4:5:6:7'),
    ip('1:2:3:4:5:6:192.0.2.1'),
    ip('1:2:3:4:5::192.0.2.1'),
  ],
  'email addresses and URIs as given': [
    { type: 'email', value: 'User@Example.COM' },
    { type: 'email', value: 'COPY' },
    { type: 'email', value: 'Move' },
    { type: 'email', value: '"quoted local"@example.com' },
    { type: 'uri', value: 'https://example.com/a?b=c&d=%20#f' },
    { type: 'uri', value: 'urn:uuid:f81d4fae-7dec-11d0-a765-00a0c91e6bf6' },
    { type: 'uri', value: 'ldap:///CN=x,O=y?cACertificate' },
  ],
  'registered identifiers, long arcs included': [
    { type: 'registeredId', value: '2.999' },
    { type: 'registeredId', value: '0.0' },
    { type: 'registeredId', value: '2.999.123456789012345678901234567890' },
  ],
  'directory names by the subject rules': [
    {
      type: 'dirName',
      value: [
        [{ type: 'countryName', value: 'US' }],
        [
          { type: 'organizationalUnitName', value: 'b' },
          { type: 'organizationalUnitName', value: 'a' },
        ],
        [{ type: 'emailAddress', value: 'a@example.com' }],
        [{ type: 'domainComponent', value: 'example' }],
        [{ type: '1.3.6.1.4.1.99999.1', value: 'unknown type' }],
        [{ type: 'serialNumber', value: '1234' }],
        [{ type: 'commonName', value: ' spaces "quotes" \\ $x ' }],
      ],
    },
    { type: 'dirName', value: [[{ type: 'commonName', value: 'x' }]] },
    { type: 'dirName', value: [[{ type: 'commonName', value: 'x' }]] },
  ],
  "directory names by OpenSSL's string table, and in the string type an attribute asks for": [
    {
      type: 'dirName',
      value: [
        [{ type: '2.5.4.98', value: 'USA' }],
        [{ type: '2.5.4.99', value: '840' }],
        [{ type: '1.2.643.100.1', value: '1234567890123' }],
        [{ type: '1.2.840.113549.1.9.20', value: 'friendly' }],
        [{ type: '1.3.6.1.4.1.311.17.1', value: 'Microsoft Software Key Storage Provider' }],
        [{ type: '2.5.4.41', value: 'a name' }],
        [{ type: '2.5.4.100', value: 'a.example.com' }],
        [{ type: '1.3.6.1.5.5.7.8.9', value: 'a@example.com' }],
      ],
    },
    {
      type: 'dirName',
      value: [
        [{ type: 'organizationName', value: 'plain', encoding: 'printable' }],
        [{ type: 'localityName', value: 'plain', encoding: 'utf8' }],
        [{ type: 'title', value: 'a_b@c', encoding: 'ia5' }],
        [{ type: '1.2.3.4.5', value: 'x', encoding: 'printable' }],
        [{ type: '1.2.643.3.131.1.1', value: '123456789012', encoding: 'ia5' }],
      ],
    },
  ],
  'otherName values of every kind': [
    other(UPN, { utf8: 'user@EXAMPLE.com' }),
    other(UPN, { utf8: 'ü漢😀' }),
    other('1.3.6.1.5.5.7.8.9', { utf8: 'üser@example.com' }),
    other('1.2.3.1', { ia5: ' a"$\\ ' }),
    other('1.2.3.2', { printable: "Printable '()+,-./:=? 09" }),
    other('1.2.3.3', { bmp: 'bmp ü€' }),
    other('1.2.3.4', { octetString: '00ff' }),
    other('1.2.3.4', { octetString: 'ab'.repeat(300) }),
    other('1.2.3.5', { utcTime: '491231235959Z' }),
    other('1.2.3.6', { generalizedTime: '99991231235959Z' }),
    other('2.999.123456789012345678901234567890', { utf8: 'a long arc' }),
  ],
  'permanent identifiers': [
    other('1.3.6.1.5.5.7.8.3', { permanentIdentifier: { identifierValue: 'id-1', assigner: '1.2.3.7' } }),
    other('1.3.6.1.5.5.7.8.3', { permanentIdentifier: { identifierValue: 'ü' } }),
    other('1.3.6.1.5.5.7.8.3', { permanentIdentifier: { assigner: '2.999' } }),
    other('1.3.6.1.5.5.7.8.3', { permanentIdentifier: {} }),
  ],
  'otherName values as der that OpenSSL writes exactly': [
    other('1.2.3', { der: '3003020101' }),
    other('1.2.3', { der: '0101ff' }),
    other('1.2.3', { der: '0500' }),
    other('1.2.3', { der: '06032a0304' }),
    other('1.2.3', { der: '3106020102020101' }),
    other('1.3.6.1.4.1.311.25.2.1', { der: '0403010203' }),
    other('1.2.3', { der: '300ba003020101a10406022a03' }),
    other('1.2.3', { der: '8101ff' }),
    other('1.2.3', { der: '0c00' }),
  ],
  'many names': Array.from({ length: 300 }, (_, i) => dns(`host${i}.example.com`)),
};

describe('general names', () => {
  for (const [name, names] of Object.entries(GENERAL_NAMES)) {
    test(name, async () => {
      for (const ordering of ['recommended', 'asGiven'] as const) {
        const extensions = [{ name: 'basicConstraints', ca: false } as Extension, san(names)];
        await sameSign({ extensions, ordering }, `${name}, ${ordering}`, 'ec');
        await sameSelfSign({ extensions, ordering }, `${name}, ${ordering}`);
      }
      // an empty subject makes subjectAltName critical by default
      await sameSign({ extensions: [san(names)], subject: [] }, `${name}, no subject`);
      await sameSign({ extensions: [san(names)], stringEncoding: 'printableWherePossible' }, `${name}, printable`);
    });
  }

  test('critical as asked, or by the subject', async () => {
    const cases: [Subject, boolean | undefined, boolean][] = [
      [cn('x'), undefined, false],
      [[], undefined, true],
      [[], false, false],
      [cn('x'), true, true],
    ];
    for (const [subject, critical, expected] of cases) {
      const label = JSON.stringify({ subject, critical });
      const extensions = [san([dns('a.example')], critical)];
      await sameSign({ subject, extensions }, label);
      await sameSelfSign({ subject, extensions }, label);
      for (const { certificate: issued } of [
        await certificate.sign(signOptions({ subject, extensions })),
        await certificate.selfSign(selfSignOptions({ subject, extensions })),
      ]) {
        const [[, , written] = []] = extensionList(pemToDer(issued));
        assert.equal(written, expected, label);
      }
    }
  });

  test('subjectAltName among the other extensions, in both orders', async () => {
    const extensions: Extension[] = [
      san([dns('a.example'), ip('192.0.2.1')]),
      { oid: '1.2.3.4', critical: false, der: '0500' },
      { name: 'extendedKeyUsage', usages: ['serverAuth'] },
      KEY_USAGE,
      { name: 'basicConstraints', ca: false },
      { name: 'subjectKeyIdentifier' },
      { name: 'authorityKeyIdentifier' },
    ];
    for (const ordering of ['recommended', 'asGiven'] as const) {
      await sameSign({ extensions, ordering }, ordering, 'ec');
      await sameSelfSign({ extensions, ordering }, ordering);
    }
  });

  // node-pki-schema's refusals of general names, given to both: the same code and text
  const REFUSED: Record<string, unknown> = {
    'no names': [],
    'names that are no list': { type: 'dns', value: 'a' },
    'a name that is no object': ['a.example'],
    'an unknown type': [{ type: 'DNS', value: 'a' }],
    'an x400Address by type': [{ type: 'x400Address', value: 'a' }],
    'an unknown field': [{ type: 'dns', value: 'a', critical: true }],
    'an oid on a DNS name': [{ type: 'dns', oid: '1.2.3', value: 'a' }],
    'an empty DNS name': [dns('')],
    'a DNS name that is no string': [{ type: 'dns', value: 1 }],
    'an internationalized DNS name as Unicode': [dns('bücher.example')],
    'a line break': [dns('a\nb')],
    'a tab': [{ type: 'uri', value: 'a\tb' }],
    DEL: [{ type: 'email', value: 'a\u007fb' }],
    'a lone surrogate': [{ type: 'email', value: 'a\ud800' }],
    'email copy': [{ type: 'email', value: 'copy' }],
    'email move': [{ type: 'email', value: 'move' }],
    // the other name's refusal is given
    'email copy before a name that is wrong': [{ type: 'email', value: 'copy' }, dns('')],
    'an email address that is not ASCII': [{ type: 'email', value: 'ü@example.com' }],
    'a URI that is not ASCII': [{ type: 'uri', value: 'https://bücher.example/' }],
    'an IPv4 address with leading zeros': [ip('01.2.3.4')],
    'an IPv4 address of three parts': [ip('1.2.3')],
    'an IPv6 address with a zone': [ip('fe80::1%eth0')],
    'an IPv6 address whose IPv4 tail has a leading zero': [ip('::ffff:01.2.3.4')],
    'an IP range': [ip('10.0.0.0/8')],
    'an empty IP address': [ip('')],
    'a registered identifier by name': [{ type: 'registeredId', value: 'commonName' }],
    'a registered identifier of one arc': [{ type: 'registeredId', value: '1' }],
    'an empty directory name': [{ type: 'dirName', value: [] }],
    'a directory name with an empty RDN': [{ type: 'dirName', value: [[]] }],
    'a directory name with an unknown type': [{ type: 'dirName', value: [[{ type: 'CN', value: 'x' }]] }],
    'a directory name with a long commonName': [
      { type: 'dirName', value: [[{ type: 'commonName', value: 'x'.repeat(65) }]] },
    ],
    'a directory name with a country of three letters': [
      { type: 'dirName', value: [[{ type: 'countryName', value: 'USA' }]] },
    ],
    'an otherName without an oid': [{ type: 'otherName', value: { utf8: 'a' } }],
    'an otherName with an oid by name': [{ type: 'otherName', oid: 'upn', value: { utf8: 'a' } }],
    'an otherName with two kinds': [other(UPN, { utf8: 'a', ia5: 'a' })],
    'an otherName of an unknown kind': [other(UPN, { t61: 'a' } as unknown as OtherNameValue)],
    'an empty utf8 otherName': [other(UPN, { utf8: '' })],
    'an ia5 otherName that is not ASCII': [other(UPN, { ia5: 'ü' })],
    'a printable otherName with @': [other(UPN, { printable: 'a@b' })],
    'a bmp otherName beyond U+FFFF': [other(UPN, { bmp: '😀' })],
    'an empty octetString otherName': [other(UPN, { octetString: '' })],
    'an odd octetString otherName': [other(UPN, { octetString: 'abc' })],
    'a UTC time that does not exist': [other(UPN, { utcTime: '261332000000Z' })],
    'a generalized time without a zone': [other(UPN, { generalizedTime: '20261207120000' })],
    'a permanent identifier under another oid': [other(UPN, { permanentIdentifier: { identifierValue: 'a' } })],
    'a permanent identifier with an unknown field': [
      other('1.3.6.1.5.5.7.8.3', { permanentIdentifier: { value: 'a' } } as unknown as OtherNameValue),
    ],
    'an otherName as der with its [0]': [other(UPN, { der: 'a0030c0161' })],
    'an otherName as der that is not one element': [other(UPN, { der: '0c01610c0162' })],
    'a raw name with a tag that is not a name’s': [{ type: 'raw', der: '0c0161' }],
    'a raw name that is not DER': [{ type: 'raw', der: '82' }],
  };
  for (const [name, names] of Object.entries(REFUSED)) {
    test(`refused alike: ${name}`, async () => {
      const extensions = [{ name: 'subjectAltName', names }] as Extension[];
      const [reference, mine] = await bothSign(signOptions({ extensions }));
      assert.ok('code' in reference, `cert3 refuses it: ${JSON.stringify(reference)}`);
      assert.deepEqual(mine, reference);
      const [self, mineSelf] = await bothSelfSign(selfSignOptions({ extensions }));
      assert.ok('code' in self, `cert3 refuses it self-signed: ${JSON.stringify(self)}`);
      assert.deepEqual(mineSelf, self);
    });
  }

  test("a directory name value OpenSSL's string table refuses: INVALID_OPTION from signer2, OPENSSL_FAILED from cert3", async () => {
    const names: GeneralName[] = [
      dns('a.example'),
      { type: 'dirName', value: [[{ type: '1.2.643.100.1', value: '12345678901234' }]] },
    ];
    const [reference, mine] = await bothSign(signOptions({ extensions: [san(names)] }));
    assert.ok('code' in reference && 'code' in mine, JSON.stringify([reference, mine]));
    assert.equal(reference.code, DIFFERENCES.stringTable.observed.cert3);
    assert.match(openSslErrors.get(reference) ?? '', STRING_TABLE_FAILURE);
    assert.equal(mine.code, DIFFERENCES.stringTable.observed.signer2);
    assert.match(
      mine.message,
      /^sign certificate: extensions\[0\]\.names\[1\]\.value\[0\]\[0\]\.value is 14 characters/,
    );
  });

  // a general name OpenSSL's config can't write, its element, or its element with each stringEncoding, and why cert3
  // refuses it
  const CONFIG_CASES: [string, GeneralName, RegExp, string | Record<StringEncoding, string>][] = [
    ['a dNSName as raw', { type: 'raw', der: '820161' }, /is a general name given as der/, '820161'],
    [
      'an iPAddress of 3 octets as raw',
      { type: 'raw', der: '8703010203' },
      /is a general name given as der/,
      '8703010203',
    ],
    ['an x400Address', { type: 'raw', der: 'a3023000' }, /is an x400Address given as der/, 'a3023000'],
    ['an ediPartyName', { type: 'raw', der: EDI_PARTY_NAME }, /is an ediPartyName given as der/, EDI_PARTY_NAME],
    [
      'an ediPartyName tag around what is no EDIPartyName (partyName tagged implicitly)',
      { type: 'raw', der: 'a5058103616263' },
      /is an ediPartyName given as der/,
      'a5058103616263',
    ],
    [
      'an otherName value as der ASN1_generate_nconf would change',
      other('1.2.3', { der: '02020001' }),
      /can't be written exactly by OpenSSL's config: it has an INTEGER/,
      'a00a06022a03a00402020001',
    ],
    [
      'an otherName value as der ASN1_generate_nconf would change, an ENUMERATED',
      other('1.2.3', { der: '0a020001' }),
      /can't be written exactly by OpenSSL's config: it has an ENUMERATED/,
      'a00a06022a03a0040a020001',
    ],
    [
      'an otherName value as der with a constructed string',
      other('1.2.3', { der: '24030401ff' }),
      /a constructed universal element other than SEQUENCE or SET/,
      'a00b06022a03a00524030401ff',
    ],
    [
      "an otherName value as der whose content isn't a series of elements in DER",
      other('1.2.3', { der: '300404810161' }),
      /a constructed element's content isn't a series of DER elements/,
      'a00c06022a03a006300404810161',
    ],
    [
      'an otherName value as der nested deeper than cert3 writes',
      other('1.2.3', { der: nested(33) }),
      /it is nested more than 32 deep/,
      `a04a06022a03a044${nested(33)}`,
    ],
    [
      'a directory name value that is not ASCII',
      { type: 'dirName', value: [[{ type: 'commonName', value: 'Tëst' }]] },
      /OpenSSL reads directory names as ASCII/,
      'a4123010310e300c06035504030c0554c3ab7374',
    ],
    [
      'a directory name of two RDNs, one of two attributes, with a value that is not ASCII',
      {
        type: 'dirName',
        value: [
          [{ type: 'organizationName', value: 'Tëst' }],
          [
            { type: 'commonName', value: 'bc' },
            { type: 'organizationalUnitName', value: 'a' },
          ],
        ],
      },
      /OpenSSL reads directory names as ASCII/,
      {
        default: 'a4293027310e300c060355040a0c0554c3ab737431153008060355040b0c0161300906035504030c026263',
        printableWherePossible:
          'a4293027310e300c060355040a0c0554c3ab737431153008060355040b1301613009060355040313026263',
      },
    ],
    [
      'a friendlyName that is not ASCII, a BMPString by the string table',
      { type: 'dirName', value: [[{ type: '1.2.840.113549.1.9.20', value: 'Tëst' }]] },
      /OpenSSL reads directory names as ASCII/,
      'a41b30193117301506092a864886f70d0109141e08005400eb00730074',
    ],
    [
      'a directory name value as der',
      { type: 'dirName', value: [[{ type: 'commonName', der: '1e020041' }]] },
      /is given as der, which OpenSSL can't write in a name/,
      'a40f300d310b300906035504031e020041',
    ],
  ];
  for (const [label, name, reason, element] of CONFIG_CASES) {
    test(`what only OpenSSL’s config refuses, signer2 issues (asserted): ${label}`, async () => {
      const { observed } = DIFFERENCES.generalNameConfig;
      for (const stringEncoding of ['default', 'printableWherePossible'] as const) {
        const bytes = typeof element === 'string' ? element : element[stringEncoding];
        // the name between two others, then first in a certificate with an empty subject, then alone in one that says
        // it isn't critical
        for (const [names, value, changes, critical] of [
          [[dns('a.example'), name, ip('192.0.2.1')], ['8209612e6578616d706c65', bytes, '8704c0000201'], {}],
          [[name, dns('a.example')], [bytes, '8209612e6578616d706c65'], { subject: [] }],
          [[name], [bytes], { subject: [] }, false],
        ] as [GeneralName[], string[], Content, boolean?][]) {
          const extensions: Extension[] = [san(names, critical), { name: 'basicConstraints', ca: false }];
          for (const request of [
            signing({ ...changes, extensions, stringEncoding }, 'ec'),
            selfSigning({ ...changes, extensions, stringEncoding }),
          ]) {
            const [reference, mine] = await request.both();
            assert.ok('code' in reference && reference.code === observed.cert3, JSON.stringify(reference));
            assert.match(reference.message, reason);
            assert.match(reference.message, GENERAL_NAME_CONFIG);
            assert.equal('certificate' in mine ? 'issued' : mine, observed.signer2);
            assert.ok('certificate' in mine);
            // subjectAltName comes last in the recommended order
            assert.deepEqual(extensionList(pemToDer(mine.certificate)).at(-1), [
              '0603551d11',
              tlv(0x30, Buffer.from(value.join(''), 'hex')).toString('hex'),
              critical ?? 'subject' in changes,
            ]);
            await assertIssuedAsOpenSsl(request, mine.certificate, label);
          }
        }
      }
    });
  }

  test('a directory name asking for another string type than the subject’s attribute of that type: each as asked (asserted)', async () => {
    const { observed } = DIFFERENCES.commandLineOnly;
    const names: GeneralName[] = [
      { type: 'dirName', value: [[{ type: 'commonName', value: 'a', encoding: 'printable' }]] },
    ];
    for (const request of [signing({ extensions: [san(names)] }), selfSigning({ extensions: [san(names)] })]) {
      const [reference, mine] = await request.both();
      assert.ok('code' in reference && reference.code === observed.cert3, JSON.stringify(reference));
      assert.match(reference.message, /would be written as utf8, but another commonName asks for printable/);
      assert.equal('certificate' in mine ? 'issued' : mine, observed.signer2);
      assert.ok('certificate' in mine);
      assert.deepEqual(extensionList(pemToDer(mine.certificate)), [
        ['0603551d11', '3010a40e300c310a30080603550403130161', false],
      ]);
      // the subject's stays UTF8String
      const [[subject] = []] = request.content.subject as { value: string }[][];
      const written = tlv(0x30, oidDer('2.5.4.3'), tlv(0x0c, Buffer.from(subject!.value)));
      const tbs = children(readTlv(signedParts(pemToDer(mine.certificate)).tbs).content);
      assert.equal(Buffer.from(tbs[5]!.content).toString('hex'), tlv(0x31, written).toString('hex'));
      await assertIssuedAsOpenSsl(request, mine.certificate, 'two string types');
    }
  });

  // cert3 refuses every directory name value beyond ASCII, so OpenSSL itself is the reference: it reads a directory
  // name in its config one byte a character whatever utf8 says, so a config in Latin-1 gives it U+0080 to U+00FF
  test('directory name values beyond ASCII, as OpenSSL itself writes them from a config in Latin-1', async () => {
    const values = ['Tëst', 'ÿ', '\u0080', 'a\u00a0b', 'é'.repeat(64)];
    const DIRECTORY_TYPES = ['commonName', 'organizationName', 'title', '1.2.840.113549.1.9.7', '2.5.4.41'];
    // UTF8String or BMPString whatever string_mask says, and a type OpenSSL doesn't know
    const TABLE = ['2.5.4.100', '1.3.6.1.5.5.7.8.9', '1.2.840.113549.1.9.20', '1.3.6.1.4.1.311.17.1', '1.2.3.4.5'];
    const issued = [...DIRECTORY_TYPES, ...TABLE].flatMap((type) => values.map((value) => ({ type, value })));
    // the longest its string table allows, in characters: twice that in UTF-8
    issued.push({ type: '1.3.6.1.5.5.7.8.9', value: 'é'.repeat(128) });
    const keyPem = pem(fixture.edKey);
    for (const [stringEncoding, mask] of [
      ['default', 'utf8only'],
      ['printableWherePossible', 'MASK:0x2002'],
    ] as const) {
      const root = (attributes: { type: string; value: string }[]) => {
        const lines = ['[req]', 'prompt = no', 'utf8 = yes', `string_mask = ${mask}`, 'distinguished_name = dn'];
        lines.push('x509_extensions = v3', '[dn]', 'CN = x', '[v3]', 'subjectAltName = @names', '[names]');
        lines.push(...attributes.map((_, i) => `dirName.${i} = dir${i}`));
        attributes.forEach(({ type, value }, i) => {
          lines.push(`[dir${i}]`, `0.${type} = "${value}"`);
        });
        return opensslRoot(keyPem, Buffer.from(`${lines.join('\n')}\n`, 'latin1'));
      };
      const names = (attributes: { type: string; value: string }[]) => ({
        stringEncoding,
        extensions: [san(attributes.map((attribute) => ({ type: 'dirName', value: [[attribute]] })))],
      });
      const [, value] = extensionList(await root(issued)).find(([id]) => id === '0603551d11')!;
      const { certificate: mine } = await certificate.selfSign(selfSignOptions(names(issued)));
      assert.deepEqual(extensionValues(pemToDer(mine)), [value], stringEncoding);
      for (const attribute of [
        { type: 'commonName', value: 'é'.repeat(65) },
        { type: 'emailAddress', value: 'ü@example.com' },
        { type: 'domainComponent', value: 'ü' },
        { type: 'serialNumber', value: 'é' },
        { type: 'countryName', value: 'Dé' },
        { type: '2.5.4.98', value: 'ÜSA' },
        { type: '2.5.4.99', value: '12ü' },
        { type: '1.2.643.3.131.1.1', value: '1ü' },
        { type: '1.3.6.1.5.5.7.8.9', value: 'é'.repeat(129) },
      ]) {
        const label = `${stringEncoding}: ${JSON.stringify(attribute)}`;
        await assert.rejects(root([attribute]), ({ message }: Error) => {
          assert.match(message, STRING_TABLE_FAILURE, label);
          return true;
        });
        const refused = await outcome(() => certificate.selfSign(selfSignOptions(names([attribute]))));
        assert.ok('code' in refused && refused.code === 'INVALID_OPTION', `${label}: ${JSON.stringify(refused)}`);
        assert.match(refused.message, /extensions\[0\]\.names\[0\]\.value\[0\]\[0\]/, label);
      }
    }
  });
});

const CA: Extract<Extension, { name: 'basicConstraints' }> = { name: 'basicConstraints', ca: true };
const range = (value: string): NameConstraint => ({ type: 'ip', value });
const dir = (...attributes: Attribute[]): NameConstraint & GeneralName => ({ type: 'dirName', value: [attributes] });

// each form of the three CA constraints, which node-pki-schema takes only beside a basicConstraints with ca: true
const CA_CONSTRAINTS: Record<string, Extension[]> = {
  'every constraint type, in both lists': [
    constrain({
      permitted: [
        { type: 'dns', value: 'example.com' },
        range('10.0.0.0/8'),
        range('2001:db8::/32'),
        { type: 'email', value: 'boss@example.com' },
        { type: 'uri', value: '.example.org' },
        dir({ type: 'organizationName', value: 'Example' }),
      ],
      excluded: [
        dir({ type: 'countryName', value: 'US' }),
        { type: 'uri', value: 'bad.example.org' },
        { type: 'email', value: '.bad.example.com' },
        range('::/0'),
        range('10.1.0.0/16'),
        { type: 'dns', value: 'bad.example.com' },
      ],
    }),
  ],
  'permitted alone': [constrain({ permitted: [{ type: 'dns', value: 'example.com' }] })],
  'excluded alone': [constrain({ excluded: [{ type: 'dns', value: 'example.com' }] })],
  'the order given, and duplicates kept': [
    constrain({
      permitted: ['b.example', 'a.example', 'b.example', 'B.example'].map((value) => ({ type: 'dns', value })),
      excluded: ['b.example', 'b.example', 'a.example'].map((value) => ({ type: 'dns', value })),
    }),
  ],
  'DNS names: case kept, one label, an xn-- label, the longest': [
    constrain({
      permitted: [
        'Example.COM',
        'localhost',
        'xn--bcher-kva.example',
        '1.2.3',
        [...Array<string>(3).fill('a'.repeat(63)), 'b'.repeat(61)].join('.'),
      ].map((value) => ({ type: 'dns', value })),
    }),
  ],
  'email mailboxes, hosts and domains': [
    constrain({
      permitted: [
        'Boss@Example.COM',
        'example.com',
        '.example.com',
        "o'brien+tag@example.com",
        'x#y$z@example.com',
        '!%&*/=?^_`{|}~-@example.com',
        // instructions to OpenSSL only in a subjectAltName
        'copy',
        'move',
      ].map((value) => ({ type: 'email', value })),
    }),
  ],
  'URI hosts and domains': [
    constrain({ excluded: ['Example.org', '.example.org', 'localhost'].map((value) => ({ type: 'uri', value })) }),
  ],
  'IPv4 ranges: every kind of mask': [
    constrain({
      permitted: ['0.0.0.0/0', '128.0.0.0/1', '10.0.0.0/8', '192.0.2.0/25', '192.0.2.4/31', '192.0.2.1/32'].map(range),
    }),
  ],
  'IPv6 ranges: spellings and every kind of mask': [
    constrain({
      permitted: [
        '::/0',
        '8000::/1',
        '2001:DB8::/32',
        '2001:0db8:0000::/33',
        '2001:db8:0:0:0:0:0:0/64',
        '1:2:3:4:5:6:7::/112',
        '::2:3:4:5:6:7:8/128',
        '2001:db8::1/128',
        '1:2:3:4:5:6:7:8000/113',
        // an IPv4 tail, which node-pki-schema takes where the prefix ends before it
        '64:ff9b::0.0.0.0/95',
        '1:2:3:4:5:6:0.0.0.0/95',
      ].map(range),
    }),
  ],
  'directory names: string types, an RDN of several types, several RDNs in order': [
    constrain({
      permitted: [
        {
          type: 'dirName',
          value: [
            [{ type: 'commonName', value: ' a"$\\#; ' }],
            [{ type: 'countryName', value: 'US' }],
            [
              { type: 'organizationalUnitName', value: 'bb' },
              { type: 'organizationalUnitName', value: 'a' },
              { type: 'organizationName', value: 'x' },
            ],
            [{ type: 'domainComponent', value: 'example' }],
            [{ type: 'emailAddress', value: 'a@b.example' }],
          ],
        },
        dir({ type: 'serialNumber', value: '12' }, { type: '2.5.4.98', value: 'USA' }),
        dir({ type: '1.2.840.113549.1.9.20', value: 'friendly' }),
        dir({ type: '1.2.643.100.1', value: '1234567890123' }),
        dir({ type: '1.3.6.1.4.1.99999.1', value: 'a_b' }),
      ],
      excluded: [
        dir({ type: 'localityName', value: 'plain', encoding: 'printable' }),
        dir({ type: 'title', value: 'a_b', encoding: 'ia5' }),
        dir({ type: 'title', value: 'a_b', encoding: 'ia5' }),
      ],
    }),
  ],
  'many constraints': [
    constrain({
      permitted: Array.from({ length: 300 }, (_, i) => ({ type: 'dns', value: `host${i}.example.com` })),
      excluded: Array.from({ length: 256 }, (_, i) => range(`10.${i}.0.0/16`)),
    }),
  ],
  ...Object.fromEntries(
    // an INTEGER's one octet, and a zero octet before a high bit
    [0, 1, 127, 128, 255].flatMap((value): [string, Extension[]][] => [
      [
        `policyConstraints and inhibitAnyPolicy of ${value}`,
        [
          { name: 'policyConstraints', requireExplicitPolicy: value, inhibitPolicyMapping: 255 - value },
          { name: 'inhibitAnyPolicy', skipCerts: value },
        ],
      ],
      [`requireExplicitPolicy of ${value} alone`, [{ name: 'policyConstraints', requireExplicitPolicy: value }]],
      [`inhibitPolicyMapping of ${value} alone`, [{ name: 'policyConstraints', inhibitPolicyMapping: value }]],
    ]),
  ),
};

describe('CA constraints', () => {
  for (const [name, constraints] of Object.entries(CA_CONSTRAINTS)) {
    test(name, async () => {
      const extensions = [CA, ...constraints];
      for (const ordering of ['recommended', 'asGiven'] as const) {
        await sameSign({ extensions, ordering }, `${name}, ${ordering}`, 'ec');
        await sameSelfSign({ extensions, ordering }, `${name}, ${ordering}`);
      }
      await sameSign({ extensions, stringEncoding: 'printableWherePossible', subject: [] }, `${name}, printable`);
      const { certificate: mine } = await certificate.selfSign(selfSignOptions({ extensions }));
      await assertReadsBack(mine, { extensions }, name);
    });
  }

  test('the bytes OpenSSL writes, critical unless asked otherwise', async () => {
    for (const [extension, oid, value] of [
      [
        constrain({
          excluded: [{ type: 'dns', value: 'b' }, range('10.0.0.0/8')],
          permitted: [{ type: 'email', value: '.b' }, range('::/1'), dir({ type: 'commonName', value: 'a' })],
        }),
        NAME_CONSTRAINTS,
        [
          `3051a03c300481022e6230228720${'00'.repeat(16)}80${'00'.repeat(15)}`,
          '3010a40e300c310a300806035504030c0161a1113003820162300a87080a000000ff000000',
        ].join(''),
      ],
      [
        { name: 'policyConstraints', inhibitPolicyMapping: 1, requireExplicitPolicy: 128 },
        POLICY_CONSTRAINTS,
        '300780020080810101',
      ],
      [{ name: 'inhibitAnyPolicy', skipCerts: 200 }, INHIBIT_ANY_POLICY, '020200c8'],
    ] as [Extension, string, string][]) {
      for (const critical of [undefined, true, false]) {
        const extensions = [CA, { ...extension, ...(critical === undefined ? {} : { critical }) }];
        await sameSign({ extensions }, `${oid} ${critical}`);
        const { certificate: mine } = await certificate.selfSign(selfSignOptions({ extensions }));
        assert.deepEqual(extensionList(pemToDer(mine)).at(-1), [oid, value, critical ?? true]);
      }
    }
  });

  test('among the other extensions, in both orders', async () => {
    const extensions: Extension[] = [
      constrain({ permitted: [{ type: 'dns', value: 'example.com' }] }),
      san([dns('ca.example.com')]),
      { name: 'inhibitAnyPolicy', skipCerts: 0 },
      { oid: '1.2.3.4', critical: false, der: '0500' },
      { name: 'policyConstraints', requireExplicitPolicy: 0 },
      { name: 'keyUsage', usages: ['keyCertSign'] },
      { name: 'subjectKeyIdentifier' },
      { name: 'authorityKeyIdentifier' },
      { oid: '2.5.29.19', critical: true, der: '30030101ff' },
    ];
    for (const ordering of ['recommended', 'asGiven'] as const) {
      await sameSign({ extensions, ordering }, ordering, 'ec');
      await sameSelfSign({ extensions, ordering }, ordering);
    }
  });

  // node-pki-schema's refusals of the constraints, given to both: the same code and text
  const permitted = (type: string, value: unknown) => ({ name: 'nameConstraints', permitted: [{ type, value }] });
  const REFUSED: Record<string, unknown> = {
    'neither list': { name: 'nameConstraints' },
    'an empty permitted list': { name: 'nameConstraints', permitted: [] },
    'an empty excluded list': { name: 'nameConstraints', permitted: [{ type: 'dns', value: 'a' }], excluded: [] },
    'a list that is no list': { name: 'nameConstraints', permitted: { type: 'dns', value: 'a' } },
    'a minimum': { name: 'nameConstraints', permitted: [{ type: 'dns', value: 'a', minimum: 0 }] },
    'an unknown type': permitted('DNS', 'a'),
    'a raw name': { name: 'nameConstraints', permitted: [{ type: 'raw', der: '820161' }] },
    'a registered identifier': permitted('registeredId', '1.2.3'),
    'an otherName': permitted('otherName', '1.2.3'),
    'an empty DNS name, excluded': { name: 'nameConstraints', excluded: [{ type: 'dns', value: '' }] },
    'an empty DNS name, permitted': permitted('dns', ''),
    'a DNS name with a leading dot': permitted('dns', '.example.com'),
    'a DNS name with a wildcard': permitted('dns', '*.example.com'),
    'a DNS name that is an address': permitted('dns', '10.0.0.1'),
    'a DNS name of 254 characters': permitted('dns', `${'a.'.repeat(126)}aa`),
    'an internationalized DNS name as Unicode': permitted('dns', 'bücher.example'),
    'an empty email': permitted('email', ''),
    'an email with an empty local part': permitted('email', '@example.com'),
    'an email with a quoted local part': permitted('email', '"a b"@example.com'),
    'a URI with a scheme': permitted('uri', 'https://example.com'),
    'an empty URI': permitted('uri', ''),
    'an IP address without a mask': permitted('ip', '10.0.0.0'),
    'an IP range with a dotted mask': permitted('ip', '10.0.0.0/255.0.0.0'),
    'an IPv4 prefix of 33': permitted('ip', '10.0.0.0/33'),
    'an IPv6 prefix of 129': permitted('ip', '::/129'),
    'an IP range with bits past its prefix': permitted('ip', '10.1.0.0/8'),
    'an IPv4 range as IPv6': permitted('ip', '::ffff:10.0.0.0/104'),
    'an IPv6 range with a zone': permitted('ip', 'fe80::%eth0/64'),
    'an empty directory name': permitted('dirName', []),
    'a directory name with an empty RDN': permitted('dirName', [[]]),
    'a directory name with a long commonName': permitted('dirName', [[{ type: 'commonName', value: 'x'.repeat(65) }]]),
    'policyConstraints with neither number': { name: 'policyConstraints' },
    'requireExplicitPolicy of 256': { name: 'policyConstraints', requireExplicitPolicy: 256 },
    'inhibitPolicyMapping below 0': { name: 'policyConstraints', inhibitPolicyMapping: -1 },
    'inhibitPolicyMapping as text': { name: 'policyConstraints', inhibitPolicyMapping: '1' },
    'inhibitAnyPolicy without skipCerts': { name: 'inhibitAnyPolicy' },
    'skipCerts of 256': { name: 'inhibitAnyPolicy', skipCerts: 256 },
    'skipCerts of 1.5': { name: 'inhibitAnyPolicy', skipCerts: 1.5 },
    'critical that is no boolean': { name: 'inhibitAnyPolicy', skipCerts: 0, critical: 'yes' },
  };
  // the rule that these belong on a CA, by name and as der
  const NOT_A_CA: Record<string, unknown[]> = {
    'nameConstraints without basicConstraints': [permitted('dns', 'example.com')],
    'policyConstraints without basicConstraints': [{ name: 'policyConstraints', requireExplicitPolicy: 0 }],
    'inhibitAnyPolicy beside ca: false': [
      { ...CA, ca: false },
      { name: 'inhibitAnyPolicy', skipCerts: 0 },
    ],
    'nameConstraints as der beside ca: false': [
      { ...CA, ca: false },
      { oid: '2.5.29.30', critical: true, der: '3007a1053003820161' },
    ],
    'inhibitAnyPolicy beside a basicConstraints that is none': [
      { oid: '2.5.29.19', critical: true, der: '0500' },
      { name: 'inhibitAnyPolicy', skipCerts: 0 },
    ],
  };
  const refusals = Object.entries(REFUSED).map(([name, extension]): [string, unknown[]] => [name, [CA, extension]]);
  for (const [name, extensions] of [...refusals, ...Object.entries(NOT_A_CA)]) {
    test(`refused alike: ${name}`, async () => {
      const changes = { extensions: extensions as Extension[] };
      for (const request of [signing(changes), selfSigning(changes)]) {
        const [reference, mine] = await request.both();
        assert.ok('code' in reference && reference.code === 'INVALID_OPTION', JSON.stringify(reference));
        assert.deepEqual(mine, reference);
      }
    });
  }

  test("a directory name value OpenSSL's string table refuses: INVALID_OPTION from signer2, OPENSSL_FAILED from cert3", async () => {
    const { observed } = DIFFERENCES.stringTable;
    const long = dir({ type: '1.2.643.100.1', value: '12345678901234' });
    const first = dir({ type: 'commonName', value: 'a' });
    for (const [constraints, at] of [
      [{ permitted: [first, long] }, 'permitted[1]'],
      [{ permitted: [first], excluded: [long] }, 'excluded[0]'],
    ] as [NameConstraints, string][]) {
      const extensions = [CA, constrain(constraints)];
      for (const request of [signing({ extensions }), selfSigning({ extensions })]) {
        const [reference, mine] = await request.both();
        assert.ok('code' in reference && 'code' in mine, JSON.stringify([reference, mine]));
        assert.equal(reference.code, observed.cert3);
        assert.match(openSslErrors.get(reference) ?? '', STRING_TABLE_FAILURE);
        assert.equal(mine.code, observed.signer2);
        assert.ok(mine.message.includes(`: extensions[1].${at}.value[0][0].value is 14 characters`), mine.message);
        await assertOpenSslRefuses(request, mine, at);
      }
    }
  });

  // a directory name OpenSSL's config can't write, its GeneralName, or that with each stringEncoding, and why cert3
  // refuses it
  const CONFIG_CASES: [string, NameConstraint, RegExp, string | Record<StringEncoding, string>][] = [
    [
      'a value that is not ASCII',
      dir({ type: 'commonName', value: 'Tëst' }),
      /\.value\[0\]\[0\]\.value must be ASCII: OpenSSL reads directory names as ASCII/,
      'a4123010310e300c06035504030c0554c3ab7374',
    ],
    [
      'an RDN of two attributes, one not ASCII',
      dir({ type: 'organizationName', value: 'é' }, { type: 'commonName', value: 'b' }),
      /\.value\[0\]\[0\]\.value must be ASCII: OpenSSL reads directory names as ASCII/,
      {
        default: 'a41930173115300806035504030c01623009060355040a0c02c3a9',
        printableWherePossible: 'a41930173115300806035504031301623009060355040a0c02c3a9',
      },
    ],
    [
      'a friendlyName that is not ASCII, a BMPString by the string table',
      dir({ type: '1.2.840.113549.1.9.20', value: 'Tëst' }),
      /must be ASCII: OpenSSL reads directory names as ASCII/,
      'a41b30193117301506092a864886f70d0109141e08005400eb00730074',
    ],
    [
      'a value as der',
      dir({ type: 'commonName', der: '1e020041' }),
      /\.value\[0\]\[0\] is given as der, which OpenSSL can't write in a name/,
      'a40f300d310b300906035504031e020041',
    ],
    [
      // the SET OF sorts it before the attribute listed first
      'a value as der in an RDN of two attributes',
      dir({ type: 'organizationName', value: 'b' }, { type: 'commonName', der: '0c0161' }),
      /\.value\[0\]\[1\] is given as der, which OpenSSL can't write in a name/,
      {
        default: 'a41830163114300806035504030c01613008060355040a0c0162',
        printableWherePossible: 'a41830163114300806035504030c01613008060355040a130162',
      },
    ],
  ];
  for (const [label, constraint, reason, base] of CONFIG_CASES) {
    test(`what only OpenSSL’s config refuses, signer2 issues (asserted): a directory name with ${label}`, async () => {
      const { observed } = DIFFERENCES.generalNameConfig;
      for (const stringEncoding of ['default', 'printableWherePossible'] as const) {
        const hex = typeof base === 'string' ? base : base[stringEncoding];
        const subtree = tlv(0x30, Buffer.from(hex, 'hex'));
        const [before, after] = [Buffer.from('3003820161', 'hex'), Buffer.from(`300a87080a000000ff000000`, 'hex')];
        for (const [constraints, value, critical] of [
          [
            { permitted: [{ type: 'dns', value: 'a' }, constraint, range('10.0.0.0/8')] },
            [tlv(0xa0, before, subtree, after)],
          ],
          [
            { permitted: [{ type: 'dns', value: 'a' }], excluded: [constraint, constraint] },
            [tlv(0xa0, before), tlv(0xa1, subtree, subtree)],
            false,
          ],
          [{ excluded: [constraint] }, [tlv(0xa1, subtree)]],
        ] as [NameConstraints, Buffer[], boolean?][]) {
          const extensions = [constrain(constraints, critical), CA];
          for (const request of [
            signing({ extensions, stringEncoding }, 'ec'),
            selfSigning({ extensions, stringEncoding }),
          ]) {
            const [reference, mine] = await request.both();
            assert.ok('code' in reference && reference.code === observed.cert3, JSON.stringify(reference));
            assert.match(reference.message, reason);
            assert.match(reference.message, GENERAL_NAME_CONFIG);
            assert.equal('certificate' in mine ? 'issued' : mine, observed.signer2);
            assert.ok('certificate' in mine);
            // nameConstraints comes last of the two in the recommended order
            assert.deepEqual(extensionList(pemToDer(mine.certificate)).at(-1), [
              NAME_CONSTRAINTS,
              tlv(0x30, ...value).toString('hex'),
              critical ?? true,
            ]);
            await assertIssuedAsOpenSsl(request, mine.certificate, label);
          }
        }
      }
    });
  }

  test('one type asked for in two string types, in the lists or in the subject too: each as asked (asserted)', async () => {
    const { observed } = DIFFERENCES.commandLineOnly;
    const printable = dir({ type: 'organizationName', value: 'a', encoding: 'printable' });
    const utf8 = dir({ type: 'organizationName', value: 'a', encoding: 'utf8' });
    const [asPrintable, asUtf8] = ['130161', '0c0161'].map((value) => `3010a40e300c310a3008060355040a${value}`);
    for (const [changes, value] of [
      [{ extensions: [CA, constrain({ permitted: [printable, utf8] })] }, `3026a024${asPrintable}${asUtf8}`],
      [
        { extensions: [CA, constrain({ permitted: [utf8], excluded: [printable] })] },
        `3028a012${asUtf8}a112${asPrintable}`,
      ],
      [
        {
          subject: [[{ type: 'organizationName', value: 'x' }]],
          extensions: [CA, constrain({ excluded: [printable] })],
        },
        `3014a112${asPrintable}`,
      ],
      [
        { extensions: [CA, constrain({ excluded: [printable] }), san([utf8])], ordering: 'asGiven' },
        `3014a112${asPrintable}`,
      ],
    ] as [Content, string][]) {
      for (const request of [signing(changes), selfSigning(changes)]) {
        const [reference, mine] = await request.both();
        assert.ok('code' in reference && reference.code === observed.cert3, JSON.stringify(reference));
        assert.equal(knownDifference(reference, mine, request.self), 'one type written two ways');
        assert.equal('certificate' in mine ? 'issued' : mine, observed.signer2);
        assert.ok('certificate' in mine);
        assert.equal(valueOf(pemToDer(mine.certificate), NAME_CONSTRAINTS), value);
        await assertIssuedAsOpenSsl(request, mine.certificate, 'two string types');
      }
    }
  });

  // as in subjectAltName above: the values cert3 refuses, held to OpenSSL's own nameConstraints
  test('directory name values beyond ASCII, as OpenSSL itself writes them from a config in Latin-1', async () => {
    const attributes = ['commonName', 'title', '1.2.840.113549.1.9.7', '2.5.4.100', '1.2.840.113549.1.9.20'].flatMap(
      (type) => ['Tëst', 'ÿ', '\u0080', 'é'.repeat(64)].map((value) => ({ type, value })),
    );
    for (const [stringEncoding, mask] of [
      ['default', 'utf8only'],
      ['printableWherePossible', 'MASK:0x2002'],
    ] as const) {
      const lines = ['[req]', 'prompt = no', 'utf8 = yes', `string_mask = ${mask}`, 'distinguished_name = dn'];
      lines.push('x509_extensions = v3', '[dn]', 'CN = x', '[v3]', 'nameConstraints = @names', '[names]');
      // the excluded ones first: OpenSSL writes each list in its own field, whatever order the config has
      lines.push(...attributes.map((_, i) => `excluded;dirName.${i} = dir${i}`));
      lines.push(...attributes.map((_, i) => `permitted;dirName.${i} = dir${i}`));
      attributes.forEach(({ type, value }, i) => lines.push(`[dir${i}]`, `0.${type} = "${value}"`));
      const root = await opensslRoot(pem(fixture.edKey), Buffer.from(`${lines.join('\n')}\n`, 'latin1'));
      const list = attributes.map((attribute) => dir(attribute));
      const extensions = [CA, constrain({ permitted: list, excluded: list })];
      const { certificate: mine } = await certificate.selfSign(selfSignOptions({ stringEncoding, extensions }));
      assert.equal(valueOf(pemToDer(mine), NAME_CONSTRAINTS), valueOf(root, NAME_CONSTRAINTS), stringEncoding);
    }
  });

  test("what only OpenSSL's config refuses, before a value the string table refuses: signer2 refuses the value (asserted)", async () => {
    const { observed } = DIFFERENCES.commandLineFirst;
    for (const [constraints, reason, message] of [
      [
        {
          permitted: [dir({ type: 'commonName', der: '0c0161' })],
          excluded: [dir({ type: '1.2.643.100.1', value: '12345678901234' })],
        },
        /extensions\[1\]\.permitted\[0\]\.value\[0\]\[0\] is given as der/,
        /extensions\[1\]\.excluded\[0\]\.value\[0\]\[0\]\.value is 14 characters/,
      ],
      [
        { excluded: [dir({ type: '2.5.4.98', value: 'ÜSA' })] },
        /extensions\[1\]\.excluded\[0\]\.value\[0\]\[0\]\.value must be ASCII/,
        /extensions\[1\]\.excluded\[0\]\.value\[0\]\[0\]\.value has characters 2\.5\.4\.98 can't hold/,
      ],
    ] as [NameConstraints, RegExp, RegExp][]) {
      const extensions = [CA, constrain(constraints)];
      for (const request of [signing({ extensions }), selfSigning({ extensions })]) {
        const [reference, mine] = await request.both();
        assert.ok('code' in reference && reference.code === observed.cert3, JSON.stringify(reference));
        assert.match(reference.message, reason);
        assert.equal(knownDifference(reference, mine, request.self), 'general name config, then the string table');
        await assertOpenSslRefuses(request, mine, String(message));
        assert.match('code' in mine ? mine.message : '', message);
      }
    }
  });
});

// certificatePolicies, crlDistributionPoints, authorityInfoAccess and tlsFeature: every form cert3's config writes, the
// edge cases of each, and cert3's refusals
const uri = (value: string): GeneralName => ({ type: 'uri', value });
const policies = (...list: CertificatePolicy[]): Extension => ({ name: 'certificatePolicies', policies: list });
const qualified = (...qualifiers: PolicyQualifier[]): Extension => policies({ oid: '1.2.3.4', qualifiers });
const points = (...list: DistributionPoint[]): Extension => ({ name: 'crlDistributionPoints', points: list });
const access = (...list: AccessDescription[]): Extension => ({ name: 'authorityInfoAccess', access: list });
const CRL_URI = uri('http://pki.example.com/ca.crl');
const EVERY_NAME: GeneralName[] = [
  dns('a.example'),
  ip('192.0.2.1'),
  ip('2001:DB8::1'),
  { type: 'email', value: 'User@Example.com' },
  uri('ldap:///CN=x,O=y?certificateRevocationList;binary'),
  { type: 'registeredId', value: '2.999.1' },
  {
    type: 'dirName',
    value: [
      [{ type: 'commonName', value: 'x' }],
      [
        { type: 'organizationalUnitName', value: 'b' },
        { type: 'organizationalUnitName', value: 'a' },
      ],
      [{ type: 'countryName', value: 'US' }],
      [{ type: '1.2.840.113549.1.9.20', value: 'friendly' }],
      [{ type: 'emailAddress', value: 'a@example.com' }],
    ],
  },
  other(UPN, { utf8: 'ü漢😀' }),
  other('1.3.6.1.5.5.7.8.3', { permanentIdentifier: { identifierValue: 'id-1', assigner: '1.2.3.7' } }),
  other('1.2.3', { der: '3003020101' }),
];

const POLICY_AND_LOCATION_CASES: Record<string, Extension[]> = {
  'policies without qualifiers, in the order given': [
    policies(
      { oid: '2.23.140.1.2.1' },
      { oid: '2.5.29.32.0' },
      { oid: '1.2.3.4' },
      { oid: '0.0' },
      { oid: '2.999.123456789012345678901234567890' },
    ),
  ],
  'CPS URIs as given, twice the same too': [
    qualified(
      { cps: 'https://example.com/cps' },
      { cps: ' a"b\\c$d#e;f,g=h@i ' },
      { cps: '@section' },
      { cps: 'https://example.com/cps' },
    ),
  ],
  'a CPS longer than OpenSSL’s config buffer': [qualified({ cps: 'x'.repeat(70000) })],
  'explicit texts, a UTF8String by default': [
    qualified(
      { userNotice: { explicitText: 'Notice' } },
      { userNotice: { explicitText: 'ü漢😀' } },
      { userNotice: { explicitText: 'Notice', encoding: 'utf8' } },
      { userNotice: { explicitText: ' "quoted" \\ $x ' } },
      // what OpenSSL's config would read as a type or a section, were it written without one
      { userNotice: { explicitText: 'BMP:x' } },
      { userNotice: { explicitText: '@x' } },
    ),
  ],
  'explicit texts in a VisibleString': [
    qualified(
      { userNotice: { explicitText: 'Notice', encoding: 'visible' } },
      { userNotice: { explicitText: ' UTF8:"a"\\$b,c;d ', encoding: 'visible' } },
    ),
  ],
  'the longest texts, in characters': [
    qualified(
      { userNotice: { explicitText: '😀'.repeat(200) } },
      { userNotice: { explicitText: 'x'.repeat(200), encoding: 'visible' } },
      { userNotice: { organization: 'o'.repeat(200) } },
    ),
  ],
  'an organization in an IA5String, without notice numbers: an empty list': [
    qualified({ userNotice: { organization: 'Org' } }, { userNotice: { organization: ' "O"\\$,;#@ ' } }),
  ],
  'notice numbers in the order given, twice the same too': [
    qualified({
      userNotice: {
        organization: 'Org',
        noticeNumbers: [2, 1, 1, 0, 127, 128, 255, 256, 32768, 2 ** 31, 2 ** 32, Number.MAX_SAFE_INTEGER],
      },
    }),
  ],
  'an organization, its numbers and a text: the reference first': [
    qualified({ userNotice: { explicitText: 'both', organization: 'Org', noticeNumbers: [1] } }),
    { name: 'basicConstraints', ca: false },
  ],
  'qualifiers of both kinds, in the order given, on some of the policies': [
    policies(
      {
        oid: '1.2.3',
        qualifiers: [
          { userNotice: { explicitText: 'a' } },
          { cps: 'b' },
          { userNotice: { explicitText: 'a' } },
          { userNotice: { organization: 'c' } },
        ],
      },
      { oid: '1.2.4' },
      { oid: '1.2.5', qualifiers: [{ cps: 'd' }] },
    ),
  ],
  'many policies': [
    policies(...Array.from({ length: 300 }, (_, i) => ({ oid: `1.2.3.${i}`, qualifiers: [{ cps: `u${i}` }] }))),
  ],
  'one distribution point': [points({ fullName: [CRL_URI] })],
  'every name form in a fullName and in a cRLIssuer': [points({ fullName: EVERY_NAME, crlIssuer: EVERY_NAME })],
  'a cRLIssuer alone, with directory names': [
    points({
      crlIssuer: [
        {
          type: 'dirName',
          value: [[{ type: 'commonName', value: 'CRL issuer' }], [{ type: 'countryName', value: 'US' }]],
        },
        dir({ type: 'commonName', value: 'another' }),
      ],
    }),
  ],
  'points in the order given, twice the same too': [
    points(
      { fullName: [uri('http://b/')] },
      { fullName: [uri('http://a/'), uri('http://a/')], crlIssuer: [dir({ type: 'commonName', value: 'I' })] },
      { fullName: [uri('http://b/')] },
    ),
  ],
  'every reason, whatever its place in the list': [
    points(
      { fullName: [CRL_URI], reasons: [...CRL_REASONS] },
      { fullName: [CRL_URI], reasons: [...CRL_REASONS].reverse() },
      { crlIssuer: [dir({ type: 'commonName', value: 'I' })], reasons: ['superseded', 'keyCompromise'] },
    ),
  ],
  'each reason alone': [points(...CRL_REASONS.map((reason) => ({ fullName: [CRL_URI], reasons: [reason] })))],
  'many points': [points(...Array.from({ length: 300 }, (_, i) => ({ fullName: [uri(`u${i}`)] })))],
  'access methods by name and identifier, in the order given, twice the same too': [
    access(
      { method: 'ocsp', location: uri('http://ocsp.example.com') },
      { method: 'caIssuers', location: uri('http://pki.example.com/ca.crt') },
      { method: 'caIssuers', location: uri('http://pki.example.com/ca.crt') },
      { method: '1.3.6.1.5.5.7.48.1', location: uri('http://ocsp.example.com') },
      { method: '1.3.6.1.5.5.7.48.5', location: uri('http://repo.example.com') },
      { method: '2.999.123456789012345678901234567890', location: uri('x') },
      { method: '0.0', location: uri('x') },
    ),
  ],
  'every name form as a location': [
    access(...EVERY_NAME.map((location, i) => ({ method: i % 2 === 0 ? 'ocsp' : 'caIssuers', location }))),
  ],
  'emails copy and move, as they are': COPY_AND_MOVE,
  'TLS features by name and number, in the order given': [
    { name: 'tlsFeature', features: ['status_request_v2', 'status_request', 65535, 0, 127, 128, 255, 256] },
  ],
  'must-staple': [{ name: 'tlsFeature', features: ['status_request'] }],
  'TLS features by number alone': [{ name: 'tlsFeature', features: [17, 5] }],
  'each one critical': [
    { ...policies({ oid: '1.2.3' }), critical: true },
    { ...points({ fullName: [CRL_URI] }), critical: true },
    { ...access({ method: 'ocsp', location: uri('x') }), critical: true },
    { name: 'tlsFeature', critical: true, features: [5] },
  ],
  'each one not critical, asked for': [
    { ...policies({ oid: '1.2.3' }), critical: false },
    { ...points({ fullName: [CRL_URI] }), critical: false },
    { ...access({ method: 'ocsp', location: uri('x') }), critical: false },
    { name: 'tlsFeature', critical: false, features: [5] },
  ],
  'among the other extensions': [
    { oid: '1.2.3.4', critical: false, der: '0500' },
    san([dns('a.example')]),
    { name: 'tlsFeature', features: ['status_request'] },
    access({ method: 'ocsp', location: uri('http://ocsp.example.com') }),
    points({ fullName: [CRL_URI] }),
    qualified({ cps: 'https://example.com/cps' }),
    KEY_USAGE,
    { name: 'basicConstraints', ca: false },
    { name: 'subjectKeyIdentifier' },
    { name: 'authorityKeyIdentifier' },
  ],
};

describe('policies and locations', () => {
  for (const [name, extensions] of Object.entries(POLICY_AND_LOCATION_CASES)) {
    test(name, async () => {
      for (const ordering of ['recommended', 'asGiven'] as const) {
        await sameSign({ extensions, ordering }, `${name}, ${ordering}`, 'ec');
        await sameSelfSign({ extensions, ordering }, `${name}, ${ordering}`);
      }
      await sameSign({ extensions, stringEncoding: 'printableWherePossible', subject: [] }, `${name}, printable`);
      const { certificate: mine } = await certificate.selfSign(selfSignOptions({ extensions }));
      await assertReadsBack(mine, { extensions }, name);
    });
  }

  test("emails copy and move leave the subject's emailAddress where it is", async () => {
    const subject: Subject = [[{ type: 'emailAddress', value: 'a@example.com' }]];
    await sameSign({ subject, extensions: COPY_AND_MOVE });
    await sameSelfSign({ subject, extensions: COPY_AND_MOVE });
  });

  // OpenSSL's own bytes, so a change both libraries share would show too
  test('the bytes of each form', async () => {
    const notice = { organization: 'Org', noticeNumbers: [1, 128], explicitText: 'é' };
    const cases: [Extension, string][] = [
      [policies({ oid: '1.2.3.4' }), '3007300506032a0304'],
      [qualified({ cps: 'u' }), '3018301606032a0304300f300d06082b06010505070201160175'],
      [
        qualified({ userNotice: notice }),
        '302b302906032a03043022302006082b060105050702023014300e16034f72673007020101020200800c02c3a9',
      ],
      [
        qualified({ userNotice: { explicitText: 'v', encoding: 'visible' } }),
        '301a301806032a03043011300f06082b0601050507020230031a0176',
      ],
      [
        qualified({ userNotice: { organization: 'O' } }),
        '301e301c06032a03043015301306082b060105050702023007300516014f3000',
      ],
      [
        qualified({ userNotice: { explicitText: 'é漢', encoding: 'bmp' } }),
        '301d301b06032a03043014301206082b0601050507020230061e0400e96f22',
      ],
      [points({ fullName: [uri('u')], reasons: ['keyCompromise'] }), '300d300ba005a00386017581020640'],
      [points({ fullName: [uri('u')], reasons: ['aACompromise'] }), '300e300ca005a0038601758103070080'],
      [points({ crlIssuer: [uri('u')] }), '30073005a203860175'],
      [access({ method: 'caIssuers', location: uri('u') }), '300f300d06082b06010505073002860175'],
      [access({ method: 'ocsp', location: uri('u') }), '300f300d06082b06010505073001860175'],
      [
        access({ method: 'ocsp', location: { type: 'email', value: 'copy' } }),
        '3012301006082b060105050730018104636f7079',
      ],
      [{ name: 'tlsFeature', features: ['status_request_v2', 'status_request'] }, '3006020111020105'],
    ];
    for (const [extension, expected] of cases) {
      const label = JSON.stringify(extension);
      const results = await bothSelfSign(selfSignOptions({ extensions: [extension] }));
      for (const result of results) {
        assert.ok('certificate' in result, `${label}: ${JSON.stringify(result)}`);
        assert.deepEqual(
          extensionList(pemToDer(result.certificate)).map(([, value, critical]) => [value, critical]),
          [[expected, false]],
          label,
        );
      }
    }
  });

  // node-pki-schema's refusals of these extensions, given to both: the same code and text
  const notice = (userNotice: unknown) => ({
    name: 'certificatePolicies',
    policies: [{ oid: '1.2.3', qualifiers: [{ userNotice }] }],
  });
  const cps = (value: unknown) => ({
    name: 'certificatePolicies',
    policies: [{ oid: '1.2.3', qualifiers: [{ cps: value }] }],
  });
  const point = (value: unknown) => ({ name: 'crlDistributionPoints', points: [value] });
  const description = (value: unknown) => ({ name: 'authorityInfoAccess', access: [value] });
  const features = (value: unknown) => ({ name: 'tlsFeature', features: value });
  const REFUSED: Record<string, unknown> = {
    'no policies': { name: 'certificatePolicies', policies: [] },
    'policies with a hole': { name: 'certificatePolicies', policies: hole({ oid: '1.2.3' }) },
    'a policy by name': { name: 'certificatePolicies', policies: [{ oid: 'anyPolicy' }] },
    'a policy twice': { name: 'certificatePolicies', policies: [{ oid: '1.2.3' }, { oid: '1.2.3' }] },
    'a policy with an unknown field': { name: 'certificatePolicies', policies: [{ oid: '1.2.3', cps: 'x' }] },
    'no qualifiers': { name: 'certificatePolicies', policies: [{ oid: '1.2.3', qualifiers: [] }] },
    'a qualifier of both kinds': {
      name: 'certificatePolicies',
      policies: [{ oid: '1.2.3', qualifiers: [{ cps: 'x', userNotice: { explicitText: 'x' } }] }],
    },
    'a qualifier of no kind': { name: 'certificatePolicies', policies: [{ oid: '1.2.3', qualifiers: [{}] }] },
    'an empty CPS': cps(''),
    'a CPS that is not ASCII': cps('https://bücher.example/'),
    'a CPS with a line break': cps('a\nb'),
    'an empty user notice': notice({}),
    'an empty explicit text': notice({ explicitText: '' }),
    'an explicit text of 201 characters': notice({ explicitText: 'é'.repeat(201) }),
    'an explicit text with a lone surrogate': notice({ explicitText: '\ud800' }),
    'a visible text that is not ASCII': notice({ explicitText: 'é', encoding: 'visible' }),
    'a text in an IA5String': notice({ explicitText: 'x', encoding: 'ia5' }),
    'a BMP text with a character beyond U+FFFF': notice({ explicitText: '😀', encoding: 'bmp' }),
    'an encoding without a text': notice({ organization: 'Org', encoding: 'utf8' }),
    'an organization that is not ASCII': notice({ organization: 'Örg' }),
    'an organization of 201 characters': notice({ organization: 'o'.repeat(201) }),
    'notice numbers without an organization': notice({ explicitText: 'x', noticeNumbers: [1] }),
    'no notice numbers': notice({ organization: 'Org', noticeNumbers: [] }),
    'a negative notice number': notice({ organization: 'Org', noticeNumbers: [-1] }),
    'a notice number that is not safe': notice({ organization: 'Org', noticeNumbers: [2 ** 53] }),
    'no points': { name: 'crlDistributionPoints', points: [] },
    'points with a hole': { name: 'crlDistributionPoints', points: hole({ fullName: [CRL_URI] }) },
    'a point without a name': point({}),
    'a point with its reasons alone': point({ reasons: ['keyCompromise'] }),
    'a relative name': point({ relativeName: [{ type: 'commonName', value: 'x' }] }),
    'an empty fullName': point({ fullName: [] }),
    'an empty crlIssuer': point({ fullName: [CRL_URI], crlIssuer: [] }),
    'a name the schema refuses in a fullName': point({ fullName: [CRL_URI, uri('é')] }),
    'a name the schema refuses in a crlIssuer': point({ crlIssuer: [ip('1.2.3')] }),
    'no reasons': point({ fullName: [CRL_URI], reasons: [] }),
    'a reason twice': point({ fullName: [CRL_URI], reasons: ['superseded', 'superseded'] }),
    'a reason CRLs give but points don’t': point({ fullName: [CRL_URI], reasons: ['removeFromCRL'] }),
    'a reason by OpenSSL’s name': point({ fullName: [CRL_URI], reasons: ['CACompromise'] }),
    'no access descriptions': { name: 'authorityInfoAccess', access: [] },
    'access descriptions with a hole': {
      name: 'authorityInfoAccess',
      access: hole({ method: 'ocsp', location: uri('x') }),
    },
    'an access method by OpenSSL’s name': description({ method: 'OCSP', location: uri('x') }),
    'an access description without a location': description({ method: 'ocsp' }),
    'an access description with two locations': description({ method: 'ocsp', location: [uri('x'), uri('y')] }),
    'a location the schema refuses': description({ method: 'ocsp', location: uri('') }),
    'no features': features([]),
    'features with a hole': features(hole(5)),
    'a feature twice, by name and number': features(['status_request', 5]),
    'an unknown feature': features(['must-staple']),
    'a feature above 65535': features([65536]),
    'a negative feature': features([-1]),
    'critical that is no boolean': { name: 'tlsFeature', critical: 1, features: [5] },
  };
  for (const [name, extension] of Object.entries(REFUSED)) {
    test(`refused alike: ${name}`, async () => {
      const extensions = [{ name: 'basicConstraints', ca: false }, extension] as Extension[];
      for (const [reference, mine] of [
        await bothSign(signOptions({ extensions })),
        await bothSelfSign(selfSignOptions({ extensions })),
      ]) {
        assert.ok('code' in reference && reference.code === 'INVALID_OPTION', `cert3: ${JSON.stringify(reference)}`);
        assert.deepEqual(mine, reference);
      }
    });
  }

  // each place these extensions hold a general name, its path, and the extension's value around the name's bytes
  const PLACES: [string, (name: GeneralName) => Extension, string, (name: Buffer) => Buffer][] = [
    [
      'a fullName',
      (name) => points({ fullName: [uri('u')] }, { fullName: [uri('u'), name], reasons: ['superseded'] }),
      'points[1].fullName[1]',
      (name) =>
        tlv(
          0x30,
          tlv(0x30, tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from('u'))))),
          tlv(0x30, tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from('u')), name)), Buffer.from('81020308', 'hex')),
        ),
    ],
    [
      'a crlIssuer',
      (name) => points({ fullName: [uri('u')], crlIssuer: [uri('v'), name] }),
      'points[0].crlIssuer[1]',
      (name) =>
        tlv(
          0x30,
          tlv(0x30, tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from('u')))), tlv(0xa2, tlv(0x86, Buffer.from('v')), name)),
        ),
    ],
    [
      'a location',
      (name) => access({ method: 'ocsp', location: uri('u') }, { method: 'caIssuers', location: name }),
      'access[1].location',
      (name) =>
        tlv(
          0x30,
          tlv(0x30, oidDer('1.3.6.1.5.5.7.48.1'), tlv(0x86, Buffer.from('u'))),
          tlv(0x30, oidDer('1.3.6.1.5.5.7.48.2'), name),
        ),
    ],
  ];
  // names OpenSSL's config can't write, as in subjectAltName above, and their bytes
  const CONFIG_NAMES: [string, GeneralName, string][] = [
    ['a raw dNSName', { type: 'raw', der: '820161' }, '820161'],
    ['an x400Address', { type: 'raw', der: 'a3023000' }, 'a3023000'],
    ['an ediPartyName', { type: 'raw', der: EDI_PARTY_NAME }, EDI_PARTY_NAME],
    ['an otherName value as der', other('1.2.3', { der: '02020001' }), 'a00a06022a03a00402020001'],
    [
      'a directory name value that is not ASCII',
      dir({ type: 'commonName', value: 'Tëst' }),
      'a4123010310e300c06035504030c0554c3ab7374',
    ],
    [
      'a directory name value as der',
      dir({ type: 'commonName', der: '1e020041' }),
      'a40f300d310b300906035504031e020041',
    ],
  ];
  for (const [place, make, path, value] of PLACES) {
    test(`what only OpenSSL’s config refuses in ${place}, signer2 issues (asserted)`, async () => {
      const { observed } = DIFFERENCES.generalNameConfig;
      for (const [name, given, bytes] of CONFIG_NAMES) {
        const label = `${name} in ${place}`;
        for (const [request, critical] of [
          [signing({ extensions: [make(given)] }, 'ec'), false],
          [selfSigning({ extensions: [{ ...make(given), critical: true }] }), true],
        ] as const) {
          const [reference, mine] = await request.both();
          assert.ok('code' in reference && reference.code === observed.cert3, `${label}: ${JSON.stringify(reference)}`);
          assert.match(reference.message, GENERAL_NAME_CONFIG, label);
          assert.ok(reference.message.includes(`: extensions[0].${path}`), `${label}: ${reference.message}`);
          assert.equal('certificate' in mine ? 'issued' : mine, observed.signer2, label);
          assert.ok('certificate' in mine);
          const [[, written, isCritical] = []] = extensionList(pemToDer(mine.certificate));
          assert.deepEqual([written, isCritical], [value(Buffer.from(bytes, 'hex')).toString('hex'), critical], label);
          await assertIssuedAsOpenSsl(request, mine.certificate, label);
          await assertReadsBack(mine.certificate, request.content, label);
        }
      }
    });

    test(`a directory name in ${place}: by the subject’s rules, its refusals at its path (asserted)`, async () => {
      // the string mask reaches it: PrintableString where it fits
      const plain = dir({ type: 'organizationName', value: 'Org' });
      for (const [stringEncoding, tag] of [
        ['default', 0x0c],
        ['printableWherePossible', 0x13],
      ] as const) {
        await sameSelfSign({ extensions: [make(plain)], stringEncoding }, `${place}, ${stringEncoding}`);
        const { certificate: mine } = await certificate.selfSign(
          selfSignOptions({ extensions: [make(plain)], stringEncoding }),
        );
        const attribute = tlv(0x30, oidDer('2.5.4.10'), tlv(tag, Buffer.from('Org')));
        const name = tlv(0xa4, tlv(0x30, tlv(0x31, attribute)));
        assert.deepEqual(extensionValues(pemToDer(mine)), [value(name).toString('hex')], `${place}, ${stringEncoding}`);
      }
      // a value OpenSSL's string table refuses, and one refused for the config first
      for (const [attribute, code, difference] of [
        [{ type: '1.2.643.100.1', value: '12345678901234' }, DIFFERENCES.stringTable.observed.cert3, 'string table'],
        [
          { type: '2.5.4.98', value: 'ÜSA' },
          DIFFERENCES.commandLineFirst.observed.cert3,
          'general name config, then the string table',
        ],
      ] as const) {
        const changes = {
          extensions: [make({ type: 'dirName', value: [[{ type: 'commonName', value: 'x' }], [attribute]] })],
        };
        for (const request of [signing(changes), selfSigning(changes)]) {
          const label = `${place}: ${attribute.value}`;
          const [reference, mine] = await request.both();
          assert.ok('code' in reference && reference.code === code, `${label}: ${JSON.stringify(reference)}`);
          // cert3's own reason: OpenSSL's string table, or the config
          assert.equal(knownDifference(reference, mine, request.self), difference, label);
          assert.ok('code' in mine && mine.code === DIFFERENCES.stringTable.observed.signer2, JSON.stringify(mine));
          assert.ok(mine.message.includes(`: extensions[0].${path}.value[1][0].value `), mine.message);
          await assertOpenSslRefuses(request, mine, label);
        }
      }
      // another string type than the subject's attribute of that type: each as asked
      const changes = { extensions: [make(dir({ type: 'commonName', value: 'a', encoding: 'printable' }))] };
      for (const request of [signing(changes), selfSigning(changes)]) {
        const [reference, mine] = await request.both();
        assert.ok('code' in reference && reference.code === DIFFERENCES.commandLineOnly.observed.cert3);
        assert.match(reference.message, /would be written as utf8, but another commonName asks for printable/);
        assert.ok('certificate' in mine, JSON.stringify(mine));
        const name = Buffer.from('a40e300c310a30080603550403130161', 'hex');
        assert.deepEqual(extensionValues(pemToDer(mine.certificate)), [value(name).toString('hex')], place);
        await assertIssuedAsOpenSsl(request, mine.certificate, `two string types in ${place}`);
      }
    });
  }

  // cert3 refuses these, so OpenSSL itself is the reference, with a config in Latin-1 (see general names)
  test('directory names beyond ASCII in these extensions, as OpenSSL itself writes them', async () => {
    const name: GeneralName = {
      type: 'dirName',
      value: [
        [{ type: 'commonName', value: 'Tëst' }],
        [{ type: '1.2.840.113549.1.9.20', value: 'ÿ' }],
        // the one the string mask changes
        [{ type: 'organizationName', value: 'Org' }],
      ],
    };
    const extensions = [
      points({ fullName: [name], reasons: ['cACompromise'], crlIssuer: [name] }),
      access({ method: 'ocsp', location: name }),
    ];
    for (const [stringEncoding, mask] of [
      ['default', 'utf8only'],
      ['printableWherePossible', 'MASK:0x2002'],
    ] as const) {
      const lines = [
        '[req]',
        'prompt = no',
        `string_mask = ${mask}`,
        'distinguished_name = dn',
        'x509_extensions = v3',
      ];
      lines.push('[dn]', 'CN = x', '[v3]', 'crlDistributionPoints = point', 'authorityInfoAccess = @access');
      lines.push('[point]', 'fullname = dirName:dir', 'reasons = CACompromise', 'CRLissuer = dirName:dir');
      lines.push('[access]', 'OCSP;dirName.0 = dir', '[dir]', '0.CN = "Tëst"', '1.friendlyName = "ÿ"', '2.O = Org');
      const root = await opensslRoot(pem(fixture.edKey), Buffer.from(`${lines.join('\n')}\n`, 'latin1'));
      const { certificate: mine } = await certificate.selfSign(selfSignOptions({ extensions, stringEncoding }));
      for (const oid of [CRL_DISTRIBUTION_POINTS, AUTHORITY_INFO_ACCESS]) {
        assert.equal(valueOf(pemToDer(mine), oid), valueOf(root, oid), `${stringEncoding}: ${oid}`);
      }
    }
  });
});

// Microsoft's extensions, OCSP's no-check and Certificate Transparency's timestamps (node-pki-schema ADR 0006): both
// issue the same bytes, and refuse the same with the same text
describe('more named extensions', () => {
  const TIMESTAMP = {
    logId: 'ab'.repeat(32),
    timestamp: '2013-04-05T17:04:16.089Z',
    algorithm: 'ecdsa',
    signature: '3003020101',
  } as const;
  const scts = (...timestamps: unknown[]) => ({ name: 'signedCertificateTimestamps', timestamps }) as Extension;
  const template = (rest: object) => ({ name: 'microsoftTemplateInformation', ...rest }) as Extension;
  const SCT = `00${'ab'.repeat(32)}0000013ddb27ded90000040300053003020101`;
  const CASES: [Extension, string][] = [
    [template({ template: '1.2.3' }), '300406022a03'],
    [template({ template: '1.2.3', majorVersion: 128 }), '300806022a0302020080'],
    [template({ template: '1.2.3', majorVersion: 0, minorVersion: 4294967295 }), '300e06022a03020100020500ffffffff'],
    [{ name: 'microsoftTemplateName', templateName: 'Mé漢' }, '1e06004d00e96f22'],
    [{ name: 'microsoftTemplateName', templateName: 'Mé', encoding: 'utf8' }, '0c034dc3a9'],
    [
      { name: 'microsoftApplicationPolicies', policies: [{ oid: '1.2.3' }, { oid: '1.2.4' }] },
      '300c300406022a03300406022a04',
    ],
    [
      { name: 'microsoftSid', sid: 'S-1-5-18' },
      `301aa018060a2b060104018237190201a00a0408${Buffer.from('S-1-5-18').toString('hex')}`,
    ],
    [{ name: 'ocspNoCheck' }, '0500'],
    [scts(TIMESTAMP), `043800360034${SCT}`],
  ];

  test('the bytes of each form', async () => {
    for (const [extension, expected] of CASES) {
      const label = JSON.stringify(extension);
      for (const critical of [undefined, true, false]) {
        const extensions = [{ ...extension, ...(critical === undefined ? {} : { critical }) }] as Extension[];
        for (const result of await bothSelfSign(selfSignOptions({ extensions }))) {
          assert.ok('certificate' in result, `${label}: ${JSON.stringify(result)}`);
          const [read] = extensionList(pemToDer(result.certificate));
          assert.deepEqual([read?.[1], read?.[2]], [expected, critical ?? false], label);
        }
      }
    }
  });

  test('all of them, in either order, a list of the longest size too', async () => {
    const extensions = [...new Map(CASES.map(([each]) => ['name' in each ? each.name : '', each])).values()].reverse();
    extensions.push(KEY_USAGE, { oid: '1.2.3.4', critical: false, der: '0500' }, san([dns('a.example')]));
    for (const ordering of ['recommended', 'asGiven'] as const) {
      await sameSign({ extensions, ordering }, ordering);
      await sameSelfSign({ extensions, ordering }, ordering);
    }
    await sameSelfSign(
      { extensions: [scts({ ...TIMESTAMP, signature: 'ab'.repeat(65535 - 49) })] },
      'the longest list',
    );
  });

  const REFUSED: Record<string, unknown> = {
    'a template by name': template({ template: 'Machine' }),
    'a version over 32 bits': template({ template: '1.2.3', majorVersion: 2 ** 32 }),
    'a minor version alone': template({ template: '1.2.3', minorVersion: 1 }),
    'a template name no BMPString holds': { name: 'microsoftTemplateName', templateName: '😀' },
    'an empty template name': { name: 'microsoftTemplateName', templateName: '' },
    'an application policy twice': {
      name: 'microsoftApplicationPolicies',
      policies: [{ oid: '1.2.3' }, { oid: '1.2.3' }],
    },
    'a SID with a leading zero': { name: 'microsoftSid', sid: 'S-1-5-018' },
    'a no-check with a value': { name: 'ocspNoCheck', value: true },
    'no timestamps': scts(),
    'a timestamp to the second': scts({ ...TIMESTAMP, timestamp: '2013-04-05T17:04:16Z' }),
    'timestamps over the longest size': scts({ ...TIMESTAMP, signature: 'ab'.repeat(65535 - 48) }),
  };
  for (const [name, extension] of Object.entries(REFUSED)) {
    test(`refused alike: ${name}`, async () => {
      const [reference, mine] = await bothSelfSign(selfSignOptions({ extensions: [extension as Extension] }));
      assert.ok('code' in reference && reference.code === 'INVALID_OPTION', `cert3: ${JSON.stringify(reference)}`);
      assert.deepEqual(mine, reference);
    });
  }
});

// Generated inputs, from a fixed seed: SIGNER2_FUZZ_COUNT sets how many (300 by default; CI and a release run more)
const COUNT = Number(process.env.SIGNER2_FUZZ_COUNT ?? 300);

// the object identifiers of the extensions named since node-pki-schema 0.4, as extensionList gives them
const LATER_EXTENSIONS = (
  [
    'microsoftTemplateName',
    'microsoftTemplateInformation',
    'microsoftApplicationPolicies',
    'microsoftSid',
    'ocspNoCheck',
    'signedCertificateTimestamps',
  ] as const
).map((name) => Buffer.from(oidDer(EXTENSION_OIDS[name])).toString('hex'));

/**
 * Fails unless the reader gives the CA constraints, policies, locations and later extensions of a certificate signer2 issued back as they
 * were asked for: typed, with the critical flag and every value asked for (as-asked.ts), and as options that issue the
 * same bytes again
 */
async function assertReadsBack(
  issued: string,
  { extensions = [], stringEncoding = 'default' }: Content,
  label: string,
): Promise<void> {
  const parsed = await parseCertificate(issued);
  const read = new Map(parsed.extensions.map((each) => ['name' in each ? each.name : each.oid, each]));
  for (const asked of extensions) {
    if (!('name' in asked)) continue;
    switch (asked.name) {
      case 'policyConstraints':
      case 'inhibitAnyPolicy':
        assert.deepEqual(read.get(asked.name), { critical: true, ...asked }, `${label}: ${asked.name} as read`);
        break;
      case 'microsoftTemplateName':
        assert.deepEqual(
          read.get(asked.name),
          { critical: false, encoding: 'bmp', ...asked },
          `${label}: ${asked.name} as read`,
        );
        break;
      case 'microsoftTemplateInformation':
      case 'microsoftSid':
      case 'ocspNoCheck':
      case 'signedCertificateTimestamps':
        assert.deepEqual(read.get(asked.name), { critical: false, ...asked }, `${label}: ${asked.name} as read`);
        break;
      case 'nameConstraints':
      case 'certificatePolicies':
      case 'microsoftApplicationPolicies':
      case 'crlDistributionPoints':
      case 'authorityInfoAccess':
      case 'tlsFeature':
        // never raw as a whole: every directory name value the tests ask for in nameConstraints is one the reader gives
        // as text, and in the others a name with no typed form is raw alone
        assertAsAsked(read.get(asked.name), asked, stringEncoding, label);
    }
  }
  const compared = [
    ...[NAME_CONSTRAINTS, POLICY_CONSTRAINTS, INHIBIT_ANY_POLICY],
    ...[CERTIFICATE_POLICIES, CRL_DISTRIBUTION_POINTS, AUTHORITY_INFO_ACCESS, TLS_FEATURE],
    ...LATER_EXTENSIONS,
  ];
  const written = (der: Uint8Array) => extensionList(der).filter(([id]) => compared.includes(id));
  const { extensions: options } = signOptionsFrom(parsed);
  // without the key identifiers, which signing computes for its own CA
  const again = await certificate.selfSign(
    selfSignOptions({
      extensions: options.filter((each) => !('name' in each && each.name.endsWith('KeyIdentifier'))),
      ordering: 'asGiven',
    }),
  );
  assert.deepEqual(written(pemToDer(again.certificate)), written(pemToDer(issued)), `${label}: signed again`);
}

/** What a request puts in the certificate, for either operation */
type Content = Partial<Pick<Cert3SelfSignOptions, 'subject' | 'extensions' | 'ordering' | 'stringEncoding'>>;

/** One request for a certificate, by sign or by selfSign, with what the harness needs to ask cert3 again */
interface Request {
  self: boolean;
  content: Content & { subject: Subject };
  issuer: KeyObject;
  both: () => Promise<[Outcome, Outcome]>;
  /** cert3's outcome for the same request with this content instead */
  reference: (content: Content) => Promise<Outcome>;
}

function signing(changes: Content, ca: 'ec' | 'ed' = 'ed'): Request {
  const options = signOptions(changes, ca);
  return {
    self: false,
    content: { ...changes, subject: options.subject },
    issuer: issuerOf(options),
    both: () => bothSign(options),
    reference: (content) => outcome(() => cert3.sign({ ...options, ...content })),
  };
}

function selfSigning(changes: Content): Request {
  const options = selfSignOptions(changes);
  return {
    self: true,
    content: { ...changes, subject: options.subject },
    issuer: createPublicKey(fixture.edKey),
    both: () => bothSelfSign(options),
    reference: (content) => outcome(() => cert3.selfSign({ ...options, ...content })),
  };
}

// cert3's refusals of what only OpenSSL's command line or config keeps it from issuing, as the generators meet them
// (DIFFERENCES.commandLineOnly and generalNameConfig)
const CONFIG_REFUSALS: [string, RegExp][] = [
  ['one type written two ways', ONE_TYPE_TWO_WAYS],
  ['general name config', GENERAL_NAME_CONFIG],
  [
    'authorityKeyIdentifier before subjectKeyIdentifier',
    /^(self-)?sign certificate: extensions\[\d+\] is authorityKeyIdentifier, which OpenSSL always issues after subjectKeyIdentifier/,
  ],
  // not cert3's refusal of a subjectKeyIdentifier as der OpenSSL can't copy, which starts the same and both give
  [
    'own authorityKeyIdentifier without a subjectKeyIdentifier',
    /^self-sign certificate: authorityKeyIdentifier repeats the subjectKeyIdentifier in a self-signed certificate; list subjectKeyIdentifier too/,
  ],
];

/**
 * Where cert3 and signer2 differ on purpose (ADR 0006), or undefined when the outcomes must be the same:
 * - 'string table': OpenSSL fails on a value by its string table (OPENSSL_FAILED), and signer2 refuses it by the same
 *   table (INVALID_OPTION)
 * - one of CONFIG_REFUSALS: cert3 refuses for the command line or config, and signer2 issues
 * - one of CONFIG_REFUSALS, 'then the string table': cert3 refuses for the config before OpenSSL sees a value its
 *   string table refuses, which signer2 refuses (DIFFERENCES.commandLineFirst)
 * What signer2 did is only what the difference says once compareGenerated has checked it against OpenSSL.
 */
function knownDifference(reference: Outcome, mine: Outcome, self: boolean): string | undefined {
  if (!('code' in reference)) return undefined;
  const byTable = tableRefusal(mine, self) !== undefined;
  if (reference.code === 'OPENSSL_FAILED') {
    return byTable && STRING_TABLE_FAILURE.test(openSslErrors.get(reference) ?? '') ? 'string table' : undefined;
  }
  if (reference.code !== 'INVALID_OPTION') return undefined;
  const refusal = CONFIG_REFUSALS.find(([, pattern]) => pattern.test(reference.message))?.[0];
  if (refusal === undefined) return undefined;
  if ('certificate' in mine) return refusal;
  return byTable ? `${refusal}, then the string table` : undefined;
}

/** Fails unless OpenSSL's string table refuses what signer2's refusal names, for its reason */
const assertOpenSslRefuses = ({ content, self }: Request, mine: Outcome, label: string): Promise<void> =>
  assertTableRefuses(content, mine, self, (changes) => outcome(() => cert3.sign(signOptions(changes))), label);

const NAME_CONSTRAINTS = '0603551d1e';
const POLICY_CONSTRAINTS = '0603551d24';
const INHIBIT_ANY_POLICY = '0603551d36';
const CERTIFICATE_POLICIES = '0603551d20';
const CRL_DISTRIBUTION_POINTS = '0603551d1f';
const AUTHORITY_INFO_ACCESS = '06082b06010505070101';
const TLS_FEATURE = '06082b06010505070118';
/** The value of the extension with this identifier (as DER in hex), which the certificate holds */
const valueOf = (issued: Uint8Array, oid: string): string => extensionList(issued).find(([id]) => id === oid)![1];

/**
 * Fails unless signer2's certificate, issued where cert3 refuses for the command line or config, is byte for byte the
 * one OpenSSL issues when cert3 asks for the same in a form its config takes: each extension that holds general names
 * whole as der, its value from expectedValue; a self-signed authorityKeyIdentifier alone as der, the key's hash; an
 * authorityKeyIdentifier listed before the subjectKeyIdentifier after it, then put back in its place; a subject with
 * one type in two string types as another subject, then put in its place (as the issuer too, self-signed) from
 * expectedName.
 */
async function assertIssuedAsOpenSsl(request: Request, issued: string, label: string): Promise<void> {
  assertIssued(issued, request.issuer, label);
  const { subject, stringEncoding = 'default', ordering } = request.content;
  const extensions = [...(request.content.extensions ?? [])];
  const place = (name: string, oid: string) =>
    extensions.findIndex((each) => ('name' in each ? each.name === name : each.oid === oid));
  const authority = place('authorityKeyIdentifier', '2.5.29.35');
  const own = place('subjectKeyIdentifier', '2.5.29.14');
  const issue: Issue = async (content) =>
    pemToDer((await cert3.selfSign(selfSignOptions({ ...content, ordering: 'asGiven' }))).certificate);
  for (const [index, each] of extensions.entries()) {
    if (!isNaming(each)) continue;
    const der = Buffer.from(await expectedValue(each, stringEncoding, issue)).toString('hex');
    const byDefault = each.name === 'nameConstraints' || (each.name === 'subjectAltName' && subject.length === 0);
    const oid = EXTENSION_OIDS[each.name];
    extensions[index] = { oid, critical: each.critical ?? byDefault, der };
    // told apart from the rest of the certificate, so a failure shows the extension
    assert.equal(valueOf(pemToDer(issued), Buffer.from(oidDer(oid)).toString('hex')), der, `${label}: ${each.name}`);
  }
  const alone = extensions[authority];
  if (request.self && own === -1 && alone !== undefined && 'name' in alone && !('keyIdentifier' in alone)) {
    // the Ed25519 CA has the same key, and cert3 wrote its hash as the subjectKeyIdentifier
    const [, hash] = extensionList(pemToDer(fixture.edCa)).find(([id]) => id === '0603551d0e')!;
    extensions[authority] = {
      oid: '2.5.29.35',
      critical: alone.critical ?? false,
      der: `301680${hash.slice(2)}`,
    };
  }
  const swapped = ordering === 'asGiven' && authority !== -1 && own > authority;
  const swap = <T>(list: T[]) => ([list[authority], list[own]] = [list[own]!, list[authority]!]);
  if (swapped) swap(extensions);
  let reference = await request.reference({ ...request.content, extensions });
  let name: Uint8Array | undefined;
  if ('code' in reference && /: subject\[\S+ would be written as .+, but another /.test(reference.message)) {
    name = await expectedName(orderSubject(subject, ordering ?? 'recommended'), stringEncoding, issue);
    reference = await request.reference({ ...request.content, extensions, subject: cn('x') });
  }
  assert.ok('certificate' in reference, `${label}: OpenSSL issues it said another way (${JSON.stringify(reference)})`);
  const { algorithm, tbs: whole } = signedParts(pemToDer(reference.certificate));
  const fields = children(readTlv(whole).content).map(({ bytes }) => bytes);
  if (swapped) {
    const list = children(readTlv(readTlv(fields.pop()!).content).content).map(({ bytes }) => bytes);
    swap(list);
    fields.push(tlv(0xa3, tlv(0x30, ...list)));
  }
  if (name !== undefined) {
    // version, serialNumber, signature, issuer, validity, subject
    fields[5] = name;
    if (request.self) fields[3] = name;
  }
  const mine = signedParts(pemToDer(issued));
  assert.equal(
    Buffer.from(mine.tbs).toString('hex'),
    tlv(0x30, ...fields).toString('hex'),
    `${label}: the TBSCertificate`,
  );
  // outside what is signed, so the signature says nothing about it
  assert.deepEqual(mine.algorithm, algorithm, `${label}: the outer signatureAlgorithm`);
}

describe('generated inputs', () => {
  const differences = new Map<string, number>();

  const count = (name: string) => differences.set(name, (differences.get(name) ?? 0) + 1);
  /** Compares both libraries' outcomes, and gives signer2's */
  const compareGenerated = async (label: string, request: Request): Promise<Outcome> => {
    const results = await request.both();
    const [reference, mine] = results;
    const difference = knownDifference(reference, mine, request.self);
    if (difference !== undefined) {
      count(difference);
      if ('certificate' in mine) await assertIssuedAsOpenSsl(request, mine.certificate, `${label}: ${difference}`);
      else await assertOpenSslRefuses(request, mine, `${label}: ${difference}`);
      return mine;
    }
    count('certificate' in reference ? 'issued, compared' : 'refused alike');
    assertSame(results, request.issuer, undefined, label);
    return mine;
  };
  /** Fails unless most generated inputs reached the byte comparison, so a generator that only makes refusals fails */
  const assertMostIssued = (label: string) => {
    const issued = differences.get('issued, compared') ?? 0;
    const all = [...differences.values()].reduce((sum, each) => sum + each, 0);
    // SIGNER2_FUZZ_REPORT=1 shows what the corpus reached
    if (process.env.SIGNER2_FUZZ_REPORT) console.log(label, Object.fromEntries(differences));
    assert.ok(issued * 2 > all, `${label}: ${issued} of ${all} issued by both and compared`);
    differences.clear();
  };

  test(`${COUNT} subjects, signed and self-signed`, async () => {
    const random = seeded('signer2 certificate subjects');
    await inParallel(Array.from({ length: COUNT }), 8, async (_, index) => {
      const item = random.fork(index);
      const changes = {
        subject: randomSubject(item),
        ordering: item.pick(['recommended', 'asGiven'] as const),
        stringEncoding: item.pick(['default', 'printableWherePossible'] as const),
      };
      const label = `subject ${index}: ${JSON.stringify(changes)}`;
      await compareGenerated(label, signing(changes));
      await compareGenerated(label, selfSigning(changes));
    });
    assertMostIssued('subjects');
  });

  test(`${COUNT} extension lists, signed and self-signed`, async () => {
    const random = seeded('signer2 certificate extensions');
    await inParallel(Array.from({ length: COUNT }), 8, async (_, index) => {
      const item = random.fork(index);
      const changes = {
        extensions: randomExtensions(item),
        ordering: item.pick(['recommended', 'asGiven'] as const),
        ...(item.int(4) === 0 ? { subject: [] } : {}),
      };
      const label = `extensions ${index}: ${JSON.stringify(changes)}`;
      await compareGenerated(label, signing(changes, item.bool() ? 'ec' : 'ed'));
      await compareGenerated(label, selfSigning(changes));
    });
    assertMostIssued('extensions');
  });

  test(`${COUNT} general name lists, signed and self-signed`, async () => {
    const random = seeded('signer2 certificate general names');
    await inParallel(Array.from({ length: COUNT }), 8, async (_, index) => {
      const item = random.fork(index);
      const extensions: Extension[] = [
        {
          name: 'subjectAltName',
          names: randomGeneralNames(item),
          ...(item.int(4) === 0 ? { critical: item.bool() } : {}),
        },
        ...(item.bool()
          ? randomExtensions(item).filter((each) => !('name' in each && each.name === 'subjectAltName'))
          : []),
      ];
      const changes = {
        extensions,
        ordering: item.pick(['recommended', 'asGiven'] as const),
        stringEncoding: item.pick(['default', 'printableWherePossible'] as const),
        ...(item.int(4) === 0 ? { subject: [] } : {}),
      };
      const label = `general names ${index}: ${JSON.stringify(changes)}`;
      await compareGenerated(label, signing(changes, item.bool() ? 'ec' : 'ed'));
      await compareGenerated(label, selfSigning(changes));
    });
    assertMostIssued('general names');
  });

  test(`${COUNT} CA constraint lists, signed and self-signed, and read back`, async () => {
    const random = seeded('signer2 certificate CA constraints');
    await inParallel(Array.from({ length: COUNT }), 8, async (_, index) => {
      const item = random.fork(index);
      const constraints = randomCaConstraints(item);
      const others = item.bool()
        ? randomExtensions(item).filter((each) => !('name' in each && each.name === CA.name))
        : [];
      // one in 25 isn't a CA, which node-pki-schema refuses
      const ca: Extension[] = item.int(25) === 0 ? [] : [CA];
      const changes = {
        extensions: item.bool() ? [...ca, ...constraints, ...others] : [...others, ...constraints, ...ca],
        ordering: item.pick(['recommended', 'asGiven'] as const),
        stringEncoding: item.pick(['default', 'printableWherePossible'] as const),
        ...(item.int(4) === 0 ? { subject: [] } : {}),
      };
      const label = `CA constraints ${index}: ${JSON.stringify(changes)}`;
      for (const request of [signing(changes, item.bool() ? 'ec' : 'ed'), selfSigning(changes)]) {
        const mine = await compareGenerated(label, request);
        if ('certificate' in mine) await assertReadsBack(mine.certificate, changes, label);
      }
    });
    assertMostIssued('CA constraints');
  });

  test(`${COUNT} policies and locations lists, signed and self-signed, and read back`, async () => {
    const random = seeded('signer2 certificate policies and locations');
    await inParallel(Array.from({ length: COUNT }), 8, async (_, index) => {
      const item = random.fork(index);
      // one of them alone, or some of them, half the time among the others
      const names = item.bool()
        ? [item.pick(POLICIES_AND_LOCATIONS)]
        : POLICIES_AND_LOCATIONS.filter(() => item.bool());
      const listed = names.map((name) => ({
        ...randomPolicyOrLocation(item, name),
        ...(item.int(4) === 0 ? { critical: item.bool() } : {}),
      }));
      const others = item.bool()
        ? randomExtensions(item).filter((each) => !('name' in each && names.some((name) => name === each.name)))
        : [];
      const changes = {
        extensions: item.bool() ? [...listed, ...others] : [...others, ...listed],
        ordering: item.pick(['recommended', 'asGiven'] as const),
        stringEncoding: item.pick(['default', 'printableWherePossible'] as const),
      };
      const label = `policies and locations ${index}: ${JSON.stringify(changes)}`;
      for (const request of [signing(changes, item.bool() ? 'ec' : 'ed'), selfSigning(changes)]) {
        const mine = await compareGenerated(label, request);
        if ('certificate' in mine) await assertReadsBack(mine.certificate, changes, label);
      }
    });
    assertMostIssued('policies and locations');
  });
});

describe('refusals', () => {
  const attribute = (type: string, value: string, encoding?: AttributeEncoding): Attribute[] => [
    encoding === undefined ? { type, value } : { type, value, encoding },
  ];
  // node-openssl-cert3's refusal tests for the options sign and selfSign take, given to both
  const SIGN_REFUSALS: Record<string, Record<string, unknown>> = {
    'an unknown option': { days: 30 },
    'a CSR that is no PEM': { csr: 'x' },
    'two CSRs': { csr: 'CSR+CSR' },
    'a certificate for a CSR': { csr: 'CA' },
    'a CA certificate that is no PEM': { ca: { certificate: 'x', key: 'CA_KEY' } },
    'a CA certificate with its key': { ca: { certificate: 'CA_KEY+CA', key: 'CA_KEY' } },
    'a CA key that is no PEM': { ca: { certificate: 'CA', key: { pem: 'x' } } },
    'no CA': { ca: undefined },
    'no subject': { subject: undefined },
    'a subject with a hole': { subject: hole([{ type: 'title', value: 'x' }]) },
    'extensions with a hole': { extensions: hole({ name: 'subjectKeyIdentifier' }) },
    'a time without a zone': { validity: { ...VALIDITY, notAfter: '2027-12-17T18:00:00' } },
    'a time with milliseconds': { validity: { ...VALIDITY, notAfter: '2027-12-17T18:00:00.000Z' } },
    'a day that does not exist': { validity: { ...VALIDITY, notAfter: '2027-02-30T00:00:00Z' } },
    'hour 24': { validity: { ...VALIDITY, notAfter: '2027-12-17T24:00:00Z' } },
    'a Date': { validity: { ...VALIDITY, notAfter: new Date() } },
    'an end before the start': { validity: { ...VALIDITY, notAfter: VALIDITY.notBefore } },
    'no validity': { validity: undefined },
    'a serial of zero': { serialNumber: '00' },
    'a negative serial': { serialNumber: 'ff'.repeat(20) },
    'a serial of 21 bytes': { serialNumber: '01'.repeat(21) },
    'a serial that is no hex': { serialNumber: '0x01' },
    'a serial as a number': { serialNumber: 1 },
    'an empty key identifier': { extensions: [{ name: 'subjectKeyIdentifier', keyIdentifier: '' }] },
    'a long key identifier': { extensions: [{ name: 'authorityKeyIdentifier', keyIdentifier: 'ab'.repeat(65) }] },
    'pathLength without a CA': { extensions: [{ name: 'basicConstraints', ca: false, pathLength: 1 }] },
    'a negative pathLength': { extensions: [{ name: 'basicConstraints', ca: true, pathLength: -1 }] },
    'an unknown key usage': { extensions: [{ name: 'keyUsage', usages: ['signing'] }] },
    'a key usage twice': { extensions: [{ name: 'keyUsage', usages: ['cRLSign', 'cRLSign'] }] },
    'no key usages': { extensions: [{ name: 'keyUsage', usages: [] }] },
    'an extended key usage twice': {
      extensions: [{ name: 'extendedKeyUsage', usages: ['serverAuth', '1.3.6.1.5.5.7.3.1'] }],
    },
    'an extension twice': { extensions: [{ name: 'keyUsage', usages: ['cRLSign'] }, KEY_USAGE] },
    'an unknown extension name': { extensions: [{ name: 'sans', names: [] }] },
    'a custom extension without critical': { extensions: [{ oid: '1.2.3.4', der: '0500' }] },
    'a custom extension that is not DER': { extensions: [{ oid: '1.2.3.4', critical: false, der: '05' }] },
    'a CA-only extension without a CA': { extensions: [{ name: 'inhibitAnyPolicy', skipCerts: 0 }] },
    'an unknown ordering': { ordering: 'sorted' },
    'an unknown string encoding': { stringEncoding: 'ascii' },
    'an attribute type that is unknown': { subject: [[{ type: 'CN', value: 'x' }]] },
    'an empty value': { subject: [[{ type: 'commonName', value: '' }]] },
    'a line break': { subject: [[{ type: 'commonName', value: 'a\nb' }]] },
    'a long commonName': { subject: [[{ type: 'commonName', value: 'x'.repeat(65) }]] },
    'a country of three letters': { subject: [[{ type: 'countryName', value: 'USA' }]] },
    'a country in UTF-8': { subject: [attribute('countryName', 'US', 'utf8')] },
    'an email in UTF-8': { subject: [attribute('emailAddress', 'a@b', 'utf8')] },
    'printable that cannot hold it': { subject: [attribute('commonName', 'a_b', 'printable')] },
    'ia5 that cannot hold it': { subject: [attribute('commonName', 'é', 'ia5')] },
    'an unknown string type': { subject: [[{ type: 'commonName', value: 'a', encoding: 'bmp' }]] },
    'a long mail': { subject: [attribute('0.9.2342.19200300.100.1.3', 'a'.repeat(257))] },
    'an empty RDN': { subject: [[]] },
    'a hash for Ed25519': { signature: { hash: 'sha256' } },
    'padding for Ed25519': { signature: { padding: 'pss' } },
    'an unknown hash': { signature: { hash: 'md5' } },
    'an unknown signature option': { signature: { saltLength: 20 } },
  };

  const resolve = (changes: Record<string, unknown>): Partial<Cert3SignOptions> => {
    const swap = (value: unknown): unknown => {
      if (value === 'CSR+CSR') return fixture.csr + fixture.csr;
      if (value === 'CA') return fixture.edCa;
      if (value === 'CA_KEY') return { pem: pem(fixture.edKey) };
      if (value === 'CA_KEY+CA') return pem(fixture.edKey) + fixture.edCa;
      if (Array.isArray(value) || value === null || typeof value !== 'object' || value instanceof Date) return value;
      return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, swap(item)]));
    };
    return swap(changes) as Partial<Cert3SignOptions>;
  };

  for (const [name, changes] of Object.entries(SIGN_REFUSALS)) {
    test(`sign: ${name}`, async () => {
      const [reference, mine] = await bothSign({ ...signOptions(), ...resolve(changes) });
      assert.ok('code' in reference, `cert3 refuses it: ${JSON.stringify(reference)}`);
      assert.deepEqual(mine, reference);
    });
  }

  test('selfSign: a CSR, and the same refusals of content', async () => {
    for (const changes of [
      { csr: fixture.csr },
      { serialNumber: '00' },
      { subject: [[]] },
      { signature: { hash: 'sha256' } },
    ]) {
      const [reference, mine] = await bothSelfSign({ ...selfSignOptions(), ...changes } as Cert3SelfSignOptions);
      assert.ok('code' in reference);
      assert.deepEqual(mine, reference);
    }
  });

  test('a changed CSR is CSR_SIGNATURE_INVALID with the same message, its signature changed or unreadable', async () => {
    const der = Buffer.from(pemToDer(fixture.csr));
    const changed = Buffer.from(der);
    changed[der.length - 3]! ^= 1;
    const broken = Buffer.from(der);
    const signature = signedParts(der).signature;
    // the ECDSA signature's own SEQUENCE header
    broken[der.length - signature.length] = 0x31;
    const subject = Buffer.from(der);
    // a byte of the subject's value, inside the signed part
    subject[subject.indexOf(Buffer.from('from the CSR'))]! ^= 1;
    for (const bytes of [changed, broken, subject]) {
      const lines = bytes.toString('base64').replace(/.{64}(?!$)/g, '$&\n');
      const csr = `-----BEGIN CERTIFICATE REQUEST-----\n${lines}\n-----END CERTIFICATE REQUEST-----\n`;
      const [reference, mine] = await bothSign(signOptions({ csr }));
      assert.equal('code' in reference && reference.code, 'CSR_SIGNATURE_INVALID');
      assert.deepEqual(mine, reference);
    }
  });

  test('a CA without a key identifier, for authorityKeyIdentifier: the same message, another code', async () => {
    const { certificate: noIdentifier } = await cert3.selfSign(selfSignOptions({ subject: cn('No identifier') }));
    const options = signOptions({
      ca: { certificate: noIdentifier, key: { pem: pem(fixture.edKey) } },
      extensions: [{ name: 'authorityKeyIdentifier' }],
    });
    const [reference, mine] = await bothSign(options);
    assert.ok('code' in reference && 'code' in mine);
    assert.equal(reference.code, 'OPENSSL_FAILED');
    assert.equal(mine.code, 'INVALID_OPTION');
    assert.equal(mine.message, reference.message);
    await sameSign({ ...options, extensions: [{ name: 'authorityKeyIdentifier', keyIdentifier: 'a1b2' }] });
  });

  // the refusals that differ on purpose (ADR 0006), each asserted
  test('a CA key that is not the certificate’s: INVALID_OPTION from signer2, OPENSSL_FAILED from cert3', async () => {
    const [reference, mine] = await bothSign(
      signOptions({ ca: { certificate: fixture.edCa, key: { pem: pem(await otherKey('ED25519')) } } }),
    );
    assert.ok('code' in reference && 'code' in mine, JSON.stringify([reference, mine]));
    assert.equal(reference.code, 'OPENSSL_FAILED');
    assert.match(reference.message, /ca\.key isn't the private key of ca\.certificate/);
    assert.equal(mine.code, 'INVALID_OPTION');
    assert.equal(
      mine.message,
      "sign certificate: ca.key isn't the private key of the public key in ca.certificate; give the key that belongs to it",
    );
  });

  test("a value OpenSSL's string table refuses: INVALID_OPTION from signer2, OPENSSL_FAILED from cert3", async () => {
    for (const [subject, message] of [
      [attribute('1.2.643.3.131.1.1', '1234567890123'), /is 13 characters, and OpenSSL's string table allows 1 to 12/],
      [attribute('2.5.4.99', '12'), /exactly 3 for 2\.5\.4\.99/],
      [attribute('2.5.4.99', 'abc'), /has characters 2\.5\.4\.99 can't hold: OpenSSL writes it as a NumericString/],
      [attribute('1.2.840.113549.1.9.20', '😀'), /can't hold: OpenSSL writes it as a BMPString/],
      [attribute('2.5.4.98', 'U_S'), /as a PrintableString/],
    ] as const) {
      const [reference, mine] = await bothSign(signOptions({ subject: [subject] }));
      assert.ok('code' in reference && 'code' in mine, JSON.stringify([reference, mine]));
      assert.equal(reference.code, 'OPENSSL_FAILED');
      assert.match(openSslErrors.get(reference) ?? '', STRING_TABLE_FAILURE);
      assert.equal(mine.code, 'INVALID_OPTION');
      assert.match(mine.message, message);
    }
  });

  test('what only OpenSSL’s command line refuses, signer2 issues', async () => {
    const { observed } = DIFFERENCES.commandLineOnly;
    const issued = (outcomes: [Outcome, Outcome], reason: RegExp, issuer: KeyObject = issuerOf(signOptions())) => {
      const [reference, mine] = outcomes;
      assert.ok('code' in reference && reference.code === observed.cert3, JSON.stringify(reference));
      assert.match(reference.message, reason);
      assert.ok('certificate' in mine, JSON.stringify(mine));
      assertIssued(mine.certificate, issuer, String(reason));
      return pemToDer(mine.certificate);
    };
    // one type written two ways: each attribute as it asks
    const two = issued(
      await bothSign(
        signOptions({ subject: [attribute('commonName', 'a', 'printable'), attribute('commonName', 'b')] }),
      ),
      /would be written as utf8, but another commonName asks for printable/,
    );
    assert.ok(
      Buffer.from(two).includes(Buffer.from('130161', 'hex')) &&
        Buffer.from(two).includes(Buffer.from('0c0162', 'hex')),
    );
    const twoWays: Content = {
      subject: [
        attribute('commonName', 'a', 'printable'),
        attribute('commonName', 'b'),
        attribute('countryName', 'US'),
      ],
      extensions: [san([dns('a.example')], true)],
    };
    for (const ordering of ['recommended', 'asGiven'] as const) {
      for (const request of [signing({ ...twoWays, ordering }), selfSigning({ ...twoWays, ordering })]) {
        const [reference, mine] = await request.both();
        assert.equal(knownDifference(reference, mine, request.self), 'one type written two ways');
        assert.ok('certificate' in mine);
        await assertIssuedAsOpenSsl(request, mine.certificate, `one type written two ways, ${ordering}`);
      }
    }
    // authorityKeyIdentifier before subjectKeyIdentifier, as given
    const swapped = issued(
      await bothSign(
        signOptions(
          { ordering: 'asGiven', extensions: [{ name: 'authorityKeyIdentifier' }, { name: 'subjectKeyIdentifier' }] },
          'ec',
        ),
      ),
      /list it after subjectKeyIdentifier/,
      issuerOf(signOptions({}, 'ec')),
    );
    assert.deepEqual(extensionOids(swapped), ['0603551d23', '0603551d0e']);
    // a long subject, which doesn't fit on the command line
    const long = issued(
      await bothSign(
        signOptions({ subject: cn('x').concat(Array(400).fill([{ type: 'title', value: 'x'.repeat(60) }])) }),
      ),
      /at most 24000/,
    );
    assert.equal(new X509Certificate(long).subject.split('\n').length, 401);
    // a self-signed authorityKeyIdentifier without a subjectKeyIdentifier: the key's hash, as OpenSSL 3.5 computes it
    const own = issued(
      await bothSelfSign(selfSignOptions({ extensions: [{ name: 'authorityKeyIdentifier' }] })),
      /list subjectKeyIdentifier too/,
      keyOf((selfSignOptions().key as { pem: string }).pem),
    );
    assert.deepEqual(extensionValues(own), [await opensslOwnAuthority((selfSignOptions().key as { pem: string }).pem)]);
  });
});

/** A root OpenSSL itself makes with the key and config (`openssl req -x509`), in a temporary folder removed after */
async function opensslRoot(keyPem: string, config: string | Buffer): Promise<Uint8Array> {
  const dir = await mkdtemp(join(tmpdir(), 'pki-signer2-root-'));
  try {
    await writeFile(join(dir, 'k'), keyPem, { mode: 0o600 });
    await writeFile(join(dir, 'c'), config);
    const args = ['req', '-x509', '-new', '-key', join(dir, 'k'), '-config', join(dir, 'c'), '-out', join(dir, 'o')];
    await runOpenssl(args);
    return pemToDer(await readFile(join(dir, 'o'), 'utf8'));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

/**
 * The authorityKeyIdentifier OpenSSL 3.5 itself writes in a certificate the key signs, with no subjectKeyIdentifier
 * listed (`openssl req -x509` with authorityKeyIdentifier = keyid:always)
 */
async function opensslOwnAuthority(keyPem: string): Promise<string> {
  const config = ['[req]', 'distinguished_name = dn', 'x509_extensions = v3', 'prompt = no', '[dn]', 'CN = x'];
  const v3 = ['[v3]', 'subjectKeyIdentifier = none', 'authorityKeyIdentifier = keyid:always', ''];
  const written = extensionList(await opensslRoot(keyPem, [...config, ...v3].join('\n')));
  assert.deepEqual(
    written.map(([id]) => id),
    ['0603551d23'],
    'OpenSSL writes only the authorityKeyIdentifier asked for',
  );
  return written[0]![1];
}

/** DER of one element: the tag, the length, the content */
function tlv(tag: number, ...content: Uint8Array[]): Buffer {
  const body = Buffer.concat(content);
  const n = body.length;
  const size = n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 0xff];
  return Buffer.concat([Buffer.from([tag, ...size]), body]);
}

const toPem = (der: Uint8Array, label: string): string =>
  `-----BEGIN ${label}-----\n${Buffer.from(der)
    .toString('base64')
    .replace(/.{64}(?!$)/g, '$&\n')}\n-----END ${label}-----\n`;

/** A CSR made by hand: an empty subject, no attributes, the SPKI as given, signed as asked */
function handmadeCsr(
  spki: Uint8Array,
  algorithm: string,
  sign: (info: Buffer) => Buffer,
  unusedBits = 0,
  { version = '020100', berLength = false }: { version?: string; berLength?: boolean } = {},
): string {
  const body = Buffer.concat([
    Buffer.from(version, 'hex'),
    Buffer.from('3000', 'hex'),
    spki,
    Buffer.from('a000', 'hex'),
  ]);
  // a length in more octets than DER uses, which OpenSSL keeps as sent and verifies the signature over
  const info = berLength
    ? Buffer.concat([Buffer.from([0x30, 0x83, 0, body.length >> 8, body.length & 0xff]), body])
    : tlv(0x30, body);
  const signature = tlv(0x03, Buffer.from([unusedBits]), sign(info));
  return toPem(tlv(0x30, info, Buffer.from(algorithm, 'hex'), signature), 'CERTIFICATE REQUEST');
}

describe('CSRs made by hand', () => {
  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const ed = generateKeyPairSync('ed25519');
  const ec = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spki = (key: KeyObject) => key.export({ type: 'spki', format: 'der' });
  const SHA256_RSA = '300d06092a864886f70d01010b0500';
  const ECDSA_SHA256 = '300a06082a8648ce3d040302';
  const byRsa = (data: Buffer) => nodeSign('sha256', data, rsa.privateKey);
  const byEd = (data: Buffer) => nodeSign(null, data, ed.privateKey);

  /** Both outcomes for a CSR: the same certificate, or the same refusal, as `issues` says */
  async function sameForCsr(label: string, csr: string, issues: boolean) {
    const options = signOptions({ csr, subject: [] });
    const results = await bothSign(options);
    assert.equal('certificate' in results[0], issues, `${label}: ${JSON.stringify(results[0])}`);
    assertSame(results, issuerOf(options), undefined, label);
  }

  test('a signature algorithm for another type of key is CSR_SIGNATURE_INVALID, as OpenSSL', async () => {
    for (const [label, csr] of [
      ['RSA signed, ecdsa-with-SHA256 named', handmadeCsr(spki(rsa.publicKey), ECDSA_SHA256, byRsa)],
      ['Ed25519 signed, ML-DSA-44 named', handmadeCsr(spki(ed.publicKey), '300b0609608648016503040311', byEd)],
      ['Ed25519 signed, Ed448 named', handmadeCsr(spki(ed.publicKey), '300506032b6571', byEd)],
      [
        'ECDSA signed, sha256WithRSAEncryption named',
        handmadeCsr(spki(ec.publicKey), SHA256_RSA, (data) => nodeSign('sha256', data, ec.privateKey)),
      ],
    ] as const) {
      await sameForCsr(label, csr, false);
    }
  });

  test('older and looser encodings OpenSSL verifies', async () => {
    // PKCS #1 without the NULL parameters
    await sameForCsr(
      'sha256WithRSAEncryption, no NULL',
      handmadeCsr(spki(rsa.publicKey), '300b06092a864886f70d01010b', byRsa),
      true,
    );
    await sameForCsr(
      'sha1WithRSAEncryption',
      handmadeCsr(spki(rsa.publicKey), '300d06092a864886f70d0101050500', (data) =>
        nodeSign('sha1', data, rsa.privateKey),
      ),
      true,
    );
  });

  test('a signature with unused bits is CSR_SIGNATURE_INVALID, as OpenSSL', async () => {
    await sameForCsr('one unused bit', handmadeCsr(spki(rsa.publicKey), SHA256_RSA, byRsa, 1), false);
  });

  test('a public key encoded another way: both write the key as OpenSSL loaded it', async () => {
    // an RSA SubjectPublicKeyInfo without the NULL parameters
    const [, bits] = children(readTlv(spki(rsa.publicKey)).content);
    const noNull = tlv(0x30, Buffer.from('300b06092a864886f70d010101', 'hex'), bits!.bytes);
    await sameForCsr('RSA without NULL parameters', handmadeCsr(noNull, SHA256_RSA, byRsa), true);
    // an EC point in compressed form
    const jwk = ec.publicKey.export({ format: 'jwk' });
    const x = Buffer.from(jwk.x!, 'base64url');
    const y = Buffer.from(jwk.y!, 'base64url');
    const compressed = tlv(
      0x30,
      Buffer.from('301306072a8648ce3d020106082a8648ce3d030107', 'hex'),
      tlv(0x03, Buffer.from([0, 2 + (y.at(-1)! & 1)]), x),
    );
    await sameForCsr(
      'EC point compressed',
      handmadeCsr(compressed, ECDSA_SHA256, (data) => nodeSign('sha256', data, ec.privateKey)),
      true,
    );
  });
  test('a CSR with a version other than 0: signer2 signs it, as node-pki-signer does; OpenSSL refuses it', async () => {
    // node-pki-signer ADR 0005: some clients write version 2
    const { observed } = DIFFERENCES.csrVersion;
    for (const version of ['020101', '020102', '0201ff']) {
      const options = signOptions({ csr: handmadeCsr(spki(ed.publicKey), '300506032b6570', byEd, 0, { version }) });
      const [reference, mine] = await bothSign(options);
      assert.equal('code' in reference && reference.code, observed.cert3, `${version}: ${JSON.stringify(reference)}`);
      assert.ok('certificate' in mine, `${version}: ${JSON.stringify(mine)}`);
      assertIssued(mine.certificate, issuerOf(options), version);
    }
  });

  test('the signature is checked over the signed part as sent, a BER length included', async () => {
    await sameForCsr(
      'BER length',
      handmadeCsr(spki(ed.publicKey), '300506032b6570', byEd, 0, { berLength: true }),
      true,
    );
  });

  test('a public key OpenSSL can’t load is CSR_SIGNATURE_INVALID, as OpenSSL', async () => {
    const point = Buffer.concat([Buffer.from([0, 4]), Buffer.alloc(64, 1)]);
    for (const [label, key] of [
      ['an unknown algorithm', tlv(0x30, Buffer.from('300506032a0304', 'hex'), tlv(0x03, Buffer.from('0001', 'hex')))],
      ['an unknown curve', tlv(0x30, Buffer.from('300e06072a8648ce3d020106032a0304', 'hex'), tlv(0x03, point))],
      [
        'a point not on P-256',
        tlv(0x30, Buffer.from('301306072a8648ce3d020106082a8648ce3d030107', 'hex'), tlv(0x03, point)),
      ],
    ] as const) {
      await sameForCsr(label, handmadeCsr(key, '300506032b6570', byEd), false);
    }
  });
});

describe('CSR signature algorithms', () => {
  const NIST = '2.16.840.1.101.3.4';
  const HASH_OIDS: Record<string, string> = {
    md5: '1.2.840.113549.2.5',
    sha1: '1.3.14.3.2.26',
    sha256: `${NIST}.2.1`,
    sm3: '1.2.156.10197.1.401',
    'sha512-224': `${NIST}.2.5`,
    'sha512-256': `${NIST}.2.6`,
    'sha3-256': `${NIST}.2.8`,
    ripemd160: '1.3.36.3.2.1',
  };
  const keys = {
    rsa: generateKeyPairSync('rsa', { modulusLength: 2048 }),
    ec: generateKeyPairSync('ec', { namedCurve: 'prime256v1' }),
    dsa: generateKeyPairSync('dsa', { modulusLength: 2048, divisorLength: 256 }),
  };
  type Pair = (typeof keys)['rsa'];
  const identifier = (oid: string, parameters = ''): string => {
    const content = Buffer.concat([oidDer(oid), Buffer.from(parameters, 'hex')]);
    return tlv(0x30, content).toString('hex');
  };
  async function same(
    label: string,
    pair: Pick<Pair, 'publicKey'>,
    algorithm: string,
    sign: (data: Buffer) => Buffer,
    issues: boolean,
    unusedBits = 0,
  ) {
    const options = signOptions({
      csr: handmadeCsr(pair.publicKey.export({ type: 'spki', format: 'der' }), algorithm, sign, unusedBits),
      subject: [],
    });
    const results = await bothSign(options);
    assert.equal('certificate' in results[0], issues, `${label}: ${JSON.stringify(results[0])}`);
    assertSame(results, issuerOf(options), undefined, label);
  }
  /** Both issue for the algorithm with no parameters, NULL or any one element, which OpenSSL ignores; both refuse a changed signature */
  async function checked(label: string, pair: Pair, oid: string, hash: string | null) {
    const sign = (data: Buffer) => nodeSign(hash, data, pair.privateKey);
    for (const parameters of ['', '0500', '020100']) {
      await same(`${label} ${parameters}`, pair, identifier(oid, parameters), sign, true);
    }
    await same(
      `${label} changed`,
      pair,
      identifier(oid),
      (data) => nodeSign(hash, Buffer.concat([data, Buffer.of(0)]), pair.privateKey),
      false,
    );
  }

  test('PKCS #1 v1.5 with every hash OpenSSL verifies, SHA-3 and RIPEMD-160 included', async () => {
    for (const [oid, hash] of [
      ['1.2.840.113549.1.1.4', 'md5'],
      ['1.3.14.3.2.3', 'md5'],
      ['1.2.840.113549.1.1.5', 'sha1'],
      ['1.3.14.3.2.29', 'sha1'],
      ['1.2.840.113549.1.1.14', 'sha224'],
      ['1.2.840.113549.1.1.11', 'sha256'],
      ['1.2.840.113549.1.1.12', 'sha384'],
      ['1.2.840.113549.1.1.13', 'sha512'],
      [`${NIST}.3.13`, 'sha3-224'],
      [`${NIST}.3.14`, 'sha3-256'],
      [`${NIST}.3.15`, 'sha3-384'],
      [`${NIST}.3.16`, 'sha3-512'],
      ['1.3.36.3.3.1.2', 'ripemd160'],
    ] as const) {
      await checked(oid, keys.rsa, oid, hash);
    }
  });

  test('ECDSA and DSA with every hash OpenSSL verifies', async () => {
    for (const [oid, hash] of [
      ['1.2.840.10045.4.1', 'sha1'],
      ['1.2.840.10045.4.3.1', 'sha224'],
      ['1.2.840.10045.4.3.2', 'sha256'],
      ['1.2.840.10045.4.3.4', 'sha512'],
      [`${NIST}.3.9`, 'sha3-224'],
      [`${NIST}.3.12`, 'sha3-512'],
    ] as const) {
      await checked(oid, keys.ec, oid, hash);
    }
    for (const [oid, hash] of [
      ['1.2.840.10040.4.3', 'sha1'],
      ['1.3.14.3.2.27', 'sha1'],
      [`${NIST}.3.1`, 'sha224'],
      [`${NIST}.3.2`, 'sha256'],
    ] as const) {
      await checked(oid, keys.dsa, oid, hash);
    }
  });

  test('keys that sign the message itself: Ed25519, Ed448, ML-DSA and all twelve SLH-DSA', async () => {
    const pure: [string, string][] = [
      ['1.3.101.112', 'ed25519'],
      ['1.3.101.113', 'ed448'],
      [`${NIST}.3.17`, 'ml-dsa-44'],
      [`${NIST}.3.18`, 'ml-dsa-65'],
      [`${NIST}.3.19`, 'ml-dsa-87'],
      ...['sha2-128s', 'sha2-128f', 'sha2-192s', 'sha2-192f', 'sha2-256s', 'sha2-256f']
        .concat(['shake-128s', 'shake-128f', 'shake-192s', 'shake-192f', 'shake-256s', 'shake-256f'])
        .map((name, i): [string, string] => [`${NIST}.3.${20 + i}`, `slh-dsa-${name}`]),
    ];
    for (const [oid, type] of pure) {
      await checked(type, generateKeyPairSync(type as 'ed448'), oid, null);
    }
  });

  test('what OpenSSL doesn’t verify: CSR_SIGNATURE_INVALID with the same message', async () => {
    const byRsa = (hash: string) => (data: Buffer) => nodeSign(hash, data, keys.rsa.privateKey);
    for (const [label, pair, algorithm, sign] of [
      ['an unknown algorithm', keys.rsa, identifier('1.2.3.4'), byRsa('sha256')],
      ['sha512-224WithRSAEncryption', keys.rsa, identifier('1.2.840.113549.1.1.15', '0500'), byRsa('sha512-224')],
      ['sha512-256WithRSAEncryption', keys.rsa, identifier('1.2.840.113549.1.1.16', '0500'), byRsa('sha512-256')],
      ['sm3WithRSAEncryption', keys.rsa, identifier('1.2.156.10197.1.504'), byRsa('sm3')],
      [
        'dsa_with_SHA384',
        keys.dsa,
        identifier(`${NIST}.3.3`),
        (data: Buffer) => nodeSign('sha384', data, keys.dsa.privateKey),
      ],
      ['RSASSA-PSS without parameters', keys.rsa, identifier('1.2.840.113549.1.1.10'), byRsa('sha256')],
      ['RSASSA-PSS with NULL parameters', keys.rsa, identifier('1.2.840.113549.1.1.10', '0500'), byRsa('sha256')],
      // a DSA algorithm on an EC key, whose ECDSA signature node:crypto would check with the key's own scheme
      [
        'dsa_with_SHA256 on an EC key',
        keys.ec,
        identifier(`${NIST}.3.2`),
        (data: Buffer) => nodeSign('sha256', data, keys.ec.privateKey),
      ],
    ] as const) {
      await same(label, pair, algorithm, sign, false);
    }
  });

  test('RSASSA-PSS by its parameters, as OpenSSL reads them', async () => {
    const hashId = (hash: string) => identifier(HASH_OIDS[hash]!, '0500');
    const params = (fields: string[]) =>
      identifier('1.2.840.113549.1.1.10', tlv(0x30, Buffer.from(fields.join(''), 'hex')).toString('hex'));
    const field = (tag: number, value: string) => tlv(tag, Buffer.from(value, 'hex')).toString('hex');
    const mgf1 = (hash: string) => field(0xa1, identifier('1.2.840.113549.1.1.8', hashId(hash)));
    const salt = (n: number) => field(0xa2, tlv(0x02, Buffer.from([n])).toString('hex'));
    const pss = (hash: string, saltLength: number) => (data: Buffer) =>
      nodeSign(hash, data, { key: keys.rsa.privateKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength });
    for (const [label, algorithm, sign, issues] of [
      ['the defaults: SHA-1, MGF1 with SHA-1, 20 octets of salt', params([]), pss('sha1', 20), true],
      ['SHA-256, salt 20', params([field(0xa0, hashId('sha256')), mgf1('sha256'), salt(20)]), pss('sha256', 20), true],
      ['SHA-256, salt 0', params([field(0xa0, hashId('sha256')), mgf1('sha256'), salt(0)]), pss('sha256', 0), true],
      [
        'SHA3-256, salt 32',
        params([field(0xa0, hashId('sha3-256')), mgf1('sha3-256'), salt(32)]),
        pss('sha3-256', 32),
        true,
      ],
      ['MD5, salt 16', params([field(0xa0, hashId('md5')), mgf1('md5'), salt(16)]), pss('md5', 16), true],
      [
        'trailer field 1',
        params([field(0xa0, hashId('sha256')), mgf1('sha256'), salt(20), field(0xa3, '020101')]),
        pss('sha256', 20),
        true,
      ],
      [
        'trailer field 2',
        params([field(0xa0, hashId('sha256')), mgf1('sha256'), salt(20), field(0xa3, '020102')]),
        pss('sha256', 20),
        false,
      ],
      [
        'a salt of another length',
        params([field(0xa0, hashId('sha256')), mgf1('sha256'), salt(21)]),
        pss('sha256', 20),
        false,
      ],
      ['the hash left out: SHA-1', params([mgf1('sha1'), salt(32)]), pss('sha256', 32), false],
      ...(['ripemd160', 'sha512-224', 'sha512-256'] as const).map(
        (hash) =>
          [`${hash}, salt 20`, params([field(0xa0, hashId(hash)), mgf1(hash), salt(20)]), pss(hash, 20), true] as const,
      ),
      [
        'SHA-512/256 named, SHA-512/224 signed',
        params([field(0xa0, hashId('sha512-256')), mgf1('sha512-256'), salt(20)]),
        pss('sha512-224', 20),
        false,
      ],
      [
        "parameters in the hash's AlgorithmIdentifiers that aren't NULL, which OpenSSL ignores",
        params([
          field(0xa0, identifier(HASH_OIDS.sha256!, '020100')),
          field(0xa1, identifier('1.2.840.113549.1.1.8', identifier(HASH_OIDS.sha256!, '020100'))),
          salt(20),
        ]),
        pss('sha256', 20),
        true,
      ],
      [
        'the hash as a SET',
        params([field(0xa0, field(0x31, hashId('sha256').slice(4))), mgf1('sha256'), salt(20)]),
        pss('sha256', 20),
        false,
      ],
      [
        'the mask generation function as a SET',
        params([
          field(0xa0, hashId('sha256')),
          field(0xa1, field(0x31, identifier('1.2.840.113549.1.1.8', hashId('sha256')).slice(4))),
          salt(20),
        ]),
        pss('sha256', 20),
        false,
      ],
      [
        "MGF1's hash as a SET",
        params([
          field(0xa0, hashId('sha256')),
          field(0xa1, identifier('1.2.840.113549.1.1.8', field(0x31, hashId('sha256').slice(4)))),
          salt(20),
        ]),
        pss('sha256', 20),
        false,
      ],
      [
        'a mask generation function other than MGF1',
        params([
          field(0xa0, hashId('sha256')),
          field(0xa1, identifier('1.2.840.113549.1.1.9', hashId('sha256'))),
          salt(20),
        ]),
        pss('sha256', 20),
        false,
      ],
      [
        'a field after the trailer field',
        params([field(0xa0, hashId('sha256')), mgf1('sha256'), salt(20), field(0xa4, '020101')]),
        pss('sha256', 20),
        false,
      ],
      [
        'two elements in the hash field',
        params([field(0xa0, hashId('sha256') + '0500'), mgf1('sha256'), salt(20)]),
        pss('sha256', 20),
        false,
      ],
      ['SM3, salt 20', params([field(0xa0, hashId('sm3')), mgf1('sm3'), salt(20)]), pss('sm3', 20), true],
      [
        'salt in an INTEGER that isn’t minimal',
        params([field(0xa0, hashId('sha256')), mgf1('sha256'), field(0xa2, '02020014')]),
        pss('sha256', 20),
        false,
      ],
      [
        'a negative salt',
        params([field(0xa0, hashId('sha256')), mgf1('sha256'), field(0xa2, '0201ff')]),
        pss('sha256', 20),
        false,
      ],
      [
        'a salt above 0x7fffffff, with another MGF1 hash',
        params([field(0xa0, hashId('sha256')), mgf1('sha1'), field(0xa2, '02050080000000')]),
        pss('sha256', 20),
        false,
      ],
      [
        'the parameters in BER, of indefinite length',
        identifier('1.2.840.113549.1.1.10', `3080${field(0xa0, hashId('sha256'))}${mgf1('sha256')}${salt(20)}0000`),
        pss('sha256', 20),
        true,
      ],
    ] as const) {
      await same(label, keys.rsa, algorithm, sign, issues);
    }
  });

  test('the parameters of the hash AlgorithmIdentifiers inside PSS: read as BER, then ignored, as OpenSSL does', async () => {
    const sha256 = HASH_OIDS.sha256!;
    const sign = (data: Buffer) =>
      nodeSign('sha256', data, { key: keys.rsa.privateKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 20 });
    const good = identifier(sha256, '0500');
    const pssWith = (hash: string, mgfHash: string) =>
      identifier(
        '1.2.840.113549.1.1.10',
        tlv(
          0x30,
          tlv(0xa0, Buffer.from(hash, 'hex')),
          tlv(0xa1, Buffer.from(identifier('1.2.840.113549.1.1.8', mgfHash), 'hex')),
          tlv(0xa2, Buffer.from('020114', 'hex')),
        ).toString('hex'),
      );
    for (const [label, hash, issues] of [
      ['NULL with content', identifier(sha256, '050100'), false],
      ['end-of-contents inside a definite length', identifier(sha256, '0000'), false],
      ['a primitive SEQUENCE', identifier(sha256, '1000'), false],
      ['a constructed NULL', identifier(sha256, '2500'), false],
      ['an empty INTEGER', identifier(sha256, '0200'), false],
      ['an empty BOOLEAN', identifier(sha256, '0100'), false],
      ['an object identifier that ends mid-arc', identifier(sha256, '060180'), false],
      ['a third element', identifier(sha256, '05000500'), false],
      ['a SEQUENCE OpenSSL keeps as sent, whatever is inside', identifier(sha256, '3003ffffff'), true],
      ['a SEQUENCE of indefinite length', identifier(sha256, '30800000'), true],
    ] as const) {
      await same(`hash ${label}`, keys.rsa, pssWith(hash, good), sign, issues);
      await same(`MGF1 hash ${label}`, keys.rsa, pssWith(good, hash), sign, issues);
    }
  });

  test('a key restricted to PSS: what its restriction doesn’t allow, both refuse', async () => {
    const restricted = generateKeyPairSync('rsa-pss', {
      modulusLength: 2048,
      hashAlgorithm: 'sha256',
      mgf1HashAlgorithm: 'sha256',
      saltLength: 32,
      // @types/node types the salt length as a string
    } as { modulusLength: number });
    const sha256 = identifier(HASH_OIDS.sha256!, '0500');
    const algorithm = (mgfHash: string, saltLength: string) =>
      identifier(
        '1.2.840.113549.1.1.10',
        tlv(
          0x30,
          tlv(0xa0, Buffer.from(sha256, 'hex')),
          tlv(0xa1, Buffer.from(identifier('1.2.840.113549.1.1.8', mgfHash), 'hex')),
          tlv(0xa2, Buffer.from(saltLength, 'hex')),
        ).toString('hex'),
      );
    const signed = (saltLength: number) => (data: Buffer) =>
      nodeSign('sha256', data, { key: restricted.privateKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength });
    await same('restricted key, salt 32', restricted, algorithm(sha256, '020120'), signed(32), true);
    await same('restricted key, salt 40', restricted, algorithm(sha256, '020128'), signed(40), true);
    // any signature: OpenSSL refuses the parameters before it looks at it
    const any = () => Buffer.alloc(256, 1);
    await same('restricted key, salt 20', restricted, algorithm(sha256, '020114'), any, false);
    await same('restricted key, MGF1 SHA-1', restricted, algorithm(identifier(HASH_OIDS.sha1!), '020120'), any, false);
  });

  test('a key restricted to PSS with SHA-256, signed with SHA-384: node:crypto throws, and both refuse', async () => {
    const restricted = generateKeyPairSync('rsa-pss', { modulusLength: 2048, hashAlgorithm: 'sha256' });
    const sha384 = identifier(`${NIST}.2.2`, '0500');
    const algorithm = identifier(
      '1.2.840.113549.1.1.10',
      tlv(
        0x30,
        tlv(0xa0, Buffer.from(sha384, 'hex')),
        tlv(0xa1, Buffer.from(identifier('1.2.840.113549.1.1.8', sha384), 'hex')),
        tlv(0xa2, Buffer.from('020130', 'hex')),
      ).toString('hex'),
    );
    // any signature: node:crypto refuses the hash before it looks at it (ERR_OSSL_DIGEST_NOT_ALLOWED)
    await same('restricted key, SHA-384', restricted, algorithm, () => Buffer.alloc(256, 1), false);
  });

  // RSASSA-PSS as OpenSSL decides it on the key it has (crypto/rsa/rsa_ameth.c ossl_rsa_pss_to_ctx, then
  // providers/implementations/signature/rsa_sig.c): RSASSA-PSS-params from their parts, each an object identifier or
  // an INTEGER's hex, with an AlgorithmIdentifier for the signature and an RSA-PSS SubjectPublicKeyInfo
  interface PssParts {
    hash?: string;
    /** the MGF1 hash, or null for MGF1 without its hash */
    mgf?: string | null;
    salt?: string;
    trailer?: string;
  }
  const PSS = '1.2.840.113549.1.1.10';
  const pssParametersOf = ({ hash, mgf, salt, trailer }: PssParts): Buffer =>
    tlv(
      0x30,
      ...(hash === undefined ? [] : [tlv(0xa0, Buffer.from(identifier(hash), 'hex'))]),
      ...(mgf === undefined
        ? []
        : [tlv(0xa1, Buffer.from(identifier('1.2.840.113549.1.1.8', mgf === null ? '' : identifier(mgf)), 'hex'))]),
      ...(salt === undefined ? [] : [tlv(0xa2, Buffer.from(salt, 'hex'))]),
      ...(trailer === undefined ? [] : [tlv(0xa3, Buffer.from(trailer, 'hex'))]),
    );
  const pssIdentifier = (parts: PssParts): string => identifier(PSS, pssParametersOf(parts).toString('hex'));
  /** An INTEGER's DER in hex */
  const int = (value: bigint): string => {
    let text = value.toString(16);
    if (text.length % 2) text = `0${text}`;
    if (Number.parseInt(text.slice(0, 2), 16) & 0x80) text = `00${text}`;
    return tlv(0x02, Buffer.from(text, 'hex')).toString('hex');
  };
  const H = { sha1: HASH_OIDS.sha1!, sha256: HASH_OIDS.sha256!, sha384: `${NIST}.2.2` };
  const BLAKE2B = '1.3.6.1.4.1.1722.12.2.1.16';
  const BLAKE2S = '1.3.6.1.4.1.1722.12.2.2.8';
  // the restrictions node:crypto makes, by hash, MGF1 hash and salt length
  const restrictedKeys = new Map<string, Pair>();
  const restrictedKey = (hash: string, mgf1: string, saltLength: number): Pair => {
    const name = `${hash}/${mgf1}/${saltLength}`;
    const made =
      restrictedKeys.get(name) ??
      generateKeyPairSync('rsa-pss', {
        modulusLength: 2048,
        hashAlgorithm: hash,
        mgf1HashAlgorithm: mgf1,
        saltLength,
        // @types/node types the salt length as a string
      } as { modulusLength: number });
    restrictedKeys.set(name, made);
    return made;
  };
  /** The key's SubjectPublicKeyInfo with an RSA-PSS AlgorithmIdentifier holding these parameters (hex) or none */
  const pssSpki = (pair: Pick<Pair, 'publicKey'>, parameters: string | undefined): Buffer =>
    spkiWith(pair, identifier(PSS, parameters ?? ''));
  /** The key's SubjectPublicKeyInfo with this AlgorithmIdentifier (hex) */
  const spkiWith = (pair: Pick<Pair, 'publicKey'>, algorithm: string): Buffer => {
    const [, key] = children(readTlv(pair.publicKey.export({ type: 'spki', format: 'der' })).content) as [Tlv, Tlv];
    return tlv(0x30, Buffer.from(algorithm, 'hex'), key.bytes);
  };
  /** A PSS signature node:crypto makes with the key, with its own MGF1 hash where it's restricted; any bytes where it won't */
  const pssSigner = (pair: Pair, hash: string, saltLength: number) => (data: Buffer) => {
    try {
      return nodeSign(hash, data, { key: pair.privateKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength });
    } catch {
      // a hash or salt length the key's restriction refuses: OpenSSL refuses the parameters before the signature
      return Buffer.alloc(256, 1);
    }
  };
  async function sameForSpki(
    label: string,
    spki: Uint8Array,
    algorithm: string,
    sign: (data: Buffer) => Buffer,
    issues: boolean,
  ) {
    const options = signOptions({ csr: handmadeCsr(spki, algorithm, sign), subject: [] });
    const results = await bothSign(options);
    assert.equal('certificate' in results[0], issues, `${label}: ${JSON.stringify(results[0])}`);
    assertSame(results, issuerOf(options), undefined, label);
  }

  test('RSA-PSS keys by their restriction: its hash, its MGF1 hash and at least its salt length, as OpenSSL decides', async () => {
    const cases = [];
    for (const keyHash of ['sha1', 'sha256'] as const)
      for (const keyMgf of ['sha1', 'sha256'] as const)
        for (const keySalt of [20, 32])
          for (const hash of ['sha1', 'sha256', 'sha384'] as const)
            for (const mgf of ['sha1', 'sha256'] as const)
              for (const salt of [20, 32]) cases.push({ keyHash, keyMgf, keySalt, hash, mgf, salt });
    await inParallel(cases, 8, async ({ keyHash, keyMgf, keySalt, hash, mgf, salt }) => {
      const pair = restrictedKey(keyHash, keyMgf, keySalt);
      // node:crypto signs with the key's own MGF1 hash, whatever the CSR names
      const algorithm = pssIdentifier({ hash: H[hash], mgf: H[mgf], salt: int(BigInt(salt)) });
      const issues = hash === keyHash && mgf === keyMgf && salt >= keySalt;
      const label = `key ${keyHash}/${keyMgf}/${keySalt}, CSR ${hash}/${mgf}/${salt}`;
      await same(label, pair, algorithm, pssSigner(pair, hash, salt), issues);
    });
  });

  test('RSA-PSS keys whose restriction leaves fields out or names what OpenSSL refuses: OpenSSL’s defaults and refusals', async () => {
    const plain = (hash: string, mgf: string, salt: number) => pssIdentifier({ hash, mgf, salt: int(BigInt(salt)) });
    // each with a key node:crypto signs with: restricted to the signature's MGF1 hash where it isn't the hash
    const sha256Mgf1 = restrictedKey('sha256', 'sha1', 0);
    const sha1Mgf256 = restrictedKey('sha1', 'sha256', 0);
    const cases: [string, Pair, PssParts | 'NULL', string, string, number, boolean][] = [
      // absent fields are SHA-1, MGF1 with SHA-1 and 20, not "MGF1 with the restriction's hash"
      [
        'hash only, CSR SHA-256 with MGF1 SHA-1',
        sha256Mgf1,
        { hash: H.sha256 },
        plain(H.sha256, H.sha1, 20),
        'sha256',
        20,
        true,
      ],
      [
        'hash only, CSR SHA-256 with MGF1 SHA-256',
        keys.rsa,
        { hash: H.sha256 },
        plain(H.sha256, H.sha256, 32),
        'sha256',
        32,
        false,
      ],
      ['hash only, salt 19', sha256Mgf1, { hash: H.sha256 }, plain(H.sha256, H.sha1, 19), 'sha256', 19, false],
      [
        'salt only, CSR SHA-1 salt 32',
        keys.rsa,
        { salt: int(32n) },
        pssIdentifier({ salt: int(32n) }),
        'sha1',
        32,
        true,
      ],
      ['salt only, CSR SHA-1 salt 20', keys.rsa, { salt: int(32n) }, pssIdentifier({}), 'sha1', 20, false],
      ['salt only, CSR SHA-256', keys.rsa, { salt: int(32n) }, plain(H.sha256, H.sha256, 32), 'sha256', 32, false],
      ['no fields, CSR with the defaults', keys.rsa, {}, pssIdentifier({}), 'sha1', 20, true],
      ['no fields, CSR SHA-256', keys.rsa, {}, plain(H.sha256, H.sha256, 32), 'sha256', 32, false],
      [
        'MGF1 SHA-256 only, CSR SHA-1 with it',
        sha1Mgf256,
        { mgf: H.sha256 },
        pssIdentifier({ mgf: H.sha256 }),
        'sha1',
        20,
        true,
      ],
      [
        'MGF1 SHA-256 only, CSR SHA-256',
        keys.rsa,
        { mgf: H.sha256 },
        plain(H.sha256, H.sha256, 20),
        'sha256',
        20,
        false,
      ],
      // the hash by its RSA signature algorithm's identifier, as OpenSSL finds digests
      [
        'sha256WithRSAEncryption as the hash',
        keys.rsa,
        { hash: '1.2.840.113549.1.1.11', mgf: '1.2.840.113549.1.1.11', salt: int(20n) },
        plain(H.sha256, H.sha256, 20),
        'sha256',
        20,
        true,
      ],
      // a hash OpenSSL's provider takes no restriction to ("PSS restrictions lack hash algorithm")
      ...(['sha3-256', 'md5', 'sm3', 'ripemd160'] as const).map(
        (hash): [string, Pair, PssParts, string, string, number, boolean] => [
          `restricted to ${hash}`,
          keys.rsa,
          { hash: HASH_OIDS[hash]!, mgf: HASH_OIDS[hash]!, salt: int(20n) },
          plain(HASH_OIDS[hash]!, HASH_OIDS[hash]!, 20),
          hash,
          20,
          false,
        ],
      ),
      // a salt length below 0, or above what a 2048-bit key leaves beside SHA-256 (rsa_check_parameters)
      [
        'salt -1',
        keys.rsa,
        { hash: H.sha256, mgf: H.sha256, salt: '0201ff' },
        plain(H.sha256, H.sha256, 20),
        'sha256',
        20,
        false,
      ],
      [
        'salt 225',
        keys.rsa,
        { hash: H.sha256, mgf: H.sha256, salt: int(225n) },
        plain(H.sha256, H.sha256, 20),
        'sha256',
        20,
        false,
      ],
      // parameters OpenSSL can't load the key with
      ['NULL parameters', keys.rsa, 'NULL', plain(H.sha256, H.sha256, 20), 'sha256', 20, false],
      [
        'MGF1 without its hash',
        sha256Mgf1,
        { hash: H.sha256, mgf: null },
        plain(H.sha256, H.sha1, 20),
        'sha256',
        20,
        false,
      ],
      [
        'an unknown hash',
        keys.rsa,
        { hash: '1.2.3.4', mgf: H.sha256 },
        plain(H.sha256, H.sha256, 20),
        'sha256',
        20,
        false,
      ],
    ];
    for (const [label, pair, restriction, algorithm, hash, salt, issues] of cases) {
      const parameters = restriction === 'NULL' ? '0500' : pssParametersOf(restriction).toString('hex');
      await sameForSpki(`key ${label}`, pssSpki(pair, parameters), algorithm, pssSigner(pair, hash, salt), issues);
    }
    // restricted to BLAKE2b-512, and a CSR signed with it as it names: refused for the restriction alone (OpenSSL
    // refuses BLAKE2 in PSS anyway, so this pins only that signer2 refuses it too)
    const blake2 = { hash: BLAKE2B, mgf: BLAKE2B, salt: int(20n) };
    await sameForSpki(
      'key restricted to BLAKE2b-512',
      pssSpki(keys.rsa, pssParametersOf(blake2).toString('hex')),
      pssIdentifier(blake2),
      handmadePss('blake2b512', 'blake2b512'),
      false,
    );
  });

  test("an RSA key by X.500's identifier (2.5.8.1.1): PSS as on rsaEncryption, OpenSSL loading both as RSA", async () => {
    const x500 = spkiWith(keys.rsa, identifier('2.5.8.1.1', '0500'));
    const sha256 = { hash: H.sha256, mgf: H.sha256, salt: int(20n) };
    await sameForSpki('X.500 RSA key, PSS', x500, pssIdentifier(sha256), pssSigner(keys.rsa, 'sha256', 20), true);
    // MGF1 with another hash on it: not checked (DIFFERENCES.csrNotChecked)
    const { observed } = DIFFERENCES.csrNotChecked;
    const csr = handmadeCsr(x500, pssIdentifier({ ...sha256, mgf: H.sha1 }), pssMgf1Sha1);
    const [reference, mine] = await bothSign(signOptions({ csr, subject: [] }));
    assert.equal('certificate' in reference ? 'issued' : reference.code, observed.cert3);
    assert.ok('code' in mine && mine.code === observed.signer2, JSON.stringify(mine));
  });

  test('the hashes in RSASSA-PSS-params as OpenSSL finds them: by RSA signature algorithm too; BLAKE2 found and refused', async () => {
    const sign = (hash: string) => pssSigner(keys.rsa, hash, 20);
    for (const [label, parts, hash, issues] of [
      ['sha256WithRSAEncryption as the hash', { hash: '1.2.840.113549.1.1.11', mgf: H.sha256 }, 'sha256', true],
      ['sha256WithRSAEncryption as the MGF1 hash', { hash: H.sha256, mgf: '1.2.840.113549.1.1.11' }, 'sha256', true],
      ["OIW's sha1WithRSA as the hash", { hash: '1.3.14.3.2.29' }, 'sha1', true],
      ['sha3-256WithRSA as the hash', { hash: `${NIST}.3.14`, mgf: HASH_OIDS['sha3-256']! }, 'sha3-256', true],
      ['sm3WithRSAEncryption as the hash', { hash: '1.2.156.10197.1.504', mgf: HASH_OIDS.sm3! }, 'sm3', true],
      [
        "OIW's md5WithRSA as the hash, which OpenSSL doesn't alias",
        { hash: '1.3.14.3.2.3', mgf: HASH_OIDS.md5! },
        'md5',
        false,
      ],
      ['ecdsa-with-SHA256 as the hash', { hash: '1.2.840.10045.4.3.2', mgf: H.sha256 }, 'sha256', false],
      // the helper's own signature, which both verify, so the BLAKE2 ones below fail for their hash alone
      ['EMSA-PSS made here with SHA-256', { hash: H.sha256, mgf: H.sha256 }, 'handmade sha256', true],
      ['BLAKE2b-512', { hash: BLAKE2B, mgf: BLAKE2B }, 'handmade blake2b512', false],
      ['BLAKE2s-256', { hash: BLAKE2S, mgf: BLAKE2S }, 'handmade blake2s256', false],
      // MGF1 without its hash isn't MGF1 with SHA-1: OpenSSL can't decode it
      ['MGF1 without its hash, signed with SHA-1', { mgf: null }, 'sha1', false],
      ['MGF1 without its hash, signed with SHA-256 and MGF1 SHA-1', { hash: H.sha256, mgf: null }, 'sha256', false],
    ] as [string, PssParts, string, boolean][]) {
      const handmade = hash.startsWith('handmade ') ? hash.slice('handmade '.length) : undefined;
      const signer = label.includes('MGF1 SHA-1')
        ? pssMgf1Sha1
        : handmade === undefined
          ? sign(hash)
          : handmadePss(handmade, handmade);
      await same(label, keys.rsa, pssIdentifier({ ...parts, salt: int(20n) }), signer, issues);
    }
    // an element after the parameters: OpenSSL can't read the CSR at all (DIFFERENCES.unreadableInput)
    const options = signOptions({
      csr: handmadeCsr(
        keys.rsa.publicKey.export({ type: 'spki', format: 'der' }),
        tlv(0x30, oidDer(PSS), pssParametersOf({ hash: H.sha256, mgf: H.sha256 }), Buffer.from('0500', 'hex')).toString(
          'hex',
        ),
        sign('sha256'),
      ),
      subject: [],
    });
    const { observed } = DIFFERENCES.unreadableInput;
    const [reference, mine] = await bothSign(options);
    assert.ok('code' in reference && reference.code === observed.cert3, JSON.stringify(reference));
    assert.ok('code' in mine && mine.code === observed.signer2, JSON.stringify(mine));
  });

  test('a PSS salt length or trailer field OpenSSL cuts to an int: cert3 issues where C long has 64 bits, signer2 refuses (asserted)', async () => {
    const { observed } = DIFFERENCES.pssIntegerCut;
    // OpenSSL reads them as a long and keeps them in an int: on Windows long has 32 bits, and OpenSSL refuses them
    const cut = process.platform !== 'win32';
    const sha256 = { hash: H.sha256, mgf: H.sha256 };
    for (const [label, spki, parts] of [
      ['salt 2^32 + 20', undefined, { ...sha256, salt: int(2n ** 32n + 20n) }],
      ['salt 2^33 + 20', undefined, { ...sha256, salt: int(2n ** 33n + 20n) }],
      ['salt 20 - 2^32', undefined, { ...sha256, salt: '0205ff00000014' }],
      ['trailer field 2^32 + 1', undefined, { ...sha256, salt: int(20n), trailer: int(2n ** 32n + 1n) }],
      ['a key restricted to salt 2^32 + 20', { ...sha256, salt: int(2n ** 32n + 20n) }, { ...sha256, salt: int(20n) }],
    ] as [string, PssParts | undefined, PssParts][]) {
      const csr = handmadeCsr(
        spki === undefined
          ? keys.rsa.publicKey.export({ type: 'spki', format: 'der' })
          : pssSpki(keys.rsa, pssParametersOf(spki).toString('hex')),
        pssIdentifier(parts),
        pssSigner(keys.rsa, 'sha256', 20),
      );
      const [reference, mine] = await bothSign(signOptions({ csr, subject: [] }));
      const got = 'certificate' in reference ? 'issued' : reference.code;
      assert.equal(got, cut ? observed.cert3 : 'CSR_SIGNATURE_INVALID', `${label}: ${JSON.stringify(reference)}`);
      assert.ok('code' in mine && mine.code === observed.signer2, `${label}: ${JSON.stringify(mine)}`);
    }
  });

  test('a key restricted with a trailer field other than 1: OpenSSL verifies, then neither can write the key (asserted)', async () => {
    const { observed } = DIFFERENCES.pssKeyTrailer;
    const parts = { hash: H.sha256, mgf: H.sha256, salt: int(20n) };
    const csr = handmadeCsr(
      pssSpki(keys.rsa, pssParametersOf({ ...parts, trailer: int(2n) }).toString('hex')),
      pssIdentifier(parts),
      pssSigner(keys.rsa, 'sha256', 20),
    );
    const [reference, mine] = await bothSign(signOptions({ csr, subject: [] }));
    assert.ok('code' in reference && reference.code === observed.cert3, JSON.stringify(reference));
    assert.ok('code' in mine && mine.code === observed.signer2, JSON.stringify(mine));
  });

  /**
   * Whether an element between `start` and `end`, or inside one, has a long-form length of zero octets' value (0x81 to
   * 0x84, then that many zeros) in its header: OpenSSL decodes the PSS parameters, MGF1's included, after reading the
   * CSR, and before 3.5.9 refuses such a length at the end of its container (ADR 0005). Bytes that don't parse as
   * elements are no such header.
   */
  function zeroLongFormIn(bytes: Uint8Array, start = 0, end = bytes.length): boolean {
    return walk(start)?.found ?? false;
    // the elements from `at` up to `end`, or up to end-of-contents when `indefinite`: where they stop, and whether one
    // has a long-form zero length
    function walk(at: number, indefinite = false): { found: boolean; next: number } | undefined {
      let found = false;
      while (at < end) {
        // end-of-contents ends an indefinite container and is refused anywhere else, as OpenSSL refuses it
        if (at + 1 < end && bytes[at] === 0 && bytes[at + 1] === 0)
          return indefinite ? { found, next: at + 2 } : undefined;
        const identifier = bytes[at];
        if (identifier === undefined) return undefined;
        let p = at + 1;
        if ((identifier & 0x1f) === 0x1f) {
          while (p < end && (bytes[p] ?? 0) & 0x80) p++;
          p++;
        }
        if (p >= end) return undefined;
        const first = bytes[p++];
        if (first === undefined || first === 0xff) return undefined;
        if (first === 0x80) {
          if (!(identifier & 0x20)) return undefined;
          const inner = walk(p, true);
          if (inner === undefined) return undefined;
          found ||= inner.found;
          at = inner.next;
          continue;
        }
        const count = first > 0x80 ? first & 0x7f : 0;
        const octets = bytes.subarray(p, p + count);
        if (octets.length !== count) return undefined;
        const length = first < 0x80 ? first : octets.reduce((total, octet) => total * 256 + octet, 0);
        found ||= count > 0 && length === 0;
        const content = p + count;
        if (content + length > end) return undefined;
        if (identifier & 0x20 && length > 0) {
          const inner = zeroLongFormIn(bytes, content, content + length);
          found ||= inner;
        }
        at = content + length;
      }
      return indefinite ? undefined : { found, next: at };
    }
  }

  test("the long-form zero check stays inside each element's container", () => {
    // a definite container whose indefinite child would end on the parent's next bytes: truncated, so no such header
    assert.equal(zeroLongFormIn(Buffer.from('308030060581003080000000', 'hex')), false);
    // the long-form zero inside an indefinite container, whose end-of-contents ends it
    assert.equal(zeroLongFormIn(Buffer.from('308030030581000000', 'hex')), true);
    // end-of-contents in a definite container: not an element, so no such header
    assert.equal(zeroLongFormIn(Buffer.from('30030581000000', 'hex')), false);
  });

  test(`${COUNT} generated PSS parameters on RSA and restricted RSA-PSS keys`, async () => {
    const random = seeded('signer2 PSS parameters');
    const { observed } = DIFFERENCES.csrNotChecked;
    const unreadable = DIFFERENCES.unreadableInput.observed;
    const oldOpenSsl = await refusesZeroLongForm();
    const pairs: [string, Pair][] = [
      ['RSA', keys.rsa],
      ['RSA', keys.rsa],
      ['RSA-PSS', generateKeyPairSync('rsa-pss', { modulusLength: 2048 })],
      ['RSA-PSS SHA-256/SHA-256/32', restrictedKey('sha256', 'sha256', 32)],
      ['RSA-PSS SHA-1/SHA-1/20', restrictedKey('sha1', 'sha1', 20)],
      ['RSA-PSS SHA-256/SHA-1/20', restrictedKey('sha256', 'sha1', 20)],
    ];
    const seen = new Map<string, number>();
    const count = (name: string) => seen.set(name, (seen.get(name) ?? 0) + 1);
    await inParallel(Array.from({ length: COUNT }), 8, async (_, index) => {
      const { parameters, hash, saltLength, mutations } = pssCase(random.fork(index));
      const [name, pair] = pairs[index % pairs.length]!;
      const algorithm = tlv(0x30, oidDer(PSS), ...(parameters ? [parameters] : [])).toString('hex');
      // a signature the key makes, or the RSA key's where the key's restriction refuses it
      const sign = (data: Buffer) => {
        for (const key of [pair, keys.rsa]) {
          try {
            return nodeSign(hash, data, { key: key.privateKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength });
          } catch {
            // the next key
          }
        }
        return Buffer.alloc(256, 1);
      };
      const csr = handmadeCsr(pair.publicKey.export({ type: 'spki', format: 'der' }), algorithm, sign);
      const label = `PSS ${index} on ${name}, ${hash}/${saltLength}, ${mutations.join(', ')}: ${parameters ? Buffer.from(parameters).toString('hex') : 'none'}`;
      const options = signOptions({ csr, subject: [] });
      const [reference, mine] = await bothSign(options);
      if ('code' in mine && mine.code === observed.signer2) {
        // MGF1 with another hash on an unrestricted key: UNSUPPORTED, whether or not OpenSSL verifies it
        assert.ok(
          'certificate' in reference || reference.code === 'CSR_SIGNATURE_INVALID',
          `${label}: ${JSON.stringify(reference)}`,
        );
        return void count('UNSUPPORTED');
      }
      if ('code' in mine && mine.code === unreadable.signer2) {
        // a CSR OpenSSL can't read either
        assert.ok('code' in reference && reference.code === unreadable.cert3, `${label}: ${JSON.stringify(reference)}`);
        return void count('unreadable');
      }
      if (
        'code' in reference &&
        oldOpenSsl &&
        // in the CSR, or in the PSS parameters OpenSSL decodes after reading it
        (refusedForZeroLongForm('csr', csr) || (parameters !== null && zeroLongFormIn(parameters)))
      ) {
        // OpenSSL before 3.5.9 refuses a zero length in long form, which later versions and signer2 read and then
        // decide on (the Windows job's OpenSSL compares them): issued or not verified, nothing else
        assert.ok(
          ['CSR_SIGNATURE_INVALID', 'OPENSSL_FAILED'].includes(reference.code),
          `${label}: ${JSON.stringify(reference)}`,
        );
        assert.ok('certificate' in mine || mine.code === 'CSR_SIGNATURE_INVALID', `${label}: ${JSON.stringify(mine)}`);
        return void count('zero long-form length');
      }
      count('certificate' in reference ? 'issued' : `refused ${reference.code}`);
      assertSame([reference, mine], issuerOf(options), undefined, label);
    });
    // SIGNER2_FUZZ_REPORT=1 shows what the corpus reached
    if (process.env.SIGNER2_FUZZ_REPORT) console.log('PSS parameters', Object.fromEntries(seen));
    assert.ok((seen.get('issued') ?? 0) * 10 > COUNT, `PSS parameters: ${JSON.stringify(Object.fromEntries(seen))}`);
  });

  test('what OpenSSL verifies and signer2 doesn’t check: UNSUPPORTED, where cert3 issues (asserted)', async () => {
    const { observed } = DIFFERENCES.csrNotChecked;
    const sha256 = identifier(HASH_OIDS.sha256!, '0500');
    const mgfSha1 = tlv(0xa1, Buffer.from(identifier('1.2.840.113549.1.1.8', identifier(HASH_OIDS.sha1!)), 'hex'));
    const pssMgfSha1 = identifier(
      '1.2.840.113549.1.1.10',
      tlv(0x30, tlv(0xa0, Buffer.from(sha256, 'hex')), mgfSha1).toString('hex'),
    );
    for (const [label, pair, algorithm, sign] of [
      ['RSASSA-PSS with MGF1 SHA-1', keys.rsa, pssMgfSha1, pssMgf1Sha1],
      [
        'ecdsa-with-Recommended',
        keys.ec,
        identifier('1.2.840.10045.4.2'),
        (data: Buffer) => nodeSign('sha256', data, keys.ec.privateKey),
      ],
      [
        'ecdsa-with-Specified',
        keys.ec,
        identifier('1.2.840.10045.4.3', identifier(HASH_OIDS.sha256!)),
        (data: Buffer) => nodeSign('sha256', data, keys.ec.privateKey),
      ],
    ] as const) {
      const options = signOptions({
        csr: handmadeCsr(pair.publicKey.export({ type: 'spki', format: 'der' }), algorithm, sign),
        subject: [],
      });
      const [reference, mine] = await bothSign(options);
      assert.ok('certificate' in reference, `${label}: ${JSON.stringify(reference)}`);
      assert.equal(observed.cert3, 'issued');
      assert.ok('code' in mine && mine.code === observed.signer2, `${label}: ${JSON.stringify(mine)}`);
      assert.match(mine.message, /OpenSSL verifies and node-pki-signer2 doesn't check yet/);
    }
    // a P-256 key given by its parameters, not its name
    const explicit = await opensslKey(['-name', 'prime256v1', '-param_enc', 'explicit'], 'sha256');
    const byExplicit = (data: Buffer) => nodeSign('sha256', data, createPrivateKey(explicit.key));
    const csrs: [string, string][] = [
      [
        'ecdsa-with-Recommended, explicit P-256',
        handmadeCsr(explicit.spki, identifier('1.2.840.10045.4.2'), byExplicit),
      ],
      [
        'ecdsa-with-Specified, explicit P-256',
        handmadeCsr(explicit.spki, identifier('1.2.840.10045.4.3', identifier(HASH_OIDS.sha256!)), byExplicit),
      ],
      // SM2 with SM3 from OpenSSL, which signs with the default distinguishing identifier node:crypto can't give, on
      // the SM2 curve by name and by its parameters
      ['SM2 with SM3', (await opensslKey(['-name', 'SM2'], 'sm3')).csr],
      ['SM2 with SM3, explicit SM2', (await opensslKey(['-name', 'SM2', '-param_enc', 'explicit'], 'sm3')).csr],
    ];
    for (const [label, csr] of csrs) {
      const [reference, mine] = await bothSign(signOptions({ csr, subject: [] }));
      assert.ok('certificate' in reference, `${label}: ${JSON.stringify(reference)}`);
      assert.ok('code' in mine && mine.code === observed.signer2, `${label}: ${JSON.stringify(mine)}`);
    }
  });

  test('one of those whose signature doesn’t verify: still UNSUPPORTED, as signer2 can’t check it (asserted)', async () => {
    const { observed } = DIFFERENCES.csrNotChecked;
    const options = signOptions({
      csr: handmadeCsr(
        keys.ec.publicKey.export({ type: 'spki', format: 'der' }),
        identifier('1.2.840.10045.4.2'),
        (data) => nodeSign('sha256', Buffer.concat([data, Buffer.of(0)]), keys.ec.privateKey),
      ),
      subject: [],
    });
    const [reference, mine] = await bothSign(options);
    assert.ok('code' in reference && reference.code === 'CSR_SIGNATURE_INVALID', JSON.stringify(reference));
    assert.ok('code' in mine && mine.code === observed.signer2, JSON.stringify(mine));
  });

  test('one of those on a key OpenSSL doesn’t try it with, or with unused bits: CSR_SIGNATURE_INVALID, as in cert3', async () => {
    const sha256 = identifier(HASH_OIDS.sha256!, '0500');
    const pssMgfSha1 = identifier(
      '1.2.840.113549.1.1.10',
      tlv(
        0x30,
        tlv(0xa0, Buffer.from(sha256, 'hex')),
        tlv(0xa1, Buffer.from(identifier('1.2.840.113549.1.1.8', identifier(HASH_OIDS.sha1!)), 'hex')),
      ).toString('hex'),
    );
    const byEc = (data: Buffer) => nodeSign('sha256', data, keys.ec.privateKey);
    const byRsa = (data: Buffer) => nodeSign('sha256', data, keys.rsa.privateKey);
    await same('ecdsa-with-Recommended on an RSA key', keys.rsa, identifier('1.2.840.10045.4.2'), byRsa, false);
    await same('SM2 with SM3 on an RSA key', keys.rsa, identifier('1.2.156.10197.1.501'), byRsa, false);
    await same('SM2 with SM3 on a P-256 key', keys.ec, identifier('1.2.156.10197.1.501'), byEc, false);
    await same('RSASSA-PSS with MGF1 SHA-1 on an EC key', keys.ec, pssMgfSha1, byEc, false);
    await same('ecdsa-with-Recommended with unused bits', keys.ec, identifier('1.2.840.10045.4.2'), byEc, false, 1);
    await same(
      'ecdsa-with-Specified on an RSA key',
      keys.rsa,
      identifier('1.2.840.10045.4.3', identifier(HASH_OIDS.sha256!)),
      byRsa,
      false,
    );
    // an RSA-PSS key restricted to SHA-256 with MGF1 SHA-1 and at least 20 octets of salt: PSS its restriction
    // doesn't allow
    const restricted = generateKeyPairSync('rsa-pss', {
      modulusLength: 2048,
      hashAlgorithm: 'sha256',
      mgf1HashAlgorithm: 'sha1',
      saltLength: 20,
      // @types/node types the salt length as a string
    } as { modulusLength: number });
    const pssParameters = (hash: string, saltLength: string) =>
      identifier(
        '1.2.840.113549.1.1.10',
        tlv(
          0x30,
          tlv(0xa0, Buffer.from(identifier(hash, '0500'), 'hex')),
          tlv(0xa1, Buffer.from(identifier('1.2.840.113549.1.1.8', identifier(HASH_OIDS.sha1!)), 'hex')),
          tlv(0xa2, Buffer.from(saltLength, 'hex')),
        ).toString('hex'),
      );
    const anyPss = () => Buffer.alloc(256, 1);
    await same('restricted RSA-PSS, salt 10', restricted, pssParameters(HASH_OIDS.sha256!, '02010a'), anyPss, false);
    await same('restricted RSA-PSS, SHA-384', restricted, pssParameters(`${NIST}.2.2`, '020114'), anyPss, false);
    // a DHX key, which node:crypto names no type for either, isn't one OpenSSL tries SM2 with
    await same(
      'SM2 with SM3 on a DHX key',
      { publicKey: createPublicKey({ key: await dhxSpki(), format: 'der', type: 'spki' }) },
      identifier('1.2.156.10197.1.501'),
      () => Buffer.alloc(72, 1),
      false,
    );
    // OpenSSL loads a key on the SM2 curve as an SM2 key, by name or by its parameters, and never checks ECDSA with it
    const any = () => Buffer.alloc(72, 1);
    for (const [label, args] of [
      ['SM2', ['-name', 'SM2']],
      ['explicit SM2', ['-name', 'SM2', '-param_enc', 'explicit']],
    ] as const) {
      const { spki } = await opensslKey([...args], 'sm3');
      const key = { publicKey: createPublicKey({ key: spki, format: 'der', type: 'spki' }) };
      await same(`ecdsa-with-Recommended on ${label}`, key, identifier('1.2.840.10045.4.2'), any, false);
      await same(
        `ecdsa-with-Specified on ${label}`,
        key,
        identifier('1.2.840.10045.4.3', identifier(HASH_OIDS.sha256!)),
        any,
        false,
      );
    }
  });

  /**
   * An EC key OpenSSL makes (`openssl ecparam` with these arguments), its SubjectPublicKeyInfo and a CSR it signs with
   * this digest, in a temporary folder removed after. OpenSSL reads only a config of the test's own, as cert3 runs it:
   * OpenSSL on Windows has none at its default path
   */
  async function opensslKey(ecparam: string[], digest: string): Promise<{ key: string; spki: Buffer; csr: string }> {
    const dir = await mkdtemp(join(tmpdir(), 'pki-signer2-ec-'));
    try {
      await writeFile(join(dir, 'c'), '[req]\ndistinguished_name = dn\n[dn]\n');
      const env = { ...process.env, OPENSSL_CONF: join(dir, 'c') };
      const run = (args: string[]) => promisify(execFile)('openssl', args, { env });
      const [k, p8, spki, csr] = ['k', 'p8', 's', 'r'].map((name) => join(dir, name)) as [
        string,
        string,
        string,
        string,
      ];
      await run(['ecparam', ...ecparam, '-genkey', '-noout', '-out', k]);
      await run(['pkey', '-in', k, '-out', p8]);
      await run(['pkey', '-in', k, '-pubout', '-outform', 'DER', '-out', spki]);
      await run(['req', '-new', '-key', k, `-${digest}`, '-subj', '/CN=ec', '-out', csr]);
      return { key: await readFile(p8, 'utf8'), spki: await readFile(spki), csr: await readFile(csr, 'utf8') };
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }

  /** A DHX key's SubjectPublicKeyInfo, which OpenSSL makes from RFC 5114's 2048-bit group */
  async function dhxSpki(): Promise<Buffer> {
    const dir = await mkdtemp(join(tmpdir(), 'pki-signer2-dhx-'));
    try {
      // a config of the test's own, as for opensslKey
      await writeFile(join(dir, 'c'), '');
      const env = { ...process.env, OPENSSL_CONF: join(dir, 'c') };
      const run = (args: string[]) => promisify(execFile)('openssl', args, { env });
      const [parameters, key, spki] = ['p', 'k', 's'].map((name) => join(dir, name)) as [string, string, string];
      await run(['genpkey', '-genparam', '-algorithm', 'DHX', '-pkeyopt', 'dh_rfc5114:2', '-out', parameters]);
      await run(['genpkey', '-paramfile', parameters, '-out', key]);
      await run(['pkey', '-in', key, '-pubout', '-outform', 'DER', '-out', spki]);
      return await readFile(spki);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }

  /**
   * A PSS signature by the RSA key with this hash, MGF1 with this hash and 20 octets of salt, made here as EMSA-PSS
   * (RFC 8017 9.1.1) and the raw RSA operation, for what node:crypto won't sign: another MGF1 hash, or a hash its
   * OpenSSL refuses for PSS (BLAKE2)
   */
  function handmadePss(hashName: string, mgfHashName: string) {
    const hash = (algorithm: string, ...parts: Buffer[]) => createHash(algorithm).update(Buffer.concat(parts)).digest();
    return (data: Buffer): Buffer => {
      const emLen = 256;
      const salt = randomBytes(20);
      const h = hash(hashName, Buffer.alloc(8), hash(hashName, data), salt);
      const db = Buffer.concat([Buffer.alloc(emLen - salt.length - h.length - 2), Buffer.of(1), salt]);
      const blocks: Buffer[] = [];
      for (let counter = 0; Buffer.concat(blocks).length < db.length; counter++) {
        const block = Buffer.alloc(4);
        block.writeUInt32BE(counter);
        blocks.push(hash(mgfHashName, h, block));
      }
      const stream = Buffer.concat(blocks);
      for (let i = 0; i < db.length; i++) db[i] = (db[i] ?? 0) ^ (stream[i] ?? 0);
      db[0] = (db[0] ?? 0) & 0x7f;
      return privateEncrypt(
        { key: keys.rsa.privateKey, padding: constants.RSA_NO_PADDING },
        Buffer.concat([db, h, Buffer.of(0xbc)]),
      );
    };
  }
  // SHA-256 with MGF1 SHA-1, which node:crypto can't make
  const pssMgf1Sha1 = handmadePss('sha256', 'sha1');
});

describe('CA certificates', () => {
  const leaf = generateKeyPairSync('ed25519');
  const csr = () =>
    handmadeCsr(leaf.publicKey.export({ type: 'spki', format: 'der' }), '300506032b6570', (data) =>
      nodeSign(null, data, leaf.privateKey),
    );
  /** A CA made by signer2 with the extensions, the identifier of the second changed by hand */
  async function caWith(extensions: Extension[], renameSecond?: string): Promise<string> {
    const { certificate: made } = await certificate.selfSign(
      selfSignOptions({ subject: cn('Made by hand'), extensions }),
    );
    if (renameSecond === undefined) return made;
    const der = Buffer.from(pemToDer(made));
    // the custom extension's identifier, 1.2.3.4, becomes the one asked for (both five bytes)
    Buffer.from(renameSecond, 'hex').copy(der, der.indexOf(Buffer.from('06032a0304', 'hex')));
    return toPem(der, 'CERTIFICATE');
  }
  const AKI: Extension[] = [{ name: 'authorityKeyIdentifier' }];
  /** cert3's refusal of a CA certificate it can't read before it runs OpenSSL */
  const UNREADABLE_CA = /ca\.certificate isn't a certificate OpenSSL reads without a passphrase/;
  /** The CSR with the last byte of its signature changed */
  const changed = (request: string): string => {
    const der = Buffer.from(pemToDer(request));
    der[der.length - 1]! ^= 1;
    return toPem(der, 'CERTIFICATE REQUEST');
  };
  /**
   * The handmade CA certificate's name, and its subject unless one is given: a PrintableString, which neither library
   * would write for it
   */
  const HAND_CA = tlv(0x30, tlv(0x31, tlv(0x30, Buffer.from('0603550403', 'hex'), tlv(0x13, Buffer.from('Hand CA')))));
  /**
   * A CA certificate signed with the fixture's Ed25519 key: version 1 without extensions, version 3 with these, each
   * given as DER; its Extensions list sent constructed (as DER has it), primitive, or as an empty list whose zero
   * length is in the long form at its limit (308100)
   */
  function handmadeCa(
    extensions?: Buffer[],
    list: 'constructed' | 'primitive' | 'long-form zero' = 'constructed',
    subject = HAND_CA,
  ): string {
    const name = HAND_CA;
    const extensionList =
      list === 'long-form zero'
        ? Buffer.from('308100', 'hex')
        : tlv(list === 'primitive' ? 0x10 : 0x30, ...(extensions ?? []));
    const tbs = tlv(
      0x30,
      ...(extensions === undefined ? [] : [Buffer.from('a003020102', 'hex')]),
      Buffer.from('020101', 'hex'),
      Buffer.from('300506032b6570', 'hex'),
      name,
      tlv(0x30, tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z'))),
      subject,
      createPublicKey(fixture.edKey).export({ type: 'spki', format: 'der' }),
      ...(extensions === undefined ? [] : [tlv(0xa3, extensionList)]),
    );
    const signature = tlv(0x03, Buffer.of(0), nodeSign(null, tbs, fixture.edKey));
    return toPem(tlv(0x30, tbs, Buffer.from('300506032b6570', 'hex'), signature), 'CERTIFICATE');
  }
  /** A subjectKeyIdentifier whose extnValue holds these bytes */
  const ski = (value: string) => tlv(0x30, Buffer.from('0603551d0e', 'hex'), tlv(0x04, Buffer.from(value, 'hex')));
  const withCa = (ca: string, changes: Partial<Cert3SignOptions> = {}) =>
    signOptions({ csr: csr(), ca: { certificate: ca, key: { pem: pem(fixture.edKey) } }, ...changes });

  test('a version 1 CA certificate, and a key identifier the reader leaves raw: the same certificate', async () => {
    await sameSign(withCa(handmadeCa()), 'version 1');
    // a long-form length: no typed form writes it, so the reader gives it as der, and both copy aabb
    const options = withCa(handmadeCa([ski('048102aabb')]), { extensions: AKI });
    const results = await bothSign(options);
    assert.ok('certificate' in results[0], JSON.stringify(results[0]));
    assertSame(results, issuerOf(options), undefined, 'long-form key identifier');
    const [, mine] = results;
    assert.ok('certificate' in mine);
    assert.deepEqual(extensionValues(pemToDer(mine.certificate)), ['30048002aabb']);
  });

  test('bytes after the subjectKeyIdentifier’s OCTET STRING: both copy the OCTET STRING, as OpenSSL reads it', async () => {
    for (const extensions of [AKI, []]) {
      const options = withCa(handmadeCa([ski('0402aabb0500')]), { extensions });
      const results = await bothSign(options);
      assert.ok('certificate' in results[0], JSON.stringify(results[0]));
      assertSame(results, issuerOf(options), undefined, 'trailing bytes');
      const [, mine] = results;
      assert.ok('certificate' in mine);
      if (extensions.length > 0) assert.deepEqual(extensionValues(pemToDer(mine.certificate)), ['30048002aabb']);
    }
  });

  /** An extension of identifier 1.2.3.4 whose extnValue is these bytes as sent */
  const unknown = (value: string) => tlv(0x30, Buffer.from('06032a0304', 'hex'), Buffer.from(value, 'hex'));
  /** A subjectKeyIdentifier whose extnValue is these bytes as sent, its own header included */
  const rawSki = (value: string | Buffer) =>
    tlv(0x30, Buffer.from('0603551d0e', 'hex'), typeof value === 'string' ? Buffer.from(value, 'hex') : value);
  // the forms cert3's raw-forms tests send each value in: the extnValue primitive in an Extensions list sent
  // constructed or primitive, and the extnValue sent constructed around one primitive piece
  const SKI_FORMS: [label: string, ca: (value: string) => string][] = [
    ['', (value) => handmadeCa([ski(value)])],
    [' in Extensions sent primitive', (value) => handmadeCa([ski(value)], 'primitive')],
    [
      ' in an extnValue sent constructed',
      (value) => handmadeCa([rawSki(tlv(0x24, tlv(0x04, Buffer.from(value, 'hex'))))]),
    ],
  ];

  test('every subjectKeyIdentifier form of cert3’s table: refused, copied or none, as in cert3', async () => {
    const { observed } = DIFFERENCES.caWithoutKeyIdentifier;
    const runs = KEY_IDENTIFIERS.flatMap(([value, expected]) =>
      SKI_FORMS.map(([form, ca]) => ({ value, expected, form, ca: ca(value) })),
    );
    await inParallel(runs, 4, async ({ value, expected, form, ca }) => {
      for (const changes of [{}, { extensions: AKI }, { csr: changed(csr()) }]) {
        const options = withCa(ca, changes);
        const results = await bothSign(options);
        const [reference, mine] = results;
        const label = `${value}${form} ${JSON.stringify(changes)}`;
        if (expected === 'crash') {
          // refused by both on every patch, before the CSR (OpenSSL before 3.5.9 dies on a signal)
          assert.ok(
            'code' in reference && reference.code === 'INVALID_OPTION',
            `${label}: ${JSON.stringify(reference)}`,
          );
          assert.match(reference.message, /subjectKeyIdentifier isn't an OCTET STRING, and OpenSSL crashes/);
          assert.deepEqual(mine, reference, label);
        } else if (expected === 'empty' && 'extensions' in changes) {
          // none to copy: OpenSSL fails, signer2 refuses first, with the same message
          assert.ok('code' in reference && reference.code === observed.cert3, `${label}: ${JSON.stringify(reference)}`);
          assert.ok('code' in mine && mine.code === observed.signer2, `${label}: ${JSON.stringify(mine)}`);
          assert.equal(mine.message, reference.message, label);
        } else {
          assertSame(results, issuerOf(options), undefined, label);
          if (typeof expected === 'object' && 'extensions' in changes) {
            assert.ok('certificate' in mine, `${label}: ${JSON.stringify(mine)}`);
            const authority = tlv(0x30, tlv(0x80, Buffer.from(expected.copies, 'hex'))).toString('hex');
            assert.deepEqual(extensionValues(pemToDer(mine.certificate)), [authority], label);
          }
        }
      }
    });
  });

  // a value OpenSSL's string table refuses, in every place one can be
  const TABLE_REFUSED = { type: '1.2.643.100.1', value: '12345678901234' };
  const REFUSED_NAME = { type: 'dirName' as const, value: [[TABLE_REFUSED]] };
  const TABLE_PLACES: [string, Subject, Extension[]][] = [
    ['subject', [[TABLE_REFUSED]], []],
    ['subjectAltName', [], [san([REFUSED_NAME])]],
    ['permitted', [], [CA, constrain({ permitted: [REFUSED_NAME] })]],
    ['excluded', [], [CA, constrain({ excluded: [REFUSED_NAME] })]],
    ['fullName', [], [points({ fullName: [REFUSED_NAME] })]],
    ['crlIssuer', [], [points({ crlIssuer: [REFUSED_NAME] })]],
    ['location', [], [access({ method: 'ocsp', location: REFUSED_NAME })]],
  ];
  /**
   * Fails unless OpenSSL failed on the value in this place: an extension's when it first checks the config's
   * extensions, before it looks at the CA certificate, the subject or the CSR (ADR 0006 decision 7)
   */
  const assertFailedOnValue = (reference: Outcome, code: string, place: string, label: string) => {
    assert.equal('code' in reference ? reference.code : 'issued', code, `${label}: ${JSON.stringify(reference)}`);
    const stderr = openSslErrors.get(reference) ?? '';
    assert.match(stderr, STRING_TABLE_FAILURE, label);
    assert.doesNotMatch(stderr, /issuer keyid/, label);
    assert.equal(/^Error checking x509 extension section/m.test(stderr), place !== 'subject', label);
  };

  test('no key identifier to copy, and a value the string table refuses in each place: OpenSSL fails on the value, signer2 on the key identifier (asserted)', async () => {
    const { observed } = DIFFERENCES.caWithoutKeyIdentifier;
    for (const ca of [handmadeCa([]), handmadeCa([ski('0400')])]) {
      const [, alone] = await bothSign(withCa(ca, { extensions: AKI }));
      assert.equal('code' in alone ? alone.code : 'issued', observed.signer2);
      assert.match('message' in alone ? alone.message : '', /ca\.certificate has no subjectKeyIdentifier/);
      for (const [place, subject, given] of TABLE_PLACES) {
        for (const [order, extensions] of [
          ['before', [...AKI, ...given]],
          ['after', [...given, ...AKI]],
        ] as [string, Extension[]][]) {
          const label = `${place}, the authorityKeyIdentifier ${order}`;
          const [reference, mine] = await bothSign(withCa(ca, { subject, extensions, ordering: 'asGiven' }));
          assertFailedOnValue(reference, observed.cert3, place, label);
          assert.deepEqual(mine, alone, label);
        }
      }
    }
  });

  test('a changed CSR, and a value the string table refuses in each place: OpenSSL fails on the value, signer2 on the CSR (asserted)', async () => {
    const { observed } = DIFFERENCES.stringTableFirst;
    const changedCsr = changed(csr());
    // the refusal of the CSR alone, which is cert3's too
    const [alone] = await bothSign(signOptions({ csr: changedCsr }));
    assert.equal('code' in alone ? alone.code : 'issued', observed.signer2);
    for (const [place, subject, extensions] of TABLE_PLACES) {
      const [reference, mine] = await bothSign(signOptions({ csr: changedCsr, subject, extensions }));
      assertFailedOnValue(reference, observed.cert3, place, place);
      assert.deepEqual(mine, alone, place);
    }
  });

  test('a first subjectKeyIdentifier OpenSSL can’t decode refuses the CA certificate, a second one doesn’t', async () => {
    const [refused, mineRefused] = await bothSign(withCa(handmadeCa([ski('0101ff'), ski('04020102')]), {}));
    assert.ok('code' in refused && refused.code === 'INVALID_OPTION', JSON.stringify(refused));
    assert.deepEqual(mineRefused, refused);
    const options = withCa(handmadeCa([ski('04020102'), ski('0101ff')]), { extensions: AKI });
    const results = await bothSign(options);
    assert.ok('certificate' in results[0], JSON.stringify(results[0]));
    assertSame(results, issuerOf(options), undefined, 'a second one OpenSSL can’t decode');
  });

  // each cut form, with the form OpenSSL 3.5.5 reads alike: the same zero length in the short form
  const CUT_ZERO: [label: string, cut: Buffer[], short: Buffer[]][] = [
    ...(
      [
        ['048100', '0400'],
        ['04820000', '0400'],
        ['1f048100', '1f0400'],
        ['248100', '2400'],
        ['3f048100', '3f0400'],
        ['2403048100', '24020400'],
      ] as const
    ).map(([cut, short]): [string, Buffer[], Buffer[]] => [
      `${cut} in another extension`,
      [unknown(cut), ski('0402aabb')],
      [unknown(short), ski('0402aabb')],
    ]),
    // after a piece that holds a whole OCTET STRING, in the subjectKeyIdentifier itself
    ['a subjectKeyIdentifier in pieces', [rawSki('240804030401aa048100')], [rawSki('240704030401aa0400')]],
  ];

  test('an extnValue with a long-form zero length at its limit: cert3 refuses the CA certificate, signer2 signs as OpenSSL 3.5.9 does (asserted)', async () => {
    const { observed } = DIFFERENCES.caCutZeroLength;
    for (const [label, cut, short] of CUT_ZERO) {
      for (const list of ['constructed', 'primitive'] as const) {
        for (const extensions of [AKI, []]) {
          const name = `${label}, Extensions ${list}, ${extensions.length > 0 ? 'with' : 'without'} authorityKeyIdentifier`;
          const options = withCa(handmadeCa(cut, list), { extensions });
          const [reference, mine] = await bothSign(options);
          // an OpenSSL-only refusal (cert3 ADR 0007 decision 8): 3.5.0 to 3.5.8 can't load it, 3.5.9 signs with it
          assert.ok('code' in reference && reference.code === observed.cert3, `${name}: ${JSON.stringify(reference)}`);
          assert.match(reference.message, UNREADABLE_CA);
          assert.ok('certificate' in mine, `${name}: ${JSON.stringify(mine)}`);
          // the extension isn't copied, so the certificate is the one cert3 issues with the short form; the control's
          // key, as the cut CA certificate may be one the binary's OpenSSL can't load
          const control = withCa(handmadeCa(short, list), { extensions });
          const [controlReference] = await bothSign(control);
          assert.ok('certificate' in controlReference, `${name}: ${JSON.stringify(controlReference)}`);
          assertSame([controlReference, mine], createPublicKey(fixture.edKey), undefined, name);
        }
      }
      // with a later fault too, signer2 refuses for that fault (DIFFERENCES.caCutZeroLength)
      const [reference, mine] = await bothSign(withCa(handmadeCa(cut), { csr: changed(csr()) }));
      assert.ok('code' in reference && reference.code === observed.cert3, `${label}: ${JSON.stringify(reference)}`);
      assert.match(reference.message, UNREADABLE_CA);
      assert.ok('code' in mine && mine.code === 'CSR_SIGNATURE_INVALID', `${label}: ${JSON.stringify(mine)}`);
    }
    // cert3 reads the CA certificate before the details, the signal and the key, so those are later faults too: signer2
    // gives what both give for them under a CA certificate OpenSSL reads
    const encrypted = { type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'right' } as const;
    const wrong = { pem: fixture.edKey.export(encrypted) as string, passphrase: 'wrong' };
    const [, cut, short] = CUT_ZERO[0]!;
    for (const [fault, changes, key] of [
      ['a bad validity', { validity: { notBefore: 'x', notAfter: 'y' } }],
      ['bad signature options', { signature: { hash: 'md5' as 'sha256' } }],
      ['a bad serial number', { serialNumber: 'zz' }],
      ['an aborted signal', { signal: AbortSignal.abort() }],
      ['a wrong passphrase', {}, wrong],
      ...unusableKeys().map(([fault, key]): [string, object, typeof key] => [`${fault}, encrypted`, {}, key]),
      ["a signature the key can't make", { signature: { hash: 'sha384' } }],
      ['a changed CSR', { csr: changed(csr()) }],
    ] as [string, Partial<Cert3SignOptions>, Cert3SignOptions['ca']['key']?][]) {
      const under = (certificate: string) =>
        bothSign(withCa('', { ...changes, ca: { certificate, key: key ?? { pem: pem(fixture.edKey) } } }));
      const [reference, mine] = await under(handmadeCa(cut));
      assert.ok('code' in reference && reference.code === observed.cert3, `${fault}: ${JSON.stringify(reference)}`);
      assert.match(reference.message, UNREADABLE_CA, fault);
      const [alone] = await under(handmadeCa(short));
      assert.ok('code' in alone, fault);
      assert.deepEqual(mine, alone, fault);
    }
  });

  test('a long-form zero at an extnValue’s limit and a subjectKeyIdentifier OpenSSL can’t copy: both refuse, each with its text (asserted)', async () => {
    const { observed } = DIFFERENCES.caCutZeroKeyIdentifier;
    const cases: [label: string, extensions: Buffer[]][] = [
      ...['048100', '04820000', '1f048100', '248100', '3f048100', '2403048100'].map((value): [string, Buffer[]] => [
        value,
        [rawSki(value)],
      ]),
      ['0101ff, then another extension’s 048100', [ski('0101ff'), unknown('048100')]],
      ['another extension’s 048100, then 0101ff', [unknown('048100'), ski('0101ff')]],
    ];
    for (const [value, extensions] of cases) {
      for (const list of ['constructed', 'primitive'] as const) {
        const [reference, mine] = await bothSign(withCa(handmadeCa(extensions, list), { extensions: AKI }));
        assert.ok('code' in reference && reference.code === observed.cert3, `${value}: ${JSON.stringify(reference)}`);
        assert.match(reference.message, UNREADABLE_CA);
        assert.ok('code' in mine && mine.code === observed.signer2, `${value}: ${JSON.stringify(mine)}`);
        assert.match(mine.message, /subjectKeyIdentifier isn't an OCTET STRING, and OpenSSL crashes/);
      }
    }
  });

  test('a long-form zero length at its limit outside an extnValue: OpenSSL before 3.5.9 can’t load the CA certificate, signer2 signs as 3.5.9 does (asserted)', async () => {
    const { observed } = DIFFERENCES.caCutZeroLengthElsewhere;
    const oldOpenSsl = await refusesZeroLongForm();
    const caKey = createPublicKey(fixture.edKey);
    const subject = tlv(0x30, tlv(0x31, tlv(0x30, Buffer.from('0603550403', 'hex'), Buffer.from('0c8100', 'hex'))));
    for (const [label, ca, control] of [
      ['a subject value 0c8100', handmadeCa([ski('0402aabb')], 'constructed', subject), undefined],
      ['Extensions 308100', handmadeCa([], 'long-form zero'), handmadeCa([])],
    ] as const) {
      const [reference, mine] = await bothSign(withCa(ca));
      assert.ok('certificate' in mine, `${label}: ${JSON.stringify(mine)}`);
      if (!oldOpenSsl) {
        assertSame([reference, mine], caKey, undefined, label);
        continue;
      }
      assert.ok('code' in reference && reference.code === observed.cert3, `${label}: ${JSON.stringify(reference)}`);
      if (control === undefined) {
        // the issuer is the subject as sent, as OpenSSL 3.5.9 copies it. node:crypto's OpenSSL may be one that can't load
        // it either, so the signature is verified over the bytes instead of by X509Certificate
        const issued = pemToDer(mine.certificate);
        const { tbs, signature } = signedParts(issued);
        assert.ok(nodeVerify(null, tbs, caKey, signature), `${label}: signer2's certificate verifies`);
        assert.ok(Buffer.from(issued).toString('hex').includes(subject.toString('hex')), label);
      } else {
        // the same certificate as with the empty list in the short form
        const [controlReference] = await bothSign(withCa(control));
        assert.ok('certificate' in controlReference, `${label}: ${JSON.stringify(controlReference)}`);
        assertSame([controlReference, mine], caKey, undefined, label);
      }
    }
  });

  /** The CA's PEM block, its first base64 line, the rest of them, and its END line */
  const BLOCK = /^-----BEGIN CERTIFICATE-----\n(.{64})\n([\s\S]*)(-----END CERTIFICATE-----\n)$/;
  /** The CA's PEM block with its BEGIN line, or what follows it, written anew */
  const rewritten = (ca: string, write: (first: string, rest: string) => string) =>
    ca.replace(BLOCK, (_, first: string, rest: string, end: string) => `${write(first, rest)}${end}`);
  const BEGIN = '-----BEGIN CERTIFICATE-----';
  // the file `req -x509 -CA` opens is read with fgets: a NUL ends its line's text, and one that starts a line ends the
  // file. Each case is what openssl 3.5.5 and cert3 do
  const CA_FILES: [label: string, issued: boolean, damage: (ca: string) => string][] = [
    ['a line that is a NUL', false, (ca) => rewritten(ca, (first, rest) => `${BEGIN}\n\0\n${first}\n${rest}`)],
    ['a line that starts with a NUL', false, (ca) => rewritten(ca, (f, rest) => `${BEGIN}\n\0x\n${f}\n${rest}`)],
    ['a NUL before the END line', false, (ca) => rewritten(ca, (first, rest) => `${BEGIN}\n${first}\n${rest}\0\n`)],
    ['a header after a NUL', false, (ca) => rewritten(ca, (f, rest) => `${BEGIN}\n\0A: b\n\n${f}\n${rest}`)],
    ['a NUL and text after BEGIN', true, (ca) => rewritten(ca, (f, rest) => `${BEGIN}\0junk\n${f}\n${rest}`)],
    ['text after BEGIN', false, (ca) => rewritten(ca, (first, rest) => `${BEGIN}junk\n${first}\n${rest}`)],
    ['a NUL and text after a base64 line', true, (ca) => rewritten(ca, (f, rest) => `${BEGIN}\n${f}\0junk\n${rest}`)],
    [
      'a NUL and text after a base64 line under a header',
      true,
      (ca) => rewritten(ca, (first, rest) => `${BEGIN}\nA: b\n\n${first}\0junk\n${rest}`),
    ],
    ['a header of 10 bytes', true, (ca) => rewritten(ca, (f, rest) => `${BEGIN}\nA: 123456\n\n${f}\n${rest}`)],
    ['a header of 11 bytes', false, (ca) => rewritten(ca, (f, rest) => `${BEGIN}\nA: 1234567\n\n${f}\n${rest}`)],
    ['8 characters in 12 bytes', false, (ca) => rewritten(ca, (f, rest) => `${BEGIN}\néééé: a\n\n${f}\n${rest}`)],
    [
      'a header of 11 bytes, a NUL before its line feed',
      false,
      (ca) => rewritten(ca, (first, rest) => `${BEGIN}\nA: 1234567\0x\n\n${first}\n${rest}`),
    ],
    [
      'a long header line a NUL cuts to 1 byte',
      true,
      (ca) => rewritten(ca, (first, rest) => `${BEGIN}\nA\0: bcdefghijklmn\n\n${first}\n${rest}`),
    ],
    ['a block the empty pass phrase decrypts', false, (ca) => encryptedPem(pemToDer(ca), 'CERTIFICATE', '')],
    [
      // the header is at byte 47, where OpenSSL goes on reading once the block has failed (it takes the first two dashes
      // for DER of 45 bytes), which cert3 and signer2 don't do
      'a Microsoft key blob header in the block',
      false,
      (ca) => rewritten(ca, () => `${BEGIN}${' '.repeat(17)}\n\n\n\x06\x02\0\0\0\x24\0\0RSA1${'\0'.repeat(12)}\n`),
    ],
    [
      // onePem doesn't take a name with a dash for a block, OpenSSL does
      'another block inside, its name with a dash',
      false,
      (ca) => rewritten(ca, (f, rest) => `${BEGIN}x\n-----BEGIN A-B-----\n${f}\n${rest}-----END A-B-----\n`),
    ],
  ];

  test('the CA certificate’s PEM as `openssl req -x509 -CA` reads its file: issued or refused as in cert3', async () => {
    const ca = handmadeCa([ski('0402aabb')]);
    const { observed } = DIFFERENCES.unreadableCaCertificate;
    await inParallel(CA_FILES, 4, async ([label, issued, damage]) => {
      const results = await bothSign(withCa(damage(ca), { extensions: AKI }));
      const [reference, mine] = results;
      if (issued) {
        assert.ok('certificate' in reference, `${label}: ${JSON.stringify(reference)}`);
        assertSame(results, createPublicKey(fixture.edKey), undefined, label);
        return;
      }
      assert.ok('code' in reference && reference.code === observed.cert3, `${label}: ${JSON.stringify(reference)}`);
      assert.match(reference.message, UNREADABLE_CA, label);
      assert.ok('code' in mine && mine.code === observed.signer2, `${label}: ${JSON.stringify(mine)}`);
      assert.match(mine.message, /^sign certificate: ca\.certificate: /, label);
      assert.doesNotMatch(mine.message, /as DER/, label);
      if (label.includes('its name with a dash')) assert.match(mine.message, /no certificate found/, label);
    });
  });

  test(`${COUNT} CA certificates whose PEM is damaged at random: issued alike, or refused at the same step`, async (t) => {
    const corpus = seeded('ca certificate PEM');
    const ca = handmadeCa([ski('0402aabb')]);
    const seen = { issued: 0, 'refused alike': 0, 'unreadable to both': 0, 'late, by OpenSSL': 0 };
    await inParallel(Array.from({ length: COUNT }), 4, async (_, index) => {
      const random = corpus.fork(index);
      const damaged = damageCaPem(random, ca);
      // with a later fault, a CA certificate refused early is told from one that is read
      const laterFault = random.bool();
      const results = await bothSign(withCa(damaged, laterFault ? { serialNumber: '00' } : {}));
      const [reference, mine] = results;
      const label = `ca certificate PEM ${index}: ${JSON.stringify(damaged)} ${JSON.stringify(results)}`;
      if ('certificate' in reference) {
        seen.issued++;
        assertSame(results, createPublicKey(fixture.edKey), undefined, label);
      } else if (reference.message.includes("ca.certificate isn't a certificate OpenSSL reads without a passphrase")) {
        seen['unreadable to both']++;
        assert.ok('code' in mine && mine.code === DIFFERENCES.unreadableCaCertificate.observed.signer2, label);
        assert.match(mine.message, /^sign certificate: ca\.certificate: /, label);
      } else if (reference.code === 'OPENSSL_FAILED') {
        // base64 that decodes to other bytes: a certificate OpenSSL can't read, or one of another key
        seen['late, by OpenSSL']++;
        const { unreadableInput, caKeyMismatch } = DIFFERENCES;
        // cert3 says the key doesn't match for a public key OpenSSL can't load too, which signer2 calls unreadable
        const mismatch =
          reference.message.includes("isn't the private key") &&
          !('code' in mine && mine.message.includes("ca.certificate's public key isn't one OpenSSL can read"));
        const expected = mismatch ? caKeyMismatch : unreadableInput;
        assert.ok('code' in mine && mine.code === expected.observed.signer2, label);
      } else {
        seen['refused alike']++;
        assert.deepEqual(mine, reference, label);
      }
    });
    t.diagnostic(JSON.stringify(seen));
    // the readings the comparison is for are met often enough for it to mean something
    for (const kind of ['issued', 'unreadable to both'] as const)
      assert.ok(seen[kind] > COUNT / 20, `${kind}: ${seen[kind]}`);
    assert.ok(seen['late, by OpenSSL'] > 0, 'no CA certificate was refused by OpenSSL itself');
  });

  // the CA's subject as `openssl req -x509 -CA` (3.5.5 and 3.5.9) copies it into the issuer: as sent, never written again
  // as DER. The refused ones are names OpenSSL can't read
  const CA_SUBJECTS: [label: string, issued: boolean, subject: string][] = [
    ['DER', true, '3012 3110 300e 0603550403 1307 48616e64204341'],
    ['an indefinite Name', true, '3080 3110 300e 0603550403 1307 48616e64204341 0000'],
    ['a long-form length', true, '308112 3110 300e 0603550403 1307 48616e64204341'],
    ['a primitive Name', true, '1012 3110 300e 0603550403 1307 48616e64204341'],
    ['a primitive RDN', true, '3012 1110 300e 0603550403 1307 48616e64204341'],
    ['a primitive attribute', false, '3012 3110 100e 0603550403 1307 48616e64204341'],
    ['an attribute without its value', false, '3009 3107 3005 0603550403'],
    ['a SEQUENCE for the RDN', false, '3012 3010 300e 0603550403 1307 48616e64204341'],
    ['a SET for the Name', false, '3112 3110 300e 0603550403 1307 48616e64204341'],
    ['a UTF8String cut short', false, '300d 310b 3009 0603550403 0c036161'],
    ['a BMPString of an odd length', false, '300e 310c 300a 0603550403 1e03004100'],
    ['a UTF8String in pieces', true, '3016 3114 3012 0603550403 2c0b 0c0448616e64 0c03204341'],
    ['a UTF8String in pieces, indefinite', true, '3018 3116 3014 0603550403 2c80 0c0448616e64 0c03204341 0000'],
    ['a constructed UTF8String without a piece', true, '300b 3109 3007 0603550403 2c00'],
    ['a value with a long-form length', true, '3013 3111 300f 0603550403 138107 48616e64204341'],
    ['an RDN whose attributes aren’t sorted', true, '3018 3116 3009 0603550404 13026262 3009 0603550403 13026161'],
    ['an RDN whose longer attribute is first', true, '3017 3115 3009 0603550403 13026262 3008 0603550403 130163'],
    ['an empty RDN', true, '3010 3100 310c 300a 0603550403 1303616161'],
    ['an empty RDN alone', true, '3002 3100'],
    ['an empty Name', true, '3000'],
    ['an empty Name, indefinite', true, '3080 0000'],
    ['an INTEGER for the value', false, '300c 310a 3008 0603550403 020101'],
    ['a BIT STRING with unused bits set', true, '300f 310d 300b 0603550403 030407ffffff'],
    ['a BOOLEAN for the value', false, '300c 310a 3008 0603550403 010101'],
    ['a SEQUENCE for the value', true, '3010 310e 300c 0603550403 3005 0201010500'],
    ['an indefinite SEQUENCE for the value', true, '3012 3110 300e 0603550403 3080 020100 0500 0000'],
    ['a [0] for the value', false, '300d 310b 3009 0603550403 80026161'],
    ['an element after the attribute’s value', false, '3014 3112 3010 0603550403 1307 48616e64204341 0500'],
  ];

  test('the CA’s subject in every encoding OpenSSL reads: the issuer is its bytes as sent, as in cert3', async () => {
    const { observed } = DIFFERENCES.unreadableInput;
    await inParallel(CA_SUBJECTS, 4, async ([label, issued, hex]) => {
      const subject = Buffer.from(hex.replaceAll(' ', ''), 'hex');
      const [reference, mine] = await bothSign(withCa(handmadeCa([ski('0402aabb')], 'constructed', subject)));
      if (!issued) {
        assert.ok('code' in reference && reference.code === observed.cert3, `${label}: ${JSON.stringify(reference)}`);
        assert.ok('code' in mine && mine.code === observed.signer2, `${label}: ${JSON.stringify(mine)}`);
        return;
      }
      assert.ok('certificate' in reference, `${label}: ${JSON.stringify(reference)}`);
      // the whole certificate: Ed25519 signs the same bytes the same, and the harness's DER reader reads no BER issuer
      assert.deepEqual(mine, reference, label);
      assert.ok(Buffer.from(pemToDer(reference.certificate)).includes(subject), `${label}: the issuer as sent`);
    });
  });

  test('two subjectKeyIdentifiers: both copy the first', async () => {
    const ca = await caWith(
      [
        { oid: '2.5.29.14', critical: false, der: '0402aabb' },
        { oid: '1.2.3.4', critical: false, der: '0402ccdd' },
      ],
      '0603551d0e',
    );
    for (const extensions of [AKI, []]) {
      const options = signOptions({
        csr: csr(),
        ca: { certificate: ca, key: { pem: pem(fixture.edKey) } },
        extensions,
      });
      const results = await bothSign(options);
      assert.ok('certificate' in results[0], JSON.stringify(results[0]));
      assertSame(results, issuerOf(options), undefined, 'two identifiers');
      const [, mine] = results;
      assert.ok('certificate' in mine);
      if (extensions.length > 0) assert.deepEqual(extensionValues(pemToDer(mine.certificate)), ['30048002aabb']);
    }
  });

  test('a subjectKeyIdentifier that is no OCTET STRING: the same refusal, before the validity and the CSR', async () => {
    for (const der of ['0500', '30030101ff', '0101ff']) {
      const ca = await caWith([{ oid: '2.5.29.14', critical: false, der }]);
      for (const changes of [{}, { serialNumber: '00' }, { csr: changed(csr()) }]) {
        const [reference, mine] = await bothSign(
          signOptions({ csr: csr(), ca: { certificate: ca, key: { pem: pem(fixture.edKey) } }, ...changes }),
        );
        assert.ok('code' in reference && reference.code === 'INVALID_OPTION', `${der}: ${JSON.stringify(reference)}`);
        assert.match(reference.message, /subjectKeyIdentifier isn't an OCTET STRING/);
        assert.deepEqual(mine, reference);
      }
    }
  });

  test('an empty subjectKeyIdentifier counts as none: the same message, another code', async () => {
    const ca = await caWith([{ oid: '2.5.29.14', critical: false, der: '0400' }]);
    const [reference, mine] = await bothSign(
      signOptions({ csr: csr(), ca: { certificate: ca, key: { pem: pem(fixture.edKey) } }, extensions: AKI }),
    );
    assert.ok('code' in reference && 'code' in mine, JSON.stringify([reference, mine]));
    assert.equal(reference.code, 'OPENSSL_FAILED');
    assert.equal(mine.code, 'INVALID_OPTION');
    assert.equal(mine.message, reference.message);
  });
});

describe('Ed448 and SLH-DSA CA keys', () => {
  // ADR 0006 decision 8: a root, then a certificate it signs, the same as cert3's (Ed448 byte for byte, SLH-DSA verified)
  // all twelve SLH-DSA parameter sets: about 14 seconds, mostly the small (s) sets' signatures
  for (const type of [
    'ed448',
    'slh-dsa-sha2-128s',
    'slh-dsa-sha2-128f',
    'slh-dsa-sha2-192s',
    'slh-dsa-sha2-192f',
    'slh-dsa-sha2-256s',
    'slh-dsa-sha2-256f',
    'slh-dsa-shake-128s',
    'slh-dsa-shake-128f',
    'slh-dsa-shake-192s',
    'slh-dsa-shake-192f',
    'slh-dsa-shake-256s',
    'slh-dsa-shake-256f',
  ] as const) {
    test(`${type}: a root, then a certificate it signs`, async () => {
      const key = generateKeyPairSync(type as 'ed448').privateKey;
      const root = selfSignOptions(
        {
          subject: cn(type),
          extensions: [
            { name: 'basicConstraints', ca: true },
            { name: 'subjectKeyIdentifier' },
            { name: 'authorityKeyIdentifier' },
          ],
        },
        key,
      );
      const [reference, mine] = await bothSelfSign(root);
      assert.ok('certificate' in reference, `${type}: ${JSON.stringify(reference)}`);
      assertSame([reference, mine], createPublicKey(key), undefined, type);
      const options = signOptions({
        ca: { certificate: reference.certificate, key: { pem: pem(key) } },
        extensions: [{ name: 'authorityKeyIdentifier' }, { name: 'subjectKeyIdentifier' }],
      });
      const leaf = await bothSign(options);
      assert.ok('certificate' in leaf[0], `${type}: cert3 issues the leaf (${JSON.stringify(leaf[0])})`);
      assertSame(leaf, createPublicKey(key), undefined, type);
    });
  }
});

describe('order of refusals', () => {
  /**
   * A CA certificate with the fixture's Ed25519 key in which one part is replaced by these bytes: its version, its
   * notAfter, its names, its public key, its Extensions list, a field after the extensions, its outer algorithm or its
   * signature
   */
  function damagedCa(parts: {
    version?: string;
    notAfter?: string;
    name?: string;
    publicKey?: string;
    extensions?: Buffer;
    extra?: string;
    algorithm?: string;
    signature?: string;
  }): string {
    const hexOr = (value: string | undefined, otherwise: Buffer) => (value ? Buffer.from(value, 'hex') : otherwise);
    const name = hexOr(
      parts.name,
      tlv(0x30, tlv(0x31, tlv(0x30, Buffer.from('0603550403', 'hex'), tlv(0x13, Buffer.from('Hand CA'))))),
    );
    const tbs = tlv(
      0x30,
      hexOr(parts.version, Buffer.from('a003020102', 'hex')),
      Buffer.from('020101', 'hex'),
      Buffer.from('300506032b6570', 'hex'),
      name,
      tlv(
        0x30,
        tlv(0x17, Buffer.from('260101000000Z')),
        hexOr(parts.notAfter, tlv(0x17, Buffer.from('360101000000Z'))),
      ),
      name,
      hexOr(parts.publicKey, createPublicKey(fixture.edKey).export({ type: 'spki', format: 'der' })),
      tlv(0xa3, parts.extensions ?? tlv(0x30, tlv(0x30, Buffer.from('0603551d0e04040402aabb', 'hex')))),
      ...(parts.extra ? [Buffer.from(parts.extra, 'hex')] : []),
    );
    const signature = hexOr(parts.signature, tlv(0x03, Buffer.of(0), nodeSign(null, tbs, fixture.edKey)));
    return toPem(
      tlv(0x30, tbs, hexOr(parts.algorithm, Buffer.from('300506032b6570', 'hex')), signature),
      'CERTIFICATE',
    );
  }

  const changedCsr = () => {
    const der = Buffer.from(pemToDer(fixture.csr));
    der[der.length - 3]! ^= 1;
    return toPem(der, 'CERTIFICATE REQUEST');
  };

  test('an aborted signal first, after the options: ABORTED with the same message, the reason as cause', async () => {
    const controller = new AbortController();
    controller.abort(new Error('the reason'));
    const [reference, mine] = await bothSign(signOptions({ csr: changedCsr(), signal: controller.signal }));
    assert.deepEqual(mine, reference);
    assert.deepEqual(mine, { code: 'ABORTED', message: 'sign certificate: stopped by the caller' });
    await assert.rejects(certificate.sign(signOptions({ signal: controller.signal })), (error: unknown) => {
      assert.ok(error instanceof Signer2Error);
      assert.equal((error.cause as Error).message, 'the reason');
      return true;
    });
    // an option that is wrong comes first, in both
    const [invalid, mineInvalid] = await bothSign(signOptions({ serialNumber: '00', signal: controller.signal }));
    assert.equal('code' in invalid && invalid.code, 'INVALID_OPTION');
    assert.deepEqual(mineInvalid, invalid);
    const [self, mineSelf] = await bothSelfSign(selfSignOptions({ signal: controller.signal }));
    assert.deepEqual(mineSelf, self);
  });

  test('a value the string table refuses with a changed CSR: the CSR’s signature first (asserted codes)', async () => {
    const { observed } = DIFFERENCES.stringTableFirst;
    const value: Attribute = { type: '2.5.4.99', value: 'ab' };
    const [theirs, mine] = await bothSign(signOptions({ csr: changedCsr(), subject: [[value]] }));
    assert.equal('code' in theirs && theirs.code, observed.cert3, JSON.stringify(theirs));
    assert.match(openSslErrors.get(theirs) ?? '', STRING_TABLE_FAILURE);
    // the refusal of the CSR alone, which is cert3's too
    const [alone] = await bothSign(signOptions({ csr: changedCsr() }));
    assert.equal('code' in alone && alone.code, observed.signer2);
    assert.deepEqual(mine, alone);
  });

  test('a CA key that is not the certificate’s, before the CSR’s signature (asserted codes)', async () => {
    const [reference, mine] = await bothSign(
      signOptions({
        csr: changedCsr(),
        ca: { certificate: fixture.edCa, key: { pem: pem(await otherKey('ED25519')) } },
      }),
    );
    assert.ok('code' in reference && 'code' in mine, JSON.stringify([reference, mine]));
    assert.match(reference.message, /ca\.key isn't the private key of ca\.certificate/);
    assert.equal(mine.code, 'INVALID_OPTION');
    assert.match(mine.message, /ca\.key isn't the private key of the public key in ca\.certificate/);
  });

  test('the CA certificate is read before the CA key is opened, and the signature chosen for the key, as in cert3', async () => {
    const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
    const encrypted = fixture.edKey.export({
      type: 'pkcs8',
      format: 'pem',
      cipher: 'aes-256-cbc',
      passphrase: 'right',
    });
    const wrongPassphrase = { pem: encrypted as string, passphrase: 'wrong' };
    const ed448Ca = (await cert3.selfSign(selfSignOptions({}, generateKeyPairSync('ed448').privateKey))).certificate;
    const unreadable = toPem(Buffer.from('3000', 'hex'), 'CERTIFICATE');
    // the same refusal: PSS for an Ed25519 key under an EC or RSA CA certificate, a wrong passphrase before a CA
    // certificate signer2 can't read (its TBSCertificate damaged past cert3's walk) or of another key type
    for (const [label, certificateOfCa, key, signature] of [
      ['EC CA certificate, Ed25519 key, PSS', fixture.ecCa, { pem: pem(fixture.edKey) }, { padding: 'pss' }],
      ['unreadable CA certificate, wrong passphrase', damagedCa({ notAfter: '0101ff' }), wrongPassphrase, undefined],
      ['Ed448 CA certificate, wrong passphrase', ed448Ca, wrongPassphrase, undefined],
    ] as const) {
      const [reference, mine] = await bothSign(
        signOptions({
          csr: changedCsr(),
          ca: { certificate: certificateOfCa, key },
          ...(signature ? { signature } : {}),
        }),
      );
      assert.ok('code' in reference, `${label}: ${JSON.stringify(reference)}`);
      assert.deepEqual(mine, reference, label);
    }
    // a CA certificate cert3's walk can't read is refused before the key is opened, as cert3 refuses it before
    // OpenSSL runs (asserted codes)
    const unreadableCa = DIFFERENCES.unreadableCaCertificate.observed;
    const [cert3Unreadable, mineUnreadable] = await bothSign(
      signOptions({ csr: changedCsr(), ca: { certificate: unreadable, key: wrongPassphrase } }),
    );
    assert.ok(
      'code' in cert3Unreadable && cert3Unreadable.code === unreadableCa.cert3,
      JSON.stringify(cert3Unreadable),
    );
    assert.match(cert3Unreadable.message, /ca\.certificate isn't a certificate OpenSSL reads without a passphrase/);
    assert.ok('code' in mineUnreadable && mineUnreadable.code === unreadableCa.signer2, JSON.stringify(mineUnreadable));
    assert.match(mineUnreadable.message, /^sign certificate: ca\.certificate: the certificate can't be read/);
    // a signature the key makes, under another key's certificate: the key isn't the certificate's (asserted codes)
    const { observed } = DIFFERENCES.caKeyMismatch;
    const [reference, mine] = await bothSign(
      signOptions({
        csr: changedCsr(),
        ca: { certificate: fixture.edCa, key: { pem: pem(rsa) } },
        signature: { hash: 'sha384' },
      }),
    );
    assert.ok('code' in reference && reference.code === observed.cert3, JSON.stringify(reference));
    assert.ok('code' in mine && mine.code === observed.signer2, JSON.stringify(mine));
    assert.match(mine.message, /ca\.key isn't the private key of the public key in ca\.certificate/);
  });

  test('a CA certificate OpenSSL can’t read: refused where cert3 refuses it, early or late, for each kind and each later fault (asserted codes)', async () => {
    const encrypted = generateKeyPairSync('ed25519').privateKey.export({
      type: 'pkcs8',
      format: 'pem',
      cipher: 'aes-256-cbc',
      passphrase: 'right',
    }) as string;
    // a later fault of each kind: one cert3 finds before the CA key, the CA key itself, and the CSR
    const faults: [string, Partial<Cert3SignOptions>][] = [
      ['no other fault', {}],
      ['bad validity', { validity: { notBefore: '2027-01-01T00:00:00Z', notAfter: '2026-01-01T00:00:00Z' } }],
      ['wrong passphrase', {}],
      ['bad CSR', { csr: changedCsr() }],
    ];
    const hexTlv = (tag: number, ...parts: string[]) => tlv(tag, ...parts.map((part) => Buffer.from(part, 'hex')));
    const extension = (...parts: string[]) => tlv(0x30, hexTlv(0x30, ...parts));
    /** The certificate with the identifier octet of its outer value, or of its TBSCertificate, changed */
    const retagged = (ca: string, which: 'certificate' | 'TBSCertificate', identifier: number) => {
      const der = Buffer.from(pemToDer(ca));
      der[which === 'certificate' ? 0 : der.length - readTlv(der).content.length] = identifier;
      return toPem(der, 'CERTIFICATE');
    };
    // early: cert3's walk finds no certificate or TBSCertificate, an Extensions list OpenSSL 3.5.5 can't read, or a
    // first subjectKeyIdentifier OpenSSL can't copy, whatever else is wrong with the certificate
    interface Refusals {
      cert3: string;
      signer2: string;
      message: RegExp;
    }
    const unreadable = { ...DIFFERENCES.unreadableCaCertificate.observed, message: /certificate can't be read \(/ };
    const withHeader = { ...unreadable, message: /the PEM block has a header, which OpenSSL reads as encryption/ };
    const uncopyable = 'the same refusal';
    // CA certificates to sign with, but for the encryption: the empty pass phrase decrypts them, so parseCertificate
    // reads them
    const iv = '00112233445566778899AABBCCDDEEFF';
    const encryptedGoodCas = [['AES-128-CBC', 'aes-128-cbc'] as const, ...UNPADDED_CIPHERS].map(
      ([name, cipher]) =>
        [
          name,
          encryptedPem(pemToDer(damagedCa({})), 'CERTIFICATE', '', { cipher, iv, dekInfo: `${name},${iv}` }),
        ] as const,
    );
    for (const [, ca] of encryptedGoodCas) await parseCertificate(ca);
    const early: [string, string, Refusals | typeof uncopyable][] = [
      ['3000', toPem(Buffer.from('3000', 'hex'), 'CERTIFICATE'), unreadable],
      [
        'two critical flags',
        damagedCa({ extensions: extension('0603551d0e', '0101ff', '0101ff', '04040402aabb') }),
        unreadable,
      ],
      ['an extension identifier 0600', damagedCa({ extensions: extension('0600', '04040402aabb') }), unreadable],
      ['an extension without its value', damagedCa({ extensions: extension('0603551d0e') }), unreadable],
      ['a primitive certificate', retagged(damagedCa({}), 'certificate', 0x10), unreadable],
      ['an OCTET STRING for the certificate', retagged(damagedCa({}), 'certificate', 0x04), unreadable],
      ['base64 that isn’t', damagedCa({}).replace('\nM', '\n#'), unreadable],
      ['a block with another header', damagedCa({}).replace('\nM', '\nXy: 0123456\n\nM'), withHeader],
      [
        'a long-form zero ending an extnValue, notAfter a BOOLEAN',
        damagedCa({ notAfter: '0101ff', extensions: extension('06032a0304', '048100') }),
        unreadable,
      ],
      // never decrypted, though the empty pass phrase makes these bytes cert3's walk would leave to OpenSSL
      ...['AES-128-CBC', 'AES-128-CTR'].map((cipher): [string, string, Refusals] => [
        `a block encrypted with ${cipher}`,
        encryptedPem(Buffer.from('3003020101', 'hex'), 'CERTIFICATE', '', { cipher }),
        withHeader,
      ]),
      ...encryptedGoodCas.map(([name, ca]): [string, string, Refusals] => [
        `a good CA certificate encrypted with ${name}`,
        ca,
        withHeader,
      ]),
      [
        'an encrypted block of a good certificate whose subjectKeyIdentifier is 0101ff',
        encryptedPem(pemToDer(damagedCa({ extensions: extension('0603551d0e', '04030101ff') })), 'CERTIFICATE', ''),
        withHeader,
      ],
      ...(
        [
          ['notAfter a BOOLEAN', { notAfter: '0101ff' }],
          ['a field after the extensions', { extra: '0500' }],
          ['a public key NULL', { publicKey: '0500' }],
          ['a signature that is no BIT STRING', { signature: '0403000102' }],
        ] as const
      ).flatMap(([damage, parts]) =>
        ['04030101ff', '040104', '0403048100'].map((value): [string, string, typeof uncopyable] => [
          `a subjectKeyIdentifier ${value}, ${damage}`,
          damagedCa({ ...parts, extensions: extension('0603551d0e', value) }),
          uncopyable,
        ]),
      ),
    ];
    // late: damage in the TBSCertificate past cert3's walk, which OpenSSL meets after the CA key
    const late: [string, string][] = [
      ['notAfter 170100', damagedCa({ notAfter: '170100' })],
      ['notAfter a BOOLEAN', damagedCa({ notAfter: '0101ff' })],
      ['version 0200', damagedCa({ version: 'a0020200' })],
      ['a field after the extensions', damagedCa({ extra: '0500' })],
      ['a signature that is no BIT STRING', damagedCa({ signature: '0403000102' })],
      ['a signature with 9 unused bits', damagedCa({ signature: '0303090102' })],
      ['an outer algorithm without its identifier', damagedCa({ algorithm: '3000' })],
      ['a public key NULL', damagedCa({ publicKey: '0500' })],
      ['an RDN that is no SET', damagedCa({ name: '3012301030' + '0e0603550403' + '130748616e64204341' })],
      ['a BMPString of odd length', damagedCa({ name: '300e310c300a0603550403' + '1e03414141' })],
      // cert3's walk reads nothing inside a primitive TBSCertificate, so it doesn't meet the extension's fault
      [
        'a primitive TBSCertificate, an extension without its value',
        retagged(damagedCa({ extensions: extension('0603551d0e') }), 'TBSCertificate', 0x10),
      ],
    ];
    await inParallel(
      [
        ...early.map(([kind, ca, expected]) => ({ kind, ca, expected, isEarly: true })),
        ...late.map(([kind, ca]) => ({
          kind,
          ca,
          expected: { ...DIFFERENCES.unreadableInput.observed, message: unreadable.message },
          isEarly: false,
        })),
      ],
      4,
      async ({ kind, ca, expected, isEarly }) => {
        for (const [fault, changes] of faults) {
          const label = `${kind}, ${fault}`;
          const key =
            fault === 'wrong passphrase' ? { pem: encrypted, passphrase: 'wrong' } : { pem: pem(fixture.edKey) };
          const [reference, mine] = await bothSign(
            signOptions({ csr: fixture.csr, ...changes, ca: { certificate: ca, key } }),
          );
          assert.ok('code' in reference && 'code' in mine, `${label}: ${JSON.stringify([reference, mine])}`);
          if (expected === uncopyable) {
            assert.match(reference.message, /ca\.certificate's subjectKeyIdentifier isn't an OCTET STRING/, label);
            assert.deepEqual(mine, reference, label);
            continue;
          }
          // cert3 refuses what its walk can't read before the validity and the CA key; OpenSSL meets the rest after them
          const caFirst = isEarly || fault === 'no other fault' || fault === 'bad CSR';
          if (!caFirst) {
            assert.deepEqual(mine, reference, label);
            continue;
          }
          assert.equal(reference.code, expected.cert3, `${label}: ${JSON.stringify(reference)}`);
          if (isEarly)
            assert.match(reference.message, /ca\.certificate isn't a certificate OpenSSL reads without a passphrase/);
          assert.equal(mine.code, expected.signer2, `${label}: ${JSON.stringify(mine)}`);
          assert.match(mine.message, /^sign certificate: ca\.certificate: /, label);
          assert.match(mine.message, expected.message, label);
        }
      },
    );
  });

  // node-openssl-cert3's text for a CSR block OpenSSL's PEM read doesn't read
  const UNREADABLE_CSR = {
    code: 'UNREADABLE_INPUT',
    message:
      "sign certificate: csr: OpenSSL can't read the input as a CSR: pass the CSR in PEM form (-----BEGIN CERTIFICATE REQUEST-----)",
  };

  test('a CSR OpenSSL can’t read, with each other fault: its PEM block refused first, its DER last, as in cert3', async () => {
    const encrypted = generateKeyPairSync('ed25519').privateKey.export({
      type: 'pkcs8',
      format: 'pem',
      cipher: 'aes-256-cbc',
      passphrase: 'right',
    }) as string;
    const { ca } = signOptions();
    // its subjectKeyIdentifier a BOOLEAN
    const uncopyableCa = damagedCa({ extensions: tlv(0x30, tlv(0x30, Buffer.from('0603551d0e04030101ff', 'hex'))) });
    // each fault cert3 checks for after the CSR's PEM block, in its order
    const faults: [string, unknown][] = [
      ['no other fault', {}],
      ['no ca', { ca: undefined }],
      ['an unknown ca option', { ca: { ...ca, other: 1 } }],
      ['a ca.certificate that isn’t PEM', { ca: { ...ca, certificate: 'x' } }],
      ['no ca.key', { ca: { certificate: ca.certificate } }],
      ['a bad subject', { subject: 'x' }],
      ['a CA certificate OpenSSL can’t copy a key identifier from', { ca: { ...ca, certificate: uncopyableCa } }],
      ['a bad validity', { validity: { notBefore: VALIDITY.notAfter, notAfter: VALIDITY.notBefore } }],
      ['a bad signature option', { signature: { hash: 'md4' } }],
      ['a bad serial number', { serialNumber: '00' }],
      ['an aborted signal', { signal: AbortSignal.abort() }],
      ['a wrong passphrase', { ca: { ...ca, key: { pem: encrypted, passphrase: 'wrong' } } }],
    ];
    const lines = fixture.csr.trimEnd().split('\n');
    const data = (change: (all: string[]) => string[]) =>
      [lines[0], ...change(lines.slice(1, -1)), lines.at(-1), ''].join('\n');
    const damagedBlocks: [string, string][] = [
      ['base64 that isn’t', fixture.csr.replace('\nM', '\n#')],
      ['a base64 character missing', fixture.csr.replace('\nM', '\n')],
      ['no data', data(() => [])],
      ['data that decodes to nothing', data(() => ['-AAA'])],
      ['a blank line in the data', data(([first = '', ...rest]) => [first, '', ...rest])],
      ['a NUL starting a line', data(([first = '', ...rest]) => [first, '\0', ...rest])],
      // read through a buffer, the line would hold no data and the block would be read
      ['a NUL and text starting a line', data(([first = '', ...rest]) => [first, '\0junk', ...rest])],
      ['a short header', withHeader(fixture.csr, 'A: b')],
      ...HEADERS.map(([name, header]): [string, string] => [`header: ${name}`, withHeader(fixture.csr, header)]),
    ];
    const damagedDer: [string, string][] = [
      ['an empty SEQUENCE', toPem(Buffer.from('3000', 'hex'), 'CERTIFICATE REQUEST')],
      ['its last byte cut off', toPem(Buffer.from(pemToDer(fixture.csr)).subarray(0, -1), 'CERTIFICATE REQUEST')],
      ['not DER', toPem(Buffer.from('not DER'), 'NEW CERTIFICATE REQUEST')],
    ];
    const cases = [
      ...damagedBlocks.map(([kind, csr]) => ({ kind, csr, early: true })),
      ...damagedDer.map(([kind, csr]) => ({ kind, csr, early: false })),
    ];
    const { observed } = DIFFERENCES.unreadableInput;
    await inParallel(cases, 4, async ({ kind, csr, early }) => {
      for (const [fault, changes] of faults) {
        const label = `${kind}, ${fault}`;
        const [reference, mine] = await bothSign(signOptions({ csr, ...(changes as Partial<Cert3SignOptions>) }));
        assert.ok('code' in reference && 'code' in mine, `${label}: ${JSON.stringify([reference, mine])}`);
        if (early) assert.deepEqual(mine, UNREADABLE_CSR, label);
        if (early || fault !== 'no other fault') {
          assert.deepEqual(mine, reference, label);
          assert.equal(mine.message.includes(': csr: '), early, `${label}: ${mine.message}`);
          continue;
        }
        assert.equal(reference.code, observed.cert3, `${label}: ${JSON.stringify(reference)}`);
        assert.equal(mine.code, observed.signer2, `${label}: ${JSON.stringify(mine)}`);
        assert.match(mine.message, /^sign certificate: csr: the CSR can't be read \(/, label);
      }
    });
    // what cert3 checks before the CSR's PEM block comes first
    for (const csr of ['x', `${fixture.csr}${fixture.csr}`, undefined]) {
      const [reference, mine] = await bothSign(signOptions({ csr: csr! }));
      assert.match('message' in mine ? mine.message : '', /csr must be one CSR in PEM form/);
      assert.deepEqual(mine, reference);
    }
  });

  test('a CSR in DER inside a block OpenSSL’s PEM read stops in: openssl req reads it, sign refuses the block as cert3 does', async () => {
    // a CSR whose bytes are all ASCII, so the string's UTF-8 holds them as they are: no attributes, an Ed25519 key and
    // signature of 'A's
    const letters = (length: number) => Buffer.alloc(length, 'A');
    const ed25519 = tlv(0x30, Buffer.from('06032b6570', 'hex'));
    const spki = tlv(0x30, ed25519, tlv(0x03, Buffer.of(0), letters(32)));
    const info = tlv(0x30, Buffer.from('020100', 'hex'), tlv(0x30), spki);
    const der = tlv(0x30, info, ed25519, tlv(0x03, Buffer.of(0), letters(64)));
    assert.ok(der.every((byte) => byte < 0x80));
    // the NUL ends the PEM read, and the DER read goes on after its line
    const csr = `-----BEGIN CERTIFICATE REQUEST-----\n\0\n${der.toString('latin1')}\n-----END CERTIFICATE REQUEST-----\n`;
    assert.deepEqual(await opensslRead('csr', csr), der, 'openssl req');
    const [reference, mine] = await bothSign(signOptions({ csr }));
    assert.deepEqual(mine, UNREADABLE_CSR);
    assert.deepEqual(mine, reference);
  });

  test('a NUL and text at the end of a CSR’s line: the text isn’t read, and the CSR is signed as cert3 signs it', async () => {
    // read through a buffer, as a certificate is on standard input, the BEGIN and END lines would keep the text
    for (const line of [/-----BEGIN .*/, /\S+(?=\n-----END)/, /-----END .*/]) {
      const csr = fixture.csr.replace(line, (text) => `${text}\0junk`);
      const results = await bothSign(signOptions({ csr }));
      assert.ok('certificate' in results[1], `${line}: ${JSON.stringify(results)}`);
      assertSame(results, createPublicKey(fixture.edKey), undefined, String(line));
    }
  });

  test(`${COUNT} CSR blocks damaged at random: read or refused at the same step as in cert3`, async (t) => {
    const random = seeded('signer2 damaged CSR blocks');
    // a fixed CSR, so the seed makes the same blocks on every run
    const undamaged = await readFile(new URL('../parse/corpus/csr-ec.pem', import.meta.url), 'utf8');
    const { observed } = DIFFERENCES.unreadableInput;
    // the steps in their order: onePem, the PEM block, the DER, the signature
    const counts = { 'no PEM block': 0, 'block unreadable': 0, 'DER unreadable': 0, 'signature invalid': 0, issued: 0 };
    await inParallel(Array.from({ length: COUNT }), 4, async (_, index) => {
      const r = random.fork(index);
      const csr = damagedBlock(r, r.int(4) === 0 ? damagedBlock(r, undamaged) : undamaged);
      const label = `damaged CSR block ${index}: ${JSON.stringify(csr)}`;
      // with a bad serial number, only what is refused before the serial number is refused for the CSR
      const [badSerial, mineBadSerial] = await bothSign(signOptions({ csr, serialNumber: '00' }));
      assert.deepEqual(mineBadSerial, badSerial, label);
      const early = 'message' in mineBadSerial ? mineBadSerial.message : '';
      if (early === UNREADABLE_CSR.message) {
        counts['block unreadable']++;
        return;
      }
      if (early.includes('csr must be one CSR in PEM form')) {
        counts['no PEM block']++;
        return;
      }
      assert.match(early, /serialNumber/, label);
      const [reference, mine] = await bothSign(signOptions({ csr }));
      if ('code' in reference && reference.code === observed.cert3) {
        assert.ok('code' in mine && mine.code === observed.signer2, label);
        counts['DER unreadable']++;
        return;
      }
      if ('certificate' in mine) counts.issued++;
      else {
        assert.equal(mine.code, 'CSR_SIGNATURE_INVALID', label);
        counts['signature invalid']++;
      }
      assert.deepEqual(mine, reference, label);
    });
    t.diagnostic(JSON.stringify(counts));
    for (const [outcome, count] of Object.entries(counts))
      assert.ok(count > 0, `${outcome}: ${JSON.stringify(counts)}`);
  });

  test('an aborted signal before a value OpenSSL’s string table refuses: ABORTED in both', async () => {
    const subject: Subject = [[{ type: '2.5.4.99', value: '12' }]];
    const signal = AbortSignal.abort();
    const [reference, mine] = await bothSign(signOptions({ subject, signal }));
    assert.deepEqual(mine, { code: 'ABORTED', message: 'sign certificate: stopped by the caller' });
    assert.deepEqual(mine, reference);
    const [self, mineSelf] = await bothSelfSign(selfSignOptions({ subject, signal }));
    assert.equal('code' in mineSelf && mineSelf.code, 'ABORTED');
    assert.deepEqual(mineSelf, self);
  });

  test('what only OpenSSL’s command line refuses, before a later fault: signer2 refuses the later one (asserted)', async () => {
    const { observed } = DIFFERENCES.commandLineFirst;
    const derSubject = [[{ type: 'commonName', der: '0c0161' }]] as Subject;
    const encrypted = fixture.edKey.export({
      type: 'pkcs8',
      format: 'pem',
      cipher: 'aes-256-cbc',
      passphrase: 'right',
    });
    const wrong = { ca: { certificate: fixture.edCa, key: { pem: encrypted as string, passphrase: 'wrong' } } };
    const tooLong = cn('x').concat(Array(400).fill([{ type: 'title', value: 'x'.repeat(60) }]));
    const ediPartyName: GeneralName = { type: 'raw', der: EDI_PARTY_NAME };
    for (const [label, content, fault, code, message] of [
      [
        'a subject given as der, a changed CSR',
        { subject: derSubject },
        { csr: changedCsr() },
        'CSR_SIGNATURE_INVALID',
        /Create a new CSR/,
      ],
      [
        'a subject too long for the command line, a changed CSR',
        { subject: tooLong },
        { csr: changedCsr() },
        'CSR_SIGNATURE_INVALID',
        /Create a new CSR/,
      ],
      [
        'a subject given as der, a wrong passphrase',
        { subject: derSubject },
        wrong,
        'INVALID_OPTION',
        /ca\.key\.pem couldn't be read with ca\.key\.passphrase/,
      ],
      [
        'an ediPartyName, a changed CSR',
        { extensions: [san([ediPartyName])] },
        { csr: changedCsr() },
        'CSR_SIGNATURE_INVALID',
        /Create a new CSR/,
      ],
      [
        'an ediPartyName as a cRLIssuer, a changed CSR',
        { extensions: [points({ crlIssuer: [ediPartyName] })] },
        { csr: changedCsr() },
        'CSR_SIGNATURE_INVALID',
        /Create a new CSR/,
      ],
      [
        'an x400Address, a wrong passphrase',
        { extensions: [san([{ type: 'raw', der: 'a3023000' }])] },
        wrong,
        'INVALID_OPTION',
        /ca\.key\.pem couldn't be read with ca\.key\.passphrase/,
      ],
    ] as [string, Content, Partial<Cert3SignOptions>, string, RegExp][]) {
      const [reference, mine] = await bothSign(signOptions({ ...content, ...fault }));
      assert.ok('code' in reference && reference.code === observed.cert3, `${label}: ${JSON.stringify(reference)}`);
      assert.match(reference.message, /is (an \S+ )?given as der|at most 24000/);
      assert.ok('code' in mine && mine.code === code, `${label}: ${JSON.stringify(mine)}`);
      assert.match(mine.message, message);
      const [alone] = await bothSign(signOptions(fault));
      assert.deepEqual(mine, alone, `${label}: as both refuse it without the first`);
    }
    // the later fault a value OpenSSL's string table refuses, which OpenSSL confirms for the value signer2 names
    const dir = (type: string, value: string): GeneralName => ({ type: 'dirName', value: [[{ type, value }]] });
    for (const [label, changes, reason, message] of [
      [
        'a raw name, then a directory name value too long',
        { extensions: [san([{ type: 'raw', der: '820161' }, dir('1.2.643.100.1', '12345678901234')])] },
        /names\[0\] is a general name given as der/,
        /extensions\[0\]\.names\[1\]\.value\[0\]\[0\]\.value is 14 characters/,
      ],
      [
        "a directory name value that isn't ASCII and its type can't hold",
        { extensions: [san([dir('2.5.4.98', 'ÜSA')])] },
        /names\[0\]\.value\[0\]\[0\]\.value must be ASCII/,
        /extensions\[0\]\.names\[0\]\.value\[0\]\[0\]\.value has characters 2\.5\.4\.98 can't hold/,
      ],
      [
        "a directory name value that isn't ASCII and too short",
        { extensions: [san([dir('2.5.4.98', 'Ü')])] },
        /names\[0\]\.value\[0\]\[0\]\.value must be ASCII/,
        /extensions\[0\]\.names\[0\]\.value\[0\]\[0\]\.value is 1 characters/,
      ],
      [
        'a directory name value beyond U+FFFF as friendlyName',
        { extensions: [san([dir('1.2.840.113549.1.9.20', '😀')])] },
        /names\[0\]\.value\[0\]\[0\]\.value must be ASCII/,
        /OpenSSL writes it as a BMPString/,
      ],
      [
        'authorityKeyIdentifier before subjectKeyIdentifier, then a directory name value too long',
        {
          ordering: 'asGiven',
          extensions: [
            { name: 'authorityKeyIdentifier' },
            { name: 'subjectKeyIdentifier' },
            san([dir('1.2.643.100.1', '12345678901234')]),
          ],
        },
        /OpenSSL always issues after subjectKeyIdentifier/,
        /extensions\[2\]\.names\[0\]\.value\[0\]\[0\]\.value is 14 characters/,
      ],
    ] as [string, Content, RegExp, RegExp][]) {
      for (const request of [signing(changes), selfSigning(changes)]) {
        const [reference, mine] = await request.both();
        assert.ok('code' in reference && reference.code === observed.cert3, `${label}: ${JSON.stringify(reference)}`);
        assert.match(reference.message, reason, label);
        await assertOpenSslRefuses(request, mine, label);
        assert.match('code' in mine ? mine.message : '', message, label);
      }
    }
    // selfSign: a self-signed authorityKeyIdentifier alone, a wrong passphrase
    const [reference, mine] = await bothSelfSign(
      selfSignOptions({
        key: { pem: encrypted as string, passphrase: 'wrong' },
        extensions: [{ name: 'authorityKeyIdentifier' }],
      }),
    );
    assert.ok('code' in reference && reference.code === observed.cert3, JSON.stringify(reference));
    assert.match(reference.message, /list subjectKeyIdentifier too/);
    assert.ok('code' in mine && mine.code === 'INVALID_OPTION', JSON.stringify(mine));
    assert.match(mine.message, /key\.pem couldn't be read with key\.passphrase/);
  });

  test('a later fault beside what only the command line or config refuses: signer2 refuses as both do without the first (asserted)', async () => {
    const { observed } = DIFFERENCES.commandLineFirst;
    const encrypted = fixture.edKey.export({
      type: 'pkcs8',
      format: 'pem',
      cipher: 'aes-256-cbc',
      passphrase: 'right',
    }) as string;
    const wrong = { pem: encrypted, passphrase: 'wrong' };
    const unusable = unusableKeys();
    const configOnly: [name: string, content: Content, by: 'both' | 'sign' | 'selfSign'][] = [
      ['a subject given as der', { subject: [[{ type: 'title', der: '1e020041' }]] }, 'both'],
      [
        'one type written two ways',
        { subject: [[{ type: 'title', value: 'a', encoding: 'printable' }], [{ type: 'title', value: 'b' }]] },
        'both',
      ],
      ['a raw general name', { extensions: [san([{ type: 'raw', der: EDI_PARTY_NAME }])] }, 'both'],
      [
        'authorityKeyIdentifier before subjectKeyIdentifier',
        {
          ordering: 'asGiven',
          extensions: [{ name: 'authorityKeyIdentifier' }, { name: 'subjectKeyIdentifier' }],
        },
        'both',
      ],
      ['a key identifier of 2 bytes', { extensions: [{ oid: '2.5.29.14', critical: false, der: '0400' }] }, 'both'],
      ['a long subject', { subject: Array(400).fill([{ type: 'title', value: 'x'.repeat(64) }]) as Subject }, 'sign'],
      ['a self-signed authorityKeyIdentifier alone', { extensions: [{ name: 'authorityKeyIdentifier' }] }, 'selfSign'],
    ];
    const shared: [name: string, changes: Partial<Cert3SignOptions & Cert3SelfSignOptions>][] = [
      ['an aborted signal', { signal: AbortSignal.abort() }],
      ["a signature the key can't make", { signature: { hash: 'sha384' } }],
    ];
    const details: [name: string, changes: Partial<Cert3SignOptions & Cert3SelfSignOptions>][] = [
      ['a bad validity', { validity: { notBefore: 'x', notAfter: 'y' } }],
      ['bad signature options', { signature: { hash: 'md5' as 'sha256' } }],
      ['a bad serial number', { serialNumber: 'zz' }],
    ];
    /** cert3 refuses for the config, and signer2 as both do for the fault alone, each with its code where they differ */
    const laterOne = async (
      label: string,
      run: (content: Content) => Promise<[Outcome, Outcome]>,
      content: Content,
      codes?: { cert3: string; signer2: string },
    ) => {
      const [reference, mine] = await run(content);
      assert.equal('code' in reference && reference.code, observed.cert3, `${label}: ${JSON.stringify(reference)}`);
      const [referenceAlone, mineAlone] = await run({});
      assert.ok('code' in mine && 'code' in referenceAlone, `${label}: ${JSON.stringify([mine, referenceAlone])}`);
      assert.deepEqual(mine, mineAlone, label);
      assert.notDeepEqual(mine, reference, label);
      if (codes === undefined) assert.deepEqual(mine, referenceAlone, label);
      else assert.deepEqual([referenceAlone.code, mine.code], [codes.cert3, codes.signer2], label);
    };
    const { certificate: noIdentifier } = await cert3.selfSign(selfSignOptions({ subject: cn('No identifier') }));
    const noData = '-----BEGIN CERTIFICATE REQUEST-----\nMAA=\n-----END CERTIFICATE REQUEST-----\n';
    for (const [name, content, by] of configOnly) {
      if (by !== 'selfSign') {
        const ca = { certificate: fixture.edCa, key: { pem: pem(fixture.edKey) } };
        for (const [fault, changes, codes] of [
          ...shared,
          ['a wrong passphrase', { ca: { ...ca, key: wrong } }],
          ...unusable.map(([fault, key]) => [`${fault}, encrypted`, { ca: { ...ca, key } }]),
          ['a changed CSR', { csr: changedCsr() }],
          ["a CSR OpenSSL can't read", { csr: noData }, DIFFERENCES.unreadableInput.observed],
          [
            "a CA key that isn't the certificate's",
            { ca: { ...ca, key: { pem: pem(await otherKey('ED25519')) } } },
            DIFFERENCES.caKeyMismatch.observed,
          ],
        ] as [string, Partial<Cert3SignOptions>, { cert3: string; signer2: string }?][]) {
          const run = (given: Content) => bothSign(signOptions({ ...given, ...changes }));
          await laterOne(`sign: ${name}, then ${fault}`, run, content, codes);
        }
      }
      if (by !== 'sign') {
        for (const [fault, changes] of [
          ...shared,
          ['a wrong passphrase', { key: wrong }],
          ...unusable.map(([fault, key]) => [`${fault}, encrypted`, { key }]),
          // the one refusal cert3 has before the details
          ...(by === 'selfSign' ? details : []),
        ] as [string, Partial<Cert3SelfSignOptions>][]) {
          const run = (given: Content) => bothSelfSign(selfSignOptions({ ...given, ...changes }));
          await laterOne(`selfSign: ${name}, then ${fault}`, run, content);
        }
      }
    }
    // a CA certificate without a key identifier to copy, which only a request for one meets
    const ca = { certificate: noIdentifier, key: { pem: pem(fixture.edKey) } };
    const extensions: Extension[] = [{ name: 'authorityKeyIdentifier' }];
    const [reference, mine] = await bothSign(
      signOptions({ subject: [[{ type: 'title', der: '1e020041' }]], extensions, ca }),
    );
    assert.equal('code' in reference && reference.code, observed.cert3);
    assert.match('code' in mine ? mine.message : '', /ca\.certificate has no subjectKeyIdentifier/);
    const [, alone] = await bothSign(signOptions({ extensions, ca }));
    assert.deepEqual(mine, alone);
  });

  test('a CA without a key identifier, before the CSR’s signature: the same message', async () => {
    const { certificate: noIdentifier } = await cert3.selfSign(selfSignOptions({ subject: cn('No identifier') }));
    const [reference, mine] = await bothSign(
      signOptions({
        csr: changedCsr(),
        ca: { certificate: noIdentifier, key: { pem: pem(fixture.edKey) } },
        extensions: [{ name: 'authorityKeyIdentifier' }],
      }),
    );
    assert.ok('code' in reference && 'code' in mine, JSON.stringify([reference, mine]));
    assert.equal(mine.message, reference.message);
    assert.match(mine.message, /has no subjectKeyIdentifier/);
  });
});

describe("OpenSSL's string table at its bounds", () => {
  // each entry signer2 holds: its least and most characters (0: no bound), and a character it takes
  const TABLE: [string, number, number, string][] = [
    ['1.2.840.113549.1.9.7', 1, 0, 'a'],
    ['1.2.840.113549.1.9.20', 0, 0, 'a'],
    ['2.5.4.41', 1, 32768, 'n'],
    ['1.3.6.1.4.1.311.17.1', 0, 0, 'a'],
    ['1.2.643.3.131.1.1', 1, 12, '1'],
    ['1.2.643.100.1', 1, 13, '1'],
    ['1.2.643.100.3', 1, 11, '1'],
    ['2.5.4.98', 3, 3, 'A'],
    ['2.5.4.99', 3, 3, '1'],
    ['2.5.4.100', 0, 0, 'a'],
    ['1.3.6.1.5.5.7.8.9', 1, 128, 'a'],
  ];
  for (const [type, min, max, character] of TABLE) {
    test(type, async () => {
      const inside = [min, max === 0 ? 300 : max].filter((n) => n > 0);
      const outside = [min - 1, max === 0 ? 0 : max + 1].filter((n) => n > 0);
      const subject = (n: number): Subject => [[{ type, value: character.repeat(n) }]];
      const { observed } = DIFFERENCES.stringTable;
      for (const n of inside) {
        // cert3's sign puts the subject on its command line, which takes at most 24,000 characters: selfSign puts it
        // in the config, so OpenSSL's own bound for name's longest is compared there
        if (n > 20000) await sameSelfSign({ subject: subject(n) }, `${type} x${n}`);
        else await sameSign({ subject: subject(n) }, `${type} x${n}`);
      }
      for (const n of outside) {
        const [reference, mine] =
          n > 20000
            ? await bothSelfSign(selfSignOptions({ subject: subject(n) }))
            : await bothSign(signOptions({ subject: subject(n) }));
        assert.ok('code' in mine && mine.code === observed.signer2, JSON.stringify(mine));
        assert.match(mine.message, /OpenSSL's string table allows/);
        assert.ok('code' in reference && reference.code === observed.cert3, JSON.stringify(reference));
      }
    });
  }
});

describe('what signer2 refuses or reads apart from cert3 (asserted)', () => {
  test('CA keys node-pki-schema refuses to open (DSA, X25519): the same refusal', async () => {
    for (const key of [
      generateKeyPairSync('dsa', { modulusLength: 2048, divisorLength: 256 }).privateKey,
      generateKeyPairSync('x25519').privateKey,
    ]) {
      const [reference, mine] = await bothSelfSign(selfSignOptions({}, key));
      assert.ok('code' in reference, JSON.stringify(reference));
      assert.deepEqual(mine, reference);
    }
  });

  test('a wrong passphrase for the CA key: the same refusal', async () => {
    const encrypted = fixture.edKey.export({
      type: 'pkcs8',
      format: 'pem',
      cipher: 'aes-256-cbc',
      passphrase: 'right',
    });
    const [reference, mine] = await bothSign(
      signOptions({ ca: { certificate: fixture.edCa, key: { pem: encrypted as string, passphrase: 'wrong' } } }),
    );
    assert.ok('code' in reference, JSON.stringify(reference));
    assert.deepEqual(mine, reference);
  });

  test('inputs OpenSSL fails to read: UNREADABLE_INPUT, where cert3 has OPENSSL_FAILED or refuses the CA certificate first', async () => {
    const unknownKey = Buffer.from(pemToDer(fixture.edCa));
    // the CA's SubjectPublicKeyInfo algorithm becomes 1.2.3.4
    Buffer.from('302a300506032a0304', 'hex').copy(
      unknownKey,
      unknownKey.indexOf(Buffer.from('302a300506032b6570', 'hex')),
    );
    const unreadableCa = DIFFERENCES.unreadableCaCertificate.observed.cert3;
    for (const [label, changes, cert3Code, code, message] of [
      [
        'an unreadable CSR',
        { csr: toPem(Buffer.from('3000', 'hex'), 'CERTIFICATE REQUEST') },
        'OPENSSL_FAILED',
        'UNREADABLE_INPUT',
        /^sign certificate: csr: the CSR can't be read/,
      ],
      [
        'an unreadable CA certificate',
        { ca: { certificate: toPem(Buffer.from('3000', 'hex'), 'CERTIFICATE'), key: { pem: pem(fixture.edKey) } } },
        unreadableCa,
        'UNREADABLE_INPUT',
        /^sign certificate: ca\.certificate: the certificate can't be read/,
      ],
      [
        'a CA public key of an unknown type',
        { ca: { certificate: toPem(unknownKey, 'CERTIFICATE'), key: { pem: pem(fixture.edKey) } } },
        'OPENSSL_FAILED',
        'UNREADABLE_INPUT',
        /ca\.certificate's public key isn't one OpenSSL can read/,
      ],
      [
        'a CA certificate in an encrypted PEM block',
        {
          ca: {
            certificate: fixture.edCa.replace(
              '-----BEGIN CERTIFICATE-----\n',
              '-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00112233445566778899AABBCCDDEEFF\n\n',
            ),
            key: { pem: pem(fixture.edKey) },
          },
        },
        unreadableCa,
        'UNREADABLE_INPUT',
        /^sign certificate: ca\.certificate: the certificate can't be read \(the PEM block has a header/,
      ],
    ] as const) {
      const [reference, mine] = await bothSign(signOptions(changes));
      assert.ok('code' in reference && reference.code === cert3Code, `${label}: ${JSON.stringify(reference)}`);
      assert.ok('code' in mine && mine.code === code, `${label}: ${JSON.stringify(mine)}`);
      assert.match(mine.message, message);
    }
  });
});

/** The extensions' identifiers as DER in hex, in order */
function extensionOids(der: Uint8Array): string[] {
  return extensionList(der).map(([id]) => id);
}

function extensionValues(der: Uint8Array): string[] {
  return extensionList(der).map(([, value]) => value);
}

/** The extensions in order: each one's identifier as DER in hex, its value in hex, and whether it is critical */
function extensionList(der: Uint8Array): [string, string, boolean][] {
  const tbs = children(readTlv(der).content)[0]!;
  const list = children(tbs.content).find((field) => field.tag === 0xa3);
  if (list === undefined) return [];
  return children(readTlv(list.content).content).map((extension) => {
    const [id, ...rest] = children(extension.content);
    const critical = rest.length === 2 && Buffer.from(rest[0]!.bytes).toString('hex') === '0101ff';
    return [Buffer.from(id!.bytes).toString('hex'), Buffer.from(rest.at(-1)!.content).toString('hex'), critical];
  });
}

describe('options given as undefined', () => {
  for (const [name, changes] of Object.entries(UNDEFINED_FIELDS)) {
    test(`left out: ${name}`, async () => {
      await sameSign(changes, name);
      await sameSelfSign(changes, name);
      const given = selfSignOptions(changes);
      assert.deepEqual(await certificate.selfSign(given), await certificate.selfSign(withoutUndefined(given)));
    });
  }
  test('left out beside der: value, so the attribute is one given as der', async () => {
    const changes = { subject: [[{ type: 'title', der: '1e020041', value: undefined }]] as unknown as Subject };
    const [reference, mine] = await bothSelfSign(selfSignOptions(changes));
    const without = await bothSelfSign(selfSignOptions(withoutUndefined(changes)));
    assert.equal('code' in reference && reference.code, DIFFERENCES.commandLineOnly.observed.cert3);
    assert.ok('certificate' in mine, JSON.stringify(mine));
    assert.deepEqual([reference, mine], without);
  });
  for (const [name, changes] of Object.entries(NOTHING_LEFT)) {
    test(`nothing left to write: ${name}`, async () => {
      for (const [reference, mine] of [
        await bothSign(signOptions(changes)),
        await bothSelfSign(selfSignOptions(changes)),
      ]) {
        assert.ok('code' in reference && reference.code === 'INVALID_OPTION', JSON.stringify(reference));
        assert.deepEqual(mine, reference);
      }
    });
  }
});

// The raw signing forms node-pki-schema 0.2 added (its ADR 0003 decision 4)
describe('raw signing forms against cert3', () => {
  const RAW: Record<string, { subject?: Subject; extensions?: Extension[] }> = {
    'a named extension as DER': {
      extensions: [
        { oid: '2.5.29.19', critical: true, der: '30030101ff' },
        { oid: '2.5.29.15', critical: true, der: '03020186' },
        { oid: '2.5.29.37', critical: false, der: '300a06082b06010505070301' },
      ],
    },
    'key identifiers as DER': {
      extensions: [
        { oid: '2.5.29.14', critical: false, der: '0402aabb' },
        { oid: '2.5.29.35', critical: false, der: '30048002aabb' },
      ],
    },
    'a subjectAltName as DER': {
      extensions: [{ oid: '2.5.29.17', critical: false, der: '300d820b6578616d706c652e636f6d' }],
    },
    // values node-pki-schema refuses by name, and one no name gives: only bytes here
    'CA constraints as DER, with a minimum, an empty DNS name, a mask that is no prefix and a large number': {
      extensions: [
        CA,
        { oid: '2.5.29.30', critical: false, der: '301ca0143006820161800101300a87080a000000ff00ff00a10430028200' },
        { oid: '2.5.29.36', critical: true, der: '30058003010000' },
        { oid: '2.5.29.54', critical: false, der: '02020100' },
      ],
    },
    'certificatePolicies as DER': {
      extensions: [{ oid: '2.5.29.32', critical: false, der: '3008300606042a030405' }],
    },
    'a subjectKeyIdentifier as DER, copied by authorityKeyIdentifier': {
      extensions: [{ oid: '2.5.29.14', critical: false, der: '0402aabb' }, { name: 'authorityKeyIdentifier' }],
    },
  };
  for (const [name, changes] of Object.entries(RAW)) {
    for (const ordering of ['recommended', 'asGiven'] as const) {
      test(`${name}, ${ordering}`, async () => {
        await sameSign({ ...changes, ordering }, name, 'ec');
        await sameSelfSign({ ...changes, ordering }, name);
      });
    }
  }

  test('an attribute value as der no name holds: the same refusal, in the subject and in every directory name', async () => {
    for (const [der, text] of UNREADABLE_VALUES) {
      const subject: Subject = [[{ type: 'title', der }]];
      const name: GeneralName = { type: 'dirName', value: subject };
      const contents = [
        { subject },
        ...inEveryPlace(name).map((extension) => ({ extensions: [extension] })),
        { extensions: [CA, { name: 'nameConstraints', permitted: [name] } as Extension] },
      ];
      for (const changes of contents) {
        for (const [reference, mine] of [
          await bothSign(signOptions(changes)),
          await bothSelfSign(selfSignOptions(changes)),
        ]) {
          const label = JSON.stringify([changes, reference]);
          assert.ok('code' in reference && reference.code === 'INVALID_OPTION', label);
          assert.match(reference.message, text, label);
          assert.deepEqual(mine, reference, label);
        }
      }
    }
  });

  test('a self-signed authorityKeyIdentifier copying a subjectKeyIdentifier as der that isn’t an OCTET STRING: the same refusal', async () => {
    for (const der of ['0500', '30030101ff', '0c0161']) {
      const extensions: Extension[] = [{ oid: '2.5.29.14', critical: false, der }, { name: 'authorityKeyIdentifier' }];
      const [reference, mine] = await bothSelfSign(selfSignOptions({ extensions }));
      assert.ok('code' in reference && reference.code === 'INVALID_OPTION', `${der}: ${JSON.stringify(reference)}`);
      assert.deepEqual(mine, reference);
    }
  });

  test('a self-signed authorityKeyIdentifier copying each subjectKeyIdentifier form of cert3’s table: as cert3', async () => {
    await inParallel(KEY_IDENTIFIERS, 4, async ([der, expected]) => {
      const extensions: Extension[] = [{ oid: '2.5.29.14', critical: false, der }, { name: 'authorityKeyIdentifier' }];
      const options = selfSignOptions({ extensions });
      const key = keyOf((options.key as { pem: string }).pem);
      const results = await bothSelfSign(options);
      const [reference, mine] = results;
      if (expected === 'crash' || ('code' in reference && reference.message.includes('must be one DER element'))) {
        // one OpenSSL can't copy, or one node-pki-schema takes only as DER: the same refusal
        assert.ok('code' in reference && reference.code === 'INVALID_OPTION', `${der}: ${JSON.stringify(reference)}`);
        assert.deepEqual(mine, reference, der);
        return;
      }
      if (der.length <= 4) {
        // 2 bytes or less: cert3 refuses, signer2 writes it (DIFFERENCES.commandLineOnly)
        assert.ok('code' in reference && reference.code === 'INVALID_OPTION', `${der}: ${JSON.stringify(reference)}`);
        assert.match(reference.message, /2 bytes or less reads as 'none'/);
        assert.ok('certificate' in mine, `${der}: ${JSON.stringify(mine)}`);
        assertIssued(mine.certificate, key, der);
      } else {
        assert.ok('certificate' in reference, `${der}: ${JSON.stringify(reference)}`);
        assertSame(results, key, undefined, der);
      }
      // the content OpenSSL copies, or the key's hash for an empty one (OpenSSL 3.5.5 and 3.5.9 alike)
      assert.ok('certificate' in mine);
      const copied = expected === 'empty' ? keyHash(key) : Buffer.from(expected.copies, 'hex');
      const authority = tlv(0x30, tlv(0x80, copied)).toString('hex');
      assert.equal(extensionValues(pemToDer(mine.certificate)).at(-1), authority, der);
    });
  });

  test('a subjectKeyIdentifier nested deeper than OpenSSL collects, 5,000 levels: the same refusal, no stack overflow', async () => {
    const der = '24824e20' + '2480'.repeat(5000) + '0000'.repeat(5000);
    const extensions: Extension[] = [{ oid: '2.5.29.14', critical: false, der }, { name: 'authorityKeyIdentifier' }];
    const [reference, mine] = await bothSelfSign(selfSignOptions({ extensions }));
    assert.ok('code' in reference && reference.code === 'INVALID_OPTION', JSON.stringify(reference));
    assert.deepEqual(mine, reference);
    // and in a CA certificate's subjectKeyIdentifier
    const ca = await certificate.selfSign(
      selfSignOptions({
        extensions: [
          { name: 'basicConstraints', ca: true },
          { oid: '2.5.29.14', critical: false, der },
        ],
      }),
    );
    const options = signOptions({ ca: { certificate: ca.certificate, key: selfSignOptions({}).key } });
    const [signReference, signMine] = await bothSign(options);
    assert.ok('code' in signReference && signReference.code === 'INVALID_OPTION', JSON.stringify(signReference));
    assert.match(signReference.message, /subjectKeyIdentifier isn't an OCTET STRING, and OpenSSL crashes/);
    assert.deepEqual(signMine, signReference);
  });

  // what only OpenSSL's config keeps cert3 from writing, signer2 writes as given (ADR 0006 decision 6)
  test('an attribute as der: cert3 refuses, since OpenSSL makes a name from text; signer2 writes it', async () => {
    for (const subject of [
      [[{ type: 'commonName', der: '0c0161' }], [{ type: '1.2.3.4', der: '1e020041' }]],
      [
        [
          { type: 'title', der: '130162' },
          { type: 'commonName', value: 'a' },
        ],
      ],
    ] as Subject[]) {
      const options = signOptions({ subject });
      const [reference, mine] = await bothSign(options);
      assert.ok('code' in reference && reference.code === 'INVALID_OPTION', JSON.stringify(reference));
      assert.match(reference.message, /is given as der, which OpenSSL can't write in a name/);
      assert.ok('certificate' in mine, JSON.stringify(mine));
      assertIssued(mine.certificate, issuerOf(options), 'an attribute as der');
      const der = Buffer.from(pemToDer(mine.certificate));
      const raw = subject.flat().find((attribute) => 'der' in attribute) as { der: string };
      assert.ok(der.includes(Buffer.from(raw.der, 'hex')));
    }
  });

  test('a key identifier as der of 2 bytes or less: cert3 refuses, since OpenSSL reads it as none; signer2 writes it', async () => {
    const options = selfSignOptions({
      extensions: [{ oid: '2.5.29.14', critical: false, der: '0400' }, { name: 'authorityKeyIdentifier' }],
    });
    const [reference, mine] = await bothSelfSign(options);
    assert.ok('code' in reference && reference.code === 'INVALID_OPTION', JSON.stringify(reference));
    assert.match(reference.message, /2 bytes or less reads as 'none'/);
    assert.ok('certificate' in mine, JSON.stringify(mine));
    assertIssued(mine.certificate, keyOf(pem(fixture.edKey)), 'an empty identifier');
    // the empty identifier as given, and the authority's the key's hash, as with a computed subjectKeyIdentifier
    const computed = await certificate.selfSign(
      selfSignOptions({ extensions: [{ name: 'subjectKeyIdentifier' }, { name: 'authorityKeyIdentifier' }] }),
    );
    const values = extensionValues(pemToDer(mine.certificate));
    assert.equal(values[0], '0400');
    assert.equal(values[1], extensionValues(pemToDer(computed.certificate))[1]);
  });

  test('an element given as der over 64 KiB: the same refusal', async () => {
    const extensions: Extension[] = [{ oid: '1.2.3.4', critical: false, der: `0483010000${'ab'.repeat(65536)}` }];
    const [reference, mine] = await bothSelfSign(selfSignOptions({ extensions }));
    assert.ok('code' in reference && reference.code === 'INVALID_OPTION', JSON.stringify(reference));
    assert.deepEqual(mine, reference);
  });
});

// SoftHSM and pkcs11-provider are in the CI image; elsewhere the PKCS#11 tests need them installed
const softhsm = await findSoftHSM();
const skip =
  process.platform === 'win32'
    ? 'no SoftHSM on Windows'
    : 'missing' in softhsm && !process.env.CI
      ? `needs ${softhsm.missing}`
      : false;

describe('CA keys on every backend', () => {
  const options = (key: KeyObject, caCertificate: string, keyReference: unknown): Cert3SignOptions =>
    signOptions({
      ca: { certificate: caCertificate, key: keyReference as { pem: string } },
      extensions: [{ name: 'subjectKeyIdentifier' }, { name: 'authorityKeyIdentifier' }, KEY_USAGE],
    });
  const rootFor = async (key: KeyObject) =>
    (
      await cert3.selfSign(
        selfSignOptions(
          { extensions: [{ name: 'basicConstraints', ca: true }, { name: 'subjectKeyIdentifier' }] },
          key,
        ),
      )
    ).certificate;

  /** Fails unless selfSign makes the root cert3 makes with the same key as a PEM, its key identifiers included */
  async function sameRoot(key: KeyObject, given: SignerKeyReference, settings: KeySettings, signature = {}) {
    const content = selfSignOptions(
      {
        signature,
        extensions: [
          { name: 'basicConstraints', ca: true },
          { name: 'subjectKeyIdentifier' },
          { name: 'authorityKeyIdentifier' },
          { name: 'keyUsage', usages: ['keyCertSign', 'cRLSign'] },
        ],
      },
      key,
    );
    const reference = await cert3.selfSign(content);
    const mine = await certificate.selfSign({ ...content, key: given }, settings);
    assertMatchesReference(reference.certificate, mine.certificate, createPublicKey(key), choiceFor(key, signature));
  }

  test('openssl', { skip: posix ? false : 'openssl takes no PEM key on Windows' }, async () => {
    for (const kind of ['RSA-2048', 'EC-P384', 'ED25519', 'ML-DSA-44', 'RSA-PSS-2048 sha256'] as const) {
      const key = await testKey(kind);
      const ca = await rootFor(key);
      const given = options(key, ca, { pem: pem(key) });
      const reference = await cert3.sign(given);
      const mine = await certificate.sign(given, { backends: ['openssl'] });
      assertMatchesReference(reference.certificate, mine.certificate, createPublicKey(key), choiceFor(key, {}));
      const self = await certificate.selfSign(selfSignOptions({}, key), { backends: ['openssl'] });
      const selfReference = await cert3.selfSign(selfSignOptions({}, key));
      assertMatchesReference(selfReference.certificate, self.certificate, createPublicKey(key), choiceFor(key, {}));
    }
  });

  describe('PKCS#11 on SoftHSM', { skip }, () => {
    let token: Token;
    const sessions = new Pkcs11Sessions();
    before(async () => {
      if ('missing' in softhsm) throw new Error(`needs ${softhsm.missing}`);
      token = await createToken(softhsm.modulePath);
    });
    after(async () => {
      await sessions.close();
      await token.remove();
    });

    for (const backend of ['pkcs11', 'openssl-pkcs11'] as const) {
      test(backend, async () => {
        for (const [kind, signature] of [
          ['RSA-2048', {}],
          ['RSA-2048', { hash: 'sha512' }],
          ['EC-P256', {}],
          ['EC-P384', { hash: 'sha384' }],
        ] as const) {
          const key = await testKey(kind);
          const ca = await rootFor(key);
          const reference = await cert3.sign({ ...options(key, ca, { pem: pem(key) }), signature });
          const settings = { backends: [backend] as Backend[], pkcs11: sessions, environment: token.environment };
          const pkcs11 = { ...(await token.importKey(key)), pin: token.pin };
          const mine = await certificate.sign({ ...options(key, ca, { pkcs11 }), signature }, settings);
          assertMatchesReference(
            reference.certificate,
            mine.certificate,
            createPublicKey(key),
            choiceFor(key, signature),
          );
          await sameRoot(key, { pkcs11 }, settings, signature);
        }
      });
    }
  });

  test('google-kms, through the stand-in client', async () => {
    const kms = new FakeGoogleKms();
    const key = await testKey('RSA-2048');
    const ca = await rootFor(key);
    const keyVersion = kms.add(key);
    const reference = await cert3.sign(options(key, ca, { pem: pem(key) }));
    const mine = await certificate.sign(options(key, ca, { googleKms: { keyVersion } }), {
      backends: ['google-kms'],
      googleKms: () => Promise.resolve(kms),
    });
    assertMatchesReference(reference.certificate, mine.certificate, createPublicKey(key), choiceFor(key, {}));
    assert.deepEqual(kms.requests, [{ name: keyVersion, digest: 'sha256' }]);
    // signing with a CA certificate never asks for the public key, and a root needs it
    assert.deepEqual(kms.read, []);
    await sameRoot(key, { googleKms: { keyVersion } }, { googleKms: () => Promise.resolve(kms) });
    assert.deepEqual(kms.read, [keyVersion]);
    assert.equal(kms.requests.length, 2);
  });

  test('azure-key-vault, through the stand-in client', async () => {
    const vault = new FakeAzureKeyVault();
    for (const [kind, algorithm, signature] of [
      ['RSA-2048', 'PS384', { hash: 'sha384', padding: 'pss' }],
      ['EC-P384', 'ES384', { hash: 'sha384' }],
    ] as const) {
      const key = await testKey(kind);
      const ca = await rootFor(key);
      const keyId = vault.add(key);
      const reference = await cert3.sign({ ...options(key, ca, { pem: pem(key) }), signature });
      const mine = await certificate.sign(
        { ...options(key, ca, { azureKeyVault: { keyId } }), signature },
        { backends: ['azure-key-vault'], azureKeyVault: () => Promise.resolve(vault) },
      );
      const choice = choiceFor(key, signature);
      assertMatchesReference(reference.certificate, mine.certificate, createPublicKey(key), choice);
      assert.deepEqual(vault.requests.at(-1), { keyId, algorithm, bytes: 48 });
      const made = vault.requests.length;
      await sameRoot(key, { azureKeyVault: { keyId } }, { azureKeyVault: () => Promise.resolve(vault) }, signature);
      assert.equal(vault.read.at(-1), keyId);
      assert.equal(vault.requests.length, made + 1);
    }
  });

  test('a root whose public key the KMS gives is not the key’s: refused, no certificate', async () => {
    const kms = new FakeGoogleKms();
    const keyVersion = kms.add(await testKey('RSA-2048'));
    const other = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ type: 'spki', format: 'pem' });
    const client = {
      asymmetricSign: kms.asymmetricSign.bind(kms),
      getPublicKey: () => Promise.resolve([{ pem: other as string }] as [{ pem: string }]),
    };
    await assert.rejects(
      certificate.selfSign(
        { ...selfSignOptions(), key: { googleKms: { keyVersion } } },
        { googleKms: () => Promise.resolve(client) },
      ),
      (error: unknown) => error instanceof Signer2Error && error.code === 'SIGNATURE_MISMATCH',
    );
  });
});
