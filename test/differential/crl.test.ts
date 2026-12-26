// crl.create against node-openssl-cert3's, the reference (ADR 0001, ADR 0008). Each case gives both the same options and
// CA key: the TBSCertList must be the same bytes, the whole CRL too where the signature is deterministic, and OpenSSL
// must verify any other. Refusals must have the same code and message, apart from the asserted differences.
import assert from 'node:assert/strict';
import { createPublicKey, generateKeyPairSync, sign as nodeSign, type KeyObject } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { createOpenSSL } from 'node-openssl-cert3';
import type {
  CreateCrlOptions as Cert3CrlOptions,
  CrlEntry,
  CrlExtension,
  Extension,
  GeneralName,
  Subject,
} from 'node-pki-schema';
import { Pkcs11Sessions, certificate, crl, csr, type Backend, type KeySettings } from '../../src/index.ts';
import { assertSameCrl } from './compare.ts';
import { askable, randomCrl } from './crl-inputs.ts';
import { children, element, pemToDer, readTlv, signedParts } from './der.ts';
import { DIFFERENCES } from './differences.ts';
import { expectedEntries, expectedTbs, generalNames, type Reference } from './expected-crl.ts';
import { FakeAzureKeyVault } from './fake-azure-key-vault.ts';
import { FakeGoogleKms } from './fake-google-kms.ts';
import { opensslMatches } from './issuer-match.ts';
import { KEY_IDENTIFIERS } from './key-identifiers.ts';
import { SIGNING_CASES, choiceFor, otherKey, pem, testKey } from './keys.ts';
import { seeded } from './random.ts';
import { STRING_TABLE_FAILURE, TABLE_REFUSAL, assertTableRefuses, attempt, openSslErrors } from './refusals.ts';
import { createToken, findSoftHSM, type Token } from './softhsm.ts';
import { UNREADABLE_VALUES, withoutUndefined } from './inputs.ts';
import { encryptedPem, opensslRun, refusesZeroLongForm } from '../parse/helpers.ts';

const openssl = await createOpenSSL();
const COUNT = Number(process.env.SIGNER2_FUZZ_COUNT ?? 300);

const CA_VALIDITY = { notBefore: '2026-01-01T00:00:00Z', notAfter: '2036-01-01T00:00:00Z' };
const cn = (value: string): Subject => [[{ type: 'commonName', value }]];
const uri = (value: string): GeneralName => ({ type: 'uri', value });
const dirName = (value: string): GeneralName => ({ type: 'dirName', value: cn(value) });
const toHex = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex');
const fromHex = (hex: string) => new Uint8Array(Buffer.from(hex, 'hex'));

let scratch: string;
let files = 0;
/** The Ed25519 CA most cases sign with: its signatures repeat, so whole CRLs are compared */
let ca: { certificate: string; key: { pem: string } };

const SKI: Extension = { name: 'subjectKeyIdentifier' };

async function caFor(key: KeyObject, extensions: Extension[] = [SKI], subject = cn('CA')): Promise<string> {
  const { certificate: issued } = await openssl.certificate.selfSign({
    key: { pem: pem(key) },
    subject,
    validity: CA_VALIDITY,
    serialNumber: '01',
    extensions: [{ name: 'basicConstraints', ca: true }, ...extensions],
  });
  return issued;
}

before(async () => {
  scratch = await mkdtemp(join(tmpdir(), 'signer2-crl-'));
  const key = await testKey('ED25519');
  ca = { certificate: await caFor(key), key: { pem: pem(key) } };
});
after(async () => {
  await rm(scratch, { recursive: true, force: true });
});

async function file(content: string): Promise<string> {
  const path = join(scratch, `${++files}.pem`);
  await writeFile(path, content);
  return path;
}

/** Fails unless `openssl crl -verify` verifies the CRL with the CA certificate */
async function assertVerifies(crlPem: string, caCertificate: string): Promise<void> {
  const args = ['crl', '-in', await file(crlPem), '-CAfile', await file(caCertificate), '-noout', '-verify'];
  const { stderr } = await opensslRun(args, '');
  assert.match(stderr, /verify OK/);
}

const options = (changes: Partial<Cert3CrlOptions> = {}): Cert3CrlOptions => ({
  ca,
  thisUpdate: '2026-12-24T18:00:00Z',
  nextUpdate: '2027-01-24T18:00:00Z',
  number: '0a',
  entries: [],
  ...changes,
});

const entry = (serialNumber: string, changes: Partial<CrlEntry> = {}): CrlEntry => ({
  serialNumber,
  revocationDate: '2026-12-01T12:00:00Z',
  ...changes,
});

interface Refused {
  code: string;
  message: string;
  stderr?: string;
}
type Outcome = { crl: string } | Refused;

async function outcome(sign: () => Promise<{ crl: string }>): Promise<Outcome> {
  try {
    return { crl: (await sign()).crl };
  } catch (error) {
    const { code, message, stderr } = error as Refused;
    if (typeof code !== 'string') throw error;
    return { code, message, ...(stderr !== undefined && { stderr }) };
  }
}

/** cert3's outcome, then signer2's */
const both = (given: Cert3CrlOptions, settings?: KeySettings): Promise<[Outcome, Outcome]> =>
  Promise.all([outcome(() => openssl.crl.create(given)), outcome(() => crl.create(given, settings))]);

function issued(result: Outcome, label: string): string {
  assert.ok('crl' in result, `${label}: ${JSON.stringify(result)}`);
  return result.crl;
}

function refused(result: Outcome, label: string): Refused {
  assert.ok('code' in result, `${label}: issued`);
  return { code: result.code, message: result.message };
}

/** Fails unless both issue the same CRL */
async function same(changes: Partial<Cert3CrlOptions>, label = JSON.stringify(changes)): Promise<string> {
  const given = options(changes);
  const [reference, mine] = await both(given);
  const key = createPublicKey((given.ca.key as { pem: string }).pem);
  await assertSameCrl(
    issued(reference, label),
    issued(mine, label),
    choiceFor(key, given.signature ?? {}),
    label,
    (candidate) => assertVerifies(candidate, given.ca.certificate),
  );
  return issued(mine, label);
}

/** Fails unless both refuse with the same code and message */
async function sameRefusal(changes: Partial<Cert3CrlOptions>, expected?: RegExp): Promise<void> {
  const label = JSON.stringify(changes).slice(0, 300);
  const [reference, mine] = await both(options(changes));
  assert.deepEqual(refused(mine, label), refused(reference, label), label);
  if (expected) assert.match(refused(mine, label).message, expected);
}

const reference: Reference = {
  crl: async (given) => (await openssl.crl.create(given)).crl,
  certificate: async ({ subject, extensions, stringEncoding }) => {
    const { certificate: made } = await openssl.certificate.selfSign({
      key: ca.key,
      subject,
      validity: CA_VALIDITY,
      serialNumber: '01',
      ...(extensions && { extensions }),
      stringEncoding,
    });
    return pemToDer(made);
  },
};

/** Fails unless signer2's CRL is the one OpenSSL would write, put together part by part, and OpenSSL verifies it */
async function assertAsExpected(given: Cert3CrlOptions, mine: string, label: string): Promise<void> {
  assert.equal(toHex(signedParts(pemToDer(mine)).tbs), toHex(await expectedTbs(given, reference)), label);
  await assertVerifies(mine, given.ca.certificate);
}

const scope = (fields: Omit<Extract<CrlExtension, { name: 'issuingDistributionPoint' }>, 'name'>): CrlExtension => ({
  name: 'issuingDistributionPoint',
  ...fields,
});
const PARTITION = 'http://pki.example.com/partition-1.crl';

test('the result: cert3’s without its recipe', async () => {
  const { observed } = DIFFERENCES.crlResult;
  assert.deepEqual(Object.keys(await openssl.crl.create(options())).sort(), observed.cert3);
  assert.deepEqual(Object.keys(await crl.create(options())).sort(), observed.signer2);
});

describe('CRLs: signing keys', () => {
  for (const { name, kind, signature } of SIGNING_CASES) {
    test(name, async () => {
      const key = await testKey(kind);
      const made = await same({
        ca: { certificate: await caFor(key), key: { pem: pem(key) } },
        signature,
        entries: [entry('01', { reason: 'superseded' })],
        extensions: [{ name: 'authorityKeyIdentifier' }],
      });
      await assertVerifies(made, await caFor(key));
    });
  }
  for (const type of ['ed448', 'slh-dsa-sha2-128f', 'slh-dsa-shake-128f']) {
    test(type, async () => {
      const key = generateKeyPairSync(type as 'ed448').privateKey;
      await same({ ca: { certificate: await caFor(key), key: { pem: pem(key) } }, entries: [entry('01')] });
    });
  }
});

const URLS = [uri(PARTITION), uri('ldap://dc.example.com/CN=CA?certificateRevocationList')];
const EVERY_NAME: GeneralName[] = [
  ...URLS,
  { type: 'dns', value: 'Host.example.com' },
  { type: 'ip', value: '2001:db8::1' },
  { type: 'email', value: 'pki@example.com' },
  { type: 'registeredId', value: '1.2.3.4' },
  { type: 'otherName', oid: '1.3.6.1.4.1.311.20.2.3', value: { utf8: 'üser@example.com' } },
  {
    type: 'dirName',
    value: [
      [{ type: 'countryName', value: 'DE' }],
      [
        { type: 'organizationalUnitName', value: 'b' },
        { type: 'commonName', value: 'a, b=c' },
      ],
    ],
  },
];
const REASONS = [
  'unspecified',
  'keyCompromise',
  'cACompromise',
  'affiliationChanged',
  'superseded',
  'cessationOfOperation',
  'certificateHold',
] as const;

const CASES: Record<string, Partial<Cert3CrlOptions>> = {
  empty: {},
  'sorted entries, spelled with zeros and in capitals': {
    entries: ['0B', '00FF01', '01', '80', '000A', `7f${'ff'.repeat(19)}`, `00${'ff'.repeat(19)}`].map((serial) =>
      entry(serial),
    ),
  },
  'every reason but those of deltas': { entries: REASONS.map((reason, i) => entry(`0${i + 1}`, { reason })) },
  'invalidity dates': {
    entries: [
      entry('01', { reason: 'keyCompromise', invalidityDate: '2026-11-30T08:00:00Z' }),
      entry('02', { reason: 'cACompromise', invalidityDate: '0000-01-01T00:00:00Z' }),
      entry('03', { reason: 'cACompromise', invalidityDate: '9999-12-31T23:59:59Z' }),
    ],
  },
  'revocation dates at their bounds, and after thisUpdate': {
    entries: ['1950-01-01T00:00:00Z', '1999-12-31T23:59:59Z', '2000-01-01T00:00:00Z', '2049-12-31T23:59:59Z'].map(
      (revocationDate, i) => entry(`0${i + 1}`, { revocationDate }),
    ),
  },
  'times before 1950 and from it': { thisUpdate: '1949-12-31T23:59:59Z', nextUpdate: '1950-01-01T00:00:00Z' },
  'times to 2049 and after it': { thisUpdate: '2049-12-31T23:59:59Z', nextUpdate: '2050-01-01T00:00:00Z' },
  'the first and the last year': { thisUpdate: '0000-01-01T00:00:00Z', nextUpdate: '9999-12-31T23:59:59Z' },
  'number 0': { number: '00' },
  'number 80': { number: '80' },
  'the largest number': { number: `7F${'FF'.repeat(19)}` },
  'a copied key identifier': { extensions: [{ name: 'authorityKeyIdentifier' }] },
  'a given key identifier': { extensions: [{ name: 'authorityKeyIdentifier', keyIdentifier: 'A1B2' }] },
  'a partition for user certificates': {
    extensions: [{ name: 'authorityKeyIdentifier' }, scope({ fullName: URLS, onlyContainsUserCerts: true })],
    entries: [entry('01', { reason: 'keyCompromise' })],
  },
  'a partition for CA certificates': { extensions: [scope({ onlyContainsCACerts: true })] },
  'a partition for attribute certificates': { extensions: [scope({ onlyContainsAttributeCerts: true })] },
  'an indirect CRL of its own certificates': {
    extensions: [scope({ indirectCRL: true })],
    entries: [entry('01'), entry('02')],
  },
  'every name in a partition': { extensions: [scope({ fullName: EVERY_NAME })] },
  'a partition by every reason, any order': {
    extensions: [
      scope({
        onlySomeReasons: [
          'aACompromise',
          'privilegeWithdrawn',
          'certificateHold',
          'cessationOfOperation',
          'superseded',
          'affiliationChanged',
          'cACompromise',
          'keyCompromise',
        ],
      }),
    ],
  },
  'a relative name of three attributes': {
    extensions: [
      scope({
        nameRelativeToCRLIssuer: [
          { type: 'organizationalUnitName', value: 'Partition 1' },
          { type: 'commonName', value: 'x', encoding: 'printable' },
          { type: '1.2.3.4', value: 'custom' },
        ],
        onlySomeReasons: ['superseded'],
        indirectCRL: true,
      }),
    ],
    entries: [entry('01', { reason: 'superseded' })],
  },
  'false flags': {
    extensions: [scope({ fullName: URLS, onlyContainsCACerts: false, indirectCRL: false })],
  },
  'a delta CRL': {
    number: '0c',
    extensions: [{ name: 'deltaCRLIndicator', baseCrlNumber: '000A' }, { name: 'authorityKeyIdentifier' }],
    entries: [entry('05', { reason: 'removeFromCRL' }), entry('04')],
  },
  'a base number 80': { number: '0100', extensions: [{ name: 'deltaCRLIndicator', baseCrlNumber: '80' }] },
  'a delta of a partition': {
    number: '0c',
    extensions: [
      scope({ fullName: URLS, onlySomeReasons: ['keyCompromise'] }),
      { name: 'deltaCRLIndicator', baseCrlNumber: '00' },
    ],
    entries: [entry('05', { reason: 'removeFromCRL' }), entry('04', { reason: 'keyCompromise' })],
  },
  'freshestCRL with several points': {
    extensions: [{ name: 'freshestCRL', points: [{ fullName: URLS }, { fullName: EVERY_NAME }] }],
  },
  'other extensions, in the order given': {
    extensions: [
      { oid: '2.5.29.99', critical: true, der: '308000'.slice(0, 2) + '030101ff' },
      { name: 'authorityKeyIdentifier' },
      { oid: '1.3.6.1.4.1.311.21.1', critical: false, der: '020100' },
      { name: 'freshestCRL', points: [{ fullName: URLS }] },
      { oid: `2.999.${'9'.repeat(60)}`, critical: false, der: `04820100${'00'.repeat(256)}` },
      { oid: '1.2.3', critical: false, der: '0c01ff' },
    ],
  },
};

describe('CRLs: the same bytes as cert3', () => {
  for (const [label, changes] of Object.entries(CASES)) {
    test(label, async () => {
      const made = await same(changes, label);
      await assertVerifies(made, ca.certificate);
      // the entries as written by hand, so what checks them where cert3 can't is held to cert3 here
      const fields = children(readTlv(signedParts(pemToDer(made)).tbs).content);
      const written = await expectedEntries(changes.entries ?? [], fields[2]!.bytes, reference.certificate);
      const list = fields.length === 7 ? children(fields[5]!.content).map(({ bytes }) => toHex(bytes)) : [];
      assert.deepEqual(list, written.map(toHex));
    });
  }

  test('5,000 entries', async () => {
    const random = seeded('signer2 crl of many entries');
    const entries = Array.from({ length: 5000 }, (_, i) =>
      entry(
        `01${toHex(random.bytes(9))}${i.toString(16).padStart(4, '0')}`,
        i % 3 === 0 ? { reason: 'superseded' } : {},
      ),
    );
    await same({ entries, extensions: [{ name: 'authorityKeyIdentifier' }] }, '5,000 entries');
  });
});

describe('CRLs: what only `openssl ca` can’t be asked for, signer2 issues (asserted)', () => {
  const { observed } = DIFFERENCES.crlDatabaseOnly;
  const indirect = [scope({ indirectCRL: true })];
  const other = { certificateIssuer: [dirName('Other CA')] };
  const cases: [string, Partial<Cert3CrlOptions>, RegExp][] = [
    ['privilegeWithdrawn', { entries: [entry('01', { reason: 'privilegeWithdrawn' })] }, /reason privilegeWithdrawn/],
    ['aACompromise', { entries: [entry('01', { reason: 'aACompromise' })] }, /reason aACompromise/],
    [
      'a partition of reasons the database has no name for',
      {
        extensions: [scope({ fullName: URLS, onlySomeReasons: ['privilegeWithdrawn', 'aACompromise'] })],
        entries: [entry('02', { reason: 'privilegeWithdrawn' }), entry('01', { reason: 'aACompromise' })],
      },
      /entries\[1\]\.reason aACompromise/,
    ],
    [
      'an invalidity date without a reason, or with another',
      {
        entries: [
          entry('01', { invalidityDate: '2026-11-01T00:00:00Z' }),
          entry('02', { invalidityDate: '2026-11-01T00:00:00Z', reason: 'superseded' }),
        ],
      },
      /entries\[0\]\.invalidityDate needs reason/,
    ],
    [
      'revocation dates outside 1950 to 2049',
      {
        entries: ['0000-01-01T00:00:00Z', '1949-12-31T23:59:59Z', '2050-01-01T00:00:00Z', '9999-12-31T23:59:59Z'].map(
          (revocationDate, i) => entry(`0${i + 1}`, { revocationDate }),
        ),
      },
      /entries\[0\]\.revocationDate is outside 1950 to 2049/,
    ],
    [
      'certificates of other issuers',
      {
        extensions: indirect,
        entries: [
          entry('05', other),
          entry('01'),
          entry('02', { ...other, reason: 'superseded' }),
          entry('03', { certificateIssuer: EVERY_NAME }),
          entry('04'),
          entry('06', { certificateIssuer: [dirName('CA')] }),
          // the same serial number, of another issuer
          entry('02'),
        ],
      },
      /entries\[2\]\.certificateIssuer isn't supported/,
    ],
  ];
  for (const [label, changes, message] of cases) {
    test(label, async () => {
      const given = options(changes);
      const [theirs, mine] = await both(given);
      assert.equal(refused(theirs, label).code, observed.cert3);
      assert.match(refused(theirs, label).message, message);
      await assertAsExpected(given, issued(mine, label), label);
    });
  }

  const RAW: GeneralName = { type: 'raw', der: 'a3023000' };
  const names: [string, CrlExtension][] = [
    ['a raw name in a partition', scope({ fullName: [uri('x'), RAW], onlyContainsCACerts: true })],
    ['a raw name in freshestCRL', { name: 'freshestCRL', points: [{ fullName: URLS }, { fullName: [RAW] }] }],
    [
      'an otherName as der that OpenSSL would write another way',
      scope({ fullName: [{ type: 'otherName', oid: '1.2.3', value: { der: '02020001' } }] }),
    ],
    ['a directory name beyond ASCII', scope({ fullName: [dirName('Ünï 漢')] })],
    [
      'a relative name beyond ASCII',
      scope({
        nameRelativeToCRLIssuer: [{ type: 'organizationalUnitName', value: 'Ü' }],
        onlySomeReasons: ['superseded'],
      }),
    ],
    [
      'a relative name as der',
      scope({
        nameRelativeToCRLIssuer: [
          { type: 'commonName', der: '1e020041' },
          { type: 'title', value: 'b' },
        ],
      }),
    ],
    [
      'one type in two string types',
      scope({
        nameRelativeToCRLIssuer: [
          { type: 'commonName', value: 'B', encoding: 'utf8' },
          { type: 'commonName', value: 'A', encoding: 'printable' },
        ],
      }),
    ],
  ];
  for (const [label, extension] of names) {
    test(label, async () => {
      const given = options({ extensions: [{ name: 'authorityKeyIdentifier' }, extension] });
      const [theirs, mine] = await both(given);
      assert.equal(refused(theirs, label).code, DIFFERENCES.crlConfigOnly.observed.cert3);
      assert.match(refused(theirs, label).message, CONFIG_ONLY);
      await assertAsExpected(given, issued(mine, label), label);
    });
  }
});

describe('CRLs: names and fields as in certificates', () => {
  const COPY: GeneralName = { type: 'email', value: 'copy' };
  const MOVE: GeneralName = { type: 'email', value: 'move' };
  const indirect = scope({ indirectCRL: true });

  test('emails copy and move, as they are', async () => {
    await same({
      extensions: [scope({ fullName: [COPY, MOVE] }), { name: 'freshestCRL', points: [{ fullName: [MOVE, COPY] }] }],
    });
  });

  test('emails copy and move in a certificateIssuer, which only signer2 writes (asserted)', async () => {
    const given = options({ extensions: [indirect], entries: [entry('01', { certificateIssuer: [COPY, MOVE] })] });
    const [theirs, mine] = await both(given);
    assert.equal(refused(theirs, 'copy').code, DIFFERENCES.crlDatabaseOnly.observed.cert3);
    assert.match(refused(theirs, 'copy').message, /certificateIssuer isn't supported/);
    // each is an rfc822Name, [1]
    assert.ok(toHex(pemToDer(issued(mine, 'copy'))).includes('300c8104636f707981046d6f7665'));
    await assertVerifies(issued(mine, 'copy'), given.ca.certificate);
  });

  for (const [der, text] of UNREADABLE_VALUES) {
    test(`a name value given as der that not every OpenSSL reads, ${der}: refused in every place`, async () => {
      const rdn = [{ type: 'title' as const, der }];
      const name: GeneralName = { type: 'dirName', value: [rdn] };
      for (const changes of [
        { extensions: [scope({ fullName: [name] })] },
        { extensions: [scope({ nameRelativeToCRLIssuer: rdn })] },
        { extensions: [{ name: 'freshestCRL' as const, points: [{ fullName: [name] }] }] },
        { extensions: [indirect], entries: [entry('01', { certificateIssuer: [name] })] },
      ]) {
        await sameRefusal(changes, text);
      }
    });
  }

  // the signature and signal, an entry's fields and a partition's fields are left out too
  const undefinedFields: Record<string, Record<string, unknown>> = {
    'an option no CRL has': { other: undefined },
    'signature and signal': { signature: undefined, signal: undefined },
    'an entry’s fields': {
      entries: [{ ...entry('01'), reason: undefined, invalidityDate: undefined, certificateIssuer: undefined }],
    },
    'a partition’s fields': {
      extensions: [
        {
          ...scope({ fullName: [uri(PARTITION)] }),
          nameRelativeToCRLIssuer: undefined,
          onlyContainsCACerts: undefined,
          onlySomeReasons: undefined,
        },
      ],
    },
    'a relative name value with der': {
      extensions: [scope({ nameRelativeToCRLIssuer: [{ type: 'commonName', value: 'x', der: undefined }] })],
    },
    'a freshestCRL point with crlIssuer and reasons': {
      extensions: [{ name: 'freshestCRL', points: [{ fullName: URLS, crlIssuer: undefined, reasons: undefined }] }],
    },
  };
  for (const [name, changes] of Object.entries(undefinedFields)) {
    test(`given as undefined, left out: ${name}`, async () => {
      assert.equal(await same(changes, name), await same(withoutUndefined(changes), name));
    });
  }
});

// cert3's refusals of what `openssl ca`'s database, and its config, have no form for
const DATABASE_ONLY =
  /^create CRL: entries\[\d+\]\.(?:reason \w+ isn't supported: openssl ca|invalidityDate needs reason keyCompromise|revocationDate is outside 1950 to 2049|certificateIssuer isn't supported: openssl ca)/;
const CONFIG_ONLY =
  /^create CRL: extensions\[\d+\]\.(?:fullName|nameRelativeToCRLIssuer|points)\S*(?: is (?:a general name|an x400Address|an ediPartyName)? ?given as der, |\.der can't be issued in a CRL: | must be ASCII: OpenSSL reads | would be written as )/;

/** Whether cert3 refused for what only its database or config can't take */
const databaseOnly = (theirs: Outcome): boolean =>
  'code' in theirs && (DATABASE_ONLY.test(theirs.message) || CONFIG_ONLY.test(theirs.message));

/** cert3's certificate with this subject, or its refusal */
const withSubject = (subject: Subject) =>
  attempt(async () => ({
    certificate: await reference.certificate({ subject, extensions: undefined, stringEncoding: 'default' }),
  }));

const GENERAL_NAMES = new Set(['dirName', 'dns', 'email', 'ip', 'otherName', 'raw', 'registeredId', 'uri']);

/** The attributes in these options with their paths, in the order given, which is the one OpenSSL writes them in */
function attributesIn(value: unknown, path: string): [path: string, attribute: Subject[number][number]][] {
  if (Array.isArray(value)) return value.flatMap((each, i) => attributesIn(each, `${path}[${i}]`));
  if (typeof value !== 'object' || value === null) return [];
  if ('type' in value && !GENERAL_NAMES.has(String(value.type))) return [[path, value as Subject[number][number]]];
  return Object.entries(value).flatMap(([key, each]) => attributesIn(each, `${path}.${key}`));
}

/** The path of the first attribute OpenSSL's string table refuses in the CRL's extensions */
async function firstTableRefusal(given: Cert3CrlOptions): Promise<string | undefined> {
  for (const [path, attribute] of attributesIn(given.extensions, 'extensions')) {
    if (STRING_TABLE_FAILURE.test(openSslErrors.get(await withSubject([[attribute]])) ?? '')) return path;
  }
  return undefined;
}

/** What a fault of the request is, however each library says it: both refuse it, or `label` fails */
async function sameFault(given: Cert3CrlOptions, theirs: Outcome, mine: Outcome, label: string): Promise<string> {
  const [a, b] = [refused(theirs, label), refused(mine, label)];
  const known = (difference: { observed: { cert3: string; signer2: string } }) => {
    assert.deepEqual([a.code, b.code], [difference.observed.cert3, difference.observed.signer2], label);
  };
  if ('stderr' in theirs && STRING_TABLE_FAILURE.test(theirs.stderr ?? '')) {
    known(DIFFERENCES.stringTable);
    const path = await firstTableRefusal(given);
    assert.ok(b.message.startsWith(`create CRL: ${path}.value `), `${label}: OpenSSL refuses ${path}, ${b.message}`);
    await assertTableRefuses(given as object, b, false, ({ subject }) => withSubject(subject), label);
    return 'the string table';
  }
  if (a.message.includes("ca.key isn't the private key of ca.certificate")) {
    known(DIFFERENCES.caKeyMismatch);
    assert.match(b.message, /^create CRL: ca\.key isn't the private key of the public key in ca\.certificate/, label);
    return 'the CA key';
  }
  if (a.message.includes('has no subjectKeyIdentifier to copy')) {
    known(DIFFERENCES.caWithoutKeyIdentifier);
    assert.equal(b.message, a.message, label);
    return 'no key identifier';
  }
  assert.deepEqual(b, a, label);
  return 'alike';
}

/**
 * The rule of DIFFERENCES.commandLineFirst: cert3 refuses the request for what only its database or config can't take,
 * and signer2 as it refuses the same request without that, which is the fault cert3 has then too
 */
async function assertOtherFault(given: Cert3CrlOptions, mine: Outcome, label: string): Promise<string> {
  const without = askable(given);
  const [theirs, mineWithout] = await both(without);
  assert.deepEqual(refused(mine, label), refused(mineWithout, `${label}, without it`), label);
  return sameFault(without, theirs, mineWithout, label);
}

/** A fault cert3 finds after its database's and config's refusals, put in a request */
interface LaterFault {
  name: string;
  put: (given: Cert3CrlOptions) => Cert3CrlOptions;
  message: RegExp;
}

const LATER_FAULTS: LaterFault[] = [];
before(async () => {
  const key = await testKey('ED25519');
  const encrypted = { type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'right' } as const;
  const wrongPassphrase = { pem: key.export(encrypted) as string, passphrase: 'wrong' };
  const wrongKey = { pem: pem(await otherKey('ED25519')) };
  const bare = await caFor(key, []);
  const copied: CrlExtension = { name: 'authorityKeyIdentifier' };
  LATER_FAULTS.push(
    {
      name: 'an aborted signal',
      put: (given) => ({ ...given, signal: AbortSignal.abort() }),
      message: /^create CRL: stopped by the caller$/,
    },
    {
      name: 'a wrong passphrase',
      put: (given) => ({ ...given, ca: { ...ca, key: wrongPassphrase } }),
      message: /^create CRL: ca\.key\.pem couldn't be read with ca\.key\.passphrase/,
    },
    {
      name: "a hash the key can't sign with",
      put: (given) => ({ ...given, signature: { hash: 'sha256' } }),
      message: /^create CRL: signature\.hash applies only to RSA and EC keys/,
    },
    {
      name: "a padding the key can't sign with",
      put: (given) => ({ ...given, signature: { padding: 'pss' } }),
      message: /^create CRL: signature\.padding applies only to RSA keys/,
    },
    {
      name: 'another CA key',
      put: (given) => ({ ...given, ca: { ...ca, key: wrongKey } }),
      message: /^create CRL: ca\.key isn't the private key/,
    },
    {
      name: 'no key identifier to copy',
      put: (given) => ({
        ...given,
        ca: { ...ca, certificate: bare },
        extensions: [
          copied,
          ...(given.extensions ?? []).filter((each) => !('name' in each && each.name === copied.name)),
        ],
      }),
      message: /^create CRL: ca\.certificate has no subjectKeyIdentifier to copy/,
    },
  );
});

describe('CRLs: what only `openssl ca` can’t be asked for with another fault: signer2 refuses the other (asserted)', () => {
  const { observed } = DIFFERENCES.commandLineFirst;
  const relative = (value: string) => scope({ nameRelativeToCRLIssuer: [{ type: 'organizationalUnitName', value }] });
  const requests: Record<string, Partial<Cert3CrlOptions>> = {
    'a reason': { entries: [entry('01', { reason: 'privilegeWithdrawn' })] },
    'an invalidity date': { entries: [entry('01', { invalidityDate: '2026-11-01T00:00:00Z' })] },
    'a revocation date': { entries: [entry('01', { revocationDate: '2050-01-01T00:00:00Z' })] },
    'another issuer': {
      entries: [entry('01', { certificateIssuer: [dirName('Other CA')] })],
      extensions: [scope({ indirectCRL: true })],
    },
    'a relative name beyond ASCII': { extensions: [relative('Ü')] },
    'a raw name': { extensions: [scope({ fullName: [{ type: 'raw', der: 'a3023000' }] })] },
  };
  for (const [name, changes] of Object.entries(requests)) {
    test(name, async () => {
      for (const fault of LATER_FAULTS) {
        const label = `${name}, then ${fault.name}`;
        const given = fault.put(options(changes));
        const [theirs, mine] = await both(given);
        assert.equal(refused(theirs, label).code, observed.cert3, label);
        assert.ok(databaseOnly(theirs), label);
        assert.match(refused(mine, label).message, fault.message, label);
        await assertOtherFault(given, mine, label);
      }
    });
  }

  test('a value the string table refuses, beside it and as the value itself', async () => {
    const US = { type: '2.5.4.98', value: 'US' };
    const entries = [entry('01', { reason: 'aACompromise' })];
    const beside = options({ entries, extensions: [scope({ nameRelativeToCRLIssuer: [US] })] });
    const [theirs, mine] = await both(beside);
    assert.ok(databaseOnly(theirs));
    assert.equal(await assertOtherFault(beside, mine, 'beside'), 'the string table');
    // OpenSSL can't be asked for the certificateIssuer, so it is asked for its value in a relative name
    const itself = await both(
      options({
        entries: [entry('01', { certificateIssuer: [{ type: 'dirName', value: [[US]] }] })],
        extensions: [scope({ indirectCRL: true })],
      }),
    );
    assert.ok(databaseOnly(itself[0]));
    // beside a value it takes, and before another it refuses: sameFault holds signer2 to the first one's path
    const relative = options({
      extensions: [
        scope({ nameRelativeToCRLIssuer: [{ type: 'title', value: 'x' }, US] }),
        { name: 'freshestCRL', points: [{ fullName: [...URLS, { type: 'dirName', value: [[US]] }] }] },
      ],
    });
    const relativeName = await both(relative);
    assert.equal(await sameFault(relative, ...relativeName, 'itself'), 'the string table');
    const reason = (outcome: Outcome) => refused(outcome, 'itself').message.replace(/^create CRL: \S+ /, '');
    assert.match(
      refused(itself[1], 'itself').message,
      /^create CRL: entries\[0\]\.certificateIssuer\[0\]\.value\[0\]\[0\]\.value /,
    );
    assert.equal(reason(itself[1]), reason(relativeName[1]));
  });

  test('a certificate listed twice, its issuer spelled two ways: as with the issuer left out of both', async () => {
    const spelled = (encoding: 'utf8' | 'printable') => ({
      certificateIssuer: [
        { type: 'dirName' as const, value: [[{ type: 'commonName' as const, value: 'One', encoding }]] },
      ],
    });
    const extensions = [scope({ indirectCRL: true })];
    const twice = options({
      entries: [entry('02', spelled('utf8')), entry('01'), entry('02', spelled('printable'))],
      extensions,
    });
    const [theirs, mine] = await both(twice);
    assert.ok(databaseOnly(theirs));
    // the one fault askable would take out too, by its serial numbers
    const without = await both(options({ entries: [entry('02'), entry('01'), entry('02')], extensions }));
    assert.deepEqual(without[1], without[0]);
    assert.deepEqual(mine, without[0]);
    assert.match(
      refused(mine, 'twice').message,
      /entries\[2\]\.serialNumber is the serial number of entries\[0\] again/,
    );
  });
});

/** signer2's refusal of a certificate listed twice under two spellings of its issuer, by the entries' places */
const LISTED_TWICE =
  /^create CRL: entries\[(\d+)\]\.serialNumber is .+ of entries\[(\d+)\] again, from the same issuer; /;

const serialOf = ({ serialNumber }: CrlEntry) => BigInt(`0x${serialNumber}`);

/** Every two entries with one serial number */
const withOneSerialNumber = (entries: readonly CrlEntry[]): [CrlEntry, CrlEntry][] =>
  entries.flatMap((a, i) =>
    entries.slice(i + 1).flatMap((b): [CrlEntry, CrlEntry][] => (serialOf(a) === serialOf(b) ? [[a, b]] : [])),
  );

/** Whether OpenSSL takes the issuers of two entries for one: by any two directory names, else by their encoding */
async function isOneCertificate(a: CrlEntry, b: CrlEntry): Promise<boolean> {
  const issuerOf = ({ certificateIssuer = [{ type: 'dirName', value: cn('CA') }] }: CrlEntry) =>
    generalNames(certificateIssuer, reference.certificate);
  const directoryNames = (names: Uint8Array) =>
    children(readTlv(names).content).flatMap(({ tag, content }) => (tag === 0xa4 ? [content] : []));
  const [one, other] = [await issuerOf(a), await issuerOf(b)];
  if (directoryNames(one).length === 0) return toHex(one) === toHex(other);
  return directoryNames(one).some((name) => directoryNames(other).some((each) => opensslMatches(name, each)));
}

describe('CRLs: generated', () => {
  test(`${COUNT} CRLs`, async () => {
    const random = seeded('signer2 crls');
    const seen = new Map<string, number>();
    const count = (what: string) => seen.set(what, (seen.get(what) ?? 0) + 1);
    const check = async (index: number) => {
      const own = random.fork(index);
      const content = options(randomCrl(own));
      const fault = own.int(8) === 0 ? own.pick(LATER_FAULTS) : undefined;
      const given = fault === undefined ? content : fault.put(content);
      const label = `crl ${index}, ${fault?.name ?? 'no later fault'}: ${JSON.stringify({ ...content, ca: undefined })}`;
      const [theirs, mine] = await both(given);
      if ('crl' in theirs) {
        assert.equal(issued(mine, label), theirs.crl, label);
        count('issued, compared');
      } else if (!databaseOnly(theirs)) {
        // an aborted signal hides a fault of the content (DIFFERENCES.crlAbortedFirst)
        if (given.signal?.aborted) {
          assert.equal(refused(mine, label).code, 'ABORTED', label);
          count('refused, aborted');
        } else count(`refused, ${await sameFault(given, theirs, mine, label)}`);
      } else if ('crl' in mine) {
        await assertAsExpected(given, mine.crl, label);
        for (const [a, b] of withOneSerialNumber(given.entries)) {
          assert.ok(!(await isOneCertificate(a, b)), `${label}: ${JSON.stringify([a, b])} are one certificate`);
          count('two certificates with one serial number');
        }
        count('issued by signer2 only, as expected');
      } else {
        const [, later, first] = LISTED_TWICE.exec(mine.message) ?? [];
        if (later === undefined)
          count(`refused by signer2 for the other fault, ${await assertOtherFault(given, mine, label)}`);
        else {
          const [a, b] = [given.entries[Number(first)], given.entries[Number(later)]];
          assert.ok(a !== undefined && b !== undefined && serialOf(a) === serialOf(b), label);
          assert.ok(await isOneCertificate(a, b), `${label}: ${mine.message}`);
          count('listed twice');
        }
      }
    };
    let next = 0;
    // each cert3 call starts an openssl process
    const worker = async () => {
      while (next < COUNT) await check(next++);
    };
    await Promise.all(Array.from({ length: 2 }, worker));
    if (process.env.SIGNER2_FUZZ_REPORT) console.log('CRLs', Object.fromEntries(seen));
    // a generator that only makes refusals would compare nothing
    assert.ok((seen.get('issued, compared') ?? 0) * 2 > COUNT, JSON.stringify(Object.fromEntries(seen)));
    if (COUNT >= 300) {
      for (const what of [
        'issued by signer2 only, as expected',
        'listed twice',
        'two certificates with one serial number',
      ])
        assert.ok((seen.get(what) ?? 0) > 0, JSON.stringify(Object.fromEntries(seen)));
    }
  });
});

describe('CRLs: refusals', () => {
  const cases: [string, Record<string, unknown>][] = [
    ['an unknown option', { crldays: 30 }],
    ['a CA without its key', { ca: { certificate: 'x' } }],
    ['no CA', { ca: undefined }],
    ['times the wrong way round', { nextUpdate: '2026-12-24T18:00:00Z' }],
    ['a time that isn’t one', { thisUpdate: '2026-02-30T00:00:00Z' }],
    ['no number', { number: undefined }],
    ['a number of 21 bytes', { number: 'ff'.repeat(20) }],
    ['entries that are no list', { entries: {} }],
    ['a serial number of 0', { entries: [entry('00')] }],
    ['a certificate listed twice', { entries: [entry('01'), entry('0001')] }],
    ['an unknown reason', { entries: [{ ...entry('01'), reason: 'lost' }] }],
    ['a hold instruction', { entries: [{ ...entry('01'), holdInstructionCode: '1.2.840.10040.2.1' }] }],
    ['removeFromCRL outside a delta', { entries: [entry('01', { reason: 'removeFromCRL' })] }],
    ['certificateIssuer outside an indirect CRL', { entries: [entry('01', { certificateIssuer: [dirName('x')] })] }],
    [
      'a reason the partition doesn’t cover',
      { entries: [entry('01')], extensions: [scope({ onlySomeReasons: ['superseded'] })] },
    ],
    ['a partition that says nothing', { extensions: [scope({})] }],
    ['a partition with a false flag alone', { extensions: [scope({ indirectCRL: false })] }],
    ['two only flags', { extensions: [scope({ onlyContainsUserCerts: true, onlyContainsCACerts: true })] }],
    ['a full and a relative name', { extensions: [scope({ fullName: URLS, nameRelativeToCRLIssuer: cn('x')[0]! })] }],
    ['a partition not critical', { extensions: [{ ...scope({ indirectCRL: true }), critical: false }] }],
    ['a base number that isn’t lower', { extensions: [{ name: 'deltaCRLIndicator', baseCrlNumber: '0a' }] }],
    [
      'freshestCRL in a delta',
      {
        extensions: [
          { name: 'freshestCRL', points: [{ fullName: URLS }] },
          { name: 'deltaCRLIndicator', baseCrlNumber: '01' },
        ],
      },
    ],
    [
      'reasons in freshestCRL',
      { extensions: [{ name: 'freshestCRL', points: [{ fullName: URLS, reasons: ['superseded'] }] }] },
    ],
    ['a CRL number as an extension', { extensions: [{ oid: '2.5.29.20', critical: false, der: '020101' }] }],
    ['an issuingDistributionPoint as der', { extensions: [{ oid: '2.5.29.28', critical: true, der: '30038101ff' }] }],
    ['a certificate’s extension', { extensions: [{ name: 'keyUsage', usages: ['cRLSign'] }] }],
    ['an unknown hash', { signature: { hash: 'md5' } }],
    ['a signature the key can’t make', { signature: { padding: 'pss' } }],
    ['a signal that isn’t one', { signal: {} }],
  ];
  for (const [label, changes] of cases) {
    test(label, () => sameRefusal(changes));
  }

  test('a 512-bit RSA key with a hash that doesn’t fit, in a CRL, certificates and a CSR (asserted)', async () => {
    const { observed } = DIFFERENCES.smallRsaKey;
    const small = generateKeyPairSync('rsa', { modulusLength: 512 }).privateKey;
    const issuer = { certificate: await caFor(small), key: { pem: pem(small) } };
    const request = await openssl.csr.create({ key: ca.key, subject: cn('x') });
    const content = { subject: cn('x'), validity: CA_VALIDITY, serialNumber: '02' };
    const made = (issue: Promise<{ certificate: string }>) => outcome(async () => ({ crl: (await issue).certificate }));
    const asked = (make: Promise<{ csr: string }>) => outcome(async () => ({ crl: (await make).csr }));
    await same({ ca: issuer });
    for (const hash of ['sha384', 'sha512'] as const) {
      const signature = { hash };
      const self = { ...content, key: issuer.key, signature };
      const signing = { ...content, csr: request.csr, ca: issuer, signature };
      const asking = { key: issuer.key, subject: cn('x'), signature };
      for (const [label, theirs, mine] of [
        ['crl.create', ...(await both(options({ ca: issuer, signature })))],
        ['selfSign', await made(openssl.certificate.selfSign(self)), await made(certificate.selfSign(self))],
        ['sign', await made(openssl.certificate.sign(signing)), await made(certificate.sign(signing))],
        ['csr.create', await asked(openssl.csr.create(asking)), await asked(csr.create(asking))],
      ] as const) {
        assert.deepEqual([refused(theirs, label).code, refused(mine, label).code], [observed.cert3, observed.signer2]);
        assert.match(refused(mine, label).message, /^sign with node:crypto: /);
      }
    }
  });

  test('a CA key that isn’t the certificate’s (asserted codes)', async () => {
    const { observed } = DIFFERENCES.caKeyMismatch;
    const key = { pem: pem(await otherKey('ED25519')) };
    const [theirs, mine] = await both(options({ ca: { certificate: ca.certificate, key } }));
    assert.equal(refused(theirs, 'mismatch').code, observed.cert3);
    assert.equal(refused(mine, 'mismatch').code, observed.signer2);
    assert.match(refused(mine, 'mismatch').message, /^create CRL: ca\.key isn't the private key of the public key in/);
  });
});

/** The CA certificate with its first occurrence of these bytes changed, its lengths kept */
function changed(certificatePem: string, from: string, to: string): string {
  const hex = toHex(pemToDer(certificatePem));
  assert.ok(hex.includes(from) && from.length === to.length);
  const body = Buffer.from(hex.replace(from, to), 'hex')
    .toString('base64')
    .match(/.{1,64}/g);
  return `-----BEGIN CERTIFICATE-----\n${(body ?? []).join('\n')}\n-----END CERTIFICATE-----\n`;
}

describe('CRLs: the CA certificate', () => {
  const AKI: CrlExtension = { name: 'authorityKeyIdentifier' };
  const under = (certificatePem: string, extensions: CrlExtension[], rest: Partial<Cert3CrlOptions> = {}) => ({
    ca: { certificate: certificatePem, key: ca.key },
    extensions,
    ...rest,
  });

  test('every subjectKeyIdentifier form of cert3’s table: copied, none to copy or refused, and signed with when not copied', async () => {
    for (const [value, expected] of KEY_IDENTIFIERS) {
      const certificatePem = withExtensions(keyIdentifier(value));
      await same(under(certificatePem, []), `${value}, not copied`);
      await same(under(certificatePem, [{ ...AKI, keyIdentifier: '01' }]), `${value}, another given`);
      if (expected === 'crash') {
        await sameRefusal(under(certificatePem, [AKI]), /which OpenSSL can't copy into authorityKeyIdentifier; give/);
      } else if (expected === 'empty') {
        const [theirs, mine] = await both(options(under(certificatePem, [AKI])));
        assertNoKeyIdentifier(theirs, mine, value);
      } else {
        const copied = await same(under(certificatePem, [AKI]), `${value}, copied`);
        const length = (expected.copies.length / 2).toString(16).padStart(2, '0');
        assert.ok(toHex(pemToDer(copied)).includes(`80${length}${expected.copies}`), value);
      }
    }
  });

  /** The fixture's CA certificate with these extensions only, each given as DER, signed again with its key */
  const withExtensions = (...extensions: Uint8Array[]): string => withExtensionList(element(0x30, ...extensions));

  /** The same with this Extensions list */
  function withExtensionList(list: Uint8Array): string {
    const fields = children(readTlv(signedParts(pemToDer(ca.certificate)).tbs).content);
    const tbs = element(0x30, ...fields.slice(0, -1).map(({ bytes }) => bytes), element(0xa3, list));
    const signature = element(0x03, Uint8Array.of(0), nodeSign(null, tbs, ca.key.pem));
    const body = Buffer.from(element(0x30, tbs, fromHex('300506032b6570'), signature)).toString('base64');
    return `-----BEGIN CERTIFICATE-----\n${(body.match(/.{1,64}/g) ?? []).join('\n')}\n-----END CERTIFICATE-----\n`;
  }

  /** A subjectKeyIdentifier whose extnValue holds these bytes */
  const keyIdentifier = (value: string) => element(0x30, fromHex('0603551d0e'), element(0x04, fromHex(value)));

  function assertNoKeyIdentifier(theirs: Outcome, mine: Outcome, label: string): void {
    const { observed } = DIFFERENCES.caWithoutKeyIdentifier;
    const [a, b] = [refused(theirs, label), refused(mine, label)];
    assert.deepEqual([a.code, b.code], [observed.cert3, observed.signer2], label);
    assert.match(a.message, /ca\.certificate has no subjectKeyIdentifier to copy/, label);
    assert.equal(b.message, a.message, label);
  }

  test('no subjectKeyIdentifier to copy: the same message, another code (asserted)', async () => {
    const bare = await caFor(await testKey('ED25519'), []);
    const [theirs, mine] = await both(options(under(bare, [AKI])));
    assertNoKeyIdentifier(theirs, mine, 'none');
    await same(under(bare, []));
  });

  /** An extension with this whole extnValue */
  const rawExtension = (oid: string, extnValue: string) => element(0x30, fromHex(oid), fromHex(extnValue));
  const UNKNOWN = '06032a0304';
  const UNREADABLE_CA = /^create CRL: ca\.certificate isn't a certificate OpenSSL reads without a passphrase/;
  /** An authorityKeyIdentifier that copies the CA certificate's, one that is given another, and none */
  const COPIES: [label: string, copied: boolean, extensions: CrlExtension[]][] = [
    ['copied', true, [AKI]],
    ['another given', false, [{ ...AKI, keyIdentifier: '01' }]],
    ['no authorityKeyIdentifier', false, []],
  ];
  /** Faults that come after the CA certificate's check */
  const LATER: Partial<Cert3CrlOptions>[] = [
    { signature: { hash: 'md5' as 'sha256' } },
    { signature: { hash: 'sha256' } },
    { signal: AbortSignal.abort() },
  ];

  test('an extnValue with a long-form zero length at its limit: cert3 refuses the CA certificate, signer2 signs (asserted)', async () => {
    const { observed } = DIFFERENCES.caCutZeroLength;
    for (const value of ['048100', '04820000', '248100']) {
      for (const [copies, , extensions] of COPIES) {
        const label = `${value}, ${copies}`;
        const cut = withExtensions(rawExtension(UNKNOWN, value), keyIdentifier('0402aabb'));
        const [theirs, mine] = await both(options(under(cut, extensions)));
        assert.equal(refused(theirs, label).code, observed.cert3, label);
        assert.match(refused(theirs, label).message, UNREADABLE_CA);
        // nothing of that extension is in the CRL, so it is cert3's CRL for the same length in the short form
        const short = withExtensions(rawExtension(UNKNOWN, '0400'), keyIdentifier('0402aabb'));
        assert.equal(issued(mine, label), (await openssl.crl.create(options(under(short, extensions)))).crl, label);
        // with a later fault too, signer2 refuses for that fault
        for (const later of LATER) {
          const [, withLater] = await both(options(under(cut, extensions, later)));
          const [alone] = await both(options(under(short, extensions, later)));
          assert.deepEqual(refused(withLater, label), refused(alone, label), label);
        }
      }
    }
  });

  test('such a length and a subjectKeyIdentifier OpenSSL can’t copy: refused in both where it is copied, each with its text (asserted)', async () => {
    const SKI_OID = '0603551d0e';
    for (const [name, extensions] of [
      ['the subjectKeyIdentifier’s own', [rawExtension(SKI_OID, '048100')]],
      ['another extension’s', [keyIdentifier('0101ff'), rawExtension(UNKNOWN, '048100')]],
    ] as const) {
      for (const [copies, copied, given] of COPIES) {
        const label = `${name}, ${copies}`;
        const [theirs, mine] = await both(options(under(withExtensions(...extensions), given)));
        const { observed } = copied ? DIFFERENCES.caCutZeroKeyIdentifier : DIFFERENCES.caCutZeroLength;
        assert.equal(refused(theirs, label).code, observed.cert3, label);
        assert.match(refused(theirs, label).message, UNREADABLE_CA);
        assert.equal('crl' in mine ? 'issued' : mine.code, observed.signer2, label);
        if (copied) assert.match(refused(mine, label).message, /which OpenSSL can't copy into authorityKeyIdentifier/);
      }
    }
  });

  test('such a length outside an extnValue: OpenSSL before 3.5.9 can’t load the CA certificate, signer2 signs (asserted)', async () => {
    const certificatePem = withExtensionList(fromHex('308100'));
    const [theirs, mine] = await both(options(under(certificatePem, [])));
    if (await refusesZeroLongForm())
      assert.equal(refused(theirs, 'old').code, DIFFERENCES.caCutZeroLengthElsewhere.observed.cert3);
    else assert.equal(issued(theirs, 'new'), issued(mine, 'new'));
    assert.equal(issued(mine, '308100'), (await openssl.crl.create(options(under(withExtensions(), [])))).crl);
  });

  test('a name in other string types, several attributes, and no name at all: copied byte for byte', async () => {
    const key = await testKey('ED25519');
    for (const subject of [
      [],
      [
        [{ type: 'countryName' as const, value: 'DE' }],
        [
          { type: 'organizationName' as const, value: 'Ünï' },
          { type: 'commonName' as const, value: 'x', encoding: 'printable' as const },
        ],
      ],
    ]) {
      await same(under(await caFor(key, [SKI], subject), [AKI]));
    }
  });

  test('one that can’t be read, with each fault that comes before or after: refused where cert3 refuses it (asserted codes)', async () => {
    const encrypted = (await testKey('ED25519')).export({
      type: 'pkcs8',
      format: 'pem',
      cipher: 'aes-256-cbc',
      passphrase: 'right',
    });
    const wrong = { pem: encrypted as string, passphrase: 'wrong' };
    const uncopyable = await caFor(await testKey('ED25519'), [{ oid: '2.5.29.14', critical: false, der: '0101ff' }]);
    // a notAfter that is a BOOLEAN, which cert3's walk leaves to OpenSSL
    const [time, bool] = ['170d', '010d'].map((tag) => `${tag}${toHex(Buffer.from('360101000000Z'))}`) as [
      string,
      string,
    ];
    const encryptedCa = (passphrase: string, cipher?: string) =>
      encryptedPem(pemToDer(ca.certificate), 'CERTIFICATE', passphrase, { ...(cipher && { cipher }) });
    type Place = 'early' | 'late' | 'early where copied';
    const damaged: [label: string, certificatePem: string, place: Place][] = [
      // the identifier of an extension 0600, which cert3's walk finds
      ['found by the walk', changed(ca.certificate, '0603551d0e', '0600551d0e'), 'early'],
      ['encrypted', encryptedCa('secret'), 'early'],
      // `openssl ca` tries this one
      ['encrypted with the empty passphrase', encryptedCa(''), 'early'],
      ['the same in counter mode', encryptedCa('', 'AES-128-CTR'), 'early'],
      ['left to OpenSSL', changed(ca.certificate, time, bool), 'late'],
      ['left to OpenSSL, with a key identifier it can’t copy', changed(uncopyable, time, bool), 'early where copied'],
    ];
    const before: Partial<Cert3CrlOptions>[] = [
      { number: 'x' },
      { entries: [entry('00')] },
      { entries: [entry('01'), entry('0001')] },
      { extensions: [{ oid: 'x', critical: false, der: '0500' }] },
    ];
    const later: Partial<Cert3CrlOptions>[] = [
      { signature: { hash: 'md5' as 'sha256' } },
      { signature: { hash: 'sha256' } },
      { ca: { certificate: '', key: wrong } },
    ];
    for (const [name, certificatePem, place] of damaged) {
      for (const [copies, copied, extensions] of COPIES) {
        const early = place === 'early' || (place === 'early where copied' && copied);
        const label = `${name}, ${copies}`;
        const withFault = async (fault: Partial<Cert3CrlOptions>) => {
          const key = fault.ca?.key ?? ca.key;
          const outcomes = await both(options({ extensions, ...fault, ca: { certificate: certificatePem, key } }));
          return outcomes.map((each) => refused(each, `${label}, ${JSON.stringify(fault)}`)) as [Refused, Refused];
        };
        const [theirs, mine] = await withFault({});
        if (place === 'early where copied' && copied) {
          assert.match(theirs.message, /which OpenSSL can't copy into authorityKeyIdentifier/, label);
          assert.deepEqual(mine, theirs, label);
        } else {
          const { observed } = early ? DIFFERENCES.unreadableCaCertificate : DIFFERENCES.unreadableInput;
          assert.deepEqual([theirs.code, mine.code], [observed.cert3, observed.signer2], `${label}: ${theirs.message}`);
          if (early) assert.match(theirs.message, UNREADABLE_CA, label);
          assert.match(mine.message, /^create CRL: ca\.certificate: the certificate can't be read/, label);
        }
        for (const fault of before) {
          const [a, b] = await withFault(fault);
          assert.deepEqual(b, a, label);
          assert.notDeepEqual(a, theirs, label);
        }
        for (const fault of later) {
          const [a, b] = await withFault(fault);
          if (early) assert.deepEqual([a, b], [theirs, mine], label);
          else {
            assert.deepEqual(b, a, label);
            assert.notDeepEqual(a, theirs, label);
          }
        }
        // what only the database can't take comes after the check, and is no fault for signer2
        const [a, b] = await withFault({ entries: [entry('01', { reason: 'aACompromise' })] });
        assert.deepEqual(b, mine, label);
        if (early) assert.deepEqual(a, theirs, label);
        else assert.match(a.message, DATABASE_ONLY, label);
        // so does one certificate under two spellings of its issuer, which signer2 refuses itself
        const twice = ['CA', 'ca'].map((value) =>
          entry('01', { certificateIssuer: [{ type: 'dirName', value: [[{ type: 'commonName', value }]] }] }),
        );
        const [c, d] = await withFault({ entries: twice, extensions: [...extensions, scope({ indirectCRL: true })] });
        if (early) assert.deepEqual([c, d], [theirs, mine], label);
        else {
          assert.match(c.message, DATABASE_ONLY, label);
          assert.match(d.message, LISTED_TWICE, label);
        }
      }
    }
  });
});

describe('CRLs: the order of refusals', () => {
  test('each fault before every later one, as in cert3', async () => {
    const key = await testKey('ED25519');
    const encrypted = key.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'right' });
    const bare = await caFor(key, []);
    const uncopyable = await caFor(key, [{ oid: '2.5.29.14', critical: false, der: '0101ff' }]);
    // a request with every fault, and each one put right in turn
    const faults: [what: RegExp, fix: (given: Record<string, unknown>) => void][] = [
      [/no option "extra"/, (given) => delete given.extra],
      [/^create CRL: ca has no option "extra"/, (given) => delete (given.ca as { extra?: string }).extra],
      [
        /ca\.certificate must be one certificate/,
        (given) => ((given.ca as { certificate: string }).certificate = uncopyable),
      ],
      [
        /ca\.key\.passphrase/,
        (given) => ((given.ca as { key: unknown }).key = { pem: encrypted, passphrase: 'wrong' }),
      ],
      [/thisUpdate/, (given) => (given.thisUpdate = '2026-12-24T18:00:00Z')],
      [/^create CRL: number/, (given) => (given.number = '0a')],
      [
        /extensions\[1\]\.oid/,
        (given) => (given.extensions = [{ name: 'authorityKeyIdentifier' }, scope({ nameRelativeToCRLIssuer: US })]),
      ],
      [/entries\[0\]\.serialNumber/, (given) => (given.entries = [])],
      [/isn't an OCTET STRING/, (given) => ((given.ca as { certificate: string }).certificate = bare)],
      [
        /signature\.hash/,
        (given) => {
          given.signature = { padding: 'pss' };
          // signer2 looks at the signal before the content (the test below)
          given.signal = AbortSignal.abort();
        },
      ],
      [/stopped by the caller/, (given) => delete given.signal],
      [/passphrase/, (given) => ((given.ca as { key: unknown }).key = { pem: pem(wrongKey) })],
      [/^create CRL: signature\.padding applies only to RSA keys/, (given) => delete given.signature],
    ];
    const US = [{ type: '2.5.4.98', value: 'US' }];
    const wrongKey = await otherKey('ED25519');
    const given: Record<string, unknown> = {
      extra: 1,
      ca: { certificate: 'x', key: { pem: encrypted, passphrase: '' }, extra: 'x' },
      thisUpdate: 'x',
      nextUpdate: '2027-01-24T18:00:00Z',
      number: 'x',
      entries: [{ serialNumber: 'x' }],
      extensions: [{ name: 'authorityKeyIdentifier' }, { oid: 'x' }],
      signature: { hash: 'md5' },
    };
    for (const [what, fix] of faults) {
      await sameRefusal(given, what);
      fix(given);
    }
    // the rest OpenSSL refuses, so the codes differ: the key, then a name's value, then no key identifier to copy
    for (const [theirMessage, myMessage, fix] of [
      [
        /isn't the private key of ca\.certificate/,
        /isn't the private key of/,
        () => (given.ca = { certificate: bare, key: ca.key }),
      ],
      [/OpenSSL exited/, TABLE_REFUSAL, () => (given.extensions = [{ name: 'authorityKeyIdentifier' }])],
      [/no subjectKeyIdentifier to copy/, /no subjectKeyIdentifier to copy/, () => delete given.extensions],
    ] as const) {
      const [theirs, mine] = await both(options(given));
      assert.deepEqual(
        [refused(theirs, 'theirs').code, refused(mine, 'mine').code],
        ['OPENSSL_FAILED', 'INVALID_OPTION'],
      );
      assert.match(refused(theirs, 'theirs').message, theirMessage);
      assert.match(refused(mine, 'mine').message, myMessage);
      fix();
    }
    await same(given);
  });

  test('a signal already aborted comes before a fault in the content (asserted)', async () => {
    const { observed } = DIFFERENCES.crlAbortedFirst;
    const uncopyable = await caFor(await testKey('ED25519'), [{ oid: '2.5.29.14', critical: false, der: '0101ff' }]);
    const contents: Partial<Cert3CrlOptions>[] = [
      { number: 'x' },
      { ca: { ...ca, certificate: encryptedPem(pemToDer(ca.certificate), 'CERTIFICATE', '') } },
      { entries: [entry('00')] },
      { signature: { hash: 'md5' as 'sha256' } },
      { ca: { ...ca, certificate: uncopyable }, extensions: [{ name: 'authorityKeyIdentifier' }] },
    ];
    for (const changes of contents) {
      const [theirs, mine] = await both(options({ ...changes, signal: AbortSignal.abort() }));
      const label = JSON.stringify(changes);
      assert.deepEqual([refused(theirs, label).code, refused(mine, label).code], [observed.cert3, observed.signer2]);
      // the fault cert3 has without the signal
      assert.deepEqual(refused(theirs, label), refused((await both(options(changes)))[0], label));
    }
    // what is wrong before the content comes first in both
    await sameRefusal({ ca: { ...ca, key: { pem: 'x' } }, signal: AbortSignal.abort() }, /ca\.key\.pem/);
  });
});

// every check runs at this moment, inside each CRL's thisUpdate and nextUpdate
const AT = String(Date.UTC(2027, 0, 1) / 1000);

describe('CRLs: OpenSSL checks certificates against them', () => {
  const OTHER = 'http://pki.example.com/partition-2.crl';
  let leafCsr: string;
  before(async () => {
    const key = { pem: pem(await testKey('EC-P256')) };
    leafCsr = (await openssl.csr.create({ key, subject: cn('leaf') })).csr;
  });

  /** A certificate of the CA's whose crlDistributionPoints name this URL */
  async function leaf(serialNumber: string, url: string, isCa = false, crlIssuer?: GeneralName[]): Promise<string> {
    const { certificate: made } = await certificate.sign({
      csr: leafCsr,
      ca,
      subject: cn(`leaf ${serialNumber}`),
      validity: CA_VALIDITY,
      serialNumber,
      extensions: [
        { name: 'basicConstraints', ca: isCa },
        { name: 'crlDistributionPoints', points: [{ fullName: [uri(url)], ...(crlIssuer && { crlIssuer }) }] },
      ],
    });
    return made;
  }

  const listing = async (
    entries: (string | CrlEntry)[],
    extensions: CrlExtension[],
    changes: Partial<Cert3CrlOptions> = {},
  ): Promise<string> => {
    const { crl: made } = await crl.create(
      options({
        entries: entries.map((each) => (typeof each === 'string' ? entry(each, { reason: 'keyCompromise' }) : each)),
        extensions: [{ name: 'authorityKeyIdentifier' }, ...extensions],
        ...changes,
      }),
    );
    return made;
  };

  /** 'ok', or OpenSSL's error for the certificate checked against the CRLs */
  async function verdict(certificatePem: string, crls: string[], flags: string[] = []) {
    const args = ['verify', '-crl_check', ...flags, '-attime', AT, '-CAfile', await file(ca.certificate)];
    for (const each of crls) args.push('-CRLfile', await file(each));
    args.push(await file(certificatePem));
    const { code, stdout, stderr } = await opensslRun(args, '');
    if (code === 0) return 'ok';
    return /error \d+ at \d+ depth lookup: (.*)/.exec(stdout.toString() + stderr)?.[1]?.trim() ?? stderr;
  }

  test('without a partition', async () => {
    const complete = await listing(['0a01'], []);
    assert.equal(await verdict(await leaf('0a01', PARTITION), [complete]), 'certificate revoked');
    assert.equal(await verdict(await leaf('0a02', PARTITION), [complete]), 'ok');
  });

  test('a partition covers the certificates whose crlDistributionPoints name it', async () => {
    const [revokedIn1, goodIn1, revokedIn2] = [
      await leaf('0a01', PARTITION),
      await leaf('0a02', PARTITION),
      await leaf('0b01', OTHER),
    ];
    const first = await listing(['0a01'], [scope({ fullName: [uri(PARTITION)], onlyContainsUserCerts: true })]);
    const second = await listing(['0b01'], [scope({ fullName: [uri(OTHER)], onlyContainsUserCerts: true })]);
    assert.equal(await verdict(revokedIn1, [first]), 'certificate revoked');
    assert.equal(await verdict(goodIn1, [first, second]), 'ok');
    assert.equal(await verdict(revokedIn2, [first, second]), 'certificate revoked');
    assert.equal(await verdict(revokedIn2, [first]), 'different CRL scope');
  });

  test('a partition named relative to its issuer', async () => {
    // the certificate names the partition by its whole directory name
    const whole: GeneralName = {
      type: 'dirName',
      value: [...cn('CA'), [{ type: 'organizationalUnitName', value: 'P1' }]],
    };
    const { certificate: revoked } = await certificate.sign({
      csr: leafCsr,
      ca,
      subject: cn('leaf'),
      validity: CA_VALIDITY,
      serialNumber: '0a01',
      extensions: [{ name: 'crlDistributionPoints', points: [{ fullName: [whole] }] }],
    });
    const named = (value: string) =>
      listing(['0a01'], [scope({ nameRelativeToCRLIssuer: [{ type: 'organizationalUnitName', value }] })]);
    assert.equal(await verdict(revoked, [await named('P1')]), 'certificate revoked');
    assert.equal(await verdict(revoked, [await named('P2')]), 'different CRL scope');
  });

  test('CA certificates and end-entity certificates by their own partitions', async () => {
    const [subordinate, user] = [await leaf('0c01', PARTITION, true), await leaf('0c02', PARTITION)];
    const caOnly = await listing(['0c01'], [scope({ fullName: [uri(PARTITION)], onlyContainsCACerts: true })]);
    const userOnly = await listing([], [scope({ fullName: [uri(PARTITION)], onlyContainsUserCerts: true })]);
    assert.equal(await verdict(subordinate, [caOnly]), 'certificate revoked');
    assert.equal(await verdict(user, [userOnly]), 'ok');
    assert.equal(await verdict(subordinate, [userOnly]), 'different CRL scope');
    assert.equal(await verdict(user, [caOnly]), 'different CRL scope');
  });

  test('partitions by reason, combined with -extended_crl', async () => {
    const [good, revoked, withdrawn] = [
      await leaf('0d01', PARTITION),
      await leaf('0d02', PARTITION),
      await leaf('0d03', PARTITION),
    ];
    const keyOnly = await listing(
      ['0d02'],
      [scope({ fullName: [uri(PARTITION)], onlySomeReasons: ['keyCompromise'] })],
    );
    const rest = await listing(
      [entry('0d03', { reason: 'privilegeWithdrawn' })],
      [
        scope({
          fullName: [uri(PARTITION)],
          onlySomeReasons: [
            'cACompromise',
            'affiliationChanged',
            'superseded',
            'cessationOfOperation',
            'certificateHold',
            'privilegeWithdrawn',
            'aACompromise',
          ],
        }),
      ],
      { number: '0b' },
    );
    assert.equal(await verdict(good, [keyOnly, rest], ['-extended_crl']), 'ok');
    assert.equal(await verdict(revoked, [keyOnly, rest], ['-extended_crl']), 'certificate revoked');
    assert.equal(await verdict(withdrawn, [keyOnly, rest], ['-extended_crl']), 'certificate revoked');
    assert.equal(await verdict(good, [keyOnly], ['-extended_crl']), 'unable to get certificate CRL');
  });

  test('a complete CRL and its delta, removeFromCRL included, with -use_deltas', async () => {
    const [revoked, held] = [await leaf('0e01', PARTITION), await leaf('0e02', PARTITION)];
    const freshest: CrlExtension = {
      name: 'freshestCRL',
      points: [{ fullName: [uri('http://pki.example.com/delta.crl')] }],
    };
    const complete = await listing([entry('0e02', { reason: 'certificateHold' })], [freshest], { number: '05' });
    const delta = await listing(
      ['0e01', entry('0e02', { reason: 'removeFromCRL' })],
      [{ name: 'deltaCRLIndicator', baseCrlNumber: '0005' }],
      { number: '06' },
    );
    assert.equal(await verdict(revoked, [complete], ['-use_deltas']), 'ok');
    assert.equal(await verdict(revoked, [complete, delta], ['-use_deltas']), 'certificate revoked');
    assert.equal(await verdict(held, [complete], ['-use_deltas']), 'certificate revoked');
    assert.equal(await verdict(held, [complete, delta], ['-use_deltas']), 'ok');
  });

  /** A CRL issuer other than the CA: OpenSSL takes one only from -untrusted, and under the same root */
  async function crlIssuerUnderCa() {
    const crlKey = generateKeyPairSync('ed25519').privateKey;
    const { csr } = await openssl.csr.create({ key: { pem: pem(crlKey) }, subject: cn('CRL issuer') });
    const { certificate: crlCertificate } = await certificate.sign({
      csr,
      ca,
      subject: cn('CRL issuer'),
      validity: CA_VALIDITY,
      serialNumber: '0f10',
      extensions: [SKI, { name: 'keyUsage', critical: true, usages: ['cRLSign'] }],
    });
    const flags = ['-extended_crl', '-untrusted', await file(crlCertificate)];
    return { crlCa: { certificate: crlCertificate, key: { pem: pem(crlKey) } }, flags };
  }

  test('an indirect CRL: only the certificates of the issuer an entry names, or the entries before it', async () => {
    const { crlCa, flags } = await crlIssuerUnderCa();
    const crlIssuer = [dirName('CRL issuer')];
    const [first, second, third] = [
      await leaf('0f01', PARTITION, false, crlIssuer),
      await leaf('0f02', PARTITION, false, crlIssuer),
      await leaf('0f03', PARTITION, false, crlIssuer),
    ];
    const of = (serial: string, issuer?: string) =>
      entry(serial, { reason: 'superseded', ...(issuer && { certificateIssuer: [dirName(issuer)] }) });
    const indirect = await listing(
      // 0f03 is a certificate of the CRL's own issuer, whose name comes back after the CA's
      [of('0f03'), of('0f02', 'CA'), of('0f01', 'CA'), of('0f00', 'Another CA')],
      [scope({ fullName: [uri(PARTITION)], indirectCRL: true })],
      { ca: crlCa },
    );
    const check = (leafPem: string) => verdict(leafPem, [indirect], flags);
    assert.equal(await check(first), 'certificate revoked');
    assert.equal(await check(second), 'certificate revoked');
    assert.equal(await check(third), 'ok');
  });

  test('the spellings of an issuer OpenSSL finds a certificate by are the ones that list it twice', async () => {
    const { crlCa, flags } = await crlIssuerUnderCa();
    const revoked = await leaf('0f01', PARTITION, false, [dirName('CRL issuer')]);
    const partition = [scope({ fullName: [uri(PARTITION)], indirectCRL: true })];
    const named = (value: string, encoding?: 'printable'): GeneralName => ({
      type: 'dirName',
      value: [[{ type: 'commonName', value, ...(encoding && { encoding }) }]],
    });
    const of = (certificateIssuer: GeneralName[]) => entry('0f01', { reason: 'superseded', certificateIssuer });
    const spellings: [GeneralName[], boolean][] = [
      [[named('CA', 'printable')], true],
      [[named(' cA ')], true],
      [[{ type: 'raw', der: 'a411300f310d300b06035504031e0400430041' }], true],
      [[uri('http://pki.example.com/'), named('Other'), named('ca')], true],
      [[named('C A')], false],
      [[uri('http://pki.example.com/')], false],
    ];
    for (const [spelling, matches] of spellings) {
      const label = JSON.stringify(spelling);
      const alone = await listing([of(spelling)], partition, { ca: crlCa });
      assert.equal(await verdict(revoked, [alone], flags), matches ? 'certificate revoked' : 'ok', label);
      const twice = outcome(() =>
        crl.create(options({ ca: crlCa, entries: [of([named('CA')]), of(spelling)], extensions: partition })),
      );
      if (matches) assert.match(refused(await twice, label).message, LISTED_TWICE, label);
      else issued(await twice, label);
    }
  });
});

const softhsm = await findSoftHSM();
const skip =
  process.platform === 'win32'
    ? 'no SoftHSM on Windows'
    : 'missing' in softhsm && !process.env.CI
      ? `needs ${softhsm.missing}`
      : false;

describe('CRLs: CA keys on every backend', () => {
  const content: Partial<Cert3CrlOptions> = {
    entries: [entry('02', { reason: 'superseded' }), entry('01')],
    extensions: [{ name: 'authorityKeyIdentifier' }, scope({ fullName: URLS })],
  };
  /** Fails unless signer2, with the key given its own way, issues cert3's CRL */
  async function sameWith(
    key: KeyObject,
    keyReference: unknown,
    settings: KeySettings,
    signature: Cert3CrlOptions['signature'] = {},
  ): Promise<void> {
    const caCertificate = await caFor(key);
    const given = options({ ...content, signature, ca: { certificate: caCertificate, key: { pem: pem(key) } } });
    const theirs = await openssl.crl.create(given);
    const mine = await crl.create(
      { ...given, ca: { certificate: caCertificate, key: keyReference as { pem: string } } },
      settings,
    );
    await assertSameCrl(theirs.crl, mine.crl, choiceFor(key, signature), 'backend', (made) =>
      assertVerifies(made, caCertificate),
    );
  }

  test('openssl', { skip: process.platform === 'win32' && 'openssl takes no PEM key on Windows' }, async () => {
    for (const kind of ['RSA-2048', 'EC-P384', 'ED25519', 'ML-DSA-44'] as const) {
      const key = await testKey(kind);
      await sameWith(key, { pem: pem(key) }, { backends: ['openssl'] });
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
        const settings = { backends: [backend] as Backend[], pkcs11: sessions, environment: token.environment };
        for (const [kind, signature] of [
          ['RSA-2048', { hash: 'sha512' }],
          ['EC-P256', {}],
        ] as const) {
          const key = await testKey(kind);
          await sameWith(key, { pkcs11: { ...(await token.importKey(key)), pin: token.pin } }, settings, signature);
        }
      });
    }
  });

  test('azure-key-vault, through the stand-in client', async () => {
    const vault = new FakeAzureKeyVault();
    const key = await testKey('EC-P256');
    const keyId = vault.add(key);
    await sameWith(key, { azureKeyVault: { keyId } }, { azureKeyVault: () => Promise.resolve(vault) });
    assert.deepEqual(vault.requests, [{ keyId, algorithm: 'ES256', bytes: 32 }]);
  });

  test('google-kms, through the stand-in client', async () => {
    const kms = new FakeGoogleKms();
    const key = await testKey('RSA-2048');
    const keyVersion = kms.add(key);
    await sameWith(
      key,
      { googleKms: { keyVersion } },
      { backends: ['google-kms'], googleKms: () => Promise.resolve(kms) },
    );
    assert.deepEqual(kms.requests, [{ name: keyVersion, digest: 'sha256' }]);
    // what can't be written is refused before the client is started
    const unwritable: CrlExtension = scope({ nameRelativeToCRLIssuer: [{ type: '2.5.4.98', value: 'US' }] });
    const given = {
      ...options({ extensions: [unwritable] }),
      ca: { certificate: await caFor(key), key: { googleKms: { keyVersion } } },
    };
    const start = () => assert.fail('the KMS client was started');
    await assert.rejects(crl.create(given, { googleKms: start }), { code: 'INVALID_OPTION', message: TABLE_REFUSAL });
  });
});
