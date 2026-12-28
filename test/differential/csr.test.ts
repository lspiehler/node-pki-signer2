// csr.create against node-openssl-cert3, the reference (ADR 0007). Each case makes a CSR from the same options with the
// same key in both libraries: the CertificationRequestInfo must be the same bytes, the whole CSR too where the
// signature is deterministic, and otherwise OpenSSL must verify it. Refusals must have the same code and message, apart
// from the asserted list of differences, where OpenSSL makes the CSR asked for another way.
import assert from 'node:assert/strict';
import { generateKeyPairSync, type KeyObject } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { endianness, tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { isDeepStrictEqual } from 'node:util';
import { createOpenSSL } from 'node-openssl-cert3';
import {
  EXTENSION_OIDS,
  csrOptionsFrom,
  orderSubject,
  type Attribute,
  type CreateCsrOptions,
  type Extension,
  type GeneralName,
  type SignOptions,
  type Subject,
} from 'node-pki-schema';
import {
  Pkcs11Sessions,
  Signer2Error,
  certificate,
  csr,
  parseCsr,
  type Backend,
  type KeySettings,
} from '../../src/index.ts';
import { openssl as runOpenssl } from '../parse/helpers.ts';
import { assertCsrVerifies, assertSameCsr, keyHash } from './compare.ts';
import { children, element, pemToDer, readTlv, signedParts } from './der.ts';
import { DIFFERENCES } from './differences.ts';
import { expectedName, expectedValue, isNaming, type Issue } from './expected-names.ts';
import { FakeAzureKeyVault } from './fake-azure-key-vault.ts';
import { FakeGoogleKms } from './fake-google-kms.ts';
import {
  CHALLENGE_TYPE,
  COPY_AND_MOVE,
  EDI_PARTY_NAME,
  NOTHING_LEFT,
  SUBJECTS,
  UNDEFINED_FIELDS,
  UNREADABLE_VALUES,
  cn,
  constrain,
  inEveryPlace,
  inParallel,
  randomCaConstraints,
  randomExtensions,
  randomSubject,
  randomText,
  withoutUndefined,
} from './inputs.ts';
import { SIGNING_CASES, choiceFor, pem, testKey, unusableKeys } from './keys.ts';
import { seeded, type Random } from './random.ts';
import {
  GENERAL_NAME_CONFIG,
  ONE_TYPE_TWO_WAYS,
  STRING_TABLE_FAILURE,
  assertTableRefuses,
  attempt,
  openSslErrors,
  rejectsWith,
  tableRefusal,
  type Refusal,
} from './refusals.ts';
import { createToken, findSoftHSM, type Token } from './softhsm.ts';

const openssl = await createOpenSSL();
const posix = process.platform !== 'win32';
const VALIDITY = { notBefore: '2026-12-17T18:00:00Z', notAfter: '2027-12-17T18:00:00Z' };

const ed = await testKey('ED25519');
const edPem = pem(ed);

type Outcome = { csr: string } | Refusal;
type Changes = Partial<CreateCsrOptions>;

const options = (changes: Changes = {}): CreateCsrOptions => ({
  key: { pem: edPem },
  subject: cn('host01.example.com'),
  ...changes,
});

const reference = (given: CreateCsrOptions): Promise<Outcome> =>
  attempt(async () => ({ csr: (await openssl.csr.create(given)).csr }));
const candidate = (given: Parameters<typeof csr.create>[0], settings?: KeySettings): Promise<Outcome> =>
  attempt(() => csr.create(given, settings));
/** Both libraries' outcomes for the same options */
const both = (given: CreateCsrOptions): Promise<[Outcome, Outcome]> =>
  Promise.all([reference(given), candidate(given)]);

/** Fails unless both make the same CSR, and gives signer2's */
async function same(changes: Changes, label = JSON.stringify(changes), key: KeyObject = ed): Promise<string> {
  const given = options({ key: { pem: pem(key) }, ...changes });
  const [theirs, mine] = await both(given);
  assert.ok('csr' in theirs, `${label}: cert3 makes it (${JSON.stringify(theirs)})`);
  assert.ok('csr' in mine, `${label}: signer2 makes it (${JSON.stringify(mine)})`);
  await assertSameCsr(theirs.csr, mine.csr, choiceFor(key, given.signature ?? {}), label);
  return mine.csr;
}

/** Fails unless both refuse with the same code and message, and gives them */
async function sameRefusal(given: unknown, label = JSON.stringify(given)): Promise<Refusal> {
  const [theirs, mine] = await both(given as CreateCsrOptions);
  assert.ok('code' in theirs, `${label}: cert3 refuses it`);
  assert.deepEqual(mine, theirs, label);
  return theirs;
}

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');

/** The CertificationRequestInfo's fields: version, subject, public key, attributes */
function infoFields(request: string): [Uint8Array, Uint8Array, Uint8Array, Uint8Array] {
  const fields = children(readTlv(signedParts(pemToDer(request)).tbs).content).map(({ bytes }) => bytes);
  assert.equal(fields.length, 4);
  return fields as [Uint8Array, Uint8Array, Uint8Array, Uint8Array];
}
/** The challenge password's identifier, encoded */
const CHALLENGE = '06092a864886f70d010907';
/** The content of a CSR with this name as its subject, and as a directory name */
const placedName = (name: Subject): Pick<CreateCsrOptions, 'subject' | 'extensions'>[] => [
  { subject: name },
  { subject: cn('x'), extensions: [{ name: 'subjectAltName', names: [{ type: 'dirName', value: name }] }] },
];
/** The attributes field, in hex */
const attributesOf = (request: string): string => hex(infoFields(request)[3]);

describe('signing keys', () => {
  const content: Changes = {
    subject: [[{ type: 'organizationName', value: 'Örg' }], ...cn('host01.example.com')],
    extensions: [
      { name: 'subjectKeyIdentifier' },
      { name: 'subjectAltName', names: [{ type: 'dns', value: 'host01.example.com' }] },
    ],
    attributes: { challengePassword: 'the challenge' },
  };

  for (const c of SIGNING_CASES) {
    test(c.name, async () => {
      const key = await testKey(c.kind);
      const mine = await same({ ...content, signature: c.signature }, c.name, key);
      assert.ok(
        attributesOf(mine).includes(`0603551d0e04160414${hex(keyHash(key))}`),
        'the key identifier is its hash',
      );
    });
  }

  for (const type of [
    ...['ed448', 'slh-dsa-sha2-128s', 'slh-dsa-sha2-128f', 'slh-dsa-sha2-192s', 'slh-dsa-sha2-192f'],
    ...['slh-dsa-sha2-256s', 'slh-dsa-sha2-256f', 'slh-dsa-shake-128s', 'slh-dsa-shake-128f'],
    ...['slh-dsa-shake-192s', 'slh-dsa-shake-192f', 'slh-dsa-shake-256s', 'slh-dsa-shake-256f'],
  ]) {
    test(type, async () => {
      await same(content, type, generateKeyPairSync(type as 'ed448').privateKey);
    });
  }

  test('every form of PEM key', async () => {
    const rsa = await testKey('RSA-2048');
    const ec = await testKey('EC-P256');
    const encrypted = { type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'secret' } as const;
    for (const [label, reference, key] of [
      ['PKCS #1', { pem: rsa.export({ type: 'pkcs1', format: 'pem' }) }, rsa],
      ['SEC 1', { pem: ec.export({ type: 'sec1', format: 'pem' }) }, ec],
      ['encrypted PKCS #8', { pem: ec.export(encrypted), passphrase: 'secret' }, ec],
      ['EC with a compressed point', { pem: compressedPem(ec) }, ec],
      ['EC without its public key', { pem: privateOnlyPem(ec) }, ec],
    ] as const) {
      await same({ key: reference as { pem: string }, extensions: [{ name: 'subjectKeyIdentifier' }] }, label, key);
    }
  });

  /** An EC P-256 key as SEC 1 DER fields: version, the private number, the curve and the public key given */
  function sec1Pem(key: KeyObject, publicKey: Uint8Array[]): string {
    const { d } = key.export({ format: 'jwk' });
    const der = element(
      0x30,
      Buffer.from('020101', 'hex'),
      element(0x04, Buffer.from(d!, 'base64url')),
      Buffer.from('a00a06082a8648ce3d030107', 'hex'),
      ...publicKey,
    );
    const lines = Buffer.from(der)
      .toString('base64')
      .replace(/.{64}(?!$)/g, '$&\n');
    return `-----BEGIN EC PRIVATE KEY-----\n${lines}\n-----END EC PRIVATE KEY-----\n`;
  }
  const privateOnlyPem = (key: KeyObject): string => sec1Pem(key, []);
  function compressedPem(key: KeyObject): string {
    const { x, y } = key.export({ format: 'jwk' });
    const prefix = Buffer.of(0, 2 + (Buffer.from(y!, 'base64url').at(-1)! & 1));
    return sec1Pem(key, [element(0xa1, element(0x03, prefix, Buffer.from(x!, 'base64url')))]);
  }
});

describe('subjects', () => {
  for (const [name, subject] of Object.entries(SUBJECTS)) {
    test(name, async () => {
      for (const ordering of ['recommended', 'asGiven'] as const) {
        for (const stringEncoding of ['default', 'printableWherePossible'] as const) {
          await same({ subject, ordering, stringEncoding }, `${name}, ${ordering}, ${stringEncoding}`);
        }
      }
    });
  }

  test('an empty subject is an empty SEQUENCE, and makes subjectAltName critical by default', async () => {
    const names: Extension = { name: 'subjectAltName', names: [{ type: 'dns', value: 'a' }] };
    const mine = await same({ subject: [], extensions: [names] });
    assert.equal(hex(infoFields(mine)[1]), '3000');
    assert.ok(attributesOf(mine).includes('0603551d110101ff0405'));
    const asked = await same({ subject: [], extensions: [{ ...names, critical: false }] });
    assert.ok(attributesOf(asked).includes('0603551d110405'));
  });

  test('a subject longer than a command line takes', async () => {
    await same({ subject: Array<Attribute[]>(600).fill([{ type: 'title', value: 'x'.repeat(60) }]) }, 'long subject');
  });
});

describe('extensions', () => {
  test('none: the attributes field is there, empty', async () => {
    for (const changes of [{}, { extensions: [] }, { attributes: {} }, { attributes: undefined }]) {
      const mine = await same(changes);
      const [version, , , attributes] = infoFields(mine);
      assert.equal(hex(version), '020100');
      assert.equal(hex(attributes), 'a000');
    }
  });

  test('every named extension a CSR takes, in both orders', async () => {
    const extensions: Extension[] = [
      { name: 'tlsFeature', features: ['status_request'] },
      {
        name: 'authorityInfoAccess',
        access: [{ method: 'ocsp', location: { type: 'uri', value: 'http://ocsp.example.com' } }],
      },
      { name: 'crlDistributionPoints', points: [{ fullName: [{ type: 'uri', value: 'http://crl.example.com' }] }] },
      { name: 'certificatePolicies', policies: [{ oid: '1.2.3.4', qualifiers: [{ cps: 'https://cps.example.com' }] }] },
      { name: 'inhibitAnyPolicy', skipCerts: 1 },
      { name: 'policyConstraints', requireExplicitPolicy: 0 },
      constrain({ permitted: [{ type: 'dns', value: 'example.com' }], excluded: [{ type: 'ip', value: '::/0' }] }),
      {
        name: 'subjectAltName',
        names: [
          { type: 'dns', value: 'a.example' },
          { type: 'ip', value: '192.0.2.1' },
          { type: 'otherName', oid: '1.3.6.1.4.1.311.20.2.3', value: { utf8: 'user@example.com' } },
          { type: 'dirName', value: cn('dir') },
        ],
      },
      { name: 'extendedKeyUsage', usages: ['serverAuth', '1.2.3.4'] },
      { name: 'keyUsage', usages: ['digitalSignature', 'keyCertSign'] },
      { name: 'subjectKeyIdentifier' },
      { oid: '1.3.6.1.4.1.99999.1', critical: true, der: '0500' },
      { name: 'basicConstraints', ca: true, pathLength: 0 },
    ];
    for (const ordering of ['recommended', 'asGiven'] as const) {
      await same({ extensions, ordering }, ordering);
      await same({ extensions, ordering, attributes: { challengePassword: 'x' }, subject: cn('y') }, ordering);
    }
    // the other flag than each has by default
    const other = ['nameConstraints', 'policyConstraints', 'inhibitAnyPolicy', 'basicConstraints', 'keyUsage'];
    await same({
      extensions: extensions.map((each) => ('name' in each ? { ...each, critical: !other.includes(each.name) } : each)),
    });
  });

  test("emails copy and move outside a subjectAltName, as they are beside the subject's emailAddress", async () => {
    await same({ subject: [[{ type: 'emailAddress', value: 'a@example.com' }]], extensions: COPY_AND_MOVE });
  });

  test('a subjectKeyIdentifier: the hash of the CSR’s key, one given, and one as der of any length', async () => {
    assert.ok(
      attributesOf(await same({ extensions: [{ name: 'subjectKeyIdentifier' }] })).endsWith(
        `04160414${hex(keyHash(ed))}`,
      ),
    );
    await same({ extensions: [{ name: 'subjectKeyIdentifier', keyIdentifier: 'a1b2c3' }] });
    // refused in a certificate, which OpenSSL issues without it (cert3); a CSR keeps it
    for (const der of ['0400', '040101']) {
      const mine = await same({ extensions: [{ oid: '2.5.29.14', critical: false, der }] });
      assert.ok(attributesOf(mine).endsWith(`0603551d0e04${hex(Buffer.of(der.length / 2))}${der}`));
    }
  });
});

describe('options given as undefined', () => {
  for (const [name, changes] of Object.entries(UNDEFINED_FIELDS)) {
    test(`left out: ${name}`, async () => {
      assert.equal(await same(changes, name), await same(withoutUndefined(changes), name));
    });
  }
  for (const [name, changes] of Object.entries(NOTHING_LEFT)) {
    test(`nothing left to write: ${name}`, async () => {
      assert.equal((await sameRefusal(options(changes), name)).code, 'INVALID_OPTION');
    });
  }
});

describe('attributes', () => {
  // PKCS #9's other identifiers
  const UNSTRUCTURED = '06092a864886f70d010902';
  const REQUESTED = '06092a864886f70d01090e';

  test('each with its one value, sorted by their encodings', async () => {
    const extensions: Extension[] = [{ name: 'basicConstraints', ca: false }];
    /** where each attribute is, in the order written */
    const order = (request: string) => {
      const written = attributesOf(request);
      return [CHALLENGE, UNSTRUCTURED, REQUESTED]
        .filter((id) => written.includes(id))
        .sort((a, b) => written.indexOf(a) - written.indexOf(b));
    };
    assert.equal(
      attributesOf(await same({ attributes: { challengePassword: 'pw' } })),
      `a0133011${CHALLENGE}31040c027077`,
    );
    assert.equal(
      attributesOf(await same({ attributes: { unstructuredName: 'un' } })),
      `a0133011${UNSTRUCTURED}31040c02756e`,
    );
    // as long as each other: by the identifier. A longer one is after, whatever its identifier
    const equal = await same({ attributes: { challengePassword: 'aa', unstructuredName: 'aa' } });
    assert.deepEqual(order(equal), [UNSTRUCTURED, CHALLENGE]);
    const short = await same({ attributes: { challengePassword: 'a', unstructuredName: 'aa' }, extensions });
    assert.deepEqual(order(short), [CHALLENGE, UNSTRUCTURED, REQUESTED]);
    const long = await same({ attributes: { challengePassword: 'a'.repeat(90), unstructuredName: 'a' }, extensions });
    assert.deepEqual(order(long), [UNSTRUCTURED, REQUESTED, CHALLENGE]);
  });

  test('their string types follow stringEncoding, as a subject’s do', async () => {
    for (const [value, byDefault, printable] of [
      // a PrintableString where it holds the value, or a UTF8String
      ["Printable '()+,-./:=? 1", '0c', '13'],
      ['a_b@c', '0c', '0c'],
      ['é', '0c', '0c'],
      ['😀', '0c', '0c'],
    ] as const) {
      for (const [stringEncoding, tag] of [
        ['default', byDefault],
        ['printableWherePossible', printable],
      ] as const) {
        const label = `${value}, ${stringEncoding}`;
        for (const name of ['challengePassword', 'unstructuredName'] as const) {
          const mine = await same({ attributes: { [name]: value }, stringEncoding }, `${name} ${label}`);
          const [attribute] = children(readTlv(infoFields(mine)[3]).content);
          const [, values] = children(attribute!.content);
          assert.equal(hex(values!.content).slice(0, 2), tag, `${name} ${label}`);
        }
      }
    }
  });

  test('the challenge password in each string type, by either stringEncoding', async () => {
    for (const [challengePasswordEncoding, challengePassword, value] of [
      ['utf8', 'é😀', '0c06c3a9f09f9880'],
      ['printable', 'pw 1', '130470772031'],
      ['ia5', 'a_b', '1603615f62'],
      ['teletex', 'éÿ', '1402e9ff'],
      ['bmp', 'é漢', '1e0400e96f22'],
      ['universal', 'é😀', '1c08000000e90001f600'],
      ['numeric', '1 2', '1203312032'],
    ] as const) {
      for (const stringEncoding of ['default', 'printableWherePossible'] as const) {
        const attributes = { challengePassword, challengePasswordEncoding, unstructuredName: 'un' };
        const mine = await same({ attributes, stringEncoding }, `${challengePasswordEncoding}, ${stringEncoding}`);
        assert.ok(
          attributesOf(mine).includes(`${CHALLENGE}31${(value.length / 2).toString(16).padStart(2, '0')}${value}`),
        );
        assert.deepEqual((await parseCsr(mine)).attributes, { ...attributes, other: [] });
        const again = await csr.create({
          ...csrOptionsFrom(await parseCsr(mine)),
          stringEncoding,
          key: { pem: edPem },
        });
        assert.equal(again.csr, mine);
      }
    }
  });

  test('beside a name of the challenge password’s type in its own string type: each keeps its own', async () => {
    for (const [value, encoding, challengePassword, own] of [
      ['a_b', 'utf8', 'pw', '13027077'],
      ['x', 'printable', 'é', '0c02c3a9'],
    ] as const) {
      for (const placed of placedName([[{ type: CHALLENGE_TYPE, value, encoding }]])) {
        const mine = await same({
          ...placed,
          stringEncoding: 'printableWherePossible',
          attributes: { challengePassword },
        });
        assert.ok(attributesOf(mine).includes(`${CHALLENGE}3104${own}`), mine);
      }
    }
  });

  test('values a config or an environment could change, and long ones', async () => {
    for (const value of [
      ' leading and trailing ',
      '$HOME ${HOME} $ENV::PATH',
      '"quoted" \\ back\\\\slash \'',
      '#comment ;x = [y] , a',
      '😀'.repeat(4096),
      'x'.repeat(16384),
    ]) {
      await same({ attributes: { challengePassword: value, unstructuredName: value } });
    }
    await same({ attributes: { unstructuredName: 'x'.repeat(70_000) } }, 'a long unstructuredName');
  });
});

const encrypted = {
  pem: ed.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'right' }) as string,
  passphrase: 'wrong',
};

describe('refusals', () => {
  const REFUSED: Record<string, unknown> = {
    'no options': undefined,
    'options that are no object': 'x',
    'an unknown option': { ...options(), validity: VALIDITY },
    'no key': { subject: cn('x') },
    'a key that is a string': { ...options(), key: edPem },
    'a key that is no PEM': { ...options(), key: { pem: 'x' } },
    'an encrypted key without its passphrase': { ...options(), key: { pem: encrypted.pem } },
    'a wrong passphrase': { ...options(), key: encrypted },
    'no subject': { key: { pem: edPem } },
    'an empty RDN': options({ subject: [[]] }),
    'an unknown attribute type': options({ subject: [[{ type: 'CN' as 'title', value: 'x' }]] }),
    'a long commonName': options({ subject: cn('x'.repeat(65)) }),
    'an unknown ordering': options({ ordering: 'x' as 'asGiven' }),
    'an unknown stringEncoding': options({ stringEncoding: 'x' as 'default' }),
    'extensions that are no list': options({ extensions: {} as Extension[] }),
    'an extension twice': options({ extensions: [{ name: 'subjectKeyIdentifier' }, { name: 'subjectKeyIdentifier' }] }),
    'an authorityKeyIdentifier': options({ extensions: [{ name: 'authorityKeyIdentifier' }] }),
    'an authorityKeyIdentifier as der': options({ extensions: [{ oid: '2.5.29.35', critical: false, der: '3000' }] }),
    'a CA extension without a CA': options({ extensions: [{ name: 'inhibitAnyPolicy', skipCerts: 0 }] }),
    'an unknown hash': options({ signature: { hash: 'md5' as 'sha256' } }),
    'a hash with Ed25519': options({ signature: { hash: 'sha256' } }),
    'padding with Ed25519': options({ signature: { padding: 'pss' } }),
    'attributes that are null': { ...options(), attributes: null },
    'attributes that are a list': { ...options(), attributes: [] },
    'an unknown attribute': { ...options(), attributes: { extensionRequest: 'x' } },
    'an empty challenge password': options({ attributes: { challengePassword: '' } }),
    'a challenge password that is no string': { ...options(), attributes: { challengePassword: 1 } },
    'a challenge password with a line break': options({ attributes: { challengePassword: 'a\nb' } }),
    'a challenge password with half a character': options({ attributes: { challengePassword: 'a\ud800' } }),
    'a challenge password of 16385 bytes': options({ attributes: { challengePassword: 'x'.repeat(16385) } }),
    'a challenge password its string type cannot hold': options({
      attributes: { challengePassword: 'a_b', challengePasswordEncoding: 'printable' },
    }),
    'an unknown string type for the challenge password': options({
      attributes: { challengePassword: 'x', challengePasswordEncoding: 'visible' as 'utf8' },
    }),
    'a string type without a challenge password': options({ attributes: { challengePasswordEncoding: 'utf8' } }),
    'an empty unstructuredName': options({ attributes: { unstructuredName: '' } }),
    'an unstructuredName with a tab': options({ attributes: { unstructuredName: 'a\tb' } }),
    'a signal that is none': { ...options(), signal: {} },
    // two faults: the first in cert3's order
    'a bad key and content': { ...options(), key: {}, subject: [[]] },
    'bad content and signature options': { ...options(), subject: [[]], signature: { hash: 'md5' } },
    'bad signature options and attributes': { ...options(), signature: { hash: 'md5' }, attributes: [] },
    'bad attributes and a wrong passphrase': { ...options({ attributes: { challengePassword: '' } }), key: encrypted },
    'both attributes bad': options({ attributes: { unstructuredName: '', challengePassword: '' } }),
    'a wrong passphrase and a signature the key can’t make': {
      ...options({ signature: { hash: 'sha256' } }),
      key: encrypted,
    },
    'a wrong passphrase and a value the string table refuses': {
      ...options({ subject: [[{ type: '2.5.4.99', value: 'ab' }]] }),
      key: encrypted,
    },
    'a signature the key can’t make and a value the string table refuses': options({
      signature: { hash: 'sha256' },
      subject: [[{ type: '2.5.4.99', value: 'ab' }]],
    }),
  };
  for (const [name, given] of Object.entries(REFUSED)) {
    test(name, async () => {
      await sameRefusal(given, name);
    });
  }

  test('an attribute value as der no name holds, in the subject and in every directory name', async () => {
    for (const [der, text] of UNREADABLE_VALUES) {
      const subject: Subject = [[{ type: 'title', der }]];
      const name: GeneralName = { type: 'dirName', value: subject };
      for (const changes of [
        { subject },
        ...inEveryPlace(name).map((extension) => ({ extensions: [extension] })),
        { extensions: [constrain({ permitted: [name] }), { name: 'basicConstraints', ca: true } as Extension] },
      ]) {
        const refusal = await sameRefusal(options(changes));
        assert.equal(refusal.code, 'INVALID_OPTION');
        assert.match(refusal.message, text);
      }
    }
  });

  test('an RSA key too small for PSS with the hash', async () => {
    const small = generateKeyPairSync('rsa', { modulusLength: 1024 }).privateKey;
    await sameRefusal(options({ key: { pem: pem(small) }, signature: { padding: 'pss', hash: 'sha512' } }), 'small');
  });

  test('an aborted signal after the options and before the key: ABORTED, the reason as cause', async () => {
    const signal = AbortSignal.abort(new Error('the reason'));
    const refused = await sameRefusal(options({ signal, key: encrypted }), 'aborted');
    assert.deepEqual(refused, { code: 'ABORTED', message: 'create CSR: stopped by the caller' });
    assert.equal(
      (await sameRefusal(options({ signal, attributes: { challengePassword: '' } }))).code,
      'INVALID_OPTION',
    );
    await assert.rejects(csr.create(options({ signal })), (error: unknown) => {
      assert.ok(error instanceof Signer2Error);
      assert.equal((error.cause as Error).message, 'the reason');
      return true;
    });
  });
});

/** A certificate cert3 issues with this content, for the parts of it OpenSSL's config writes only on their own */
const issue: Issue = async (content) =>
  pemToDer(
    (
      await openssl.certificate.selfSign({
        key: { pem: edPem },
        validity: VALIDITY,
        serialNumber: '01',
        ordering: 'asGiven',
        ...content,
      })
    ).certificate,
  );

type Content = Omit<CreateCsrOptions, 'key' | 'signal' | 'signature'>;

/**
 * Fails unless signer2's CSR, made where cert3 refuses for the config, is byte for byte the one OpenSSL makes when cert3
 * asks in a form its config takes: each extension that holds general names whole as der, its value from expectedValue;
 * and another subject, exchanged for expectedName's, which has OpenSSL write each attribute on its own.
 */
async function assertMadeAsOpenSsl(content: Content, mine: string, label: string): Promise<void> {
  const { subject, stringEncoding = 'default', ordering = 'recommended' } = content;
  const extensions: Extension[] = [];
  for (const each of content.extensions ?? []) {
    if (!isNaming(each)) {
      extensions.push(each);
      continue;
    }
    const byDefault = each.name === 'nameConstraints' || (each.name === 'subjectAltName' && subject.length === 0);
    const der = hex(await expectedValue(each, stringEncoding, issue));
    extensions.push({ oid: EXTENSION_OIDS[each.name], critical: each.critical ?? byDefault, der });
  }
  const asked = await reference(options({ ...content, extensions, subject: cn('x') }));
  assert.ok('csr' in asked, `${label}: OpenSSL makes it asked another way (${JSON.stringify(asked)})`);
  const [version, , publicKey, attributes] = infoFields(asked.csr);
  const name = await expectedName(orderSubject(subject, ordering), stringEncoding, issue);
  assert.equal(
    hex(signedParts(pemToDer(mine)).tbs),
    hex(element(0x30, version, name, publicKey, attributes)),
    `${label}: the CertificationRequestInfo`,
  );
  await assertCsrVerifies(mine, label);
}

// cert3's refusals of what only OpenSSL's config keeps it from making (DIFFERENCES.csrConfigOnly and generalNameConfig)
const CONFIG_REFUSALS: [string, RegExp][] = [
  ['one type written two ways', ONE_TYPE_TWO_WAYS],
  ['general name config', GENERAL_NAME_CONFIG],
  ['subject as der', /^create CSR: subject\[\d+\]\[\d+\] is given as der, which OpenSSL can't write in a name/],
  ['attributes with an empty subject', /^create CSR: a CSR with an empty subject can't carry attributes yet/],
];

const title = (value: string): Subject => [[{ type: 'title', value }]];

/** A request each of CONFIG_REFUSALS refuses, and signer2 makes */
const CONFIG_ONLY: Record<string, Content> = {
  'one type written two ways': { subject: [[{ type: 'title', value: 'a', encoding: 'printable' }], ...title('b')] },
  'general name config': {
    subject: cn('x'),
    extensions: [{ name: 'subjectAltName', names: [{ type: 'raw', der: EDI_PARTY_NAME }] }],
  },
  'subject as der': { subject: [[{ type: 'title', der: '1e020041' }]] },
  'attributes with an empty subject': { subject: [], attributes: { unstructuredName: 'x' } },
};

/** A fault cert3 finds after its config's refusals (DIFFERENCES.commandLineFirst), and how both refuse it alone */
interface LaterFault {
  name: string;
  put: (given: CreateCsrOptions) => CreateCsrOptions;
  code: string;
  message: RegExp;
}

/** Each of them but the string table's, whose refusal names a value (assertRefusedByTable) */
const LATER_FAULTS: readonly LaterFault[] = [
  {
    name: 'an aborted signal',
    put: (given) => ({ ...given, signal: AbortSignal.abort() }),
    code: 'ABORTED',
    message: /^create CSR: stopped by the caller$/,
  },
  {
    name: 'a wrong passphrase',
    put: (given) => ({ ...given, key: encrypted }),
    code: 'INVALID_OPTION',
    message: /^create CSR: key\.pem couldn't be read with key\.passphrase/,
  },
  {
    name: "a signature the key can't make",
    put: (given) => ({ ...given, signature: { hash: 'sha384' } }),
    code: 'INVALID_OPTION',
    message: /^create CSR: signature\.hash applies only to RSA and EC keys/,
  },
  ...unusableKeys().map(([name, key]): LaterFault => ({
    name: `${name}, encrypted`,
    put: (given) => ({ ...given, key }),
    code: 'INVALID_OPTION',
    message: /^create CSR: key\.pem holds an? .+, which can't be used here/,
  })),
];

/** What both refuse for this fault in a request without anything only OpenSSL's config refuses */
async function refusedAlone(fault: LaterFault): Promise<Refusal> {
  const refusal = await sameRefusal(fault.put(options()), fault.name);
  assert.equal(refusal.code, fault.code, fault.name);
  assert.match(refusal.message, fault.message, fault.name);
  return refusal;
}

/**
 * Where cert3 and signer2 differ on purpose (ADR 0007), or undefined when the outcomes must be the same. What signer2
 * did is only what the difference says once compareGenerated has checked it against OpenSSL. `alone` is what both refuse
 * for the later fault put in, without the rest of the content (refusedAlone): signer2 must then have refused just that.
 */
function knownDifference(content: Content, theirs: Outcome, mine: Outcome, alone?: Refusal): string | undefined {
  const byTable = tableRefusal(mine) !== undefined;
  if ('csr' in theirs) return undefined;
  if (theirs.code === 'OPENSSL_FAILED') {
    return byTable && STRING_TABLE_FAILURE.test(openSslErrors.get(theirs) ?? '') ? 'string table' : undefined;
  }
  if (theirs.code !== 'INVALID_OPTION') return undefined;
  const refusal = CONFIG_REFUSALS.find(([, pattern]) => pattern.test(theirs.message))?.[0];
  if (refusal === undefined) return undefined;
  if (alone !== undefined) return isDeepStrictEqual(mine, alone) ? `${refusal}, then a later fault` : undefined;
  if ('csr' in mine) return refusal;
  return byTable ? `${refusal}, then the string table` : undefined;
}

const assertRefusedByTable = (content: Content, mine: Outcome, label: string): Promise<void> =>
  assertTableRefuses(content, mine, false, (changes) => reference(options(changes)), label);

describe('what signer2 does apart from cert3 (asserted)', () => {
  /** Fails unless cert3's outcome is the one asserted and signer2 makes the CSR OpenSSL makes asked another way */
  async function madeInstead(content: Content, difference: string, code: string): Promise<string> {
    const [theirs, mine] = await both(options(content));
    assert.equal('code' in theirs && theirs.code, code, `${difference}: ${JSON.stringify(theirs)}`);
    assert.equal(knownDifference(content, theirs, mine), difference);
    assert.ok('csr' in mine);
    await assertMadeAsOpenSsl(content, mine.csr, difference);
    return mine.csr;
  }

  test('the result has no recipe', async () => {
    const { observed } = DIFFERENCES.createResult;
    assert.deepEqual(Object.keys(await openssl.csr.create(options())).sort(), observed.cert3);
    assert.deepEqual(Object.keys(await csr.create(options())), observed.signer2);
  });

  test('what only OpenSSL’s config keeps cert3 from making, signer2 makes', async () => {
    const { cert3: code } = DIFFERENCES.csrConfigOnly.observed;
    const two: Subject = [
      [{ type: 'commonName', value: 'a', encoding: 'printable' }],
      [{ type: 'commonName', value: 'b' }],
    ];
    const twoWays = await madeInstead({ subject: two }, 'one type written two ways', code);
    assert.match(hex(infoFields(twoWays)[1]), /130161.*0c0162/);
    // the attribute has the subject type's identifier
    const attribute = await madeInstead(
      {
        subject: [[{ type: 'unstructuredName', value: 'x', encoding: 'ia5' }]],
        attributes: { unstructuredName: 'y' },
      },
      'one type written two ways',
      code,
    );
    assert.ok(attributesOf(attribute).endsWith('0c0179'));
    await madeInstead({ subject: [[{ type: 'title', der: '1e020041' }]] }, 'subject as der', code);
    for (const names of [[{ type: 'raw', der: EDI_PARTY_NAME }], [{ type: 'dirName', value: cn('é') }]] as const) {
      await madeInstead(
        { subject: cn('x'), extensions: [{ name: 'subjectAltName', names: [...names] }] },
        'general name config',
        code,
      );
    }
  });

  test('attributes with an empty subject, as OpenSSL writes them for -subj /', async () => {
    const content: Content = {
      subject: [],
      attributes: { challengePassword: 'pw', unstructuredName: 'un' },
      extensions: [{ name: 'subjectKeyIdentifier' }],
    };
    const { cert3: code } = DIFFERENCES.csrConfigOnly.observed;
    const mine = await madeInstead(content, 'attributes with an empty subject', code);
    // openssl req takes the attributes from a CSR it is given, and the subject from -subj
    const { csr: named } = await openssl.csr.create(options({ ...content, subject: cn('x') }));
    const dir = await mkdtemp(join(tmpdir(), 'pki-signer2-csr-'));
    try {
      await writeFile(join(dir, 'r'), named);
      await writeFile(join(dir, 'k'), edPem, { mode: 0o600 });
      const files = ['-in', join(dir, 'r'), '-key', join(dir, 'k'), '-out', join(dir, 'o')];
      await runOpenssl(['req', '-subj', '/', ...files]);
      // only the signed part: openssl leaves the signature of the CSR it was given
      const written = signedParts(pemToDer(await readFile(join(dir, 'o'), 'utf8'))).tbs;
      assert.equal(hex(signedParts(pemToDer(mine)).tbs), hex(written));
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  test('a challenge password beside a name of its type that asks for another string type: its own', async () => {
    const { cert3: code } = DIFFERENCES.csrConfigOnly.observed;
    for (const [encoding, stringEncoding, challengePassword, own] of [
      ['ia5', 'default', 'pw', '0c027077'],
      ['printable', 'default', 'pw', '0c027077'],
      ['utf8', 'printableWherePossible', 'pw', '13027077'],
      ['ia5', 'default', 'é', '0c02c3a9'],
    ] as const) {
      const name: Subject = [[{ type: CHALLENGE_TYPE, value: 'x', encoding }]];
      for (const placed of placedName(name)) {
        const content: Content = { ...placed, stringEncoding, attributes: { challengePassword } };
        const mine = await madeInstead(content, 'one type written two ways', code);
        assert.ok(attributesOf(mine).includes(`${CHALLENGE}3104${own}`), JSON.stringify(content));
      }
    }
    // and one that asks for a string type of its own, beside a name that has another
    for (const encoding of [undefined, 'utf8', 'printable'] as const) {
      const name: Subject = [[{ type: CHALLENGE_TYPE, value: 'x', ...(encoding && { encoding }) }]];
      for (const placed of placedName(name)) {
        const attributes = { challengePassword: 'pw', challengePasswordEncoding: 'bmp' } as const;
        const mine = await madeInstead({ ...placed, attributes }, 'one type written two ways', code);
        assert.ok(attributesOf(mine).includes(`${CHALLENGE}31061e0400700077`), JSON.stringify(placed));
      }
    }
  });

  test("a value OpenSSL's string table refuses: INVALID_OPTION from signer2, OPENSSL_FAILED from cert3", async () => {
    const { observed } = DIFFERENCES.stringTable;
    for (const [attribute, message] of [
      [
        { type: '2.5.4.99', value: '12' },
        /^create CSR: subject\[0\]\[0\]\.value is 2 characters, and OpenSSL's string/,
      ],
      [{ type: '1.2.840.113549.1.9.20', value: '😀' }, /^create CSR: subject\[0\]\[0\]\.value has characters/],
    ] as const) {
      const content: Content = { subject: [[attribute]] };
      const [theirs, mine] = await both(options(content));
      assert.equal('code' in theirs && theirs.code, observed.cert3);
      assert.ok('code' in mine && mine.code === observed.signer2, JSON.stringify(mine));
      assert.match(mine.message, message);
      assert.equal(knownDifference(content, theirs, mine), 'string table');
      await assertRefusedByTable(content, mine, message.source);
    }
  });

  test('a string table refusal names the attribute where the caller put it, not where it is issued', async () => {
    const content: Content = {
      subject: [[{ type: '2.5.4.99', value: '12' }], ...cn('x'), [{ type: 'countryName', value: 'US' }]],
      ordering: 'recommended',
    };
    // the refused attribute isn't issued first
    assert.notEqual(orderSubject(content.subject, 'recommended')[0], content.subject[0]);
    const mine = await candidate(options(content));
    assert.ok('code' in mine);
    assert.match(mine.message, /^create CSR: subject\[0\]\[0\]\.value is 2 characters/);
  });

  test('a bad attribute beside what only the config refuses: refused alike, for the attribute', async () => {
    for (const [refusal, content] of Object.entries(CONFIG_ONLY)) {
      for (const [name, value] of [
        ['challengePassword', ''],
        ['challengePassword', 'x'.repeat(16385)],
        ['challengePassword', 'a\nb'],
        ['unstructuredName', 'a\tb'],
      ] as const) {
        const given = options({ ...content, attributes: { ...content.attributes, [name]: value } });
        const refused = await sameRefusal(given, `${refusal}, ${name}`);
        assert.ok(refused.message.startsWith(`create CSR: attributes.${name} `), refused.message);
      }
    }
  });

  test('a config refusal with a later fault: signer2 refuses as both do without the first, for each of both', async () => {
    const { observed } = DIFFERENCES.commandLineFirst;
    const tooLong: GeneralName = { type: 'dirName', value: [[{ type: '1.2.643.100.1', value: '12345678901234' }]] };
    assert.deepEqual(Object.keys(CONFIG_ONLY).sort(), CONFIG_REFUSALS.map(([name]) => name).sort());
    const alones: [LaterFault, Refusal][] = [];
    for (const fault of LATER_FAULTS) alones.push([fault, await refusedAlone(fault)]);
    for (const [refusal, content] of Object.entries(CONFIG_ONLY)) {
      for (const [fault, alone] of alones) {
        const label = `${refusal}, then ${fault.name}`;
        const [theirs, mine] = await both(fault.put(options(content)));
        assert.equal('code' in theirs && theirs.code, observed.cert3, label);
        assert.deepEqual(mine, alone, label);
        assert.equal(knownDifference(content, theirs, mine, alone), `${refusal}, then a later fault`, label);
        // no other fault passes for it, and no CSR does
        for (const [other, otherAlone] of alones) {
          if (other === fault) continue;
          assert.equal(knownDifference(content, theirs, mine, otherAlone), undefined, `${label}, not ${other.name}`);
        }
        assert.equal(knownDifference(content, theirs, mine), undefined, label);
        assert.equal(knownDifference(content, theirs, { csr: '' }, alone), undefined, label);
      }
      const refused: Content = {
        ...content,
        extensions: [
          ...(content.extensions ?? []),
          { name: 'crlDistributionPoints', points: [{ fullName: [tooLong] }] },
        ],
      };
      const label = `${refusal}, then the string table`;
      const [theirs, mine] = await both(options(refused));
      assert.equal('code' in theirs && theirs.code, observed.cert3, label);
      assert.equal(knownDifference(refused, theirs, mine), label);
      await assertRefusedByTable(refused, mine, label);
    }
  });
});

// SIGNER2_FUZZ_COUNT sets how many generated inputs (300 by default; CI and a release run more)
const COUNT = Number(process.env.SIGNER2_FUZZ_COUNT ?? 300);

// UTF8String, PrintableString, IA5String, BMPString, UniversalString, T61String, BIT STRING and SEQUENCE
const READABLE_VALUES = ['0c0161', '130161', '160161', '1e020061', '1c0400000061', '140161', '03020780', '3003020101'];

/**
 * One name or two of the challenge password's type, mostly with an encoding: one that is the value's own string type, or
 * one OpenSSL would write every value of the type in
 */
const challengeNames = (random: Random): Subject =>
  Array.from({ length: 1 + random.int(2) }, () => {
    const value = random.pick(['x', 'a_b']);
    const encoding = random.pick([undefined, 'utf8', 'ia5', value === 'x' ? 'printable' : 'utf8'] as const);
    return [{ type: CHALLENGE_TYPE, value, ...(encoding === undefined ? {} : { encoding }) }];
  });

/** A challenge password, one in three with a string type of its own, which mostly holds it */
function randomPassword(random: Random): NonNullable<Content['attributes']> {
  if (random.int(3) !== 0) return { challengePassword: randomText(random) };
  const [challengePasswordEncoding, texts] = random.pick([
    ['utf8', ['é😀', 'x']],
    ['printable', ['Plain 1', 'x']],
    ['ia5', ['a_b@c', 'x']],
    ['teletex', ['éÿ', 'x']],
    ['bmp', ['é漢', 'x']],
    ['universal', ['é😀', 'x']],
    ['numeric', ['12 3', '4']],
  ] as const);
  const challengePassword = random.int(10) === 0 ? randomText(random) : random.pick(texts);
  return { challengePassword, challengePasswordEncoding };
}

/** Any content of a CSR, mostly one both make */
function randomContent(random: Random): Content {
  const some = random.int(3);
  const extensions = [
    ...(random.int(4) === 0
      ? [{ name: 'basicConstraints', ca: true } as Extension, ...randomCaConstraints(random)]
      : []),
    ...(some === 0 ? [] : randomExtensions(random)),
  ].filter(
    (each, index, all) =>
      // refused in a CSR: one in 20 stays
      (!('name' in each && each.name === 'authorityKeyIdentifier') || random.int(20) === 0) &&
      !('name' in each && all.findIndex((other) => 'name' in other && other.name === each.name) !== index),
  );
  // one in 8 has names of the challenge password's type, half of those alone, so what decides is the string types
  const subject =
    random.int(8) === 0
      ? [...challengeNames(random), ...(random.bool() ? randomSubject(random) : [])]
      : randomSubject(random);
  // one in 20 has a value as der, of those OpenSSL reads in a name: it reads the CSR back
  if (random.int(20) === 0) {
    const type = random.pick(['title', 'commonName', '1.2.3.4'] as const);
    subject.splice(random.int(subject.length + 1), 0, [{ type, der: random.pick(READABLE_VALUES) }]);
  }
  const attributes = {
    ...(random.bool() ? randomPassword(random) : {}),
    ...(random.bool() ? { unstructuredName: randomText(random) } : {}),
  };
  return {
    subject,
    ordering: random.pick(['recommended', 'asGiven'] as const),
    stringEncoding: random.pick(['default', 'printableWherePossible'] as const),
    ...(some === 0 && random.bool() ? {} : { extensions }),
    ...(random.int(4) === 0 ? {} : { attributes }),
  };
}

describe('generated inputs', () => {
  const ca = openssl.certificate.selfSign({
    key: { pem: edPem },
    subject: cn('CA'),
    validity: VALIDITY,
    extensions: [{ name: 'basicConstraints', ca: true }, { name: 'subjectKeyIdentifier' }],
  });

  /**
   * Fails unless the CSR's parse gives what was asked for, makes the same CSR again, and has a certificate signed for
   * it with its subject, key and extensions
   */
  async function assertReadsBack(request: string, content: Content, label: string): Promise<void> {
    const parsed = await parseCsr(request);
    const { challengePassword, challengePasswordEncoding, unstructuredName, other } = parsed.attributes;
    const asked = content.attributes?.challengePasswordEncoding;
    assert.deepEqual(
      { challengePassword, challengePasswordEncoding, unstructuredName, other },
      {
        challengePassword: content.attributes?.challengePassword,
        challengePasswordEncoding: asked ?? challengePasswordEncoding,
        unstructuredName: content.attributes?.unstructuredName,
        other: [],
      },
      `${label}: the attributes as read`,
    );
    const { stringEncoding = 'default' } = content;
    const again = await csr.create({ ...csrOptionsFrom(parsed), stringEncoding, key: { pem: edPem } });
    assert.equal(again.csr, request, `${label}: made again`);
    const { certificate: issuer } = await ca;
    const { certificate: issued } = await certificate.sign({
      csr: request,
      ca: { certificate: issuer, key: { pem: edPem } },
      validity: VALIDITY,
      serialNumber: '01',
      subject: content.subject,
      ordering: content.ordering ?? 'recommended',
      stringEncoding,
    } satisfies SignOptions);
    // version, serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
    const fields = children(readTlv(signedParts(pemToDer(issued)).tbs).content);
    const [, subject, publicKey] = infoFields(request);
    assert.deepEqual([fields[5]!.bytes, fields[6]!.bytes].map(hex), [subject, publicKey].map(hex), label);
  }

  test(`${COUNT} CSRs, read back, made again and signed`, async () => {
    const reached = new Map<string, number>();
    const random = seeded('signer2 CSRs');
    await inParallel(Array.from({ length: COUNT }), 8, async (_, index) => {
      const draw = random.fork(index);
      const content = randomContent(draw);
      const fault = draw.int(12) === 0 ? draw.pick(LATER_FAULTS) : undefined;
      const label = `CSR ${index}: ${JSON.stringify(content)}${fault === undefined ? '' : `, ${fault.name}`}`;
      const given = options(content);
      const [theirs, mine] = await both(fault === undefined ? given : fault.put(given));
      assert.ok(fault === undefined || ('code' in theirs && 'code' in mine), `${label}: refused`);
      const alone = fault === undefined ? undefined : await refusedAlone(fault);
      const difference = knownDifference(content, theirs, mine, alone);
      if (difference !== undefined && fault === undefined) {
        if ('csr' in mine) await assertMadeAsOpenSsl(content, mine.csr, `${label}: ${difference}`);
        else await assertRefusedByTable(content, mine, `${label}: ${difference}`);
      } else if ('csr' in theirs && 'csr' in mine) await assertSameCsr(theirs.csr, mine.csr, choiceFor(ed, {}), label);
      else if (difference === undefined) assert.deepEqual(mine, theirs, label);
      const kind = difference ?? ('csr' in theirs ? 'made, compared' : 'refused alike');
      reached.set(kind, (reached.get(kind) ?? 0) + 1);
      if ('csr' in mine) await assertReadsBack(mine.csr, content, label);
    });
    // SIGNER2_FUZZ_REPORT=1 shows what the corpus reached
    if (process.env.SIGNER2_FUZZ_REPORT) console.log('CSRs', Object.fromEntries(reached));
    // a generator that only makes refusals fails
    assert.ok((reached.get('made, compared') ?? 0) * 3 > COUNT, JSON.stringify(Object.fromEntries(reached)));
  });
});

// SoftHSM and pkcs11-provider are in the CI image; elsewhere the PKCS#11 tests need them installed
const softhsm = await findSoftHSM();
const skip = !posix
  ? 'no SoftHSM on Windows'
  : 'missing' in softhsm && !process.env.CI
    ? `needs ${softhsm.missing}`
    : false;

describe('keys on every backend', () => {
  const content: Omit<CreateCsrOptions, 'key'> = {
    subject: cn('on a backend'),
    extensions: [{ name: 'subjectKeyIdentifier' }],
    attributes: { challengePassword: 'the challenge' },
  };

  /** Fails unless signer2 makes the CSR cert3 makes with the same key as a PEM */
  async function sameWith(
    given: Parameters<typeof csr.create>[0]['key'],
    key: KeyObject,
    settings: KeySettings,
    signature = {},
  ): Promise<void> {
    const label = `${key.asymmetricKeyType} ${JSON.stringify(signature)}`;
    const { csr: theirs } = await openssl.csr.create({ ...content, signature, key: { pem: pem(key) } });
    const { csr: mine } = await csr.create({ ...content, signature, key: given }, settings);
    await assertSameCsr(theirs, mine, choiceFor(key, signature), label);
  }

  test('openssl', { skip: posix ? false : 'openssl takes no PEM key on Windows' }, async () => {
    for (const kind of ['RSA-2048', 'EC-P384', 'ED25519', 'ML-DSA-44', 'RSA-PSS-2048 sha256'] as const) {
      const key = await testKey(kind);
      await sameWith({ pem: pem(key) }, key, { backends: ['openssl'] });
    }
  });

  describe('PKCS#11 on SoftHSM', { skip }, () => {
    let token: Token;
    const sessions = new Pkcs11Sessions();
    /** what a test makes of an attribute's value as pkcs11js reads it (reads) */
    let changed: ((type: number, value: Buffer) => Buffer) | undefined;
    before(async () => {
      if ('missing' in softhsm) throw new Error(`needs ${softhsm.missing}`);
      token = await createToken(softhsm.modulePath);
      // pkcs11js copies its methods to each PKCS11 object it makes, so this comes before the module is loaded
      const { default: lib } = await import('pkcs11js');
      type Read = (session: Buffer, object: Buffer, asked: { type: number }[]) => { type: number; value: Buffer }[];
      const prototype = lib.PKCS11.prototype as unknown as { C_GetAttributeValue: Read };
      const original = prototype.C_GetAttributeValue;
      prototype.C_GetAttributeValue = function (this: unknown, session, object, asked) {
        const types = asked.map(({ type }) => type);
        const given = original.call(this, session, object, asked);
        return given.map((each, i) => ({ ...each, value: changed?.(types[i]!, each.value) ?? each.value }));
      };
    });
    after(async () => {
      await sessions.close();
      await token.remove();
    });
    const settings = (...backends: Backend[]): KeySettings => ({
      backends,
      pkcs11: sessions,
      environment: token.environment,
    });
    const onToken = async (key: KeyObject) => ({ pkcs11: { ...(await token.importKey(key)), pin: token.pin } });

    for (const backend of ['pkcs11', 'openssl-pkcs11'] as const) {
      test(`${backend}: the public key read from the token`, async () => {
        for (const [kind, signature] of [
          ['RSA-2048', {}],
          ['RSA-2048', { hash: 'sha512' }],
          ['EC-P256', {}],
          ['EC-P384', { hash: 'sha384' }],
          ['EC-P521', { hash: 'sha512' }],
        ] as const) {
          const key = await testKey(kind);
          await sameWith(await onToken(key), key, settings(backend), signature);
        }
      });

      test(`${backend}: a key that matches nothing and a wrong PIN fail as the public key is read`, async () => {
        const given = await onToken(await testKey('EC-P256'));
        const nothing = { pkcs11: { ...given.pkcs11, uri: given.pkcs11.uri.replace(/id=[^;]*/, 'id=%ee') } };
        const wrongPin = { pkcs11: { ...given.pkcs11, pin: 'wrong-pin-0000' } };
        for (const [key, step] of [
          [nothing, 'find PKCS#11 key'],
          [wrongPin, 'PKCS#11 login'],
        ] as const) {
          await assert.rejects(csr.create({ ...content, key }, settings(backend)), (error: unknown) => {
            const read = backend === 'pkcs11' ? step : 'read public key with openssl';
            rejectsWith('KEY_BACKEND_FAILED', read, /check/)(error);
            const { message } = error as Error;
            for (const secret of ['wrong-pin', token.pin, 'the challenge', given.pkcs11.uri]) {
              assert.ok(!message.includes(secret), message);
            }
            return true;
          });
        }
      });
    }

    test('keys that share one label: refused without an id, whose CKA_ID can be long text', async () => {
      const keys = [1, 2].map(() => generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey) as [
        KeyObject,
        KeyObject,
      ];
      const id = (version: number) => `${'a-long-name/'.repeat(12)}versions/${version}`;
      await token.importAs(keys[0], 'shared', Buffer.from(id(1)));
      await token.importAs(keys[1], 'shared', Buffer.from(id(2)));
      const { module } = (await onToken(await testKey('EC-P256'))).pkcs11;
      const named = (name: string) => ({
        pkcs11: { uri: `pkcs11:token=signer-test;${name};type=private`, module, pin: token.pin },
      });
      for (const [backend, step] of [
        ['pkcs11', 'find PKCS#11 key'],
        ['openssl-pkcs11', 'read public key with openssl'],
      ] as const) {
        await assert.rejects(
          csr.create({ ...content, key: named('object=shared') }, settings(backend)),
          rejectsWith('KEY_BACKEND_FAILED', step, /more than one private key matches.*with both object and id/),
        );
        await sameWith(named(`object=shared;id=${id(1)}`), keys[0], settings(backend));
        await sameWith(named(`id=${id(2)}`), keys[1], settings(backend));
      }
    });

    test('without the PIN the token needs, the refusal asks for it', async () => {
      const { uri, module } = (await onToken(await testKey('EC-P256'))).pkcs11;
      const key = { pkcs11: { uri, module } };
      await assert.rejects(
        csr.create({ ...content, key }, settings('pkcs11')),
        rejectsWith('KEY_BACKEND_FAILED', 'find PKCS#11 key', /no private key matches.*give the PIN if the token/),
      );
      await assert.rejects(
        csr.create({ ...content, key }, settings('openssl-pkcs11')),
        rejectsWith(
          'KEY_BACKEND_FAILED',
          'read public key with openssl',
          /the token asks for a PIN, and the key has none; give its pin/,
        ),
      );
    });

    /** Changes the token's public key objects with these CKA_IDs, in a read-write session of its own */
    async function onPublicKeys(ids: string[], change: (...objects: Buffer[]) => 'destroy' | { id: string }[]) {
      assert.ok('modulePath' in softhsm);
      const { default: lib } = await import('pkcs11js');
      const other = new lib.PKCS11();
      other.load(softhsm.modulePath);
      const slot = other.C_GetSlotList(true).find((s) => other.C_GetTokenInfo(s).label.trim() === 'signer-test');
      const session = other.C_OpenSession(slot!, lib.CKF_SERIAL_SESSION | lib.CKF_RW_SESSION);
      const objects = ids.map((id) => {
        other.C_FindObjectsInit(session, [
          { type: lib.CKA_CLASS, value: lib.CKO_PUBLIC_KEY },
          { type: lib.CKA_ID, value: Buffer.from(id, 'hex') },
        ]);
        const [object] = other.C_FindObjects(session, 1);
        other.C_FindObjectsFinal(session);
        return object!;
      });
      const changed = change(...objects);
      objects.forEach((object, i) => {
        if (changed === 'destroy') other.C_DestroyObject(session, object);
        else
          other.C_SetAttributeValue(session, object, [{ type: lib.CKA_ID, value: Buffer.from(changed[i]!.id, 'hex') }]);
      });
      other.C_CloseSession(session);
    }
    const idOf = (given: { pkcs11: { uri: string } }) => /id=%([0-9a-f]+)/.exec(given.pkcs11.uri)![1]!;

    test('without one public key object of its CKA_ID, the pkcs11 backend gives way', async () => {
      const key = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
      const twin = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey;
      const given = await onToken(key);
      const other = await onToken(twin);
      // logs in, so the token's objects can be changed
      await sameWith(given, key, settings('pkcs11'));
      const refused = rejectsWith('UNSUPPORTED', 'read PKCS#11 public key', /no one RSA or EC public key object/);
      await onPublicKeys([idOf(other)], () => [{ id: idOf(given) }]);
      await assert.rejects(csr.create({ ...content, key: given }, settings('pkcs11')), refused, 'two of them');
      await assert.rejects(csr.create({ ...content, key: other }, settings('pkcs11')), refused, 'none');
      // openssl reads an RSA key's public numbers from the private key object
      await onPublicKeys([idOf(given)], () => 'destroy');
      await onPublicKeys([idOf(given)], () => 'destroy');
      await sameWith(given, key, settings('pkcs11', 'openssl-pkcs11'));
    });

    /** Runs `during` with what pkcs11js reads from the token for this attribute changed to what `as` makes of it */
    async function reads(attribute: number, as: (value: Buffer) => Buffer, during: () => Promise<void>) {
      let count = 0;
      changed = (type, value) => {
        if (type !== attribute) return value;
        count++;
        return as(value);
      };
      try {
        await during();
        assert.ok(count > 0, 'the attribute was read');
      } finally {
        changed = undefined;
      }
    }
    // PKCS#11's numbers for them
    const CKA_ID = 0x102;
    const CKA_KEY_TYPE = 0x100;
    const CKA_EC_POINT = 0x181;
    // openssl can't be started, so a backend that gives way to it shows
    const noOpenSsl = () => ({ ...settings('pkcs11', 'openssl-pkcs11'), openssl: '/nonexistent/openssl' });
    const gaveWay = rejectsWith('OPENSSL_NOT_FOUND', 'read public key with openssl');
    const reader = 'read PKCS#11 public key';

    test('an EC point the token gives without its OCTET STRING', async () => {
      const inner = (value: Buffer) => Buffer.from(readTlv(value).content);
      // its first octets read as an OCTET STRING of the octets left: 04 3f, then 63
      const looksWrapped = () => {
        for (;;) {
          const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
          if (Buffer.from(privateKey.export({ format: 'jwk' }).x!, 'base64url')[0] === 0x3f) return privateKey;
        }
      };
      for (const key of [
        await testKey('EC-P256'),
        await testKey('EC-P384'),
        await testKey('EC-P521'),
        looksWrapped(),
      ]) {
        const given = await onToken(key);
        await reads(CKA_EC_POINT, inner, () => sameWith(given, key, settings('pkcs11')));
      }
      // anything else gives way: a compressed point, one cut short, none
      const key = await testKey('EC-P256');
      const given = await onToken(key);
      for (const as of [
        (value: Buffer) => Buffer.concat([Buffer.of(2 + (value.at(-1)! & 1)), value.subarray(3, 35)]),
        (value: Buffer) => inner(value).subarray(0, 64),
        () => Buffer.alloc(0),
      ]) {
        await reads(CKA_EC_POINT, as, async () => {
          await assert.rejects(
            csr.create({ ...content, key: given }, settings('pkcs11')),
            rejectsWith('UNSUPPORTED', reader, /CKA_EC_POINT is neither an OCTET STRING nor the uncompressed point/),
          );
          await sameWith(given, key, settings('pkcs11', 'openssl-pkcs11'));
        });
      }
    });

    test('the whole of CKA_KEY_TYPE is read, 4 octets or 8', async () => {
      const key = await testKey('RSA-2048');
      const given = await onToken(key);
      assert.equal(endianness(), 'LE', 'the test writes the type as a little-endian host has it');
      await reads(
        CKA_KEY_TYPE,
        (value) => Buffer.from(value.subarray(0, 4)),
        () => sameWith(given, key, settings('pkcs11')),
      );
      // types whose first octet is the key's own CKK_RSA or CKK_EC: vendor types, and types above 32 bits, whose first 4
      // octets are its own too. And no type at all
      const ec = await onToken(await testKey('EC-P256'));
      for (const [of, types] of [
        [given, ['0000008000000000', '00000080', '0000000001000000', '']],
        [ec, ['0300008000000000', '03000080', '0300000001000000', '']],
      ] as const) {
        for (const type of types) {
          await reads(
            CKA_KEY_TYPE,
            () => Buffer.from(type, 'hex'),
            () =>
              assert.rejects(
                csr.create({ ...content, key: of }, settings('pkcs11')),
                rejectsWith('UNSUPPORTED', reader, /no one RSA or EC public key object/),
                type,
              ),
          );
        }
      }
    });

    test('an attribute the token doesn’t give gives way, and any other failure is the token’s', async () => {
      const given = await onToken(await testKey('RSA-2048'));
      const failing = (code: string) => () => {
        throw new Error(`${code}:1`);
      };
      for (const attribute of [CKA_ID, CKA_KEY_TYPE]) {
        for (const code of ['CKR_ATTRIBUTE_TYPE_INVALID', 'CKR_ATTRIBUTE_SENSITIVE']) {
          await reads(attribute, failing(code), () =>
            assert.rejects(csr.create({ ...content, key: given }, noOpenSsl()), gaveWay),
          );
        }
        await reads(attribute, failing('CKR_DEVICE_ERROR'), () =>
          assert.rejects(
            csr.create({ ...content, key: given }, noOpenSsl()),
            rejectsWith('KEY_BACKEND_FAILED', reader, /CKR_DEVICE_ERROR; check the token$/),
          ),
        );
      }
    });

    test('a private key without a CKA_ID is paired with no public key', async () => {
      const key = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey;
      const given = await onToken(key);
      await sameWith(given, key, settings('pkcs11'));
      // its own public key object, without one too, would match an empty CKA_ID
      await onPublicKeys([idOf(given)], () => [{ id: '' }]);
      await reads(
        CKA_ID,
        () => Buffer.alloc(0),
        () =>
          assert.rejects(
            csr.create({ ...content, key: given }, settings('pkcs11')),
            rejectsWith('UNSUPPORTED', reader, /no one RSA or EC public key object/),
          ),
      );
    });

    test('an EC key on a curve that can’t be used is refused without a second login by openssl', async () => {
      const given = await onToken(generateKeyPairSync('ec', { namedCurve: 'secp256k1' }).privateKey);
      await assert.rejects(
        csr.create({ ...content, key: given }, noOpenSsl()),
        rejectsWith('UNSUPPORTED', reader, /on secp256k1.*P-256, P-384 or P-521/),
      );
    });

    test("another key's public key under its CKA_ID: SIGNATURE_MISMATCH, and no CSR", async () => {
      const [key, twin] = [1, 2].map(() => generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey);
      const given = await onToken(key!);
      const other = await onToken(twin!);
      await sameWith(given, key!, settings('pkcs11'));
      await onPublicKeys([idOf(given)], () => 'destroy');
      await onPublicKeys([idOf(other)], () => [{ id: idOf(given) }]);
      await assert.rejects(
        csr.create({ ...content, key: given }, settings('pkcs11')),
        rejectsWith(
          'SIGNATURE_MISMATCH',
          'verify signature',
          /check that key is the key of the public key the token or KMS/,
        ),
      );
    });
  });

  test('azure-key-vault, through the stand-in client, with the public key read from the vault', async () => {
    const vault = new FakeAzureKeyVault();
    for (const kind of ['RSA-2048', 'EC-P256'] as const) {
      const key = await testKey(kind);
      const keyId = vault.add(key);
      const settings = { azureKeyVault: () => Promise.resolve(vault) };
      await sameWith({ azureKeyVault: { keyId } }, key, settings);
      assert.equal(vault.read.at(-1), keyId);
      assert.equal(vault.requests.at(-1)?.keyId, keyId);
    }
  });

  // a test here that waits on a client that never answers fails instead of hanging
  describe('google-kms, through the stand-in client', { timeout: 30_000 }, () => {
    test('the public key read from KMS', async () => {
      const kms = new FakeGoogleKms();
      const key = await testKey('RSA-2048');
      const keyVersion = kms.add(key);
      await sameWith({ googleKms: { keyVersion } }, key, {
        backends: ['google-kms'],
        googleKms: () => Promise.resolve(kms),
      });
      assert.deepEqual(kms.read, [keyVersion]);
      assert.deepEqual(kms.requests, [{ name: keyVersion, digest: 'sha256' }]);
    });

    test("a public key that isn't the key's, and one KMS doesn't give", async () => {
      const kms = new FakeGoogleKms();
      const keyVersion = kms.add(await testKey('RSA-2048'));
      const other = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey;
      let clients = 0;
      const creating = (getPublicKey: unknown, changes: Partial<CreateCsrOptions> = {}, timeout = 30_000) =>
        csr.create(
          { ...content, ...changes, key: { googleKms: { keyVersion } } },
          {
            googleKms: () => {
              clients++;
              return Promise.resolve({
                asymmetricSign: kms.asymmetricSign.bind(kms),
                getPublicKey,
              } as unknown as FakeGoogleKms);
            },
            timeout,
          },
        );
      const answer = (pem: unknown) => () => Promise.resolve([{ pem }]);
      const otherPem = other.export({ type: 'spki', format: 'pem' });
      await assert.rejects(
        creating(answer(otherPem)),
        rejectsWith(
          'SIGNATURE_MISMATCH',
          'verify signature',
          /check that key is the key of the public key the token or KMS/,
        ),
      );
      const step = 'Google Cloud KMS getPublicKey';
      const secp256k1 = generateKeyPairSync('ec', { namedCurve: 'secp256k1' }).publicKey;
      for (const [getPublicKey, code, message] of [
        [answer(undefined), 'KEY_BACKEND_FAILED', /couldn't read the public key it gave/],
        [
          answer(secp256k1.export({ type: 'spki', format: 'pem' })),
          'UNSUPPORTED',
          /on secp256k1.*P-256, P-384 or P-521/,
        ],
        [() => Promise.reject(new Error('7 PERMISSION_DENIED')), 'KEY_BACKEND_FAILED', /7 PERMISSION_DENIED/],
        // a client from before signer2 asked for public keys
        [undefined, 'KEY_BACKEND_FAILED', /getPublicKey is not a function/],
      ] as const) {
        await assert.rejects(creating(getPublicKey), rejectsWith(code, step, message));
      }
      const silent = () => new Promise(() => undefined);
      await assert.rejects(creating(silent, {}, 50), rejectsWith('TIMEOUT', step, /./));
      const controller = new AbortController();
      const stopped = creating(silent, { signal: controller.signal });
      setTimeout(() => {
        controller.abort();
      }, 20);
      await assert.rejects(stopped, rejectsWith('ABORTED', 'create CSR', /^create CSR: stopped by the caller$/));
      // aborted by the call itself, before it is waited for
      const early = new AbortController();
      const aborting = () => {
        early.abort();
        return silent();
      };
      await assert.rejects(
        creating(aborting, { signal: early.signal }),
        rejectsWith('ABORTED', 'create CSR', /^create CSR: stopped by the caller$/),
      );
      // a signature KMS keys don't make yet, for the key KMS says it is: refused before the client is asked for again
      const started = clients;
      const ec = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).publicKey;
      await assert.rejects(
        creating(answer(ec.export({ type: 'spki', format: 'pem' }))),
        rejectsWith('UNSUPPORTED', 'Google Cloud KMS asymmetricSign', /only sha256 with PKCS #1/),
      );
      assert.equal(clients, started + 1, 'the client is asked for once, to read the key');
      assert.equal(kms.requests.length, 1, 'signed once, for the public key that was another');
    });
  });
});
