// The parts node-pki-schema's ADR 0006 types: the extensions of Microsoft, OCSP and Certificate Transparency, the forms
// signing refuses typed, policy notices in a BMPString and the challenge password's string type. Each is read by both
// readers alike, whole and damaged: every value below is damaged in every octet, and many damaged ones go into one
// certificate, so thousands are compared in a few seconds.
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { EXTENSION_OIDS, signOptionsFrom, type ExtensionName, type ParsedExtension } from 'node-pki-schema';
import { signingExtension } from 'node-pki-schema/internal';
import { writeExtensionValue } from '../../src/parse/extensions.ts';
import { parseCertificate, parseCsr } from '../../src/parse/read.ts';
import { assertReadAlike } from './cross.ts';
import {
  attribute,
  certificateDer,
  csrDer,
  derToPem,
  extension,
  fromHex,
  hex,
  ia5,
  integer,
  octets,
  oid,
  sequence,
  utf8,
} from './helpers.ts';
import { element } from '../../src/der-writer.ts';

const bmp = (text: string) => element(0x1e, Buffer.from(text, 'utf16le').swap16());
const vector = (...parts: Uint8Array[]) => {
  const content = Buffer.concat(parts);
  return Buffer.concat([Uint8Array.of(content.length >> 8, content.length & 0xff), content]);
};
const SID = 'S-1-5-21-1004336348-1177238915-682003330-1105';
const timestamp = (extensions: string, algorithm: number) =>
  vector(
    Uint8Array.of(0),
    fromHex('ab'.repeat(32)),
    fromHex('0000013ddb27ded9'),
    vector(fromHex(extensions)),
    Uint8Array.of(4, algorithm),
    vector(fromHex('3003020101')),
  );
const notice = (text: Uint8Array) =>
  sequence(sequence(oid('1.2.3'), sequence(sequence(oid('1.3.6.1.5.5.7.2.2'), sequence(text)))));
const EKU = '1.3.6.1.5.5.7.3.2';
const TIMESTAMP = {
  logId: 'ab'.repeat(32),
  timestamp: '2013-04-05T17:04:16.089Z',
  algorithm: 'ecdsa',
  signature: '3003020101',
} as const;

type Fields<N extends ExtensionName> = Omit<Extract<ParsedExtension, { name: N }>, 'name' | 'critical'>;
const typed = <N extends ExtensionName>(name: N, value: Uint8Array, fields: Fields<N>) => ({ name, value, fields });

/** Each value with what it reads as */
const VALUES = [
  typed(
    'microsoftTemplateInformation',
    sequence(oid('1.3.6.1.4.1.311.21.8.1.2.3'), integer(100), integer(2 ** 32 - 1)),
    { template: '1.3.6.1.4.1.311.21.8.1.2.3', majorVersion: 100, minorVersion: 2 ** 32 - 1 },
  ),
  typed('microsoftTemplateInformation', sequence(oid('1.2.3'), integer(1)), { template: '1.2.3', majorVersion: 1 }),
  typed('microsoftTemplateInformation', sequence(oid('1.2.3')), { template: '1.2.3' }),
  typed('microsoftTemplateName', bmp('Mé漢'), { templateName: 'Mé漢', encoding: 'bmp' }),
  typed('microsoftTemplateName', utf8('Mé漢😀'), { templateName: 'Mé漢😀', encoding: 'utf8' }),
  typed('microsoftApplicationPolicies', sequence(sequence(oid(EKU)), sequence(oid('1.2.3'))), {
    policies: [{ oid: EKU }, { oid: '1.2.3' }],
  }),
  typed(
    'microsoftSid',
    sequence(element(0xa0, oid('1.3.6.1.4.1.311.25.2.1'), element(0xa0, octets(Buffer.from(SID))))),
    { sid: SID },
  ),
  typed('ocspNoCheck', fromHex('0500'), {}),
  typed('signedCertificateTimestamps', octets(vector(timestamp('', 3), timestamp('0001', 1))), {
    timestamps: [TIMESTAMP, { ...TIMESTAMP, extensions: '0001', algorithm: 'rsa' }],
  }),
  typed('certificatePolicies', notice(bmp('é漢')), {
    policies: [{ oid: '1.2.3', qualifiers: [{ userNotice: { explicitText: 'é漢', encoding: 'bmp' } }] }],
  }),
];

/** Typed forms signing refuses, which sign back as der */
const REFUSED = [
  typed('basicConstraints', sequence(integer(3)), { ca: false, pathLength: 3 }),
  typed('extendedKeyUsage', sequence(oid(EKU), oid('1.2.3'), oid(EKU)), {
    usages: ['clientAuth', '1.2.3', 'clientAuth'],
  }),
  typed('tlsFeature', sequence(integer(5), integer(200), integer(5)), {
    features: ['status_request', 200, 'status_request'],
  }),
  typed(
    'certificatePolicies',
    sequence(
      sequence(oid('1.2.3')),
      sequence(
        oid('1.2.3'),
        sequence(
          sequence(oid('1.3.6.1.5.5.7.2.1'), ia5('http://cps')),
          sequence(
            oid('1.3.6.1.5.5.7.2.2'),
            sequence(sequence(ia5('Org'), sequence(integer(1), integer(300))), bmp('é')),
          ),
        ),
      ),
    ),
    {
      policies: [
        { oid: '1.2.3' },
        {
          oid: '1.2.3',
          qualifiers: [
            { cps: 'http://cps' },
            { userNotice: { organization: 'Org', noticeNumbers: [1, 300], explicitText: 'é', encoding: 'bmp' } },
          ],
        },
      ],
    },
  ),
  typed('microsoftApplicationPolicies', sequence(sequence(oid('1.2.3')), sequence(oid('1.2.3'))), {
    policies: [{ oid: '1.2.3' }, { oid: '1.2.3' }],
  }),
];

/** The value damaged: each octet changed in several ways, taken out and doubled, and the value cut short everywhere */
function* damaged(value: Uint8Array): Generator<Uint8Array> {
  const bytes = Buffer.from(value);
  for (let at = 0; at < bytes.length; at++) {
    const octet = bytes[at] ?? 0;
    for (const changed of [0x00, 0xff, 0x80, 0x20, octet ^ 0x01, octet ^ 0x20, octet + 1, octet - 1]) {
      const copy = Buffer.from(bytes);
      copy[at] = changed & 0xff;
      yield copy;
    }
    yield Buffer.concat([bytes.subarray(0, at), bytes.subarray(at + 1)]);
    yield Buffer.concat([bytes.subarray(0, at), bytes.subarray(at, at + 1), bytes.subarray(at)]);
    yield bytes.subarray(0, at);
  }
  yield Buffer.concat([bytes, Uint8Array.of(0)]);
}

describe('extensions typed since node-pki-schema 0.4', () => {
  for (const { name, value, fields } of [...VALUES, ...REFUSED]) {
    test(`${name} ${hex(value).slice(0, 24)}: typed, and by both readers alike`, async () => {
      for (const critical of [false, true]) {
        const given = extension(EXTENSION_OIDS[name], value, critical ? fromHex('0101ff') : undefined);
        const input = certificateDer({ extensions: [given] });
        const { extensions } = await parseCertificate(input);
        assert.deepEqual(extensions, [{ name, critical, ...fields }]);
        await assertReadAlike('certificate', input);
      }
    });

    test(`${name} ${hex(value).slice(0, 24)}: damaged, read alike`, async () => {
      const values = [...damaged(value)];
      for (let from = 0; from < values.length; from += 400) {
        const extensions = values.slice(from, from + 400).map((each) => extension(EXTENSION_OIDS[name], each));
        await assertReadAlike('certificate', certificateDer({ extensions }), `${name}, damaged from ${from}`);
      }
    });
  }

  test('one that signing takes stays typed as an option, and one it refuses is given as der', async () => {
    for (const [list, expected] of [
      [VALUES, 'typed'],
      [REFUSED, 'der'],
    ] as const) {
      for (const { name, value } of list) {
        const parsed = await parseCertificate(certificateDer({ extensions: [extension(EXTENSION_OIDS[name], value)] }));
        const [read] = parsed.extensions;
        assert.ok(read && 'name' in read);
        const [option] = signOptionsFrom({ ...parsed, version: 3 }).extensions;
        assert.deepEqual(option, signingExtension(read, 'extension'));
        assert.ok(option);
        assert.equal('der' in option ? option.der : hex(writeExtensionValue(read)), hex(value));
        assert.equal('der' in option ? 'der' : 'typed', expected);
      }
    }
  });
});

describe('the challenge password with its string type', () => {
  const PASSWORD = '1.2.840.113549.1.9.7';
  const request = (...values: Uint8Array[]) =>
    derToPem(csrDer({ attributes: [attribute(PASSWORD, ...values)] }), 'CERTIFICATE REQUEST');
  const STRINGS = [
    ['utf8', utf8('é😀'), 'é😀'],
    ['printable', element(0x13, Buffer.from('a_b')), 'a_b'],
    ['ia5', ia5('a_b'), 'a_b'],
    ['teletex', element(0x14, fromHex('e9ff')), 'éÿ'],
    ['bmp', bmp('é漢'), 'é漢'],
    ['universal', element(0x1c, fromHex('000000e90001f600')), 'é😀'],
    ['numeric', element(0x12, Buffer.from('12 3')), '12 3'],
  ] as const;

  test('each string type, whether or not it allows the characters', async () => {
    for (const [challengePasswordEncoding, value, challengePassword] of STRINGS) {
      const { attributes } = await parseCsr(request(value));
      assert.deepEqual(attributes, { challengePassword, challengePasswordEncoding, other: [] });
      await assertReadAlike('csr', request(value));
    }
  });

  test('a length or tag written longer than DER allows reads as the same text, as in a name', async () => {
    for (const [value, challengePasswordEncoding] of [
      ['0c810161', 'utf8'],
      ['0c82000161', 'utf8'],
      ['1f0c0161', 'utf8'],
      ['1e81020061', 'bmp'],
    ] as const) {
      const input = request(fromHex(value));
      assert.deepEqual((await parseCsr(input)).attributes, {
        challengePassword: 'a',
        challengePasswordEncoding,
        other: [],
      });
      await assertReadAlike('csr', input);
    }
  });

  test('damaged values and other tags, read alike', async () => {
    const values = STRINGS.flatMap(([, value]) => [...damaged(value)]);
    for (const tag of [0x04, 0x1a, 0x1b, 0x2c, 0x30, 0x80, 0x33]) values.push(element(tag, Buffer.from('a')));
    await Promise.all(
      [0, 1, 2, 3].map(async (part) => {
        for (const value of values.filter((_, i) => i % 4 === part)) await assertReadAlike('csr', request(value));
      }),
    );
  });

  test('the limit, read alike on both sides of it', async () => {
    for (const [length, is] of [
      [16384, true],
      [16385, false],
    ] as const) {
      for (const value of [utf8('x'.repeat(length)), element(0x1e, Buffer.from('0078'.repeat(length), 'hex'))]) {
        const input = request(value);
        await assertReadAlike('csr', input);
        assert.equal((await parseCsr(input)).attributes.challengePassword !== undefined, is);
      }
    }
  });
});
