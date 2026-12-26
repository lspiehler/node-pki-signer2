// What cert3 makes of a CA certificate before OpenSSL runs decides at which step both libraries refuse one that can't
// be read (ADR 0006 decision 7), so signer2's caKeyIdentifier is held to cert3's own, called directly: on a table, one
// case a rule, and on CA certificates damaged at random from a fixed seed. certificate.test.ts holds the steps.
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { Cert3Error } from 'node-openssl-cert3';
// not one of the package's exports: the path is into the commit package.json pins
import { readableCaKeyIdentifier } from '../../node_modules/node-openssl-cert3/dist/issuer-key-identifier.js';
import { readPemFile } from '../../node_modules/node-openssl-cert3/dist/pem.js';
import { caKeyIdentifier, type CaKeyIdentifier } from '../../src/ca-key-identifier.ts';
import { caCertificateBytes } from '../../src/parse/read.ts';
import { damageCaPem } from './ca-pem.ts';
import { derToPem, encryptedPem } from '../parse/helpers.ts';
import { seeded, type Random } from './random.ts';

const inHex = (value: number) => value.toString(16).padStart(2, '0');

/** A value of this identifier around the parts, all in hex, its length in one octet or two */
function t(identifier: number, ...parts: string[]): string {
  const content = parts.join('');
  const length = content.length / 2;
  return inHex(identifier) + (length < 128 ? '' : '81') + inHex(length) + content;
}

const KEY_IDENTIFIER = '0603551d0e';
const OTHER = '06032a0304';
const VALUE = '04040402aabb';
/** A certificate of these TBSCertificate fields: enough of one for cert3's walk, which reads no other field */
const ca = (...fields: string[]) => t(0x30, t(0x30, ...fields), '300506032b6570', '03020000');
const withList = (list: string) => ca('020101', t(0xa3, list));
const withExtensions = (...extensions: string[]) => withList(t(0x30, ...extensions));
const wrapped = (value: string, times: number): string => (times === 0 ? value : wrapped(t(0x24, value), times - 1));

const CASES: [label: string, certificate: string, expected: CaKeyIdentifier][] = [
  // the certificate and its TBSCertificate: a primitive one holds no values, whatever its content reads as
  ['an empty certificate', '3000', 'unreadable'],
  ['a certificate cut short', '3005020101', 'unreadable'],
  ['a primitive certificate', withExtensions(t(0x30, KEY_IDENTIFIER, VALUE)).replace(/^30/, '10'), 'unreadable'],
  ['an OCTET STRING for the certificate', ca('020101').replace(/^30/, '04'), 'unreadable'],
  ['a SET for the certificate', ca('020101').replace(/^30/, '31'), 'copyable'],
  ['a TBSCertificate that is an INTEGER', '3003020101', 'copyable'],
  ['a TBSCertificate whose content isn’t values', '30043002021f', 'copyable'],
  ['a primitive TBSCertificate with an empty [3]', '30041002a300', 'copyable'],
  ['a primitive TBSCertificate with a broken list', t(0x30, t(0x10, t(0xa3, t(0x30, '3000')))), 'copyable'],
  ['no extensions', ca('020101'), 'copyable'],
  // the [3] and the list in it
  ['a primitive [3]', ca('020101', '8300'), 'copyable'],
  ['a [3] in the high tag form', ca('020101', 'bf0300'), 'unreadable'],
  ['an application 3', ca('020101', '6300'), 'copyable'],
  ['an empty [3]', ca('020101', 'a300'), 'unreadable'],
  ['a broken [3] after a good one', ca(t(0xa3, t(0x30)), 'a300'), 'copyable'],
  ['a list holding no extensions', withList('3000'), 'copyable'],
  ['a list holding no extensions, 308100', withList('308100'), 'copyable'],
  ['a primitive list', withList(t(0x10, t(0x30, KEY_IDENTIFIER, VALUE))), 'copyable'],
  ['a SET for the list', withList(t(0x31, t(0x30, KEY_IDENTIFIER, VALUE))), 'unreadable'],
  ['a NULL for the list', withList('0500'), 'unreadable'],
  ['a NULL after the list', withList('30000500'), 'copyable'],
  // an extension
  ['a primitive extension', withExtensions(t(0x10, OTHER, VALUE)), 'unreadable'],
  ['a SET for an extension', withExtensions(t(0x31, OTHER, VALUE)), 'unreadable'],
  ['a [16] for an extension', withExtensions(t(0xb0, OTHER, VALUE)), 'unreadable'],
  ['an identifier 0600', withExtensions(t(0x30, '0600', VALUE)), 'unreadable'],
  ['an identifier that never ends', withExtensions(t(0x30, '06022a83', VALUE)), 'unreadable'],
  ['a constructed identifier', withExtensions(t(0x30, t(0x26, KEY_IDENTIFIER), VALUE)), 'unreadable'],
  ['an identifier of another class', withExtensions(t(0x30, '8603551d0e', VALUE)), 'unreadable'],
  ['a critical flag', withExtensions(t(0x30, KEY_IDENTIFIER, '0101ff', VALUE)), 'copyable'],
  ['two critical flags', withExtensions(t(0x30, KEY_IDENTIFIER, '0101ff', '0101ff', VALUE)), 'unreadable'],
  ['a flag of two octets', withExtensions(t(0x30, KEY_IDENTIFIER, '01020000', VALUE)), 'unreadable'],
  ['a constructed flag', withExtensions(t(0x30, KEY_IDENTIFIER, t(0x21, '0101ff'), VALUE)), 'unreadable'],
  ['a constructed flag of one octet', withExtensions(t(0x30, KEY_IDENTIFIER, '2101ff', VALUE)), 'unreadable'],
  ['no value', withExtensions(t(0x30, KEY_IDENTIFIER)), 'unreadable'],
  ['a value of another type', withExtensions(t(0x30, KEY_IDENTIFIER, '0c00')), 'unreadable'],
  ['a [4] value', withExtensions(t(0x30, KEY_IDENTIFIER, '84020400')), 'unreadable'],
  ['an application 4 value', withExtensions(t(0x30, KEY_IDENTIFIER, '44020400')), 'unreadable'],
  ['a value after the value', withExtensions(t(0x30, KEY_IDENTIFIER, VALUE, '0500')), 'unreadable'],
  ['a value in six levels', withExtensions(t(0x30, KEY_IDENTIFIER, wrapped(VALUE, 6))), 'copyable'],
  ['a value in seven levels', withExtensions(t(0x30, KEY_IDENTIFIER, wrapped(VALUE, 7))), 'unreadable'],
  // an extnValue with a long-form zero length at its limit
  ['another extension’s value 048100', withExtensions(t(0x30, OTHER, '048100')), 'unreadable'],
  ['another extension’s value 2403048100', withExtensions(t(0x30, OTHER, '2403048100')), 'unreadable'],
  ['048100 in a primitive list', withList(t(0x10, t(0x30, OTHER, '048100'))), 'unreadable'],
  ['048100 in an indefinite extension', withExtensions(`3080${OTHER}0481000000`), 'copyable'],
  ['2403048100 in an indefinite extension', withExtensions(`3080${OTHER}24030481000000`), 'unreadable'],
  ['048100 in an indefinite value', withExtensions(t(0x30, OTHER, '24800481000000')), 'copyable'],
  ['a key identifier’s value 048100', withExtensions(t(0x30, KEY_IDENTIFIER, '048100')), 'unreadable'],
  // the first subjectKeyIdentifier
  ['0101ff', withExtensions(t(0x30, KEY_IDENTIFIER, '04030101ff')), 'uncopyable'],
  ['048100 inside its value', withExtensions(t(0x30, KEY_IDENTIFIER, '0403048100')), 'uncopyable'],
  ['critical, 0101ff', withExtensions(t(0x30, KEY_IDENTIFIER, '0101ff', '04030101ff')), 'uncopyable'],
  ['in pieces, 0101ff', withExtensions(t(0x30, KEY_IDENTIFIER, '2407040101040201ff')), 'uncopyable'],
  ['in a primitive list, 0101ff', withList(t(0x10, t(0x30, KEY_IDENTIFIER, '04030101ff'))), 'uncopyable'],
  ['an empty one', withExtensions(t(0x30, KEY_IDENTIFIER, '04020400')), 'copyable'],
  [
    'a second one 0101ff',
    withExtensions(t(0x30, KEY_IDENTIFIER, VALUE), t(0x30, KEY_IDENTIFIER, '04030101ff')),
    'copyable',
  ],
  [
    '0101ff, then an extension without a value',
    withExtensions(t(0x30, KEY_IDENTIFIER, '04030101ff'), t(0x30, OTHER)),
    'unreadable',
  ],
  [
    '0101ff, then another value 048100',
    withExtensions(t(0x30, KEY_IDENTIFIER, '04030101ff'), t(0x30, OTHER, '048100')),
    'unreadable',
  ],
];

/** cert3's answer, whose check refuses a CA certificate it can't read, with no other refusal of its own */
function cert3KeyIdentifier(pem: string): CaKeyIdentifier {
  try {
    return readableCaKeyIdentifier('sign certificate', pem);
  } catch (error) {
    if (error instanceof Cert3Error && error.code === 'INVALID_OPTION') return 'unreadable';
    throw error;
  }
}

/** Fails unless both libraries give the same answer, which it returns */
function same(pem: string, label: string): CaKeyIdentifier {
  const mine = caKeyIdentifier(pem);
  assert.equal(mine, cert3KeyIdentifier(pem), label);
  return mine;
}

/** A value to damage: `sent` as it is, else its identifier octets, its length in the form asked for, its content */
interface Part {
  identifier: string;
  content: string | Part[];
  length: (typeof LENGTHS)[number];
  sent?: string;
}
const LENGTHS = ['short', '81', '82', '8400', 'indefinite', 'one more', 'one less', 'cut'] as const;
const IDENTIFIERS = '00 01 02 03 04 05 06 0c 10 11 13 21 24 26 30 31 44 64 70 83 84 a0 a1 a3 bf03 1f04 1f8004'.split(
  ' ',
);
/** values that stand at an edge of a rule: end-of-contents octets, flags, empty and long-form zero lengths */
const VALUES = [
  ...['', '00', '0000', '0500', '0101ff', '010100', '0100', '0102ffff', '0600', '06022a83', '0400', '3000', 'a300'],
  ...['048100', '04820000', '1f048100', '248100', '2403048100', '24800481000000', '0403048100', '04030101ff', '2480'],
  ...['04020400', '040404020102', '24060401040401aa', `3009${KEY_IDENTIFIER}0402aabb`],
];

const part = (identifier: string, content: string | Part[]): Part => ({ identifier, content, length: 'short' });

function encode({ identifier, content, length, sent }: Part): string {
  if (sent !== undefined) return sent;
  const body = typeof content === 'string' ? content : content.map(encode).join('');
  if (length === 'indefinite') return `${identifier}80${body}0000`;
  if (length === 'cut') return `${identifier}82`;
  const size = body.length / 2 + (length === 'one more' ? 1 : length === 'one less' && body !== '' ? -1 : 0);
  const octets = size.toString(16).padStart(4, '0');
  if (length === '82') return `${identifier}82${octets}${body}`;
  if (length === '8400') return `${identifier}840000${octets}${body}`;
  if (size > 255) return `${identifier}82${octets}${body}`;
  return `${identifier}${length === '81' || size > 127 ? '81' : ''}${inHex(size)}${body}`;
}

/** The part and every part in it */
const partsOf = (from: Part): Part[] => [
  from,
  ...(typeof from.content === 'string' ? [] : from.content.flatMap(partsOf)),
];

/** One change to the part, at random */
function damage(target: Part, random: Random): void {
  const { content } = target;
  const list = typeof content === 'string' ? undefined : content;
  switch (random.int(9)) {
    case 0:
      target.identifier = random.pick(IDENTIFIERS);
      return;
    case 1:
      // the constructed bit
      target.identifier = inHex(parseInt(target.identifier.slice(0, 2), 16) ^ 0x20) + target.identifier.slice(2);
      return;
    case 2:
    case 3:
      target.length = random.pick(LENGTHS);
      return;
    case 4:
      target.sent = random.pick(VALUES);
      return;
    case 5:
      if (list) list.splice(random.int(list.length + 1), 0, { ...part('', ''), sent: random.pick(VALUES) });
      else target.content = random.pick(VALUES);
      return;
    case 6:
      if (list) list.splice(random.int(list.length + 1), 1);
      else target.content = (content as string).slice(2);
      return;
    case 7:
      if (list?.[0]) list.push(list[0]);
      else target.content = [part('04', content)];
      return;
    default:
      // the value in another one, as a constructed string's piece or in one level too many
      target.content = [{ ...target }];
      target.identifier = random.pick(['24', '30', 'a3']);
      delete target.sent;
  }
}

/** A CA certificate's parts, with one to three changes, most of them in its extensions */
function damaged(random: Random): string {
  const extension = (identifier: string, value: string, critical = random.int(3) === 0) =>
    part('30', [part('06', identifier), ...(critical ? [part('01', 'ff')] : []), part('04', value)]);
  const field = part('a3', [
    part('30', [
      ...(random.int(4) === 0 ? [] : [extension('551d0e', random.pick(['0402aabb', '0402aabb', '0101ff', '0400']))]),
      extension('551d13', '30030101ff'),
      ...(random.int(4) === 0 ? [extension('551d0e', '0402ccdd')] : []),
    ]),
  ]);
  const tbs = part('30', [part('a0', '020102'), part('02', '01'), part('30', '06032b6570'), field]);
  const certificate = part('30', [tbs, part('30', '06032b6570'), part('03', '0000')]);
  for (let changes = 1 + random.int(3); changes > 0; changes--) {
    damage(random.pick(partsOf(random.int(4) === 0 ? certificate : field)), random);
  }
  return encode(certificate);
}

// SIGNER2_FUZZ_COUNT as in certificate.test.ts; ten times as many, since no openssl process runs
const COUNT = 10 * Number(process.env.SIGNER2_FUZZ_COUNT ?? 300);

describe('what cert3 makes of a CA certificate before OpenSSL runs', () => {
  for (const [label, certificate, expected] of CASES) {
    test(`${label}: ${expected}`, () => {
      assert.equal(same(derToPem(Buffer.from(certificate, 'hex'), 'CERTIFICATE'), label), expected);
    });
  }

  test('input without a certificate, or an encrypted one that decrypts to one: unreadable', () => {
    const der = Buffer.from(ca('020101'), 'hex');
    for (const [label, pem] of [
      ['no PEM', 'a certificate'],
      ['another block', derToPem(der, 'X509 CRL')],
      ['a character outside base64', derToPem(der, 'CERTIFICATE').replace('\nM', '\n#')],
      ['an encrypted one', encryptedPem(der, 'CERTIFICATE', '')],
    ] as const) {
      assert.equal(same(pem, label), 'unreadable', label);
    }
  });

  test(`${COUNT} CA certificates damaged at random: the same answer`, () => {
    const corpus = seeded('ca-key-identifier');
    const answers = { copyable: 0, uncopyable: 0, unreadable: 0 };
    for (let index = 0; index < COUNT; index++) {
      const certificate = damaged(corpus.fork(index));
      const label = `ca-key-identifier ${index}: ${certificate}`;
      answers[same(derToPem(Buffer.from(certificate, 'hex'), 'CERTIFICATE'), label)]++;
    }
    // each answer is met often enough for the comparison to mean something
    for (const [answer, count] of Object.entries(answers)) assert.ok(count > COUNT / 50, `${answer}: ${count}`);
  });

  test(`${COUNT} CA certificates whose PEM is damaged at random: the same bytes read, or none`, () => {
    const corpus = seeded('ca-pem');
    const der = Buffer.from(withExtensions(t(0x30, KEY_IDENTIFIER, VALUE), t(0x30, OTHER, '0400').repeat(20)), 'hex');
    let read = 0;
    for (let index = 0; index < COUNT; index++) {
      const pem = damageCaPem(corpus.fork(index), derToPem(der, 'CERTIFICATE'));
      const reference = readPemFile(Buffer.from(pem, 'utf8'), 'CERTIFICATE')?.toString('hex');
      const mine = caCertificateBytes(pem);
      assert.equal(mine && Buffer.from(mine).toString('hex'), reference, `ca-pem ${index}: ${JSON.stringify(pem)}`);
      if (reference !== undefined) read++;
    }
    assert.ok(read > COUNT / 5 && read < (COUNT * 4) / 5, `${read} of ${COUNT} read`);
  });
});
