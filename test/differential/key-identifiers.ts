// subjectKeyIdentifier values and what OpenSSL 3.5 does copying each into authorityKeyIdentifier, the table of
// node-openssl-cert3's raw-forms tests (its ADR 0007 decision 7). 'crash': OpenSSL can't decode it as an OCTET STRING,
// and before 3.5.9 dies on a signal signing with such a CA certificate, so both libraries refuse it on every patch.
// OpenSSL 3.5.9 and later refuse to copy most of these ('wrong tag' and the like), but read the long-form zero ones
// (048100 and those after it): they sign with that CA certificate when no authorityKeyIdentifier is asked for, and
// refuse with "unable to get issuer keyid" when one is. The libraries refuse those deliberately, for parity with
// cert3, not because OpenSSL does. 'empty': it decodes to no bytes, which OpenSSL refuses to copy without crashing.
// Otherwise the content OpenSSL copies.

export type KeyIdentifierOutcome = 'crash' | 'empty' | { copies: string };

/** The value wrapped in a constructed OCTET STRING `times` times */
const wrapped = (value: string, times: number): string =>
  times === 0 ? value : wrapped(`24${(value.length / 2).toString(16).padStart(2, '0')}${value}`, times - 1);

const all = (outcome: KeyIdentifierOutcome, values: string[]) =>
  values.map((value): [string, KeyIdentifierOutcome] => [value, outcome]);

export const KEY_IDENTIFIERS: [value: string, outcome: KeyIdentifierOutcome][] = [
  // another type, at the start or as the extension's whole value
  ...all('crash', ['0101ff', '020101', '30030101ff', '0c02aabb', '8402aabb', '4402aabb']),
  // cut short: no length, 81 and no length octet, 20 octets said and 2 given, a tag cut in its high form
  ...all('crash', ['04', '0481', '04140102', '2402', '1f04']),
  // the indefinite form for a primitive one, a piece cut short, end-of-contents octets inside a definite length,
  // seven constructed levels where asn1_collect takes six, no end-of-contents octets
  ...all('crash', ['0480', '2406040201020402', '24050000040161', '2404000004', wrapped('0401aa', 7), '2480048100']),
  // a long-form zero length with nothing after it: asn1_get_length before 3.5.9 asks for one byte more (in a definite
  // constructed one, its limit is that one's end: bytes after it don't count)
  ...all('crash', ['048100', '04820000', '2403048100', '2403048100ff', '1f048100']),
  // a long-form zero inside an indefinite one is never at a limit: its end-of-contents octets follow
  ...all('empty', [
    '0400',
    '2400',
    '24800000',
    '1f0400',
    '24800481000000',
    '240724800481000000',
    '2480248004810000000000',
  ]),
  // bytes after a whole one are left out; lengths in the long form, those with zeros first too
  ['040201020500', { copies: '0102' }],
  ['048102010200', { copies: '0102' }],
  ['0489000000000000000001aa', { copies: 'aa' }],
  // the high tag number form, and pieces of any tag joined, as deep as six constructed levels
  ['1f0402aabb', { copies: 'aabb' }],
  ['1f800402aabb', { copies: 'aabb' }],
  ['240404020102', { copies: '0102' }],
  ['2480040201020000', { copies: '0102' }],
  ['2403040161', { copies: '61' }],
  ['24030101ff', { copies: 'ff' }],
  ['240504030101ff', { copies: '0101ff' }],
  [wrapped('0401aa', 6), { copies: 'aa' }],
  ['24800401aa0000ff', { copies: 'aa' }],
];
