// matchedName against OpenSSL's X509_NAME_cmp (issuer-match.ts)
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { matchedName } from '../../src/name-match.ts';
import { element } from './der.ts';
import { opensslMatches } from './issuer-match.ts';
import { seeded, type Random } from './random.ts';

const COUNT = Number(process.env.SIGNER2_FUZZ_COUNT ?? 300);
const fromHex = (hex: string) => new Uint8Array(Buffer.from(hex, 'hex'));

type Attribute = [type: string, tag: number, value: Uint8Array];
const [CN, O, SERIAL] = ['550403', '55040a', '550405'];

const nameOf = (rdns: Attribute[][], write = element): Uint8Array =>
  write(
    0x30,
    ...rdns.map((rdn) =>
      write(0x31, ...rdn.map(([type, tag, value]) => write(0x30, write(0x06, fromHex(type)), write(tag, value)))),
    ),
  );

/** Writes an element in one of the BER forms OpenSSL reads, or in DER */
const berWriter =
  (random: Random): typeof element =>
  (tag, ...content) => {
    const der = element(tag, ...content);
    const value = new Uint8Array(Buffer.concat(content));
    const isString = tag !== 0x06 && (tag & 0x20) === 0;
    const cut = random.int(value.length + 1);
    const forms = [
      () => der,
      () => Uint8Array.of(tag, 0x83, 0, value.length >> 8, value.length & 0xff, ...value),
      ...(tag === 0x30 || tag === 0x31 ? [() => Uint8Array.of(tag, 0x80, ...value, 0, 0)] : []),
      // a SET OF whose identifier says it is primitive
      ...(tag === 0x31 ? [() => Uint8Array.of(0x11, ...der.subarray(1))] : []),
      // a string in two pieces, each of any tag
      ...(isString
        ? [() => element(tag | 0x20, element(0x04, value.subarray(0, cut)), element(tag, value.subarray(cut)))]
        : []),
    ];
    return random.pick(forms)();
  };

/** Fails unless matchedName and OpenSSL both say this of the two names */
function assertMatch(a: Uint8Array, b: Uint8Array, expected: boolean, label: string): void {
  assert.equal(opensslMatches(a, b), expected, `${label}: OpenSSL`);
  assert.equal(matchedName(a) === matchedName(b), expected, `${label}: signer2`);
}

const encoded = (tag: number, text: string): Uint8Array => {
  const characters = Array.from(text, (character) => character.codePointAt(0) ?? 0);
  if (tag === 0x0c) return new Uint8Array(Buffer.from(text, 'utf8'));
  const width = tag === 0x1e ? 2 : tag === 0x1c ? 4 : 1;
  return Uint8Array.from(
    characters.flatMap((code) =>
      Array.from({ length: width }, (_, i) => Math.floor(code / 256 ** (width - 1 - i)) % 256),
    ),
  );
};
const one = (tag: number, text: string, type = CN): Uint8Array => nameOf([[[type, tag, encoded(tag, text)]]]);

describe('names OpenSSL takes for the same', () => {
  const cases: [string, Uint8Array, Uint8Array, boolean][] = [
    ['the string types it makes UTF-8', one(0x0c, 'Other CA'), one(0x13, 'Other CA'), true],
    ['T61String as Latin-1', one(0x0c, 'Ü'), one(0x14, 'Ü'), true],
    ['BMPString', one(0x0c, '漢 a'), one(0x1e, '漢 A'), true],
    ['UniversalString', one(0x0c, '😀'), one(0x1c, '😀'), true],
    ['IA5String', one(0x13, 'x'), one(0x16, 'X'), true],
    ['ASCII case', one(0x0c, 'OTHER ca'), one(0x0c, 'other CA'), true],
    ['case beyond ASCII', one(0x0c, 'Ü'), one(0x0c, 'ü'), false],
    ['spaces at the ends and in a row', one(0x0c, ' \tOther \n  CA\r '), one(0x0c, 'Other CA'), true],
    ['no space and one', one(0x0c, 'OtherCA'), one(0x0c, 'Other CA'), false],
    ['a no-break space', one(0x0c, 'a\u00a0'), one(0x0c, 'a'), false],
    ['spaces alone and nothing', one(0x0c, '  '), one(0x0c, ''), true],
    ['NumericString by its bytes', one(0x12, '12', SERIAL), one(0x13, '12', SERIAL), false],
    ['NumericString with the same bytes', one(0x12, '1 2', SERIAL), one(0x12, '1 2', SERIAL), true],
    ['NumericString with another space', one(0x12, '1 2', SERIAL), one(0x12, '1  2', SERIAL), false],
    ['another attribute type', one(0x0c, 'a', CN), one(0x0c, 'a', O), false],
    ['no attributes', nameOf([]), nameOf([]), true],
    [
      'the attributes of an RDN sorted by the compared form',
      nameOf([
        [
          [CN, 0x0c, encoded(0x0c, 'b')],
          [CN, 0x13, encoded(0x13, 'A')],
        ],
      ]),
      nameOf([
        [
          [CN, 0x0c, encoded(0x0c, 'a')],
          [CN, 0x0c, encoded(0x0c, 'B')],
        ],
      ]),
      true,
    ],
    [
      'RDNs in another order',
      nameOf([[[CN, 0x0c, encoded(0x0c, 'a')]], [[O, 0x0c, encoded(0x0c, 'b')]]]),
      nameOf([[[O, 0x0c, encoded(0x0c, 'b')]], [[CN, 0x0c, encoded(0x0c, 'a')]]]),
      false,
    ],
    [
      'one RDN of two and two RDNs',
      nameOf([
        [
          [CN, 0x0c, encoded(0x0c, 'a')],
          [O, 0x0c, encoded(0x0c, 'b')],
        ],
      ]),
      nameOf([[[CN, 0x0c, encoded(0x0c, 'a')]], [[O, 0x0c, encoded(0x0c, 'b')]]]),
      false,
    ],
  ];
  // the same name as BER; a raw name can hold it
  const a = '30 0c 310a 3008 0603550403 0c0161';
  for (const [label, ber] of [
    ['an RDN without attributes', '30 0e 3100 310a 3008 0603550403 0c0161'],
    ['a long length', '30 0d 310b 3009 068103550403 0c0161'],
    ['a string in pieces', '30 10 310e 300c 0603550403 2c05 0400 040161'],
    ['indefinite lengths', '30 80 3180 3080 0603550403 0c0161 0000 0000 0000'],
    ['a SET that says it is primitive', '30 0c 110a 3008 0603550403 0c0161'],
    ['an identifier in the long form', '30 0d 310b 3009 0603550403 1f0c0161'],
  ] as const) {
    cases.push([label, fromHex(a.replaceAll(' ', '')), fromHex(ber.replaceAll(' ', '')), true]);
  }
  cases.push([
    'SEQUENCE values that differ inside',
    fromHex('300f310d300b0603550403300402020101'),
    fromHex('300f310d300b0603550403300402020102'),
    false,
  ]);
  for (const [label, a, b, expected] of cases) {
    test(label, () => {
      assertMatch(a, b, expected, label);
      assertMatch(b, a, expected, `${label}, the other way round`);
    });
  }

  test('names OpenSSL can’t read as names: the same one only byte for byte', () => {
    const plain = '300c310a300806035504030c0161';
    for (const [label, a, b] of [
      ['another element after the Name', `${plain}0500`, `300d310b30090681035504030c01610500`],
      ['a value type it refuses', '300c310a300806035504031a0161', '300d310b300906035504031a810161'],
      ['an attribute that says it is primitive', '300c310a100806035504030c0161', '300d310b100906035504030c810161'],
    ] as const) {
      assert.throws(() => opensslMatches(fromHex(a), fromHex(a)), label);
      assert.equal(matchedName(fromHex(a)), matchedName(fromHex(a)), label);
      assert.notEqual(matchedName(fromHex(a)), matchedName(fromHex(b)), label);
    }
  });

  const TEXTS = ['Other CA', 'a  b', ' x', 'Zz ', '12 3', 'É a', 'a\tb', ''];
  const TAGS = [0x0c, 0x13, 0x14, 0x16, 0x1c, 0x1e, 0x12];
  const respelled = (random: Random, text: string): string =>
    Array.from(text, (character) => {
      if (character === ' ') return random.pick([' ', '  ', '\t', ' \n']);
      return random.int(3) === 0 ? random.pick([character.toUpperCase(), character.toLowerCase()]) : character;
    }).join('') + random.pick(['', '', ' ']);

  test(`${COUNT} generated pairs`, () => {
    const random = seeded('signer2 matched names');
    const seen = { same: 0, other: 0 };
    for (let i = 0; i < COUNT; i++) {
      const names = Array.from({ length: 1 + random.int(3) }, () =>
        Array.from({ length: 1 + random.int(2) }, () => ({ type: random.pick([CN, O]), text: random.pick(TEXTS) })),
      );
      // one spelling and another of the same name, which one time in 4 has a text of its own
      const changed = random.int(4) === 0 ? random.int(names.length) : -1;
      const spelling = (respell: boolean, write = element) =>
        nameOf(
          (write === element ? names : names.flatMap((rdn) => (random.bool() ? [rdn] : [[], rdn]))).map((rdn, j) =>
            rdn.map(({ type, text }): Attribute => {
              const own = respell && j === changed ? random.pick(TEXTS) : text;
              // mostly the types that match each other
              const tag = random.int(12) === 0 ? random.pick(TAGS) : random.pick(TAGS.slice(0, -1));
              return [type, tag, encoded(tag, respell ? respelled(random, own) : own)];
            }),
          ),
        );
      const [a, b] = [spelling(false), spelling(true, i % 3 === 0 ? berWriter(random) : element)];
      const expected = opensslMatches(a, b);
      seen[expected ? 'same' : 'other']++;
      assertMatch(a, b, expected, `${Buffer.from(a).toString('hex')} ${Buffer.from(b).toString('hex')}`);
    }
    if (COUNT >= 100) assert.ok(seen.same > COUNT / 5 && seen.other > COUNT / 10, JSON.stringify(seen));
  });
});
