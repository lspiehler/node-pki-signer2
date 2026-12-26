// The DER walk and writers the reader is built on (src/parse/der.ts).
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import {
  DerError,
  bitStringContent,
  element,
  elementOf,
  oidContent,
  oidText,
  readTlv,
  smallInteger,
  withOidContents,
} from '../../src/parse/der.ts';
import { parseCertificate } from '../../src/parse/read.ts';
import { copiedOctetString } from '../../src/parse/ber.ts';
import type { ParsedExtension } from 'node-pki-schema';
import { certificateDer, extension, fromHex, hex, name, sequence, set, utf8 } from './helpers.ts';

describe('DER', () => {
  test('an arc too long for a safe number is read as a BigInt, the first one too', () => {
    // 7 groups are a safe number; 8 and 9 aren't, and must keep every digit
    const groups = (count: number) => [...Array<number>(count - 1).fill(0xff), 0x7f];
    const arc = (count: number) => 2n ** BigInt(7 * count) - 1n;
    for (const count of [7, 8, 9]) {
      assert.equal(oidText(new Uint8Array([0x2a, ...groups(count)])), `1.2.${arc(count)}`, `${count} groups`);
      // the first sub-identifier holds the first two arcs: past 80, the first is 2
      assert.equal(
        oidText(new Uint8Array([...groups(count), 0x01])),
        `2.${arc(count) - 80n}.1`,
        `first, ${count} groups`,
      );
    }
  });
  test('a high tag number and a long length', () => {
    const bytes = fromHex(`9f8101820100${'00'.repeat(256)}`);
    const tlv = readTlv(bytes, 0, bytes.length);
    assert.deepEqual([tlv.number, tlv.contentStart, tlv.end], [129, 6, 262]);
  });
  test('refuses an indefinite length and a value past the end, and reads a long-form length as sent', () => {
    for (const value of ['3080', '3002', '3084']) {
      assert.throws(() => readTlv(fromHex(value), 0, value.length / 2), DerError);
    }
    assert.equal(readTlv(fromHex('3081020000'), 0, 5).contentStart, 3);
    // leading zero length octets are skipped before the count, as asn1_get_length skips them
    assert.deepEqual(readTlv(fromHex('82870000000000000161'), 0, 10).end, 10);
    assert.throws(() => readTlv(fromHex('8287010000000000000161'), 0, 11), DerError);
  });
  test('OIDs written and read back', () => {
    for (const oid of ['2.5.29.17', '1.3.6.1.4.1.67606.2.1', '2.999.1', '0.0']) {
      assert.equal(oidText(oidContent(oid)), oid);
    }
  });
  test('a small INTEGER is read only in its minimal form', () => {
    assert.equal(smallInteger(fromHex('0080')), 128);
    assert.throws(() => smallInteger(fromHex('0001')), DerError);
  });
  test('an indefinite length ends at its end-of-contents octets, and only a constructed element has one', () => {
    const tlv = readTlv(fromHex('a480820161000005'), 0, 8);
    assert.deepEqual([tlv.contentStart, tlv.contentEnd, tlv.end], [2, 5, 7]);
    assert.throws(() => readTlv(fromHex('8280610000'), 0, 5), DerError);
    // indefinite lengths nested any depth: found from headers alone, as asn1_find_end finds them
    const deep = fromHex(`${'3080'.repeat(1000)}0500${'0000'.repeat(1000)}`);
    assert.equal(readTlv(deep, 0, deep.length).end, deep.length);
  });
  test('an element of any length', () => {
    assert.equal(hex(element(0x04, new Uint8Array(200))).slice(0, 6), '0481c8');
  });
});

describe('long object identifiers and bit strings take time in proportion to their length', () => {
  // an arc of about 200 KB: node-pki-signer2 before the fix took over 10 seconds on arcs this long
  const arc = new Uint8Array(Buffer.concat([fromHex('2a'), Buffer.alloc(200_000, 0xff), fromHex('7f')]));
  const long = element(0x06, arc);
  const within = async (label: string, run: () => unknown, limit = 4000) => {
    const start = performance.now();
    await run();
    const took = performance.now() - start;
    assert.ok(took < limit, `${label} took ${took.toFixed(0)} ms`);
  };

  test('oidContent writes an arc back from its text, and from what was read', async () => {
    const text = oidText(arc);
    await within('oidContent', () => {
      assert.equal(hex(oidContent(text)), hex(arc));
    });
    await within('oidContent after oidText', () => {
      withOidContents(() => {
        oidText(arc);
        assert.equal(oidContent(text), arc);
      });
    });
  });

  const NAME_TYPES: Record<string, string> = {
    'a registeredID': 'registeredId',
    'an otherName type': 'otherName',
    'a directory name attribute type': 'dirName',
  };
  test('extensions and names with a long arc parse quickly', async () => {
    const cases: [string, Uint8Array[]][] = [
      ['an extendedKeyUsage', [extension('2.5.29.37', sequence(long))]],
      ['a registeredID', [extension('2.5.29.17', sequence(element(0x88, arc)))]],
      ['a policy', [extension('2.5.29.32', sequence(sequence(long)))]],
      ['an otherName type', [extension('2.5.29.17', sequence(element(0xa0, long, element(0xa0, utf8('a')))))]],
      [
        'a directory name attribute type',
        [extension('2.5.29.17', sequence(element(0xa4, sequence(element(0x31, sequence(long, utf8('a')))))))],
      ],
      ['an extension identifier', [sequence(long, element(0x04, fromHex('0500')))]],
    ];
    for (const [label, extensions] of cases) {
      await within(label, async () => {
        const [parsed] = (await parseCertificate(certificateDer({ extensions }))).extensions;
        // typed, so the long arc went through the checks and the writers, not a raw fallback
        if (label === 'an extension identifier') assert.equal(parsed && 'oid' in parsed && parsed.oid, oidText(arc));
        else assert.ok(parsed && 'name' in parsed, `${label} is typed`);
        // the general name holding the arc is typed too, not left raw inside a typed subjectAltName
        const name = parsed && 'names' in parsed ? parsed.names[0]?.type : undefined;
        if (label in NAME_TYPES) assert.equal(name, NAME_TYPES[label], `${label}: the name`);
      });
    }
    await within('a subject attribute type', async () => {
      const { subject } = await parseCertificate(certificateDer({ subject: name([[oidText(arc), utf8('a')]]) }));
      assert.deepEqual(subject, [[{ type: oidText(arc), value: 'a', encoding: 'utf8' }]]);
    });
  });

  test('bitStringContent writes 400,000 bits without spreading them into a call', () => {
    assert.equal(bitStringContent(Array.from({ length: 400_000 }, (_, i) => i)).length, 50_001);
  });

  test('a keyUsage or reasons longer than any typed form is raw at once, as node-openssl-cert3 makes it', async () => {
    const bits = (octets: number) => element(0x03, Buffer.concat([fromHex('00'), Buffer.alloc(octets, 0xff)]));
    const reasons = (octets: number) =>
      sequence(
        sequence(
          element(0xa0, element(0xa0, element(0x86, Buffer.from('http://a/')))),
          element(0x81, Buffer.concat([fromHex('00'), Buffer.alloc(octets, 0xff)])),
        ),
      );
    // 10 MB: node-pki-signer2 before the cap took 100 seconds and 2.5 GB on a keyUsage this long. Reading and
    // checking 10 MB takes about 2 seconds here and took 6 on a busy CI runner, so 20 seconds still tells the cap from
    // its absence without failing on a slow runner
    for (const [label, identifier, value] of [
      ['a keyUsage of 10 MB', '2.5.29.15', bits(10_000_000)],
      ['a keyUsage of 3 octets', '2.5.29.15', bits(3)],
      ['reasons of 10 MB', '2.5.29.31', reasons(10_000_000)],
      ['reasons of 3 octets', '2.5.29.31', reasons(3)],
    ] as const) {
      await within(
        label,
        async () => {
          const { extensions } = await parseCertificate(certificateDer({ extensions: [extension(identifier, value)] }));
          assert.deepEqual(extensions, [{ oid: identifier, critical: false, der: hex(value) }], label);
        },
        20_000,
      );
    }
  });
});

describe('lists of any length stay typed', () => {
  const COUNT = 200_000;
  const many = (item: Uint8Array) => Array.from({ length: COUNT }, () => item);

  test(`extensions and a name with ${COUNT.toLocaleString('en-US')} items`, async () => {
    const dns = element(0x82, Buffer.from('a'));
    const uri = element(0x86, Buffer.from('http://a/'));
    const cases: [string, string, Uint8Array, (extension: ParsedExtension) => number][] = [
      ['subjectAltName', '2.5.29.17', elementOf(0x30, many(dns)), (e) => ('names' in e ? e.names.length : 0)],
      [
        'extendedKeyUsage',
        '2.5.29.37',
        elementOf(
          0x30,
          Array.from({ length: COUNT }, (_, i) => element(0x06, oidContent(`1.2.${i}`))),
        ),
        (e) => ('usages' in e ? e.usages.length : 0),
      ],
      [
        'certificatePolicies',
        '2.5.29.32',
        elementOf(
          0x30,
          Array.from({ length: COUNT }, (_, i) => sequence(element(0x06, oidContent(`1.2.${i}`)))),
        ),
        (e) => ('policies' in e ? e.policies.length : 0),
      ],
      [
        'crlDistributionPoints',
        '2.5.29.31',
        sequence(sequence(element(0xa0, elementOf(0xa0, many(uri))))),
        (e) => ('points' in e ? (e.points[0]?.fullName?.length ?? 0) : 0),
      ],
      [
        'authorityInfoAccess',
        '1.3.6.1.5.5.7.1.1',
        elementOf(0x30, many(sequence(element(0x06, oidContent('1.3.6.1.5.5.7.48.1')), uri))),
        (e) => ('access' in e ? e.access.length : 0),
      ],
      [
        'nameConstraints',
        '2.5.29.30',
        sequence(elementOf(0xa0, many(sequence(dns)))),
        (e) => ('permitted' in e ? (e.permitted?.length ?? 0) : 0),
      ],
      [
        'a directory name',
        '2.5.29.17',
        sequence(element(0xa4, elementOf(0x30, many(set(sequence(element(0x06, oidContent('2.5.4.3')), utf8('a'))))))),
        (e) => ('names' in e && e.names[0]?.type === 'dirName' ? e.names[0].value.length : 0),
      ],
    ];
    for (const [label, identifier, value, count] of cases) {
      const { extensions } = await parseCertificate(certificateDer({ extensions: [extension(identifier, value)] }));
      const [read] = extensions;
      assert.ok(read !== undefined && 'name' in read, `${label} is typed`);
      assert.equal(count(read), COUNT, label);
    }
  });
});

describe('what OpenSSL copies from a subjectKeyIdentifier', () => {
  test('copiedOctetString: the content, or undefined where OpenSSL can’t decode an OCTET STRING', () => {
    const copied = (value: string) => {
      const content = copiedOctetString(fromHex(value));
      return content === undefined ? undefined : hex(content);
    };
    assert.equal(copied('0402aabb'), 'aabb');
    assert.equal(copied('2406040101040102'), '0102');
    assert.equal(copied('2400'), '');
    for (const value of ['0101ff', '04', '04140102', '048100', '2403048100', '2480048100']) {
      assert.equal(copied(value), undefined, value);
    }
  });

  test('copiedOctetString: a string nested 5,000 levels deep is undefined, not a stack overflow', () => {
    const deep = fromHex('24824e20' + '2480'.repeat(5000) + '0000'.repeat(5000));
    assert.equal(copiedOctetString(deep), undefined);
    // and as deep inside an indefinite one: refused at the seventh level, before anything walks further
    assert.equal(copiedOctetString(fromHex('2480'.repeat(5000) + '0000'.repeat(5000))), undefined);
  });
});
