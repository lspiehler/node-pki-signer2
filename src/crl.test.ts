// crl.create on its own: the bytes of every extension and entry form, written out by hand from RFC 5280, the order things
// happen in, and what only signer2 refuses. test/differential/crl.test.ts compares it with cert3 byte for byte.
import assert from 'node:assert/strict';
import { X509Certificate, createPublicKey, generateKeyPairSync, verify } from 'node:crypto';
import { setImmediate } from 'node:timers/promises';
import { before, describe, test } from 'node:test';
import type { GeneralName } from 'node-pki-schema';
import { certificate } from './certificate.ts';
import { crl, type CreateCrlOptions } from './crl.ts';
import { Signer2Error } from './errors.ts';
import type { KeySettings } from './key-reference.ts';
import { children, readTlv, type Tlv } from './parse/der.ts';
import type { Backend } from './signing-key.ts';

type Entry = CreateCrlOptions['entries'][number];
type CrlExtension = NonNullable<CreateCrlOptions['extensions']>[number];

const ed = generateKeyPairSync('ed25519').privateKey;
const key = { pem: ed.export({ type: 'pkcs8', format: 'pem' }) as string };
let ca: string;

before(async () => {
  ca = await caFor(key);
});

async function caFor(ownKey: { pem: string }): Promise<string> {
  const { certificate: issued } = await certificate.selfSign({
    key: ownKey,
    subject: [[{ type: 'commonName', value: 'CA' }]],
    validity: { notBefore: '2026-01-01T00:00:00Z', notAfter: '2036-01-01T00:00:00Z' },
    serialNumber: '01',
    extensions: [
      { name: 'basicConstraints', ca: true },
      { name: 'subjectKeyIdentifier', keyIdentifier: 'aabbcc' },
    ],
  });
  return issued;
}

const options = (changes: Partial<CreateCrlOptions> = {}): CreateCrlOptions => ({
  ca: { certificate: ca, key },
  thisUpdate: '2026-12-24T18:00:00Z',
  nextUpdate: '2027-01-24T18:00:00Z',
  number: '0a',
  entries: [],
  ...changes,
});

const ascii = (text: string) => Buffer.from(text, 'latin1').toString('hex');
const DER = (pem: string) => new Uint8Array(Buffer.from(pem.split('\n').slice(1, -2).join(''), 'base64'));

/** The TBSCertList's fields, each in hex, after the version, algorithm and issuer; its signature is checked */
async function fields(changes: Partial<CreateCrlOptions>): Promise<string[]> {
  const { crl: pem } = await crl.create(options(changes));
  assert.match(pem, /^-----BEGIN X509 CRL-----\n[\s\S]+\n-----END X509 CRL-----\n$/);
  const der = DER(pem);
  const inHex = (tlv: Tlv) => Buffer.from(der.subarray(tlv.start, tlv.end)).toString('hex');
  const [tbs, algorithm, signature] = children(der, readTlv(der, 0, der.length)) as [Tlv, Tlv, Tlv];
  assert.equal(inHex(algorithm), '300506032b6570');
  const signed = der.subarray(tbs.start, tbs.end);
  assert.ok(verify(null, signed, createPublicKey(ed), der.subarray(signature.contentStart + 1, signature.end)));
  const [version, inner, issuer, ...rest] = children(der, tbs).map(inHex);
  // version 2 (1), whatever the CRL holds
  assert.deepEqual([version, inner, issuer], ['020101', '300506032b6570', '300d310b300906035504030c024341']);
  return rest;
}

const TIMES = [`170d${ascii('261224180000Z')}`, `170d${ascii('270124180000Z')}`];
/** cRLNumber 0a, the last extension of every CRL here */
const NUMBER = '300a0603551d14040302010a';

/** The CRL's extensions but its CRL number, in hex, checked to be all there is after the times */
async function extensionsOf(extensions: CrlExtension[]): Promise<string> {
  const [thisUpdate, nextUpdate, list, ...rest] = await fields({ extensions });
  assert.deepEqual([thisUpdate, nextUpdate, rest], [...TIMES, []]);
  const bytes = new Uint8Array(Buffer.from(list ?? '', 'hex'));
  const [sequence] = children(bytes, readTlv(bytes, 0, bytes.length)) as [Tlv];
  assert.equal(bytes[0], 0xa0);
  const content = Buffer.from(bytes.subarray(sequence.contentStart, sequence.contentEnd)).toString('hex');
  assert.ok(content.endsWith(NUMBER), content);
  return content.slice(0, -NUMBER.length);
}

/** revokedCertificates in hex, in an indirect or a delta CRL where the entries need one */
async function entriesOf(entries: Entry[], extensions: CrlExtension[] = []): Promise<string | undefined> {
  const [, , revoked] = await fields({ entries, extensions });
  return revoked;
}

const INDIRECT: CrlExtension = { name: 'issuingDistributionPoint', indirectCRL: true };
const REVOKED = '2026-12-01T12:00:00Z';
const DATE = `170d${ascii('261201120000Z')}`;
const entry = (serialNumber: string, changes: Partial<Entry> = {}): Entry => ({
  serialNumber,
  revocationDate: REVOKED,
  ...changes,
});
const dirName = (value: string): GeneralName => ({ type: 'dirName', value: [[{ type: 'commonName', value }]] });

const rejects = (code: string, message: string) => (error: unknown) => {
  assert.ok(error instanceof Signer2Error, String(error));
  assert.deepEqual([error.code, error.step, error.message], [code, 'create CRL', `create CRL: ${message}`]);
  return true;
};

describe('crl.create: the CRL’s fields', () => {
  test('an empty CRL has no revokedCertificates, and its number as the only extension', async () => {
    assert.deepEqual(await fields({}), [...TIMES, `a00e300c${NUMBER}`]);
  });

  test('times as UTCTime from 1950 to 2049, and GeneralizedTime otherwise', async () => {
    const [first, last] = await fields({ thisUpdate: '1949-12-31T23:59:59Z', nextUpdate: '2050-01-01T00:00:00Z' });
    assert.deepEqual([first, last], [`180f${ascii('19491231235959Z')}`, `180f${ascii('20500101000000Z')}`]);
    const [from, to] = await fields({ thisUpdate: '1950-01-01T00:00:00Z', nextUpdate: '2049-12-31T23:59:59Z' });
    assert.deepEqual([from, to], [`170d${ascii('500101000000Z')}`, `170d${ascii('491231235959Z')}`]);
  });

  test('the CRL number as a minimal INTEGER, from 0 to 20 octets', async () => {
    for (const [number, integer] of [
      ['00', '020100'],
      ['0000', '020100'],
      ['7F', '02017f'],
      ['80', '02020080'],
      ['000100', '02020100'],
      [`7f${'ff'.repeat(19)}`, `02147f${'ff'.repeat(19)}`],
    ] as const) {
      const [, , list] = await fields({ number });
      const value = `04${(integer.length / 2).toString(16).padStart(2, '0')}${integer}`;
      assert.ok(list?.endsWith(`0603551d14${value}`), `${number}: ${list}`);
    }
  });
});

describe('crl.create: extensions', () => {
  const URL = 'http://a.example/1.crl';
  const uri: GeneralName = { type: 'uri', value: URL };
  const NAMES = `8616${ascii(URL)}`;

  test('authorityKeyIdentifier, copied from the CA certificate or given', async () => {
    assert.equal(await extensionsOf([{ name: 'authorityKeyIdentifier' }]), '300e0603551d230407' + '30058003aabbcc');
    assert.equal(
      await extensionsOf([{ name: 'authorityKeyIdentifier', keyIdentifier: 'A1' }]),
      '300c0603551d230405' + '30038001a1',
    );
  });

  const scopes: [string, Omit<Extract<CrlExtension, { name: 'issuingDistributionPoint' }>, 'name'>, string][] = [
    ['a fullName', { fullName: [uri] }, `301ca01aa018${NAMES}`],
    ['two names', { fullName: [uri, { type: 'dns', value: 'b' }] }, `301fa01da01b${NAMES}820162`],
    ['onlyContainsUserCerts', { onlyContainsUserCerts: true }, '30038101ff'],
    ['onlyContainsCACerts', { onlyContainsCACerts: true }, '30038201ff'],
    ['onlySomeReasons, one', { onlySomeReasons: ['keyCompromise'] }, '300483020640'],
    [
      'onlySomeReasons, the first and the last, in any order',
      { onlySomeReasons: ['aACompromise', 'keyCompromise'] },
      '30058303074080',
    ],
    ['indirectCRL', { indirectCRL: true }, '30038401ff'],
    ['onlyContainsAttributeCerts', { onlyContainsAttributeCerts: true }, '30038501ff'],
    [
      'a relative name, a SET OF sorted by its encodings',
      {
        nameRelativeToCRLIssuer: [
          { type: 'organizationalUnitName', value: 'P1' },
          { type: 'commonName', value: 'x', encoding: 'printable' },
        ],
      },
      '3019a017a115' + '30080603550403130178' + '3009060355040b0c025031',
    ],
    [
      'every field a CRL can have at once, false flags left out',
      {
        indirectCRL: true,
        onlyContainsAttributeCerts: false,
        onlySomeReasons: ['superseded'],
        onlyContainsCACerts: true,
        onlyContainsUserCerts: false,
        fullName: [uri],
      },
      `3026a01aa018${NAMES}8201ff830203088401ff`,
    ],
  ];
  for (const [label, scope, value] of scopes) {
    test(`issuingDistributionPoint, critical: ${label}`, async () => {
      const octets = (hex: string) => (hex.length / 2).toString(16).padStart(2, '0') + hex;
      assert.equal(
        await extensionsOf([{ name: 'issuingDistributionPoint', ...scope }]),
        `30${octets(`0603551d1c0101ff04${octets(value)}`)}`,
      );
    });
  }

  test('deltaCRLIndicator, critical, its base number a minimal INTEGER', async () => {
    const delta = (baseCrlNumber: string) =>
      fields({ number: '0100', extensions: [{ name: 'deltaCRLIndicator', baseCrlNumber }] });
    for (const [base, extension] of [
      ['0005', '300d0603551d1b0101ff0403020105'],
      ['00', '300d0603551d1b0101ff0403020100'],
      ['ff', '300e0603551d1b0101ff0404020200ff'],
    ] as const) {
      const [, , list] = await delta(base);
      assert.ok(list?.includes(extension), `${base}: ${list}`);
    }
  });

  test('freshestCRL, each point a fullName', async () => {
    assert.equal(
      await extensionsOf([
        { name: 'freshestCRL', points: [{ fullName: [uri] }, { fullName: [{ type: 'dns', value: 'b' }] }] },
      ]),
      '30300603551d2e04293027' + `301ca01aa018${NAMES}` + '3007a005a003820162',
    );
  });

  test('any other as given, critical when asked, all in the order given', async () => {
    assert.equal(
      await extensionsOf([
        { oid: '1.2.3.5', critical: true, der: '0500' },
        { name: 'authorityKeyIdentifier', keyIdentifier: '01' },
        { oid: '1.2.3.4', critical: false, der: '0403010203' },
      ]),
      '300c06032a03050101ff04020500' + '300c0603551d2304053003800101' + '300c06032a030404050403010203',
    );
  });
});

describe('crl.create: entries', () => {
  test('sorted by serial number as unsigned integers, a zero octet before a high bit, no extensions when none', async () => {
    assert.equal(
      await entriesOf([entry('00FF01'), entry('80'), entry('0b')]),
      '303f' + `301202010b${DATE}` + `301302020080${DATE}` + `3014020300ff01${DATE}`,
    );
  });

  test('each reason, its RFC 5280 code in an ENUMERATED', async () => {
    const codes = {
      unspecified: '00',
      keyCompromise: '01',
      cACompromise: '02',
      affiliationChanged: '03',
      superseded: '04',
      cessationOfOperation: '05',
      certificateHold: '06',
      removeFromCRL: '08',
      privilegeWithdrawn: '09',
      aACompromise: '0a',
    } as const;
    for (const [reason, code] of Object.entries(codes) as [keyof typeof codes, string][]) {
      assert.equal(
        await entriesOf([entry('01', { reason })], [{ name: 'deltaCRLIndicator', baseCrlNumber: '01' }]),
        `3022` + `3020020101${DATE}300c300a0603551d1504030a01${code}`,
        reason,
      );
    }
  });

  test('an invalidity date as GeneralizedTime, after the reason, or without one', async () => {
    const invalidityDate = '2026-11-30T08:00:00Z';
    const time = `30180603551d180411180f${ascii('20261130080000Z')}`;
    assert.equal(
      await entriesOf([entry('01', { reason: 'superseded', invalidityDate }), entry('02', { invalidityDate })]),
      `306c` + `303a020101${DATE}3026300a0603551d1504030a0104${time}` + `302e020102${DATE}301a${time}`,
    );
  });

  test('a revocation date outside 1950 to 2049 as GeneralizedTime', async () => {
    assert.equal(
      await entriesOf([
        entry('01', { revocationDate: '1949-12-31T23:59:59Z' }),
        entry('02', { revocationDate: '2050-01-01T00:00:00Z' }),
      ]),
      `302c` + `3014020101180f${ascii('19491231235959Z')}` + `3014020102180f${ascii('20500101000000Z')}`,
    );
  });

  test('certificateIssuer, critical, where the issuer changes, the CRL’s own issuer first', async () => {
    const issuer = (name: string) => `301e0603551d1d0101ff04143012a410300e310c300a06035504030c03${ascii(name)}`;
    const own = `301d0603551d1d0101ff04133011a40f300d310b300906035504030c02${ascii('CA')}`;
    const plain = (serial: string) => `3012${serial}${DATE}`;
    const with_ = (serial: string, extension: string) =>
      `30${(0x14 + extension.length / 2).toString(16)}${serial}${DATE}30${(extension.length / 2).toString(16)}${extension}`;
    const written = [
      plain('020101'),
      with_('020102', issuer('One')),
      plain('020103'),
      with_('020104', issuer('Two')),
      with_('020105', own),
      plain('020106'),
    ].join('');
    const entries = [
      // the CRL's own issuer, named, is no change
      entry('01', { certificateIssuer: [dirName('CA')] }),
      entry('02', { certificateIssuer: [dirName('One')] }),
      entry('03', { certificateIssuer: [dirName('One')] }),
      entry('04', { certificateIssuer: [dirName('Two')] }),
      entry('05'),
      entry('06', { certificateIssuer: [dirName('CA')] }),
    ];
    // in the order they are issued, not the one given
    assert.equal(await entriesOf(entries.reverse(), [INDIRECT]), `3081${(written.length / 2).toString(16)}${written}`);
  });

  test('all three extensions: reason, invalidity date, certificate issuer', async () => {
    const revoked = await entriesOf(
      [
        entry('01', {
          certificateIssuer: [{ type: 'uri', value: 'x' }],
          invalidityDate: '2026-11-30T08:00:00Z',
          reason: 'keyCompromise',
        }),
      ],
      [INDIRECT],
    );
    assert.ok(
      revoked?.endsWith(
        '300a0603551d1504030a0101' +
          `30180603551d180411180f${ascii('20261130080000Z')}` +
          '300f0603551d1d0101ff04053003860178',
      ),
      revoked,
    );
  });

  const listedTwice = (later: number, first: number) =>
    rejects(
      'INVALID_OPTION',
      `entries[${later}].serialNumber is the serial number of entries[${first}] again, from the same issuer; list each certificate once`,
    );

  test('a certificate listed twice under two spellings of its issuer is refused, before the key is decrypted', async () => {
    const passphrase = 'right';
    const encrypted = ed.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase }) as string;
    const sign = (entries: Entry[]) =>
      crl.create(
        options({
          ca: { certificate: ca, key: { pem: encrypted, passphrase: 'wrong' } },
          entries,
          extensions: [INDIRECT],
        }),
      );
    const of = (...certificateIssuer: GeneralName[]) => entry('02', { certificateIssuer });
    const uri: GeneralName = { type: 'uri', value: 'http://a.example/' };
    for (const [first, second] of [
      [of(dirName('One')), of({ type: 'dirName', value: [[{ type: 'commonName', value: 'One', encoding: 'utf8' }]] })],
      [of(dirName('One')), of(dirName(' oNE '))],
      // the CRL's own issuer, named and left out
      [of(dirName('ca')), entry('02')],
      [entry('02'), of(dirName('CA'))],
      // no directory name: one issuer when they are encoded the same
      [of(uri), of({ type: 'raw', der: `8611${ascii('http://a.example/')}` })],
      // a raw name can be BER: an empty RDN beside the attribute, and a string in pieces
      [of(dirName('a')), of({ type: 'raw', der: 'a410300e3100310a300806035504030c0161' })],
      [of(dirName('a')), of({ type: 'raw', der: 'a4123010310e300c06035504032c050400040141' })],
      // one directory name of several is enough for a verifier
      [of(uri, dirName('One')), of(dirName('Two'), dirName('one'))],
    ] as const) {
      await assert.rejects(sign([first, entry('01'), second]), listedTwice(2, 0));
      // another certificate with the serial number between them
      await assert.rejects(sign([first, of(dirName('Three')), second]), listedTwice(2, 0));
    }
    // of several, the one node-pki-schema would refuse first: the lowest place in the order given
    await assert.rejects(
      sign([
        entry('05', { certificateIssuer: [dirName('One')] }),
        of(dirName('One')),
        of(dirName('ONE')),
        entry('05', { certificateIssuer: [dirName('one')] }),
        of(dirName('one')),
      ]),
      listedTwice(2, 1),
    );
    // the earlier entry it names is the first of those that match
    await assert.rejects(
      sign([of(dirName('One')), of(dirName('Two')), of(dirName('two'), dirName('one'))]),
      listedTwice(2, 0),
    );
    // a name that can't be written is refused at its own place, after the key
    const unwritable: GeneralName = { type: 'dirName', value: [[{ type: '2.5.4.98', value: 'US' }]] };
    await assert.rejects(
      sign([of(unwritable), of(dirName('One'))]),
      /ca\.key\.pem couldn't be read with ca\.key\.passphrase/,
    );
    // node-pki-schema compares it as it is given, before it is written
    await assert.rejects(sign([of(unwritable), entry('01'), of(unwritable)]), listedTwice(2, 0));
  });

  test('a certificate listed twice is refused before the signature options', async () => {
    const entries = [entry('02', { certificateIssuer: [dirName('ca')] }), entry('02')];
    await assert.rejects(
      crl.create(options({ entries, extensions: [INDIRECT], signature: { hash: 'md5' as 'sha256' } })),
      listedTwice(1, 0),
    );
  });

  test('one serial number of several issuers is several certificates', async () => {
    const dns = (value: string): GeneralName => ({ type: 'dns', value });
    const issuers = [
      [dirName('One')],
      [dirName('Two')],
      [dirName('O ne')],
      [dirName('É')],
      [dirName('é')],
      [dns('a')],
      [dns('A')],
      undefined,
    ];
    const entries = issuers.map((certificateIssuer) => entry('02', certificateIssuer && { certificateIssuer }));
    const revoked = await entriesOf(entries, [INDIRECT]);
    // the same entries but for their serial numbers, which are not compared with each other
    const apart = await entriesOf(
      entries.map((each, i) => ({ ...each, serialNumber: `1${i}` })),
      [INDIRECT],
    );
    assert.equal(revoked, apart?.replaceAll(new RegExp(`02011\\d${DATE}`, 'g'), `020102${DATE}`));
  });
});

/** Resolves after the event loop has turned this many times */
async function turns(count: number): Promise<void> {
  for (let i = 0; i < count; i++) await setImmediate();
}

describe('crl.create: the call', () => {
  test('never changes the caller’s options', async () => {
    const given = options({
      entries: [entry('02', { reason: 'keyCompromise' }), entry('0001')],
      extensions: [{ name: 'deltaCRLIndicator', baseCrlNumber: '0001' }],
    });
    const copy = structuredClone(given);
    await crl.create(given);
    assert.deepEqual(given, copy);
  });

  test('a value OpenSSL’s string table can’t hold is refused at its path, wherever a name is', async () => {
    const bad = { type: '2.5.4.98', value: 'US' };
    const text = (path: string) =>
      `${path}.value is 2 characters, and OpenSSL's string table allows exactly 3 for 2.5.4.98; give a value of that length`;
    const name: GeneralName = { type: 'dirName', value: [[{ type: 'commonName', value: 'a' }, bad]] };
    for (const [path, changes] of [
      [
        'extensions[1].fullName[0].value[0][1]',
        { extensions: [{ name: 'authorityKeyIdentifier' }, { name: 'issuingDistributionPoint', fullName: [name] }] },
      ],
      [
        'extensions[0].nameRelativeToCRLIssuer[0]',
        { extensions: [{ name: 'issuingDistributionPoint', nameRelativeToCRLIssuer: [bad] }] },
      ],
      [
        'extensions[0].points[0].fullName[0].value[0][1]',
        { extensions: [{ name: 'freshestCRL', points: [{ fullName: [name] }] }] },
      ],
      [
        'entries[1].certificateIssuer[0].value[0][1]',
        { extensions: [INDIRECT], entries: [entry('02'), entry('01', { certificateIssuer: [name] })] },
      ],
    ] as [string, Partial<CreateCrlOptions>][]) {
      await assert.rejects(crl.create(options(changes)), rejects('INVALID_OPTION', text(path)));
    }
  });

  test('a signal aborted while a long list is written stops the call', async () => {
    // the last entry can't be written, so the call would end with its refusal if it went that far
    const unwritable: GeneralName = { type: 'dirName', value: [[{ type: '2.5.4.98', value: 'US' }]] };
    const entries = [
      ...Array.from({ length: 20000 }, (_, i) => entry((i + 1).toString(16).padStart(6, '0'))),
      entry('ffffff', { certificateIssuer: [unwritable] }),
    ];
    const controller = new AbortController();
    const reason = new Error('the reason');
    const call = crl.create(options({ entries, extensions: [INDIRECT], signal: controller.signal }));
    // two turns before the content is checked, and the third after the first entries
    void turns(3).then(() => {
      controller.abort(reason);
    });
    await assert.rejects(call, (error: unknown) => {
      rejects('ABORTED', 'stopped by the caller')(error);
      assert.equal((error as Error).cause, reason);
      return true;
    });
  });

  test('entries of many names give a turn for each 2,000 names, while they are compared and while they are written', async () => {
    const issuerOf = (i: number) => Array.from({ length: 500 }, (_, j) => dirName(`issuer ${i} ${j}`));
    const many = (serial: (i: number) => string) =>
      Array.from({ length: 10 }, (_, i) => entry(serial(i), { certificateIssuer: issuerOf(i) }));
    const unwritable: GeneralName = { type: 'dirName', value: [[{ type: '2.5.4.98', value: 'US' }]] };
    for (const [entries, otherwise] of [
      // compared: one serial number, the last entry the first one's certificate
      [
        [...many(() => '02'), entry('02', { certificateIssuer: [dirName('ISSUER 0 0')] })],
        /list each certificate once/,
      ],
      // written: nothing to compare
      [
        [...many((i) => `0${(i + 1).toString(16)}`), entry('09', { certificateIssuer: [unwritable] })],
        /string table allows exactly 3/,
      ],
    ] as const) {
      await assert.rejects(crl.create(options({ entries: [...entries], extensions: [INDIRECT] })), otherwise);
      const controller = new AbortController();
      const call = crl.create(options({ entries: [...entries], extensions: [INDIRECT], signal: controller.signal }));
      // two turns before the content is checked; the third comes after the first 2,000 names and is seen after 4,000
      void turns(3).then(() => {
        controller.abort();
      });
      await assert.rejects(call, rejects('ABORTED', 'stopped by the caller'));
    }
  });

  test('a timer that is due runs between copying the options and checking them, for a call made from a timer', async () => {
    const controller = new AbortController();
    const call = new Promise((resolve, reject) => {
      setTimeout(() => {
        setTimeout(() => {
          controller.abort();
        }, 1);
        // refused when it is checked, unless the timer runs before
        crl.create(options({ number: 'x', signal: controller.signal })).then(resolve, reject);
        const start = performance.now();
        while (performance.now() - start < 20);
      }, 0);
    });
    await assert.rejects(call, rejects('ABORTED', 'stopped by the caller'));
  });

  test('a signal already aborted is seen before the content is checked', async () => {
    await assert.rejects(
      crl.create(options({ number: 'x', signal: AbortSignal.abort() })),
      rejects('ABORTED', 'stopped by the caller'),
    );
  });

  test('options and settings changed right after the call aren’t seen', async () => {
    const given = options({ entries: [entry('01')] });
    const expected = await crl.create(options({ entries: [entry('01')] }));
    const settings: KeySettings = { backends: ['software'], timeout: 30_000, environment: {} };
    const call = crl.create(given, settings);
    settings.backends = ['google-kms'];
    settings.timeout = -1;
    settings.environment = { 'not a name': 'x' };
    given.number = 'x';
    given.entries[0] = entry('00');
    assert.deepEqual(await call, expected);
    // a list changed in place
    const backends: Backend[] = ['software'];
    const again = crl.create(options({ entries: [entry('01')] }), { backends });
    backends[0] = 'google-kms';
    assert.deepEqual(await again, expected);
  });

  test('a long list lets other work run, and comes out whole and in order', async () => {
    const count = 20000;
    const entries = Array.from({ length: count }, (_, i) => entry((count - i).toString(16).padStart(6, '0')));
    // one for each turn of the event loop, while the call runs
    let elsewhere = 0;
    const call = { running: true };
    const counted = (async () => {
      while (call.running) {
        await setImmediate();
        elsewhere++;
      }
    })();
    const [, , revoked] = await fields({ entries }).finally(() => (call.running = false));
    await counted;
    // the turns the call gives, one for each 2,000 entries, don't depend on how fast it runs
    assert.ok(elsewhere >= 10, `${elsewhere} turns`);
    const bytes = new Uint8Array(Buffer.from(revoked ?? '', 'hex'));
    const serials = children(bytes, readTlv(bytes, 0, bytes.length)).map((each) => {
      const [serial] = children(bytes, each) as [Tlv];
      return parseInt(Buffer.from(bytes.subarray(serial.contentStart, serial.contentEnd)).toString('hex'), 16);
    });
    assert.deepEqual(
      serials,
      Array.from({ length: count }, (_, i) => i + 1),
    );
  });

  test('the issuer is the CA certificate’s subject as it holds it', async () => {
    const raw = Buffer.from(new X509Certificate(ca).raw).toString('hex');
    assert.ok(raw.includes('300d310b300906035504030c024341'));
    // a PrintableString, which signer2 wouldn't write for this value itself
    const { certificate: printable } = await certificate.selfSign({
      key,
      subject: [[{ type: 'commonName', value: 'CA', encoding: 'printable' }]],
      validity: { notBefore: '2026-01-01T00:00:00Z', notAfter: '2036-01-01T00:00:00Z' },
      serialNumber: '01',
    });
    const { crl: pem } = await crl.create(options({ ca: { certificate: printable, key } }));
    assert.ok(
      Buffer.from(DER(pem))
        .toString('hex')
        .includes('300d310b30090603550403' + '13024341'),
    );
  });
});
