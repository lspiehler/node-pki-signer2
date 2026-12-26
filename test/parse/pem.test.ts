// The PEM and BER reading (src/parse/pem.ts, src/parse/ber.ts) case by case, ported from node-pki-signer 0.5's
// test/differential/pem.test.ts: each input is read by the native reader and by the openssl binary on standard input,
// which must both read it or both refuse it, as the case expects, and write the same DER. The parse must then succeed
// exactly where the reading does. pem-fuzz.test.ts covers what these cases don't, at random.
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { Signer2Error } from '../../src/errors.ts';
import { certificateHeldEncoding, csrHeldEncoding, parseCertificate, parseCsr } from '../../src/parse/read.ts';
import { assertReadAlike, crossSummary } from './cross.ts';
import { derToPem as derToPEM, encryptedPem, hostCiphers, openssl, opensslRead, UNSIGNED_CHAR } from './helpers.ts';

// Node doesn't have OpenSSL's AES-CBC-HMAC ciphers, and the reader decrypts with AES-CBC in their place. OpenSSL lists
// them on x86-64 with AES instructions only
const hmacCiphers = [
  'AES-128-CBC-HMAC-SHA1',
  'AES-128-CBC-HMAC-SHA256',
  'AES-256-CBC-HMAC-SHA1',
  'AES-256-CBC-HMAC-SHA256',
];
const host = await hostCiphers();
const lacksHmac = hmacCiphers.some((name) => !host.has(name.toLowerCase()));

let dir: string;
let csr: string;
let certificate: string;
let key: string;
let encryptedKey: string;
let otherCertificate: string;
/**
 * A fixed CSR whose DER holds no 0x1a byte and no CR LF: on Windows openssl reads standard input in text mode for PEM,
 * where 0x1a ends the input and CR LF becomes LF, so DER after a PEM block reaches the DER read only without them
 */
let textSafeCsr: string;

const lines = (pem: string) => pem.trimEnd().split('\n');
const body = (pem: string) => lines(pem).slice(1, -1);
const wrap = (pem: string, width: number) => {
  const all = lines(pem);
  const data = body(pem).join('');
  return [all[0], ...(data.match(new RegExp(`.{1,${width}}`, 'g')) ?? []), all.at(-1), ''].join('\n');
};
const withData = (pem: string, change: (data: string[]) => string[]) => {
  const all = lines(pem);
  return [all[0], ...change(body(pem)), all.at(-1), ''].join('\n');
};
/** The certificate in a block with the encrypted key's Proc-Type and DEK-Info headers */
const encryptedCertificate = () => {
  const headers = /Proc-Type:[^\n]*\nDEK-Info:[^\n]*\n/.exec(encryptedKey)?.[0] ?? '';
  return certificate.replace('-----\n', `-----\n${headers}\n`);
};
const der = (pem: string) => new Uint8Array(Buffer.from(body(pem).join(''), 'base64'));
const IV = '00112233445566778899AABBCCDDEEFF';
/** The certificate encrypted with the empty pass phrase, as node-openssl-cert3 has openssl x509 try it */
const emptyPass = (label: string, options: Parameters<typeof encryptedPem>[3] = {}) =>
  encryptedPem(der(certificate), label, '', options);
const ecb = (dekInfo: string) => ({ cipher: 'AES-128-ECB', iv: '', dekInfo });
/** Another certificate (the CA's), to tell which one is read */
const other = () => otherCertificate;

/** `der` with each constructed value given an indefinite length, as BER allows. */
function indefinite(bytes: Uint8Array, start = 0, end = bytes.length): Buffer {
  const parts: Buffer[] = [];
  for (let at = start; at < end;) {
    const tag = bytes[at] ?? 0;
    let length = bytes[at + 1] ?? 0;
    let content = at + 2;
    if (length & 0x80) {
      const count = length & 0x7f;
      length = 0;
      for (let i = 0; i < count; i++) length = length * 256 + (bytes[content + i] ?? 0);
      content += count;
    }
    parts.push(
      tag & 0x20
        ? Buffer.concat([Buffer.from([tag, 0x80]), indefinite(bytes, content, content + length), Buffer.from([0, 0])])
        : Buffer.from(bytes.subarray(at, content + length)),
    );
    at = content + length;
  }
  return Buffer.concat(parts);
}

/** The DER with the first UTF8String it holds sent as a constructed string in two pieces. */
function constructedString(bytes: Uint8Array): Buffer {
  const at = bytes.indexOf(0x0c);
  const length = bytes[at + 1] ?? 0;
  const content = bytes.subarray(at + 2, at + 2 + length);
  const pieces = Buffer.concat([
    Buffer.from([0x0c, 1]),
    content.subarray(0, 1),
    Buffer.from([0x0c, length - 1]),
    content.subarray(1),
  ]);
  return replace(bytes, at, at + 2 + length, Buffer.concat([Buffer.from([0x2c, pieces.length]), pieces]));
}

/** `bytes` with the value at `from` up to `to` replaced, and the lengths of the values around it fixed. */
function replace(bytes: Uint8Array, from: number, to: number, replacement: Buffer): Buffer {
  const encodeLength = (n: number) => {
    if (n < 0x80) return [n];
    const out: number[] = [];
    for (let rest = n; rest > 0; rest = Math.floor(rest / 256)) out.unshift(rest % 256);
    return [0x80 | out.length, ...out];
  };
  const walk = (start: number, end: number): Buffer => {
    const out: Buffer[] = [];
    for (let at = start; at < end;) {
      if (at === from) {
        out.push(replacement);
        at = to;
        continue;
      }
      const tag = bytes[at] ?? 0;
      let length = bytes[at + 1] ?? 0;
      let content = at + 2;
      if (length & 0x80) {
        const count = length & 0x7f;
        length = 0;
        for (let i = 0; i < count; i++) length = length * 256 + (bytes[content + i] ?? 0);
        content += count;
      }
      const valueEnd = content + length;
      if (tag & 0x20 && from >= content && to <= valueEnd) {
        const inner = walk(content, valueEnd);
        out.push(Buffer.concat([Buffer.from([tag, ...encodeLength(inner.length)]), inner]));
      } else {
        out.push(Buffer.from(bytes.subarray(at, valueEnd)));
      }
      at = valueEnd;
    }
    return Buffer.concat(out);
  };
  return walk(0, bytes.length);
}

type Kind = 'csr' | 'certificate';

/** The native reader's DER, or undefined when it refuses the input. */
function nativeRead(kind: Kind, input: string | Uint8Array): Buffer | undefined {
  try {
    return Buffer.from(kind === 'csr' ? csrHeldEncoding(input) : certificateHeldEncoding(input));
  } catch {
    return undefined;
  }
}

/** What the parse makes of `input`: 'read', or the code it is refused with */
async function parsed(kind: Kind, input: string | Uint8Array): Promise<string> {
  try {
    await (kind === 'csr' ? parseCsr(input) : parseCertificate(input));
    return 'read';
  } catch (error) {
    if (!(error instanceof Signer2Error)) throw error;
    return error.code;
  }
}

/**
 * Both read `input`, or both refuse it, as `expected` says, and read the same DER; the parse reads it too, or refuses
 * it with UNREADABLE_INPUT.
 */
async function assertRead(kind: Kind, input: string | Uint8Array, expected: 'read' | 'refused') {
  const [native, reference] = [nativeRead(kind, input), await opensslRead(kind, input)];
  assert.equal(reference ? 'read' : 'refused', expected, 'openssl');
  assert.equal(native ? 'read' : 'refused', expected, 'native');
  if (native && reference) assert.ok(native.equals(reference), 'the DER differs from what openssl writes');
  assert.equal(await parsed(kind, input), expected === 'read' ? 'read' : 'UNREADABLE_INPUT', 'the parse');
  await assertReadAlike(kind, input);
}

before(async () => {
  dir = await mkdtemp(join(tmpdir(), 'pem-cases-'));
  textSafeCsr = await readFile(new URL('corpus/csr-ec.pem', import.meta.url), 'utf8');
  key = await openssl(['genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256']);
  const keyFile = join(dir, 'key.pem');
  await writeFile(keyFile, key);
  csr = await openssl([
    'req',
    '-new',
    '-key',
    keyFile,
    '-subj',
    '/CN=reading test/O=Example',
    '-addext',
    'subjectAltName=DNS:a.example',
  ]);
  certificate = await openssl(['req', '-x509', '-key', keyFile, '-subj', '/CN=reading test CA', '-days', '1']);
  otherCertificate = await openssl(['req', '-x509', '-key', keyFile, '-subj', '/CN=another', '-days', '1']);
  // Proc-Type: 4,ENCRYPTED and DEK-Info headers
  encryptedKey = await openssl(['pkey', '-in', keyFile, '-traditional', '-aes128', '-passout', 'pass:secret']);
});
after(() => rm(dir, { recursive: true, force: true }));

describe('PEM as `openssl req` reads it (CSRs)', () => {
  const cases: [string, () => string | Uint8Array, 'read' | 'refused'][] = [
    ['as written', () => csr, 'read'],
    ['CRLF line endings', () => csr.replace(/\n/g, '\r\n'), 'read'],
    ['a UTF-8 byte order mark first', () => `\uFEFF${csr}`, 'read'],
    ['text before the BEGIN line', () => `Certificate Request:\n${csr}`, 'read'],
    ['lines of 76 characters', () => wrap(csr, 76), 'read'],
    ['lines longer than the 254 bytes a read takes', () => wrap(csr, 300), 'read'],
    ['the label NEW CERTIFICATE REQUEST', () => csr.replace(/CERTIFICATE REQUEST/g, 'NEW CERTIFICATE REQUEST'), 'read'],
    [
      'spaces and tabs inside the data',
      () => withData(csr, (data) => data.map((l) => `${l.slice(0, 9)} \t${l.slice(9)}`)),
      'read',
    ],
    ['a blank line after BEGIN', () => withData(csr, (data) => ['', ...data]), 'read'],
    ['a certificate before it', () => certificate + csr, 'read'],
    [
      'a blank line between data lines (the lines before it are a header)',
      () => withData(csr, (data) => [data[0] ?? '', '', ...data.slice(1)]),
      'refused',
    ],
    ['a Proc-Type header', () => withData(csr, (data) => ['Proc-Type: 4,ENCRYPTED', '', ...data]), 'refused'],
    // openssl req would ask for a pass phrase, which node-openssl-cert3 can't give: it refuses the input first, and
    // the reader doesn't go on to read the DER after the block
    ['an encrypted CSR block', () => encryptedPem(der(csr), 'CERTIFICATE REQUEST', ''), 'refused'],
    // trailing spaces, tabs and other bytes up to a space on its header lines, which sanitize_line takes off: still an
    // encrypted block, so the CSR in DER after it isn't read (as it would be after a block with another header, the
    // control below). A vertical tab or form feed left on would make it another header
    ...(['   ', '\t\t', ' \t ', '\v', '\f'] as const).map((tail): [string, () => Buffer, 'refused'] => [
      `an encrypted CSR block, its header lines ending in ${JSON.stringify(tail)}, then the CSR in DER`,
      () =>
        Buffer.concat([
          Buffer.from(
            encryptedPem(der(textSafeCsr), 'CERTIFICATE REQUEST', '')
              .replace('4,ENCRYPTED\n', `4,ENCRYPTED${tail}\n`)
              .replace(/(DEK-Info: [^\n]*)\n/, `$1${tail}\n`),
          ),
          der(textSafeCsr),
        ]),
      'refused',
    ]),
    [
      'an encrypted CSR block, then the CSR in DER',
      () => Buffer.concat([Buffer.from(encryptedPem(der(textSafeCsr), 'CERTIFICATE REQUEST', '')), der(textSafeCsr)]),
      'refused',
    ],
    // the control: after a block with any other header, the DER read gets the rest of standard input
    [
      'a CSR block with another header, then the CSR in DER',
      () =>
        Buffer.concat([Buffer.from(withData(textSafeCsr, (data) => ['Xy: 0123456', '', ...data])), der(textSafeCsr)]),
      'read',
    ],
    ['a character outside base64', () => withData(csr, (data) => [`#${data[0] ?? ''}`, ...data.slice(1)]), 'refused'],
    [
      'a - inside the data, where decoding stops',
      () => withData(csr, (data) => [`${data[0] ?? ''}-`, ...data.slice(1)]),
      'refused',
    ],
    [
      'the last character of the data removed',
      () => withData(csr, (data) => [...data.slice(0, -1), (data.at(-1) ?? '').slice(0, -1)]),
      'refused',
    ],
    ['an END line with another label', () => csr.replace('END CERTIFICATE REQUEST', 'END CERTIFICATE'), 'refused'],
    [
      'a NUL inside a data line (fgets ends the line there)',
      () => withData(csr, (data) => [`${(data[0] ?? '').slice(0, 8)}\0${(data[0] ?? '').slice(8)}`, ...data.slice(1)]),
      'refused',
    ],
    [
      'a damaged block of another type before it',
      () => `-----BEGIN CERTIFICATE-----\n#\n-----END CERTIFICATE-----\n${csr}`,
      'refused',
    ],
    ['a header shorter than 11 characters', () => withData(csr, (data) => ['A: b', '', ...data]), 'refused'],
    // PEM_read_bio_ex fails a block that decodes to nothing, which ends the search (node-pki-signer 0.5 reads on)
    [
      'a block of another type that decodes to nothing',
      () => `-----BEGIN FOO-----\n-AAA\n-----END FOO-----\n${csr}`,
      'refused',
    ],
    [
      'a block of another type whose decoding stops after data',
      () => `-----BEGIN FOO-----\nAAAA-\n-----END FOO-----\n${csr}`,
      'read',
    ],
  ];
  for (const [name, input, expected] of cases) test(name, () => assertRead('csr', input(), expected));
});

describe('PEM as `openssl x509` reads it (certificates, through OSSL_STORE)', () => {
  const cases: [string, () => string, 'read' | 'refused'][] = [
    ['as written', () => certificate, 'read'],
    [
      'a damaged certificate block before a good one',
      () => `-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n${certificate}`,
      'read',
    ],
    ['a CSR and a key before it', () => csr + key + certificate, 'read'],
    ['the label TRUSTED CERTIFICATE', () => certificate.replace(/CERTIFICATE/g, 'TRUSTED CERTIFICATE'), 'read'],
    ['the label X509 CERTIFICATE', () => certificate.replace(/CERTIFICATE/g, 'X509 CERTIFICATE'), 'read'],
    [
      'a header shorter than 11 characters, which is ignored',
      () => withData(certificate, (data) => ['A: b', '', ...data]),
      'read',
    ],
    // pem2der reads a header as encryption from 11 bytes, its line feed counted
    [
      'a header of 10 bytes, which is ignored',
      () => withData(certificate, (data) => ['Xy: 01234', '', ...data]),
      'read',
    ],
    ['a header of 11 characters', () => withData(certificate, (data) => ['Xy: 012345', '', ...data]), 'refused'],
    ['a Proc-Type header', () => withData(certificate, (data) => ['Proc-Type: 4,ENCRYPTED', '', ...data]), 'refused'],
    [
      'a character outside base64',
      () => withData(certificate, (data) => [`#${data[0] ?? ''}`, ...data.slice(1)]),
      'refused',
    ],
    ['only a CSR', () => csr, 'refused'],
    // with an empty pass phrase (-passin pass:, as node-openssl-cert3 runs x509) an encrypted block isn't decrypted,
    // and the next object starts right after it, whatever follows
    ['an encrypted key, a blank line, the certificate', () => `${encryptedKey}\n${certificate}`, 'read'],
    ['an encrypted key, a line of text, the certificate', () => `${encryptedKey}x\n${certificate}`, 'read'],
    ['an encrypted key right before the certificate', () => encryptedKey + certificate, 'read'],
    ['an encrypted key, a line with a NUL, the certificate', () => `${encryptedKey}a\0b\n${certificate}`, 'read'],
    [
      'a key with an encryption header OpenSSL cannot read, right before the certificate',
      () => encryptedKey.replace(/DEK-Info: [^,]*/, 'DEK-Info: NO-SUCH-CIPHER') + certificate,
      'read',
    ],
    [
      'a key encrypted with a cipher Node has no provider for (DES), right before the certificate',
      () => encryptedKey.replace(/DEK-Info: [^\n]*/, 'DEK-Info: DES-CBC,0011223344556677') + certificate,
      'read',
    ],
    ['an encrypted certificate block, then the certificate', () => `${encryptedCertificate()}${certificate}`, 'read'],
    // a certificate block the empty pass phrase decrypts is read, whatever follows it
    [
      'a certificate encrypted with the empty pass phrase',
      () => encryptedPem(der(certificate), 'CERTIFICATE', ''),
      'read',
    ],
    [
      'a certificate encrypted with the empty pass phrase, then another',
      () => encryptedPem(der(certificate), 'CERTIFICATE', '') + other(),
      'read',
    ],
    [
      'a certificate encrypted with a pass phrase, then another',
      () => encryptedPem(der(certificate), 'CERTIFICATE', 'secret') + other(),
      'read',
    ],
    [
      'a trusted certificate encrypted with the empty pass phrase, then another',
      () => encryptedPem(der(certificate), 'TRUSTED CERTIFICATE', '') + other(),
      'read',
    ],
    ['an X509 CERTIFICATE encrypted with the empty pass phrase', () => emptyPass('X509 CERTIFICATE'), 'read'],
    ['the cipher named in lower case', () => emptyPass('CERTIFICATE', { dekInfo: `aes-128-cbc,${IV}` }), 'read'],
    ['AES-256-CBC', () => emptyPass('CERTIFICATE', { cipher: 'AES-256-CBC' }), 'read'],
    ['AES-128-CTR', () => emptyPass('CERTIFICATE', { cipher: 'AES-128-CTR' }), 'read'],
    ['DES-EDE3-CBC', () => emptyPass('CERTIFICATE', { cipher: 'DES-EDE3-CBC', iv: IV.slice(0, 16) }), 'read'],
    [
      'spaces between the cipher and its IV',
      () => emptyPass('CERTIFICATE', { dekInfo: `AES-128-CBC \t,${IV}` }),
      'read',
    ],
    ['an IV followed by more text', () => emptyPass('CERTIFICATE', { dekInfo: `AES-128-CBC,${IV}ZZ` }), 'read'],
    // a cipher with no IV: its name is taken up to a space, a tab or a comma, so at the line's end it runs on into the
    // newline and names no cipher
    ['AES-128-ECB, its name ended by a space', () => emptyPass('CERTIFICATE', ecb('AES-128-ECB x')), 'read'],
    ['AES-128-ECB at the end of its line', () => emptyPass('CERTIFICATE', ecb('AES-128-ECB')), 'refused'],
    ['AES-128-ECB with an IV', () => emptyPass('CERTIFICATE', ecb(`AES-128-ECB,${IV}`)), 'refused'],
    // sanitize_line takes trailing spaces and tabs off every header line before PEM_get_EVP_CIPHER_INFO reads it: an
    // ECB name followed only by them still runs on into the newline, and a CBC header still decrypts
    ...(['   ', '\t\t', ' \t '] as const).flatMap((tail): [string, () => string, 'read' | 'refused'][] => {
      const shown = JSON.stringify(tail);
      return [
        [
          `AES-128-ECB, then ${shown} at the line's end`,
          () => emptyPass('CERTIFICATE', ecb(`AES-128-ECB${tail}`)),
          'refused',
        ],
        [
          `AES-128-CBC and its IV, then ${shown}`,
          () => emptyPass('CERTIFICATE', { dekInfo: `AES-128-CBC,${IV}${tail}` }),
          'read',
        ],
        [
          `Proc-Type, then ${shown}`,
          () => emptyPass('CERTIFICATE').replace('4,ENCRYPTED\n', `4,ENCRYPTED${tail}\n`),
          'read',
        ],
        [
          `Proc-Type and AES-128-ECB, each then ${shown}, then another`,
          () =>
            emptyPass('CERTIFICATE', ecb(`AES-128-ECB${tail}`)).replace('4,ENCRYPTED\n', `4,ENCRYPTED${tail}\n`) +
            other(),
          'read',
        ],
      ];
    }),
    ['a short IV', () => emptyPass('CERTIFICATE', { dekInfo: 'AES-128-CBC,0011' }) + other(), 'read'],
    [
      'ENCRYPTED followed by a space',
      () => emptyPass('CERTIFICATE').replace('4,ENCRYPTED\n', '4, ENCRYPTED \n') + other(),
      'read',
    ],
    ['ENCRYPTEDX', () => emptyPass('CERTIFICATE').replace('ENCRYPTED', 'ENCRYPTEDX'), 'refused'],
    // a stream cipher gives bytes from a wrong key without failing: they are no certificate, and the next one is read
    [
      'a certificate encrypted with a pass phrase and AES-128-CTR, then another',
      () => encryptedPem(der(certificate), 'CERTIFICATE', 'secret', { cipher: 'AES-128-CTR' }) + other(),
      'read',
    ],
    [
      'an encrypted key, then the certificate',
      () => encryptedPem(der(certificate), 'EC PRIVATE KEY', '') + other(),
      'read',
    ],
    // a header pem2der refuses ends the load at a block of any name, so a line before it that reads as a DER header
    // reaching past the block's start doesn't hide the certificate after it
    ...['Proc-Type: 4,ENCRYPTED', 'Xy: 0123456', 'Proc-Type: 4,MIC-ONLY'].map(
      (header): [string, () => string, 'read'] => [
        `a line, a FOO block with the header ${header}, the certificate`,
        () => `pa\n-----BEGIN FOO-----\n${header}\n\nAAAA\n-----END FOO-----\n${certificate}`,
        'read',
      ],
    ),
    [
      'a line, an encrypted FOO block, the certificate',
      () => `pa\n${encryptedPem(der(certificate), 'FOO', 'secret')}${certificate}`,
      'read',
    ],
    ['ENCRYPTEDX, then another', () => emptyPass('CERTIFICATE').replace('ENCRYPTED', 'ENCRYPTEDX') + other(), 'read'],
    [
      'Proc-Type 4,ENCRYPTED with no DEK-Info',
      () => emptyPass('CERTIFICATE').replace(/DEK-Info: [^\n]*\n/, ''),
      'refused',
    ],
    // d2i_X509_AUX would read trust settings after the certificate; OpenSSL 3.5 reads the certificate alone
    ...['ff', '00', '3000', '300380'].map((tail): [string, () => string, 'read'] => [
      `a TRUSTED CERTIFICATE with ${tail} after the certificate`,
      () => derToPEM(Buffer.concat([der(certificate), Buffer.from(tail, 'hex')]), 'TRUSTED CERTIFICATE'),
      'read',
    ]),
    [
      'a TRUSTED CERTIFICATE with a byte after the certificate, then another',
      () => derToPEM(Buffer.concat([der(certificate), Buffer.from('ff', 'hex')]), 'TRUSTED CERTIFICATE') + other(),
      'read',
    ],
    [
      'a NUL inside a data line (counted, but the line is copied up to it)',
      () =>
        withData(certificate, (data) => [
          `${(data[0] ?? '').slice(0, 8)}\0${(data[0] ?? '').slice(8)}`,
          ...data.slice(1),
        ]),
      'refused',
    ],
  ];
  for (const [name, input, expected] of cases) test(name, () => assertRead('certificate', input(), expected));
});

/** The parse rejects with UNSUPPORTED: OpenSSL reads the input, and this reader doesn't follow it (ADR 0005) */
async function unsupported(input: string | Uint8Array, message: RegExp) {
  await assertReadAlike('certificate', input);
  await assert.rejects(parseCertificate(input), (error: unknown) => {
    assert.ok(error instanceof Signer2Error);
    assert.equal(error.code, 'UNSUPPORTED');
    assert.match(error.message, message);
    return true;
  });
}

describe(
  'certificates encrypted with an AES-CBC-HMAC cipher and the empty pass phrase',
  { skip: lacksHmac && 'the openssl binary has no AES-CBC-HMAC ciphers here' },
  () => {
    /** `bytes` encrypted as the cipher `name` encrypts them, under a DEK-Info header with `value` */
    const block = (
      name: string,
      { label = 'CERTIFICATE', pass = '', value = `${name},${IV}`, bytes = der(certificate), padded = true } = {},
    ) => encryptedPem(bytes, label, pass, { cipher: name.slice(0, 'AES-128-CBC'.length), dekInfo: value, padded });
    /** The certificate and what fills its last AES block, which is no padding AES-CBC takes */
    const badlyPadded = () => Buffer.concat([der(certificate), Buffer.alloc(16 - (der(certificate).length % 16), 0)]);
    const [first = ''] = hmacCiphers;
    const inputs: [string, () => string | Uint8Array, 'certificate' | 'other' | 'refused'][] = [
      ...hmacCiphers.flatMap((name): [string, () => string, 'certificate'][] => [
        [`${name}, alone`, () => block(name), 'certificate'],
        [`${name}, then another certificate`, () => block(name) + other(), 'certificate'],
        [
          `${name}, its padding wrong`,
          () => block(name, { bytes: badlyPadded(), padded: false }) + other(),
          'certificate',
        ],
      ]),
      ['the name in lower case', () => block(first, { value: `${first.toLowerCase()},${IV}` }), 'certificate'],
      ['a tab before the comma', () => block(first, { value: `${first}\t,${IV}` }), 'certificate'],
      ['no space after DEK-Info:', () => block(first).replace('DEK-Info: ', 'DEK-Info:'), 'certificate'],
      [
        'after a certificate block that doesn’t decode',
        () => `-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n${block(first)}`,
        'certificate',
      ],
      ['with a pass phrase, then another certificate', () => block(first, { pass: 'secret' }) + other(), 'other'],
      [
        'data that isn’t whole AES blocks, then another certificate',
        () =>
          derToPEM(Buffer.alloc(20, 1), 'CERTIFICATE').replace(
            '\n',
            `\nProc-Type: 4,ENCRYPTED\nDEK-Info: ${first},${IV}\n\n`,
          ) + other(),
        'other',
      ],
      // a block of a name OpenSSL doesn't know that decrypts leaves the DER to be read, and one that doesn't ends the
      // load. With no padding to check, any pass phrase decrypts it
      ...['', 'secret'].map((pass): [string, () => Uint8Array, 'certificate'] => [
        `a FOO block after the certificate in DER, pass phrase '${pass}'`,
        () => Buffer.concat([der(certificate), Buffer.from(`\n${block(first, { label: 'FOO', pass })}`)]),
        'certificate',
      ]),
      [
        'a FOO block with AES-128-CBC and a pass phrase after the certificate in DER',
        () =>
          Buffer.concat([der(certificate), Buffer.from(`\n${encryptedPem(Buffer.alloc(32, 0x41), 'FOO', 'secret')}`)]),
        'refused',
      ],
    ];
    for (const [name, input, expected] of inputs) {
      test(`${name}: ${expected === 'refused' ? 'refused' : `reads the ${expected === 'other' ? 'second' : 'first'}`}`, async () => {
        await assertRead('certificate', input(), expected === 'refused' ? 'refused' : 'read');
        if (expected === 'refused') return;
        const read = nativeRead('certificate', input());
        assert.ok(read?.equals(der(expected === 'other' ? otherCertificate : certificate)), 'the certificate read');
      });
    }
    test('with a pass phrase, alone: refused with UNSUPPORTED', () =>
      unsupported(block(first, { pass: 'secret' }), /a PEM block is encrypted, and no certificate follows it/));
  },
);

// a block encrypted with a pass phrase and no certificate after it: OpenSSL can't decrypt it with the empty pass
// phrase, and the reader refuses it as one the caller meant to send encrypted (ADR 0005 decision 3). The bytes and IV
// are fixed, so whether the empty pass phrase happens to leave valid padding is decided once, not on each run
test('an encrypted certificate or key block alone, no certificate the empty pass phrase decrypts: OpenSSL refuses it, the reader with UNSUPPORTED', async () => {
  const fixed = Buffer.alloc(300, 0x30);
  const inputs = [
    encryptedPem(fixed, 'CERTIFICATE', 'secret'),
    encryptedPem(fixed, 'EC PRIVATE KEY', 'secret'),
    // a stream cipher's wrong key decrypts without failing, to bytes that are no certificate
    encryptedPem(der(certificate), 'CERTIFICATE', 'secret', { cipher: 'AES-128-CTR' }),
    // a key is no certificate whether the empty pass phrase decrypts it or not
    encryptedPem(fixed, 'EC PRIVATE KEY', ''),
  ];
  for (const input of inputs) {
    assert.equal(await opensslRead('certificate', input), undefined, 'openssl');
    assert.throws(() => certificateHeldEncoding(input), /a PEM block is encrypted/);
    await unsupported(input, /a PEM block is encrypted, and no certificate follows it/);
  }
});

test('an encrypted certificate block, bytes OpenSSL takes off a line’s end after ENCRYPTED: refused with UNSUPPORTED', async () => {
  const block = encryptedPem(der(certificate), 'CERTIFICATE', 'secret');
  for (const lineEnd of ['\0', '\v', '\f', '\r\r', ' \t\r', ...(UNSIGNED_CHAR ? [] : ['\xe9', '\x80 \xff'])]) {
    const input = Buffer.from(block.replace('ENCRYPTED\n', `ENCRYPTED${lineEnd}\n`), 'latin1');
    assert.equal(await opensslRead('certificate', input), undefined, 'openssl');
    await unsupported(input, /a PEM block is encrypted, and no certificate follows it/);
  }
});

test('an encrypted certificate block, a NUL after the name of a cipher without an IV: refused with UNSUPPORTED', async () => {
  // on standard input no line feed follows a line a NUL cuts, so the cipher's name ends the header and OpenSSL takes it
  const input = encryptedPem(der(certificate), 'CERTIFICATE', 'secret').replace(
    /DEK-Info: .*/,
    'DEK-Info: AES-128-ECB\0x',
  );
  assert.equal(await opensslRead('certificate', input), undefined, 'openssl');
  await unsupported(input, /a PEM block is encrypted, and no certificate follows it/);
});

test('a certificate block whose IV a NUL cuts short: a header OpenSSL refuses, not an encrypted block', async () => {
  // where a NUL cuts the header's last line, no line feed follows the IV's digits, so only their number is wrong
  const input = encryptedPem(der(certificate), 'CERTIFICATE', '').replace(IV, `${IV.slice(0, -2)}\0${IV.slice(-2)}`);
  await assertRead('certificate', input, 'refused');
  await assert.rejects(parseCertificate(input), { code: 'UNREADABLE_INPUT' });
});

/**
 * A public RSA key blob header (RSA1) whose key covers `covered`, with newlines after it so its length is in ASCII
 * bytes: OpenSSL skips what it covers.
 */
function blobCovering(covered: string): string {
  const headerFor = (length: number) => {
    const header = Buffer.concat([Buffer.from('0602000000240000', 'hex'), Buffer.from('RSA1'), Buffer.alloc(4)]);
    header.writeUInt32LE(8 * (length - 4), 12);
    return header;
  };
  let padding = '';
  while (!headerFor(Buffer.byteLength(`${padding}${covered}`)).every((byte) => byte < 0x80)) padding += '\n';
  return `${headerFor(Buffer.byteLength(`${padding}${covered}`)).toString('latin1')}${padding}`;
}

// node-pki-signer ADR 0007: OpenSSL reads a Microsoft key blob header and skips the blob's length; the native reader refuses the input
test('a Microsoft key blob header: OpenSSL skips the blob, the native reader refuses', async () => {
  const foo = '\n-----BEGIN FOO-----\nAAAA\n-----END FOO-----\n';
  const input = `${blobCovering(`${foo}${certificate}`)}${foo}${certificate}${certificate}`;
  assert.ok(await opensslRead('certificate', input), 'openssl');
  assert.throws(() => certificateHeldEncoding(input), /Microsoft key blob or PVK header/);
  await unsupported(input, /Microsoft key blob or PVK header/);
});

// A FOO block pem2der fails on ends the load, so the DER decoders never try the bytes before it: a DER certificate, or
// a key blob header, there is not read. One the empty pass phrase decrypts goes on to them. Checked against openssl
// 3.5.5 and 3.5.10, run as node-openssl-cert3 runs it (-passin pass:)
describe('a FOO block pem2der fails on, after a DER certificate or a key blob header', () => {
  const failing: [string, () => string][] = [
    ['with a header it refuses', () => '\n-----BEGIN FOO-----\nXy: 0123456\n\nAAAA\n-----END FOO-----\n'],
    [
      'with Proc-Type 4,ENCRYPTED and no DEK-Info',
      () => '\n-----BEGIN FOO-----\nProc-Type: 4,ENCRYPTED\n\nAAAA\n-----END FOO-----\n',
    ],
    // fixed bytes: of random ones, one run in 256 the empty pass phrase leaves valid padding
    ['encrypted with a pass phrase', () => `\n${encryptedPem(Buffer.alloc(32, 0x41), 'FOO', 'secret')}`],
  ];
  for (const [name, foo] of failing) {
    test(`a DER certificate, then a FOO block ${name}: refused`, () =>
      assertRead('certificate', Buffer.concat([der(certificate), Buffer.from(foo())]), 'refused'));
    test(`a key blob header covering a FOO block ${name} and a certificate, then another: the first is read`, () =>
      assertRead(
        'certificate',
        Buffer.from(`${blobCovering(`${foo()}${certificate}`)}${foo()}${certificate}${other()}`, 'latin1'),
        'read',
      ));
  }
  const decrypting = () => `\n${encryptedPem(der(certificate), 'FOO', '')}`;
  test('a DER certificate, then a FOO block the empty pass phrase decrypts: the DER certificate is read', () =>
    assertRead('certificate', Buffer.concat([der(certificate), Buffer.from(decrypting())]), 'read'));
  test('a key blob header covering a FOO block the empty pass phrase decrypts: OpenSSL skips the blob, the native reader refuses', () => {
    const covered = `${decrypting()}${certificate}`;
    return unsupported(`${blobCovering(covered)}${covered}${other()}`, /Microsoft key blob or PVK header/);
  });
});

// An unknown block with an encryption header, after a DER header whose length reaches past the block (30 82 02 00): one
// the empty pass phrase decrypts goes on to the DER decoders, which skip the certificate after it; one it can't
// decrypt ends the load at the block. Alone, it is no certificate (not one the caller meant to send encrypted)
describe('an encrypted FOO block after a DER header reaching past it', () => {
  const prefix = Buffer.from('308202000a', 'hex');
  const foo = (pass: string) => encryptedPem(Buffer.alloc(32, 0x41), 'FOO', pass);
  test('one the empty pass phrase decrypts, then the certificate: refused', () =>
    assertRead('certificate', Buffer.concat([prefix, Buffer.from(foo('') + certificate)]), 'refused'));
  test('one encrypted with a pass phrase, then the certificate: read', () =>
    assertRead('certificate', Buffer.concat([prefix, Buffer.from(foo('secret') + certificate)]), 'read'));
  test('one encrypted with a pass phrase, alone: refused as no certificate', () =>
    assertRead('certificate', Buffer.concat([prefix, Buffer.from(foo('secret'))]), 'refused'));
});

describe('BER, which OpenSSL reads', () => {
  test('a CSR with indefinite lengths: read, with the request info as it was sent', () =>
    assertRead('csr', derToPEM(indefinite(der(csr)), 'CERTIFICATE REQUEST'), 'read'));
  test('a certificate with indefinite lengths: read, with the fingerprint over the signed part as sent', () =>
    assertRead('certificate', derToPEM(indefinite(der(certificate)), 'CERTIFICATE'), 'read'));
  test('a subject name sent as a constructed string', () =>
    assertRead('csr', derToPEM(constructedString(der(csr)), 'CERTIFICATE REQUEST'), 'read'));
  test('version-2 CSRs (node-pki-signer ADR 0005)', async () => {
    for (const file of ['csr-version-2-meraki.pem', 'csr-version-2-scep-ca.pem']) {
      await assertRead('csr', await readFile(new URL(`corpus/${file}`, import.meta.url), 'utf8'), 'read');
    }
  });
  test('a DER CSR alone: openssl req reads none, since its PEM read takes all of standard input', async () => {
    const bytes = der(csr);
    assert.equal(await opensslRead('csr', bytes), undefined);
    await assert.rejects(
      parseCsr(bytes),
      /no CSR found: pass the CSR in PEM form \(-----BEGIN CERTIFICATE REQUEST-----\)$/,
    );
  });
  test('a DER certificate alone is read', async () => {
    const bytes = der(certificate);
    assert.ok((await opensslRead('certificate', bytes))?.equals(bytes));
    assert.equal((await parseCertificate(bytes)).subject[0]?.[0]?.type, 'commonName');
  });
});

after(() => {
  process.stdout.write(`# ${crossSummary()}\n`);
});
