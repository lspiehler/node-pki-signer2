// Every subject value of node-pki-schema's oracle (node-pki-schema/fixtures/name-values.json,
// written by its scripts/name-value-oracle.mjs from openssl x509 3.5.5), read by the reader in a certificate's subject
// and in a directory name in every place one sits inside an extension, of a certificate and of a CSR. In the subject a
// value OpenSSL refuses fails the parse and any other comes back as nameValueForm gives it. In a directory name a
// refused value makes the name raw inside its typed extension (the whole extension in a nameConstraints, which holds
// no raw name), any other is the attribute nameValueForm gives whatever its header, and the certificate or CSR is
// still read (ADR 0003 decisions 3 and 5). Every row is checked whole.
import assert from 'node:assert/strict';
import { after, describe, test } from 'node:test';
import { isDeepStrictEqual } from 'node:util';
import {
  type ParsedAttribute,
  type ParsedExtension,
  type ParsedGeneralName,
  type ParsedSubject,
} from 'node-pki-schema';
import fixture from 'node-pki-schema/fixtures/name-values.json' with { type: 'json' };
import { nameValueForm } from 'node-pki-schema/internal';
import { Signer2Error } from '../../src/errors.ts';
import { parseCertificate, parseCsr } from '../../src/parse/read.ts';
import {
  TRUE,
  certificateDer,
  csrDer,
  derToPem,
  element,
  extension,
  extensionRequest,
  fromHex,
  hex,
  name,
  oid,
  sequence,
  type CsrParts,
} from './helpers.ts';
import { crossDifference, crossSummary, type ReaderKind } from './cross.ts';

const PKCS9 = '1.2.840.113549.1.9.14';

/**
 * Runs `check` on every row, several at once: node-openssl-cert3 runs the openssl binary for each input, as many at
 * once as there are CPUs
 */
async function eachRow(check: (row: Row) => Promise<void>): Promise<void> {
  let next = 0;
  const worker = async () => {
    while (next < fixture.rows.length) {
      const row = fixture.rows[next++];
      if (row !== undefined) await check(row);
    }
  };
  await Promise.all(Array.from({ length: 16 }, worker));
}

const csrPem = (parts: CsrParts) => derToPem(csrDer(parts), 'CERTIFICATE REQUEST');

interface Row {
  identifier: string;
  content: string;
  value: string;
  outcome: 'text' | 'der' | 'refused';
}

const commonName = (value: string) => name([['2.5.4.3', fromHex(value)]]);

/** The attribute a row's value gives, as nameValueForm reads it: undefined where OpenSSL refuses it */
function expected(row: Row): ParsedAttribute | undefined {
  const form = nameValueForm(row.value);
  return form === undefined ? undefined : { type: 'commonName', ...form };
}

/** Whether the TLV's header is the one DER writes: a low tag number and the shortest definite length */
function derHeader(value: string): boolean {
  const bytes = fromHex(value);
  const [identifier = 0, first = 0x80] = bytes;
  if ((identifier & 0x1f) === 0x1f || first === 0x80) return false;
  if (first < 0x80) return true;
  const count = first & 0x7f;
  const length = bytes.subarray(2, 2 + count).reduce((total, octet) => total * 256 + octet, 0);
  return bytes[2] !== 0 && length >= 0x80;
}

describe(`subject values as ${fixture.openssl} reads them`, () => {
  test('nameValueForm agrees with the oracle on every row', () => {
    const wrong = fixture.rows.filter((row) => {
      const form = nameValueForm(row.value);
      const ours = form === undefined ? 'refused' : 'der' in form ? 'der' : 'text';
      return ours !== row.outcome;
    });
    assert.deepEqual(wrong, []);
  });

  // a certificate's subject and issuer, and a CSR's subject
  const names: [
    string,
    (name: Uint8Array) => Promise<ParsedSubject>,
    (name: Uint8Array) => [ReaderKind, string | Uint8Array],
  ][] = [
    [
      'subject',
      async (name) => (await parseCertificate(certificateDer({ subject: name }))).subject,
      (name) => ['certificate', certificateDer({ subject: name })],
    ],
    [
      'issuer',
      async (name) => (await parseCertificate(certificateDer({ issuer: name }))).issuer,
      (name) => ['certificate', certificateDer({ issuer: name })],
    ],
    [
      'CSR subject',
      async (name) => (await parseCsr(csrPem({ subject: name }))).subject,
      (name) => ['csr', csrPem({ subject: name })],
    ],
  ];
  for (const [where, read, input] of names) {
    test(`in a ${where}: refused where OpenSSL refuses, else the attribute nameValueForm gives`, async () => {
      const wrong: string[] = [];
      await eachRow(async (row) => {
        const want = expected(row);
        try {
          const subject = await read(commonName(row.value));
          if (want === undefined) wrong.push(`${row.value}: OpenSSL refuses it, the reader read it`);
          else if (!isDeepStrictEqual(subject, [[want]])) wrong.push(`${row.value}: ${JSON.stringify(subject)}`);
        } catch (error) {
          if (!(error instanceof Signer2Error) || error.code !== 'UNREADABLE_INPUT') throw error;
          if (want !== undefined) wrong.push(`${row.value}: OpenSSL ${row.outcome}, the reader refused it`);
        }
        const cross = await crossDifference(...input(commonName(row.value)));
        if (cross !== undefined) wrong.push(`${row.value}, cross-reader: ${cross}`);
      });
      assert.deepEqual(wrong, []);
    });
  }

  // every place a directory name sits inside an extension, as an extension of a certificate and of a CSR's request
  const uri = element(0x86, Buffer.from('http://a.example/'));
  const uriName: ParsedGeneralName = { type: 'uri', value: 'http://a.example/' };
  const places: [string, string, (name: Uint8Array) => Uint8Array, (name: ParsedGeneralName) => ParsedExtension][] = [
    [
      'subjectAltName',
      '2.5.29.17',
      (name) => sequence(name),
      (name) => ({ name: 'subjectAltName', critical: false, names: [name] }),
    ],
    [
      'authorityInfoAccess location',
      '1.3.6.1.5.5.7.1.1',
      (name) => sequence(sequence(oid('1.3.6.1.5.5.7.48.2'), name)),
      (name) => ({ name: 'authorityInfoAccess', critical: false, access: [{ method: 'caIssuers', location: name }] }),
    ],
    [
      'crlDistributionPoints fullName',
      '2.5.29.31',
      (name) => sequence(sequence(element(0xa0, element(0xa0, name)))),
      (name) => ({ name: 'crlDistributionPoints', critical: false, points: [{ fullName: [name] }] }),
    ],
    [
      'crlDistributionPoints crlIssuer',
      '2.5.29.31',
      (name) => sequence(sequence(element(0xa0, element(0xa0, uri)), element(0xa2, name))),
      (name) => ({
        name: 'crlDistributionPoints',
        critical: false,
        points: [{ fullName: [uriName], crlIssuer: [name] }],
      }),
    ],
  ];

  /**
   * Whether a row's value is typed inside a directory name: one OpenSSL reads, as a der attribute (the smallest raw
   * part, whatever its header) or as text whose header is the one signing writes. Text sent with another header (the
   * high-tag form, a long-form or indefinite length) wouldn't be written back as sent, so the name is raw.
   */
  const typedIn = (row: Row): ParsedAttribute | undefined => {
    const want = expected(row);
    return want === undefined || ('value' in want && !derHeader(row.value)) ? undefined : want;
  };
  const directoryName = (row: Row, bytes: Uint8Array): ParsedGeneralName => {
    const want = typedIn(row);
    return want === undefined ? { type: 'raw', der: hex(bytes) } : { type: 'dirName', value: [[want]] };
  };

  for (const [where, identifier, build, expect] of places) {
    test(`in a directory name inside a typed ${where}, in a certificate and a CSR: raw where refused, else typed`, async () => {
      const wrong: string[] = [];
      await eachRow(async (row) => {
        const bytes = element(0xa4, commonName(row.value));
        const value = build(bytes);
        const want = [expect(directoryName(row, bytes))];
        const certificate = certificateDer({ extensions: [extension(identifier, value)] });
        const { extensions } = await parseCertificate(certificate);
        if (!isDeepStrictEqual(extensions, want)) wrong.push(`certificate ${row.value}: ${JSON.stringify(extensions)}`);
        const pem = derToPem(
          csrDer({ attributes: [extensionRequest(PKCS9, extension(identifier, value))] }),
          'CERTIFICATE REQUEST',
        );
        const { requestedExtensions } = await parseCsr(pem);
        if (!isDeepStrictEqual(requestedExtensions, want))
          wrong.push(`CSR ${row.value}: ${JSON.stringify(requestedExtensions)}`);
        for (const [kind, input] of [
          ['certificate', certificate],
          ['csr', pem],
        ] as const) {
          const cross = await crossDifference(kind, input);
          if (cross !== undefined) wrong.push(`${kind} ${row.value}, cross-reader: ${cross}`);
        }
      });
      assert.deepEqual(wrong, []);
    });
  }

  for (const field of ['permitted', 'excluded'] as const) {
    test(`in a nameConstraints ${field} directory name: the whole extension raw where refused, else typed`, async () => {
      const wrong: string[] = [];
      await eachRow(async (row) => {
        const value = sequence(
          element(field === 'permitted' ? 0xa0 : 0xa1, sequence(element(0xa4, commonName(row.value)))),
        );
        const want = typedIn(row);
        const result: ParsedExtension =
          want === undefined
            ? { oid: '2.5.29.30', critical: true, der: hex(value) }
            : { name: 'nameConstraints', critical: true, [field]: [{ type: 'dirName', value: [[want]] }] };
        const certificate = certificateDer({ extensions: [extension('2.5.29.30', value, TRUE)] });
        const { extensions } = await parseCertificate(certificate);
        if (!isDeepStrictEqual(extensions, [result])) wrong.push(`${row.value}: ${JSON.stringify(extensions)}`);
        const cross = await crossDifference('certificate', certificate);
        if (cross !== undefined) wrong.push(`${row.value}, cross-reader: ${cross}`);
      });
      assert.deepEqual(wrong, []);
    });
  }

  after(() => {
    process.stdout.write(`# ${crossSummary()}\n`);
  });
});
