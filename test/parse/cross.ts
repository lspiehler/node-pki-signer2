// The two readers side by side: node-pki-signer2's parseCertificate and parseCsr, and node-openssl-cert3's, which reads
// with the openssl binary (cert3 ADR 0008). Both must refuse an input alike, with the same code, or both read it to
// deepEqual results. The differences listed in DIFFERENCES are the only ones allowed, each asserted where it applies
// and counted, so the list stays true. parse.test.ts, pem.test.ts and name-values.test.ts check every input they
// build here; cross-reader.test.ts checks the fixtures, the damaged inputs in cross-reader-mutants.jsonl and a fuzz seed.
import assert from 'node:assert/strict';
import { isDeepStrictEqual } from 'node:util';
import { Cert3Error, createOpenSSL } from 'node-openssl-cert3';
import { EXTENSION_OIDS, type ParsedExtension } from 'node-pki-schema';
import { Signer2Error } from '../../src/errors.ts';
import { parseCertificate, parseCsr } from '../../src/parse/read.ts';
import {
  eightOctetHeader,
  refusedForZeroLongForm,
  refusesEightOctetHeader,
  refusesZeroLongForm,
  zeroLongFormAtEnd,
} from './helpers.ts';

export type ReaderKind = 'certificate' | 'csr';

/** What one reader made of an input: its result, or the code it refused it with */
type Outcome = { result: unknown } | { code: string; message: string };

const cert3 = await createOpenSSL();
const OLD_OPENSSL = await refusesZeroLongForm();
const OLD_HEADER_READ = await refusesEightOctetHeader();

async function outcome(read: () => Promise<unknown>): Promise<Outcome> {
  try {
    return { result: await read() };
  } catch (error) {
    if (error instanceof Signer2Error || error instanceof Cert3Error)
      return { code: error.code, message: error.message };
    throw error;
  }
}

const ours = (kind: ReaderKind, input: string | Uint8Array) =>
  outcome(() => (kind === 'csr' ? parseCsr(input) : parseCertificate(input)));
const theirs = (kind: ReaderKind, input: string | Uint8Array) =>
  outcome(async () =>
    kind === 'csr' ? (await cert3.csr.parse(input)).csr : (await cert3.certificate.parse(input)).certificate,
  );

const code = (read: Outcome) => ('code' in read ? read.code : undefined);
const message = (read: Outcome) => ('message' in read ? read.message : '');

interface Difference {
  name: string;
  /** why the readers differ, and why that is right */
  reason: string;
  applies: (kind: ReaderKind, input: string | Uint8Array, signer2: Outcome, cert3: Outcome) => boolean;
}

const latin1 = (input: string | Uint8Array) =>
  typeof input === 'string' ? Buffer.from(input, 'utf8').toString('latin1') : Buffer.from(input).toString('latin1');

// a header PEM_get_EVP_CIPHER_INFO takes: Proc-Type 4,ENCRYPTED and what sanitize_line takes off a line's end, then
// DEK-Info with a cipher's name and its IV in hex (at least 8 digits), or for a cipher with no IV a name that a space or
// a NUL ends
const ENCRYPTION_HEADER =
  /\nProc-Type:[ \t]*4,[ \t]*ENCRYPTED[^\n\x21-\x7f]*\nDEK-Info:[ \t]*[\w.-]+(?:,[0-9A-Fa-f]{8}|[ \t\0])/;

/**
 * Whether `text` holds a Microsoft key blob header (PUBLICKEYBLOB or PRIVATEKEYBLOB, version 2, then RSA1, DSS1, RSA2
 * or DSS2 at offset 8) or a PVK header's magic, as crypto/pem/pvkfmt.c reads them
 */
function holdsKeyBlobHeader(text: string): boolean {
  for (let at = 0; at < text.length; at++) {
    const type = text.charCodeAt(at);
    if ((type === 0x06 || type === 0x07) && text.charCodeAt(at + 1) === 0x02) {
      if (['RSA1', 'DSS1', 'RSA2', 'DSS2'].includes(text.slice(at + 8, at + 12))) return true;
    }
    if (text.startsWith('\x1e\xf1\xb5\xb0', at)) return true;
  }
  return false;
}

/** A parse result's field by name, for comparing what the readers made of a part */
const field = (read: Outcome, name: string): unknown =>
  'result' in read ? (read.result as Record<string, unknown>)[name] : undefined;

/** Whether the results are the same with these fields left out */
function sameExcept(signer2: Outcome, cert3: Outcome, fields: string[]): boolean {
  if (!('result' in signer2) || !('result' in cert3)) return false;
  const without = (result: unknown) =>
    Object.fromEntries(Object.entries(result as Record<string, unknown>).filter(([key]) => !fields.includes(key)));
  return isDeepStrictEqual(without(signer2.result), without(cert3.result));
}

/**
 * Whether each extension cert3 left raw where signer2 typed it holds a long-form zero length 3.5.5 refuses where
 * OpenSSL's templates read the extension's value (zeroLongFormAtEnd)
 */
function rawForZeroLongForm(signer2: unknown, cert3: unknown): boolean {
  if (!Array.isArray(signer2) || !Array.isArray(cert3) || signer2.length !== cert3.length) return false;
  let differs = false;
  for (const [index, ours] of (signer2 as ParsedExtension[]).entries()) {
    const theirs = cert3[index] as ParsedExtension;
    if (isDeepStrictEqual(ours, theirs)) continue;
    if (!('name' in ours) || 'name' in theirs || theirs.oid !== EXTENSION_OIDS[ours.name]) return false;
    if (theirs.critical !== ours.critical) return false;
    const der = Buffer.from(theirs.der, 'hex');
    if (!zeroLongFormAtEnd(der, 0, der.length)) return false;
    differs = true;
  }
  return differs;
}

const EXTENSION_REQUESTS = { pkcs9: '1.2.840.113549.1.9.14', microsoft: '1.3.6.1.4.1.311.2.1.14' };

/** Whether cert3 has no extensions where signer2 read the extension request, for a long-form zero 3.5.5 refuses */
function requestUnreadForZeroLongForm(signer2: Outcome, cert3: Outcome): boolean {
  const from = field(signer2, 'requestedExtensionsFrom') as keyof typeof EXTENSION_REQUESTS | undefined;
  if (from === undefined || field(cert3, 'requestedExtensionsFrom') !== undefined) return false;
  if (!isDeepStrictEqual(field(cert3, 'requestedExtensions'), [])) return false;
  type Attributes = { other: { oid: string; values: string[] }[] } & Record<string, unknown>;
  const oursAll = field(signer2, 'attributes') as Attributes;
  const theirsAll = field(cert3, 'attributes') as Attributes;
  // the typed attributes (challengePassword, unstructuredName) are the same
  if (!isDeepStrictEqual({ ...oursAll, other: [] }, { ...theirsAll, other: [] })) return false;
  const ours = oursAll.other;
  const theirs = theirsAll.other;
  // cert3's other attributes are signer2's and the extension request, in the CSR's order
  const request = theirs.find((attribute) => attribute.oid === EXTENSION_REQUESTS[from]);
  if (
    request === undefined ||
    !isDeepStrictEqual(
      ours,
      theirs.filter((attribute) => attribute !== request),
    )
  ) {
    return false;
  }
  const [value, ...more] = request.values;
  const der = Buffer.from(value ?? '', 'hex');
  return more.length === 0 && zeroLongFormAtEnd(der, 0, der.length);
}

/** The differences between the readers, each with its reason (ADR 0005) */
export const DIFFERENCES: Difference[] = [
  {
    name: 'an encrypted block, with no certificate after it',
    reason:
      'node-pki-signer2 refuses with UNSUPPORTED an encrypted certificate or key block that is no certificate the ' +
      'empty pass phrase decrypts, which the caller meant to send encrypted (decision 3); cert3 has openssl try ' +
      'the empty pass phrase, which finds no certificate: UNREADABLE_INPUT',
    applies: (kind, input, signer2, cert3) =>
      kind === 'certificate' &&
      code(signer2) === 'UNSUPPORTED' &&
      message(signer2).includes('a PEM block is encrypted, and no certificate follows it') &&
      code(cert3) === 'UNREADABLE_INPUT' &&
      ENCRYPTION_HEADER.test(latin1(input)),
  },
  {
    name: 'a Microsoft key blob or PVK header',
    reason:
      'node-pki-signer2 refuses with UNSUPPORTED the bytes OpenSSL reads as a key blob, whose length it skips ' +
      '(decision 3, node-pki-signer ADR 0007); cert3 has openssl read on past it, to a certificate or to none',
    applies: (kind, input, signer2, cert3) =>
      kind === 'certificate' &&
      code(signer2) === 'UNSUPPORTED' &&
      message(signer2).includes('Microsoft key blob or PVK header') &&
      ('result' in cert3 || code(cert3) === 'UNREADABLE_INPUT') &&
      holdsKeyBlobHeader(latin1(input)),
  },
  {
    name: 'a long-form zero length at the end of what OpenSSL reads, on OpenSSL before 3.5.9',
    reason:
      'node-pki-signer2 reads it as OpenSSL 3.5.9 and 3.5.10 do (decision 2); cert3 runs the openssl binary, and ' +
      'one before 3.5.9 refuses it',
    applies: (kind, input, signer2, cert3) =>
      OLD_OPENSSL && 'result' in signer2 && code(cert3) === 'UNREADABLE_INPUT' && refusedForZeroLongForm(kind, input),
  },
  {
    name: 'a certificate or CSR in DER with an outer header of 8 octets, on an OpenSSL that refuses it',
    reason:
      'node-pki-signer2 reads it as OpenSSL 3.5.10 does (decision 2); cert3 runs the openssl binary, and 3.5.5 and ' +
      'some builds of 3.5.9 take the header for one longer than they read',
    applies: (kind, input, signer2, cert3) =>
      OLD_HEADER_READ && 'result' in signer2 && code(cert3) === 'UNREADABLE_INPUT' && eightOctetHeader(kind, input),
  },
  {
    name: "an extension holding a long-form zero length at the end of a container, cert3's raw, on OpenSSL before 3.5.9",
    reason:
      'node-pki-signer2 types it (decision 2); cert3 asks the openssl binary to read the value, and one before ' +
      '3.5.9 refuses it, so the extension is raw',
    applies: (kind, _input, signer2, cert3) => {
      const extensions = kind === 'csr' ? 'requestedExtensions' : 'extensions';
      return (
        OLD_OPENSSL &&
        sameExcept(signer2, cert3, [extensions]) &&
        rawForZeroLongForm(field(signer2, extensions), field(cert3, extensions))
      );
    },
  },
  {
    name: 'an extension request holding a long-form zero length at the end of a container, on OpenSSL before 3.5.9',
    reason:
      'node-pki-signer2 reads the request (decision 2); cert3 has the openssl binary read it, and one before 3.5.9 ' +
      "can't, so the CSR has no extensions and the request stays in attributes.other, as decision 7 says",
    applies: (kind, _input, signer2, cert3) =>
      OLD_OPENSSL &&
      kind === 'csr' &&
      sameExcept(signer2, cert3, ['requestedExtensions', 'requestedExtensionsFrom', 'attributes']) &&
      requestUnreadForZeroLongForm(signer2, cert3),
  },
];

/** How many inputs were compared in this process, how many agreed, and how often each difference applied */
export const crossCounts = {
  compared: 0,
  bothRead: 0,
  bothRefused: 0,
  differences: Object.fromEntries(DIFFERENCES.map(({ name }) => [name, 0])) as Record<string, number>,
};

/** One line for a test's diagnostic: the counts so far in this process */
export const crossSummary = (): string =>
  `cross-reader: ${crossCounts.compared} inputs compared, ${crossCounts.bothRead} read alike, ` +
  `${crossCounts.bothRefused} refused alike, ` +
  Object.entries(crossCounts.differences)
    .map(([name, count]) => `${count} listed (${name})`)
    .join(', ');

/** Where the readers differ on `input` other than as DIFFERENCES lists, or undefined */
export async function crossDifference(kind: ReaderKind, input: string | Uint8Array): Promise<string | undefined> {
  const [signer2, openssl] = await Promise.all([ours(kind, input), theirs(kind, input)]);
  crossCounts.compared++;
  if ('result' in signer2 && 'result' in openssl && isDeepStrictEqual(signer2.result, openssl.result)) {
    crossCounts.bothRead++;
    return undefined;
  }
  if (code(signer2) !== undefined && code(signer2) === code(openssl)) {
    crossCounts.bothRefused++;
    return undefined;
  }
  const listed = DIFFERENCES.find((difference) => difference.applies(kind, input, signer2, openssl));
  if (listed !== undefined) {
    crossCounts.differences[listed.name] = (crossCounts.differences[listed.name] ?? 0) + 1;
    return undefined;
  }
  if ('result' in signer2 && 'result' in openssl) {
    return `different results: signer2 ${JSON.stringify(signer2.result)}, cert3 ${JSON.stringify(openssl.result)}`;
  }
  const describe = (read: Outcome) => ('code' in read ? `refused with ${read.code}` : 'read');
  return `signer2 ${describe(signer2)}, cert3 ${describe(openssl)}`;
}

/** Fails where the readers differ on `input` other than as DIFFERENCES lists */
export async function assertReadAlike(kind: ReaderKind, input: string | Uint8Array, label = ''): Promise<void> {
  const difference = await crossDifference(kind, input);
  assert.equal(difference, undefined, `node-pki-signer2 and node-openssl-cert3 read ${label || 'it'} otherwise`);
}
