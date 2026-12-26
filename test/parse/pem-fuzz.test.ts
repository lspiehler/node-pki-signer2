// Differential fuzz test of how the reader finds and decodes its input (src/parse/pem.ts, src/parse/ber.ts), ported
// from node-pki-signer 0.5's test/differential/pem-fuzz.test.ts, against the openssl binary given the input on standard
// input (x509 with -passin pass:, as node-openssl-cert3 runs it). Fixed CSRs and certificates (test/parse/corpus/) are damaged at random, in the PEM text (line endings and
// lengths, NULs, a BOM, headers, encryption, labels, padding, other blocks) and in the DER (BER lengths and strings,
// flipped and cut bytes, values OpenSSL reads only at an ANY). For each input:
// - reading: the reader and `openssl req|x509 -outform DER` accept or refuse it alike, and for one they read, the DER
//   OpenSSL writes is the reader's;
// - parsing: parseCsr and parseCertificate succeed exactly where the reading does (ADR 0003's first rule), and for
//   every tenth input both read, the result agrees with what openssl prints: a certificate's serial number and
//   validity times, a CSR's public key;
// - cross-reading: node-openssl-cert3's reader reads or refuses it alike (cross.ts), every input.
// The listed difference (ADR 0005) is counted, not failed: an openssl binary older than 3.5.9 refuses a long-form zero
// length at the end of what it reads, which the reader reads.
// PEMFUZZ_CASES sets the number of inputs per kind (default 1500), PEMFUZZ_SEED the seed (default 1): the same pair
// makes the same inputs. A failure prints both and the first inputs as JSON. PEMFUZZ_OUT=<file> appends every
// disagreement there, one JSON line each.
import assert from 'node:assert/strict';
import { createPublicKey } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { availableParallelism } from 'node:os';
import { before, describe, test } from 'node:test';
import type { ParsedCertificate, ParsedCsr } from 'node-pki-schema';
import { Signer2Error } from '../../src/errors.ts';
import { certificateHeldEncoding, csrHeldEncoding, parseCertificate, parseCsr } from '../../src/parse/read.ts';
import { crossDifference, crossSummary } from './cross.ts';
import { damageText } from './damage-text.ts';
import { derToPem as derToPEM, opensslRun, refusedForZeroLongForm, refusesZeroLongForm } from './helpers.ts';

const CASES = Number(process.env.PEMFUZZ_CASES ?? 1500);
const SEED = Number(process.env.PEMFUZZ_SEED ?? 1);

const run = (args: string[], input: string) => opensslRun(args, input);

// --- seeded random choices (mulberry32) ---

function random(seed: number) {
  let a = seed >>> 0;
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32;
  };
  const int = (n: number) => Math.floor(next() * n);
  const pick = <T>(items: readonly T[]): T => items[int(items.length)] as T;
  return { next, int, pick };
}
type Random = ReturnType<typeof random>;

// --- damage to the DER ---

interface Node {
  start: number;
  headerEnd: number;
  end: number;
  constructed: boolean;
}

/** Every DER value inside `der`, outermost first. */
function nodes(der: Uint8Array, start = 0, end = der.length, out: Node[] = []): Node[] {
  for (let at = start; at < end;) {
    const tag = der[at] ?? 0;
    let length = der[at + 1] ?? 0;
    let headerEnd = at + 2;
    if (length & 0x80) {
      const count = length & 0x7f;
      length = 0;
      for (let i = 0; i < count; i++) length = length * 256 + (der[headerEnd + i] ?? 0);
      headerEnd += count;
    }
    const node = { start: at, headerEnd, end: headerEnd + length, constructed: (tag & 0x20) !== 0 };
    if (node.end > end || (tag & 0x1f) === 0x1f) return out;
    out.push(node);
    if (node.constructed) nodes(der, headerEnd, node.end, out);
    at = node.end;
  }
  return out;
}

// high tag numbers, universal tags past BMPString, SEQUENCEs sent as BER or holding what isn't BER
const AT_ANY = [
  '1f1f0141',
  '9f1f0141',
  '9f80050141',
  '000141',
  '1f280141',
  '3f10020500',
  '30800201010000',
  '3003010200',
];

const lengthOctets = (n: number) => {
  if (n < 0x80) return [n];
  const bytes: number[] = [];
  for (let rest = n; rest > 0; rest = Math.floor(rest / 256)) bytes.unshift(rest % 256);
  return [0x80 | bytes.length, ...bytes];
};

/** `der` with the value `node` re-encoded by `encode(tag, content)`, and every enclosing length fixed. */
function replaceNode(der: Uint8Array, node: Node, replacement: Uint8Array): Uint8Array {
  const out = Buffer.concat([der.subarray(0, node.start), replacement, der.subarray(node.end)]);
  // fix the definite lengths of the values that contain it, innermost first
  const delta = replacement.length - (node.end - node.start);
  if (delta === 0) return out;
  const parents = nodes(der).filter((p) => p.start < node.start && p.end >= node.end && p.constructed);
  let bytes: Buffer = out;
  for (const parent of parents.sort((a, b) => b.start - a.start)) {
    const tag = bytes[parent.start] ?? 0;
    const oldLength = parent.end - parent.headerEnd;
    const header = Buffer.from([tag, ...lengthOctets(oldLength + delta)]);
    const shift = header.length - (parent.headerEnd - parent.start);
    bytes = Buffer.concat([bytes.subarray(0, parent.start), header, bytes.subarray(parent.headerEnd)]);
    if (shift !== 0) return damageFallback(bytes);
  }
  return bytes;
}

// a parent's length grew a byte: the result is damaged in a way the other cases cover; keep it as it is
const damageFallback = (bytes: Buffer) => bytes;

/** One damage to the DER, chosen at random. */
function damageDER(r: Random, der: Uint8Array): Uint8Array {
  const all = nodes(der);
  if (!all.length) return der;
  const node = r.pick(all);
  const tag = der[node.start] ?? 0;
  const content = der.subarray(node.headerEnd, node.end);
  switch (r.int(9)) {
    case 7:
      // a value OpenSSL reads at an ANY (a name's value, an algorithm's parameters) and keeps or writes back as DER
      return replaceNode(der, node, Buffer.from(r.pick(AT_ANY), 'hex'));
    case 0:
      // an indefinite length
      if (!node.constructed) return der;
      return replaceNode(der, node, Buffer.concat([Buffer.from([tag, 0x80]), content, Buffer.from([0, 0])]));
    case 1: {
      // a longer length than needed
      const extra = r.int(3);
      const octets = [
        ...Array<number>(extra).fill(0),
        ...lengthOctets(content.length).filter((_, i, a) => a.length === 1 || i),
      ];
      return replaceNode(der, node, Buffer.concat([Buffer.from([tag, 0x80 | octets.length, ...octets]), content]));
    }
    case 2: {
      // a string in two pieces
      if (node.constructed || content.length < 2) return der;
      const cut = 1 + r.int(content.length - 1);
      const piece = (bytes: Uint8Array) => Buffer.concat([Buffer.from([tag, ...lengthOctets(bytes.length)]), bytes]);
      const pieces = Buffer.concat([piece(content.subarray(0, cut)), piece(content.subarray(cut))]);
      return replaceNode(der, node, Buffer.concat([Buffer.from([tag | 0x20, ...lengthOctets(pieces.length)]), pieces]));
    }
    case 3: {
      const copy = Buffer.from(der);
      const at = r.int(copy.length);
      copy[at] = (copy[at] ?? 0) ^ (1 << r.int(8));
      return copy;
    }
    case 4:
      return der.subarray(0, r.int(der.length));
    case 5:
      return Buffer.concat([der, Buffer.from(r.pick(['00', '0000', '3000', 'ff', '300380']), 'hex')]);
    case 6: {
      const copy = Buffer.from(der);
      const at = node.start + 1;
      copy[at] = ((copy[at] ?? 0) + r.pick([1, -1, 0x80])) & 0xff;
      return copy;
    }
    default:
      // an end-of-contents where a value should be
      return replaceNode(der, node, Buffer.concat([Buffer.from([0, 0]), der.subarray(node.start, node.end)]));
  }
}

// --- the inputs ---

type Outcome = { der: Buffer } | { error: string };

interface Kind {
  name: 'csr' | 'certificate';
  label: string;
  /** native reading: the DER OpenSSL would write for what it read, or the refusal */
  read: (input: string) => Outcome;
  /** the parse, which must succeed exactly where the reading does */
  parse: (input: string) => Promise<unknown>;
  /** openssl's reading: `-outform DER` */
  load: (input: string) => Promise<Outcome>;
  /** for a sample of what both read: where the parse result differs from what openssl prints, or undefined */
  compare: (input: string, parsed: unknown) => Promise<string | undefined>;
}

const outcome = (encode: () => Uint8Array): Outcome => {
  try {
    return { der: Buffer.from(encode()) };
  } catch (err) {
    return { error: (err as Error).message };
  }
};

const load = async (command: string, input: string): Promise<Outcome> => {
  // x509 as node-openssl-cert3 runs it: an empty pass phrase for any encrypted block, which is then skipped
  const out = await run([command, ...(command === 'x509' ? ['-passin', 'pass:'] : []), '-outform', 'DER'], input);
  return out.code === 0 ? { der: out.stdout } : { error: out.stderr.split('\n').slice(0, 2).join(' ') };
};

/** The SubjectPublicKeyInfo Node's OpenSSL writes for a key, or undefined when it can't load it */
function spki(key: string | Buffer): string | undefined {
  try {
    const format = typeof key === 'string' ? 'pem' : 'der';
    return createPublicKey({ key, format, type: 'spki' }).export({ format: 'der', type: 'spki' }).toString('hex');
  } catch {
    return undefined;
  }
}

const CSR: Kind = {
  name: 'csr',
  label: 'CERTIFICATE REQUEST',
  read: (input) => outcome(() => csrHeldEncoding(input)),
  parse: parseCsr,
  load: (input) => load('req', input),
  // the public key, which openssl prints as it loaded it
  compare: async (input, parsed) => {
    const { publicKey } = parsed as ParsedCsr;
    const out = await run(['req', '-noout', '-pubkey'], input);
    const ours = spki(Buffer.from(publicKey.der, 'hex'));
    // a key openssl can't load is one Node can't load either
    if (out.code !== 0) return ours === undefined ? undefined : 'parsed: public key openssl does not load';
    const theirs = spki(out.stdout.toString());
    return theirs !== undefined && theirs === ours ? undefined : 'parsed: public key';
  },
};

const CERTIFICATE: Kind = {
  name: 'certificate',
  label: 'CERTIFICATE',
  read: (input) => outcome(() => certificateHeldEncoding(input)),
  parse: parseCertificate,
  load: (input) => load('x509', input),
  // the serial number and the validity times, as openssl prints them
  compare: async (input, parsed) => {
    const { serialNumber, validity } = parsed as ParsedCertificate;
    const out = await run(
      ['x509', '-passin', 'pass:', '-noout', '-serial', '-startdate', '-enddate', '-dateopt', 'iso_8601'],
      input,
    );
    const printed = Object.fromEntries(
      out.stdout
        .toString()
        .split(/\r?\n/)
        .filter(Boolean)
        .map((line) => line.split('=') as [string, string]),
    );
    if ((printed.serial ?? '').toLowerCase() !== serialNumber) return 'parsed: serial number';
    for (const [field, time] of [
      ['notBefore', validity.notBefore],
      ['notAfter', validity.notAfter],
    ] as const) {
      const theirs = Date.parse((printed[field] ?? '').replace(' ', 'T'));
      // a time the reader left out (one only its der holds) must be one openssl can't print either
      if (time === undefined ? !Number.isNaN(theirs) : Date.parse(time) !== theirs) return `parsed: ${field}`;
    }
    return undefined;
  },
};

// an encrypted block with no certificate after it, which both refuse: the parse with UNSUPPORTED
const ENCRYPTED_REFUSAL = 'a PEM block is encrypted';
// the listed difference (ADR 0005): where the openssl binary is older than 3.5.9, a long-form zero length at the end
// of what it reads, which it refuses and the reader reads, as 3.5.9 and later do
const ZERO_LONG_FORM_DIFFERENCE = 'listed: openssl older than 3.5.9, a long-form zero length';
const LISTED = [ZERO_LONG_FORM_DIFFERENCE];
const OLD_OPENSSL = await refusesZeroLongForm();
// how many parse results were compared with what openssl prints, in this process
let compared = 0;

/** Where the reader and openssl disagree on `input`, or undefined. */
async function disagreement(kind: Kind, input: string, sample: boolean): Promise<string | undefined> {
  const [loaded, read] = [await kind.load(input), kind.read(input)];
  let listed: string | undefined;
  if (OLD_OPENSSL && 'error' in loaded && 'der' in read && refusedForZeroLongForm(kind.name, input)) {
    listed = ZERO_LONG_FORM_DIFFERENCE;
  } else if ('der' in loaded !== 'der' in read) return 'der' in read ? 'read: native only' : 'read: openssl only';
  else if ('der' in loaded && 'der' in read && !loaded.der.equals(read.der)) return 'read: different DER';
  // the parse fails only where OpenSSL fails, and with UNREADABLE_INPUT
  let parsed: boolean;
  try {
    const result = await kind.parse(input);
    parsed = true;
    // openssl can't print what it refused
    if (sample && listed === undefined) {
      compared++;
      const different = await kind.compare(input, result);
      if (different !== undefined) return different;
    }
  } catch (error) {
    // UNSUPPORTED where the reading refused what this reader doesn't follow, whatever OpenSSL then made of it
    const expected = 'error' in read && read.error.includes(ENCRYPTED_REFUSAL) ? 'UNSUPPORTED' : 'UNREADABLE_INPUT';
    if (!(error instanceof Signer2Error) || error.code !== expected) return `parse: ${String(error)}`;
    parsed = false;
  }
  // node-openssl-cert3's reader on the same input (cross.ts), for every input of the seed
  const cross = await crossDifference(kind.name, input);
  if (cross !== undefined) return `cross-reader: ${cross}`;
  // a listed difference is still parsed: refused with UNSUPPORTED, or read as OpenSSL 3.5.9 and later read it
  if (parsed === 'der' in read) return listed;
  return parsed ? 'parse: refused reading, but parsed' : 'parse: read, but the parse failed';
}

/** One input: a seed object damaged 1 to 3 times, in its text or its DER. */
function input(r: Random, seeds: string[], kind: Kind, others: string[]): string {
  let pem = r.pick(seeds);
  for (let i = 1 + r.int(3); i > 0; i--) {
    if (r.int(3) === 0) {
      const body = /-----BEGIN [^-]*-----\n([\s\S]*?)-----END/.exec(pem)?.[1];
      if (!body) continue;
      const der = damageDER(r, new Uint8Array(Buffer.from(body, 'base64')));
      pem = derToPEM(der, kind.label);
    } else {
      pem = damageText(r, pem, others);
    }
  }
  return pem;
}

// Fixed objects, so a seed always makes the same inputs: test/parse/corpus/ (node-pki-signer 0.5's, made once with
// `openssl req`, for P-256, RSA-2048 and Ed25519 keys) and the version-2 CSRs.
const corpusFile = (file: string) => readFile(new URL(`corpus/${file}`, import.meta.url), 'utf8');

// an encrypted block, and the line after it; the data is no key, so it never decrypts
const ENCRYPTED_BLOCK = [
  '-----BEGIN EC PRIVATE KEY-----',
  'Proc-Type: 4,ENCRYPTED',
  'DEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF',
  '',
  Buffer.alloc(48, 0x5a).toString('base64'),
  '-----END EC PRIVATE KEY-----',
  '',
].join('\n');

async function seedObjects() {
  const keyTypes = ['ec', 'rsa', 'ed25519'];
  const csrs = await Promise.all(
    [...keyTypes.map((type) => `csr-${type}.pem`), 'csr-version-2-meraki.pem', 'csr-version-2-scep-ca.pem'].map(
      corpusFile,
    ),
  );
  const certificates = await Promise.all(keyTypes.map((type) => corpusFile(`certificate-${type}.pem`)));
  const crl = '-----BEGIN X509 CRL-----\nMAA=\n-----END X509 CRL-----\n';
  return { csrs, certificates, others: [await corpusFile('public-key-ec.pem'), ENCRYPTED_BLOCK, crl] };
}

/** Runs `count` inputs of `kind` through both, a few at a time; the disagreements, and how many openssl read. */
async function fuzz(kind: Kind, seeds: string[], others: string[], seed: number, count: number) {
  const r = random(seed);
  const inputs = Array.from({ length: count }, () => input(r, seeds, kind, [...others, ...seeds]));
  const disagreements: { kind: string; input: string; native: unknown; openssl: unknown }[] = [];
  let next = 0;
  let accepted = 0;
  const listed = new Map(LISTED.map((difference) => [difference, 0]));
  const worker = async () => {
    while (next < inputs.length) {
      const index = next++;
      const text = inputs[index] ?? '';
      // every tenth input is also compared with what openssl prints, when both read it
      const found = await disagreement(kind, text, index % 10 === 0);
      if (!found?.startsWith('read:') && 'der' in kind.read(text)) accepted++;
      const count = found === undefined ? undefined : listed.get(found);
      if (count !== undefined) {
        listed.set(found ?? '', count + 1);
      } else if (found) {
        disagreements.push({ kind: found, input: text, native: kind.read(text), openssl: await kind.load(text) });
      }
    }
  };
  await Promise.all(Array.from({ length: availableParallelism() }, worker));
  return { disagreements, accepted, listed };
}

describe(`PEM and BER reading against the openssl binary (seed ${SEED}, ${CASES} inputs per kind)`, () => {
  let seeds: Awaited<ReturnType<typeof seedObjects>>;

  before(async () => {
    seeds = await seedObjects();
  });

  for (const kind of [CSR, CERTIFICATE]) {
    test(`${kind.name}: same accept or refuse, same DER`, async (t) => {
      const objects = kind === CSR ? seeds.csrs : seeds.certificates;
      // the undamaged objects first: both read them
      for (const pem of objects) assert.ok('der' in kind.read(pem), `native refuses an undamaged ${kind.name}`);
      const seed = SEED + (kind === CSR ? 0 : 1);
      const { disagreements, accepted, listed } = await fuzz(kind, objects, seeds.others, seed, CASES);
      const listedText = [...listed].map(([difference, count]) => `${count} ${difference}`).join(', ');
      t.diagnostic(`${accepted} of ${CASES} read by both; ${listedText}; ${compared} results compared so far`);
      t.diagnostic(crossSummary());
      if (process.env.PEMFUZZ_OUT) {
        await writeFile(process.env.PEMFUZZ_OUT, disagreements.map((d) => `${JSON.stringify(d)}\n`).join(''), {
          flag: 'a',
        });
      }
      assert.ok(
        accepted > CASES / 10,
        `only ${accepted} inputs were accepted: the damage is too heavy to test reading`,
      );
      assert.deepEqual(
        disagreements.slice(0, 5).map((d) => JSON.stringify(d)),
        [],
        `${disagreements.length} of ${CASES} inputs disagree (PEMFUZZ_SEED=${SEED} PEMFUZZ_CASES=${CASES})`,
      );
    });
  }
});
