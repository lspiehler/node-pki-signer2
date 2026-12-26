// Generated RSASSA-PSS-params for the differential tests: well-formed ones, then each mutated as BER allows and
// forbids (lengths, tags, fields, integers, identifiers, bytes), so OpenSSL's reading and signer2's are compared on
// what no real CSR sends.
import type { Random } from './random.ts';

interface Node {
  tag: number[];
  children?: Node[];
  bytes?: Uint8Array;
  length?: 'definite' | 'indefinite' | 'long' | 'long2';
  /** the encoding as is, in place of the tag, length and content */
  raw?: Uint8Array;
}

const hex = (text: string) => new Uint8Array(Buffer.from(text, 'hex'));
const concat = (...parts: Uint8Array[]) => new Uint8Array(Buffer.concat(parts));

function encode(node: Node): Uint8Array {
  if (node.raw) return node.raw;
  const body = node.children ? concat(...node.children.map(encode)) : (node.bytes ?? new Uint8Array());
  const size = body.length;
  const tag = Uint8Array.from(node.tag);
  if (node.length === 'indefinite') return concat(tag, Uint8Array.of(0x80), body, Uint8Array.of(0, 0));
  let length: number[];
  if (node.length === 'long') length = size < 256 ? [0x81, size] : [0x82, size >> 8, size & 255];
  else if (node.length === 'long2') length = [0x83, 0, size >> 8, size & 255];
  else length = size < 128 ? [size] : size < 256 ? [0x81, size] : [0x82, size >> 8, size & 255];
  return concat(tag, Uint8Array.from(length), body);
}

const primitive = (tag: number, bytes: Uint8Array): Node => ({ tag: [tag], bytes });
const constructed = (tag: number, ...children: Node[]): Node => ({ tag: [tag], children });

export const PSS_HASH_OIDS = {
  sha1: '2b0e03021a',
  sha256: '608648016503040201',
  sha384: '608648016503040202',
  sha512: '608648016503040203',
  sha224: '608648016503040204',
  md5: '2a864886f70d0205',
  sm3: '2a811ccf55018311',
  ripemd160: '2b24030201',
  'sha3-256': '608648016503040208',
};
type PssHash = keyof typeof PSS_HASH_OIDS;
const HASHES = Object.keys(PSS_HASH_OIDS) as PssHash[];
const MGF1 = '2a864886f70d010108';

const integer = (value: number): Node => {
  let text = value.toString(16);
  if (text.length % 2) text = `0${text}`;
  if (Number.parseInt(text.slice(0, 2), 16) & 0x80) text = `00${text}`;
  return primitive(0x02, hex(text));
};
const algorithm = (hash: PssHash, parameters: Node | null): Node =>
  constructed(0x30, primitive(0x06, hex(PSS_HASH_OIDS[hash])), ...(parameters ? [parameters] : []));

const RAW = ['050100', '0000', '1000', '2500', '0200', '0100', '060180', '0580', '058100', '05810100', '3080']
  .concat(['30800000', '240004000000', '0400', '0101ff', '010100', '0300', '030108', '1f1f00', '1f8100', '3f1f00'])
  .concat(['ff00', '8000', 'a000', 'a0800000', '0c01ff', '1e0100', '1c0100', '0201', '02020000', '020100', '0a00'])
  .concat(['0600', '060100', '06028000', '09018000', '170100', '180100', '3180', '31800000', '30060500050000'])
  .concat(['24800401000000', '2480248000000000', '050000', '00', '80', '']);

function randomBer(random: Random, depth = 0): Node {
  const kind = random.int(12);
  if (kind === 0) return { tag: [0], raw: hex(random.pick(RAW)) };
  if (kind < 4 && depth < 5) {
    const tags = [0x30, 0x31, 0xa0, 0xa1, 0x24, 0x2c, 0x23, 0x21, 0x25, 0x26, 0x22, 0x3f];
    const children = Array.from({ length: random.int(3) }, () => randomBer(random, depth + 1));
    const node = constructed(random.pick(tags), ...children);
    if (node.tag[0] === 0x3f) node.tag = [0x3f, random.pick([0x1f, 0x7f, 0x81, 0x80])];
    node.length = random.pick(['definite', 'definite', 'indefinite', 'long', 'long2'] as const);
    return node;
  }
  const tags = [0x05, 0x05, 0x04, 0x02, 0x01, 0x03, 0x06, 0x0c, 0x13, 0x16, 0x1e, 0x1c, 0x17, 0x18, 0x0a, 0x09]
    .concat([0x80, 0x81, 0x00, 0x1f, 0x07, 0x0d, 0x10, 0x11, 0x14, 0x40, 0xc0])
    .concat([random.int(256)]);
  const tag = random.pick(tags);
  const bytes = Uint8Array.from({ length: random.pick([0, 0, 1, 1, 2, 3, 5, 9]) }, () =>
    random.pick([0, 0, 0x80, 0xff, 1, random.int(256)]),
  );
  const node: Node = { tag: tag === 0x1f ? [0x1f, random.pick([0x1f, 0x05, 0x80, 0x81])] : [tag], bytes };
  node.length = random.pick(['definite', 'definite', 'definite', 'definite', 'long', 'long2', 'indefinite'] as const);
  return node;
}

const walk = (node: Node, found: Node[] = []): Node[] => {
  found.push(node);
  for (const child of node.children ?? []) walk(child, found);
  return found;
};

// integers a mutation puts in place: empty, padded, negative, at the int's bounds. None becomes a valid salt length
// or trailer field once OpenSSL cuts it to an int, which differs by platform (DIFFERENCES.pssIntegerCut)
const INTEGERS = ['', '00', '0014', '0020', '000020', '80', 'ff', 'ffe0', '7fffffff', '0080000000', '00ffffffff']
  .concat(['01', '02', 'bc', '00bc', '0001'])
  .map(hex);

/** What a generated case signs with and sends */
export interface PssCase {
  /** the parameters, or null for none */
  parameters: Uint8Array | null;
  /** the hash and salt length the signature is made with */
  hash: string;
  saltLength: number;
  /** what was done to the parameters, for the failure message */
  mutations: string[];
}

/** One generated case: well-formed parameters for a hash and salt length, then up to three mutations */
export function pssCase(random: Random): PssCase {
  // SHA-256 twice as often
  const hash = random.pick<PssHash>([...HASHES, 'sha256']);
  const mgfHash = random.int(10) < 9 ? hash : random.pick(HASHES);
  const saltLength = random.pick([20, 32, 0, 20, 32, 48, 1, 64]);
  const mutations: string[] = [];
  const hashParameters = (): Node | null => {
    const kind = random.int(10);
    if (kind < 3) return null;
    if (kind < 6) return primitive(0x05, new Uint8Array());
    mutations.push('hash parameters');
    return randomBer(random);
  };
  const hashField = constructed(0xa0, algorithm(hash, hashParameters()));
  const mgfField = constructed(
    0xa1,
    constructed(0x30, primitive(0x06, hex(MGF1)), algorithm(mgfHash, hashParameters())),
  );
  let fields = [hashField, mgfField, constructed(0xa2, integer(saltLength))];
  if (random.int(10) < 3) fields.push(constructed(0xa3, integer(1)));
  if (hash === 'sha1' && random.bool()) {
    fields = fields.filter((field) => field !== hashField);
    mutations.push('hash omitted');
  }
  if (mgfHash === 'sha1' && random.bool()) {
    fields = fields.filter((field) => field !== mgfField);
    mutations.push('MGF omitted');
  }
  if (saltLength === 20 && random.bool()) {
    fields = fields.filter((field) => field.tag[0] !== 0xa2);
    mutations.push('salt omitted');
  }
  const root = constructed(0x30, ...fields);
  for (let count = random.int(4); count > 0; count--) mutate(random, root, mutations);
  let parameters: Uint8Array | null = encode(root);
  const whole = random.int(40);
  if (whole === 0) {
    parameters = null;
    mutations.push('no parameters');
  } else if (whole === 1) {
    parameters = hex(random.pick(['0500', '3000', '3080', '30800000', '308000', '3100', '0400', 'a000']));
    mutations.push('another value whole');
  }
  return { parameters, hash, saltLength, mutations };
}

function mutate(random: Random, root: Node, mutations: string[]): void {
  const node = random.pick(walk(root));
  const fields = root.children ?? [];
  const replace = (by: Node) => {
    node.tag = by.tag;
    node.children = by.children;
    node.bytes = by.bytes;
    node.raw = by.raw;
    node.length = by.length;
  };
  switch (random.int(18)) {
    case 0:
      node.length = 'indefinite';
      return void mutations.push('indefinite length');
    case 1:
      node.length = random.pick(['long', 'long2'] as const);
      return void mutations.push('long-form length');
    case 2:
      if (fields.length) fields.splice(random.int(fields.length), 1);
      return void mutations.push('field removed');
    case 3:
      if (fields.length) fields.splice(random.int(fields.length + 1), 0, structuredClone(random.pick(fields)));
      return void mutations.push('field repeated');
    case 4: {
      if (fields.length < 2) return;
      const [a, b] = [random.int(fields.length), random.int(fields.length)];
      const [first, second] = [fields[a], fields[b]] as [Node, Node];
      [fields[a], fields[b]] = [second, first];
      return void mutations.push('fields swapped');
    }
    case 5:
      if (node.children) node.children.splice(random.int(node.children.length + 1), 0, randomBer(random));
      return void mutations.push('element inserted');
    case 6:
      if (node.children?.length) node.children.splice(random.int(node.children.length), 1);
      return void mutations.push('element removed');
    case 7: {
      const first = node.tag[0] ?? 0;
      const tags = [
        0x30, 0x31, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0x80, 0x81, 0x82, 0x04, 0x24, 0x02, 0x22, 0x06, 0x26,
      ].concat([0x05, 0x10, 0x20, first ^ 0x20, first ^ 0x80]);
      node.tag = [random.pick(tags)];
      return void mutations.push('tag changed');
    }
    case 8:
      if (node.children || node.tag[0] !== 0x02) return;
      node.bytes = random.pick(INTEGERS);
      return void mutations.push('integer changed');
    case 9: {
      if (node.children || node.tag[0] !== 0x06 || !node.bytes?.length) return;
      const bytes = node.bytes;
      node.bytes = random.pick([
        new Uint8Array(),
        concat(Uint8Array.of(0x80), bytes),
        concat(bytes, Uint8Array.of(0)),
        bytes.subarray(0, -1),
        hex(MGF1),
        hex(PSS_HASH_OIDS.sha256),
        hex(PSS_HASH_OIDS.sha1),
        hex('2a864886f70d010109'),
        hex('2a864886f70d01010b'),
      ]);
      return void mutations.push('identifier changed');
    }
    case 10: {
      const wrapped = structuredClone(node);
      replace({
        tag: [random.pick([0x30, 0xa0, 0xa1, 0xa2, 0xa3, 0x31, 0x24])],
        children: [wrapped],
        length: random.pick(['definite', 'indefinite'] as const),
      });
      return void mutations.push('wrapped');
    }
    case 11: {
      const [only] = node.children ?? [];
      if (node === root || node.children?.length !== 1 || only === undefined) return;
      replace(only);
      return void mutations.push('unwrapped');
    }
    case 12: {
      const bytes = Uint8Array.from(encode(node));
      if (!bytes.length) return;
      const at = random.int(bytes.length);
      const how = random.int(4);
      if (how === 0) bytes[at] = (bytes[at] ?? 0) ^ (1 << random.int(8));
      node.raw =
        how === 0
          ? bytes
          : how === 1
            ? concat(bytes.subarray(0, at), bytes.subarray(at + 1))
            : how === 2
              ? concat(bytes.subarray(0, at), Uint8Array.of(random.pick([0, 0x80, 0xff, 5, 0x30])), bytes.subarray(at))
              : concat(bytes, hex(random.pick(['00', '0000', '0500', '80'])));
      return void mutations.push('bytes changed');
    }
    case 13:
      if (node.children) node.children.push({ tag: [0], raw: hex(random.pick(['0000', '00', '0500', '000000'])) });
      return void mutations.push('end-of-contents inside');
    case 14:
      if (node.children) return;
      node.children = [primitive((node.tag[0] ?? 0) & 0x1f, node.bytes ?? new Uint8Array())];
      node.tag = [(node.tag[0] ?? 0) | 0x20];
      node.bytes = undefined;
      node.length = random.pick(['definite', 'indefinite'] as const);
      return void mutations.push('constructed form');
    case 15:
      replace(randomBer(random));
      return void mutations.push('replaced by a random value');
    case 16:
      if (node.tag.length !== 1) return;
      node.tag = [((node.tag[0] ?? 0) & 0xe0) | 0x1f, (node.tag[0] ?? 0) & 0x1f];
      return void mutations.push('high-tag form');
    default:
      if (node.tag.length !== 1) return;
      node.tag = [((node.tag[0] ?? 0) & 0xe0) | 0x1f, 0x80, (node.tag[0] ?? 0) & 0x1f];
      return void mutations.push('padded high-tag form');
  }
}
