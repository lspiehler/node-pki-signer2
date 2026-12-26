// Writes src/parse/openssl-ciphers.ts from the system openssl: the cipher names a PEM block's DEK-Info header can give
// (`openssl list -cipher-algorithms` and the object identifiers `openssl list -objects` gives them, as
// EVP_get_cipherbyname looks them up), their key and IV lengths, and which of them `openssl x509 -passin pass:`
// decrypts a certificate block with. That is how node-openssl-cert3 runs it, so the reader tries the empty pass phrase
// on an encrypted certificate block with the same ciphers (ADR 0005 decision 2). Each cipher is tried for real: a
// certificate encrypted with the empty pass phrase is given to openssl x509, and to Node's decipher, and a cipher
// counts as decrypting only where both read it back. Rerun it when the OpenSSL the reader follows changes version: node
// scripts/openssl-ciphers.ts
import { execFile } from 'node:child_process';
import { createCipheriv, createDecipheriv, createHash, getCipherInfo } from 'node:crypto';
import { writeFile } from 'node:fs/promises';
import { promisify } from 'node:util';
import { certificateDer, derToPem } from '../test/parse/helpers.ts';

const run = async (args: string[], input?: string) => {
  const child = promisify(execFile)('openssl', args, { maxBuffer: 16 * 1024 * 1024 });
  if (input !== undefined) child.child.stdin?.end(input);
  return (await child).stdout;
};
const [version, cipherList, objects] = await Promise.all([
  run(['version']),
  run(['list', '-cipher-algorithms']),
  run(['list', '-objects']),
]);

// EVP_get_cipherbyname: a legacy cipher's name or alias, another name of the same provided algorithm, or a legacy
// cipher's object identifier; case is ignored
const [legacy = '', provided = ''] = cipherList.split(/^Provided:$/m);
const cipherNames = new Set<string>();
for (const line of legacy.split('\n')) {
  for (const name of line.trim().split(' => ')) if (name && name !== 'Legacy:') cipherNames.add(name.toLowerCase());
}
for (const match of provided.matchAll(/^\s*\{ (.+) \} @/gm)) {
  const names = (match[1] ?? '').split(', ').map((name) => name.toLowerCase());
  if (names.some((name) => cipherNames.has(name))) for (const name of names) cipherNames.add(name);
}
// the cipher each object identifier names, by which Node finds it: it doesn't know every identifier
const objectNames = new Map<string, string>();
for (const match of objects.matchAll(/^(\S+) = (?:.+, )?([\d.]+)$/gm)) {
  const name = (match[1] ?? '').toLowerCase();
  if (cipherNames.has(name)) objectNames.set(match[2] ?? '', name);
}
for (const oid of objectNames.keys()) cipherNames.add(oid);

// Node leaves out the AES-CBC-HMAC ciphers, which TLS uses. For a PEM block OpenSSL decrypts with them as with the
// AES-CBC cipher of the same key size, but doesn't check or take off the padding. OpenSSL lists them only on x86-64 with
// AES instructions, so the table is made there
const UNPADDED = new Map(
  ['128', '256'].flatMap((bits) =>
    ['sha1', 'sha256'].map((hash): [string, string] => [`aes-${bits}-cbc-hmac-${hash}`, `aes-${bits}-cbc`]),
  ),
);
const missing = [...UNPADDED.keys()].filter((name) => !cipherNames.has(name));
if (missing.length > 0)
  throw new Error(`run this on x86-64 with AES instructions: openssl doesn't list ${missing.join(', ')}`);

const der = certificateDer();
const expected = derToPem(der, 'CERTIFICATE');
const IV = Buffer.from('00112233445566778899aabbccddeeff', 'hex');

/** EVP_BytesToKey with MD5, one round and the empty pass phrase, salted with the IV's first 8 bytes */
function emptyPassKey(keyLength: number, iv: Buffer): Buffer {
  const salt = Buffer.concat([iv, Buffer.alloc(8)]).subarray(0, 8);
  const blocks: Buffer[] = [];
  for (let last = Buffer.alloc(0), total = 0; total < keyLength; total += last.length) {
    last = createHash('md5').update(last).update(salt).digest();
    blocks.push(last);
  }
  return Buffer.concat(blocks).subarray(0, keyLength);
}

/** Whether Node (by `nodeName`) and openssl x509 both read the certificate back from a block encrypted with `name` */
async function decrypts(name: string, keyLength: number, ivLength: number, nodeName = name): Promise<boolean> {
  const iv = IV.subarray(0, ivLength);
  const key = emptyPassKey(keyLength, iv);
  let body: Buffer;
  try {
    const cipher = createCipheriv(nodeName, key, ivLength === 0 ? null : iv);
    body = Buffer.concat([cipher.update(der), cipher.final()]);
    const decipher = createDecipheriv(nodeName, key, ivLength === 0 ? null : iv);
    if (!Buffer.concat([decipher.update(body), decipher.final()]).equals(der)) return false;
  } catch {
    return false;
  }
  // with no IV, the name must end at a space: PEM_get_EVP_CIPHER_INFO takes it up to a space, a tab or a comma
  const dekInfo = ivLength === 0 ? `${name} -` : `${name},${iv.toString('hex')}`;
  const lines = body.toString('base64').match(/.{1,64}/g) ?? [];
  const pem = `-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: ${dekInfo}\n\n${lines.join('\n')}\n-----END CERTIFICATE-----\n`;
  try {
    return (await run(['x509', '-passin', 'pass:'], pem)) === expected;
  } catch {
    return false;
  }
}

const rows: string[] = [];
const unknown: string[] = [];
let decrypting = 0;
for (const name of [...cipherNames].sort()) {
  const unpadded = UNPADDED.get(name);
  const info = getCipherInfo(unpadded ?? objectNames.get(name) ?? name);
  if (info === undefined) {
    unknown.push(name);
    continue;
  }
  const ivLength = info.ivLength ?? 0;
  const ok = await decrypts(name, info.keyLength, ivLength, unpadded);
  if (ok) decrypting++;
  rows.push(`  ['${name}', [${info.keyLength}, ${ivLength}, ${ok}]],`);
}
// the reader would take a block encrypted with a cipher missing from the table for one with another header
if (unknown.length > 0) throw new Error(`no lengths known for ${unknown.join(', ')}`);

await writeFile(
  new URL('../src/parse/openssl-ciphers.ts', import.meta.url),
  [
    `// Generated by scripts/openssl-ciphers.ts from ${version.trim()}; do not edit.`,
    '',
    '/**',
    ' * The cipher names EVP_get_cipherbyname finds, lower case, with the key and IV lengths OpenSSL gives them, and',
    " * whether `openssl x509 -passin pass:` decrypts a PEM block with it (Node's decipher does too, of the same name or of",
    ' * the one UNPADDED_CIPHERS gives)',
    ' */',
    'export const PEM_CIPHERS: ReadonlyMap<string, readonly [keyLength: number, ivLength: number, decrypts: boolean]> =',
    '  new Map([',
    ...rows.map((row) => `  ${row}`),
    '  ]);',
    '',
    '/**',
    " * The ciphers Node doesn't have, each with the one of Node's that decrypts a PEM block as OpenSSL does with it once",
    " * that one's padding is neither checked nor taken off",
    ' */',
    'export const UNPADDED_CIPHERS: ReadonlyMap<string, string> = new Map([',
    ...[...UNPADDED].map(([name, nodeName]) => `  ['${name}', '${nodeName}'],`),
    ']);',
    '',
  ].join('\n'),
);
console.log(`${rows.length} cipher names, ${decrypting} decrypt`);
