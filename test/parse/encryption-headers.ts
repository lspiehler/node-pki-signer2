// CSR blocks with header lines, for the tests of what OpenSSL takes as an encrypted block (PEM_get_EVP_CIPHER_INFO):
// it asks for a pass phrase for one, and refuses a block with any other header without asking.
import { PEM_CIPHERS } from '../../src/parse/openssl-ciphers.ts';
import type { Random } from '../differential/random.ts';
import { UNSIGNED_CHAR } from './helpers.ts';

/** `pem` with `header` between its BEGIN line and its data */
export const withHeader = (pem: string, header: string): string => pem.replace('\n', () => `\n${header}\n\n`);

const IV = '00112233445566778899AABBCCDDEEFF';
const encrypted = (dekInfo: string) => `Proc-Type: 4,ENCRYPTED\nDEK-Info: ${dekInfo}`;

/** A header, and what OpenSSL makes of it: 'encrypted' for one it asks for a pass phrase for */
export const HEADERS: [name: string, header: string, 'encrypted' | 'refused'][] = [
  ['a cipher and its IV', encrypted(`AES-128-CBC,${IV}`), 'encrypted'],
  ['no DEK-Info', 'Proc-Type: 4,ENCRYPTED', 'refused'],
  ['DEK-Info and no value', encrypted(''), 'refused'],
  ['another header before DEK-Info', `Proc-Type: 4,ENCRYPTED\nX: y\nDEK-Info: AES-128-CBC,${IV}`, 'refused'],
  ['another header after DEK-Info', encrypted(`AES-128-CBC,${IV}\nX: y`), 'encrypted'],
  ['DEK-Info before Proc-Type', `DEK-Info: AES-128-CBC,${IV}\nProc-Type: 4,ENCRYPTED`, 'refused'],
  ['DEK-Info in lower case', `Proc-Type: 4,ENCRYPTED\ndek-info: AES-128-CBC,${IV}`, 'refused'],
  ['text after ENCRYPTED', `Proc-Type: 4,ENCRYPTED x\nDEK-Info: AES-128-CBC,${IV}`, 'refused'],
  ['spaces and tabs after ENCRYPTED', `Proc-Type: 4,ENCRYPTED \t \nDEK-Info: AES-128-CBC,${IV}`, 'encrypted'],
  ['a CR after ENCRYPTED', `Proc-Type: 4,ENCRYPTED\r\nDEK-Info: AES-128-CBC,${IV}\r`, 'encrypted'],
  ['Proc-Type 5', `Proc-Type: 5,ENCRYPTED\nDEK-Info: AES-128-CBC,${IV}`, 'refused'],
  ['a space before the comma of Proc-Type', `Proc-Type: 4 ,ENCRYPTED\nDEK-Info: AES-128-CBC,${IV}`, 'refused'],
  ['no spaces', `Proc-Type:4,ENCRYPTED\nDEK-Info:AES-128-CBC,${IV}`, 'encrypted'],
  ['spaces around the values', `Proc-Type: \t4, \tENCRYPTED\nDEK-Info: \tAES-128-CBC \t,${IV}`, 'encrypted'],
  ['Proc-Type MIC-ONLY', `Proc-Type: 4,MIC-ONLY\nDEK-Info: AES-128-CBC,${IV}`, 'refused'],
  // the name
  ['a cipher in lower case', encrypted(`aes-128-cbc,${IV}`), 'encrypted'],
  ['a cipher by its alias', encrypted(`AES128,${IV}`), 'encrypted'],
  ['a cipher by its object identifier', encrypted(`2.16.840.1.101.3.4.1.2,${IV}`), 'encrypted'],
  ['a cipher by an object identifier no provider names', encrypted(`1.3.14.3.2.7,${IV}`), 'encrypted'],
  ['an unknown cipher', encrypted(`NO-SUCH-CIPHER,${IV}`), 'refused'],
  ['a digest', encrypted(`SHA256,${IV}`), 'refused'],
  ['a cipher only a provider has', encrypted(`SM4-GCM,${IV}`), 'refused'],
  // the IV
  ['no comma', encrypted('AES-128-CBC'), 'refused'],
  ['a comma and no IV', encrypted('AES-128-CBC,'), 'refused'],
  ['a digit missing from the IV', encrypted(`AES-128-CBC,${IV.slice(1)}`), 'refused'],
  ['a character that isn’t hex in the IV', encrypted(`AES-128-CBC,${IV.slice(1)}G`), 'refused'],
  ['a space before the IV', encrypted(`AES-128-CBC, ${IV}`), 'refused'],
  ['more digits than the IV has', encrypted(`AES-128-CBC,${IV}00`), 'encrypted'],
  ['text after the IV', encrypted(`AES-128-CBC,${IV} not looked at`), 'encrypted'],
  ['an IV of 8 bytes', encrypted(`DES-EDE3-CBC,${IV.slice(0, 16)}`), 'encrypted'],
  ['an IV of 12 bytes', encrypted(`AES-128-GCM,${IV.slice(0, 24)}`), 'encrypted'],
  // a cipher without an IV: its name runs into the line feed unless a space ends it, and the line's trailing spaces
  // are taken off
  ['a cipher without an IV, its name ending the line', encrypted('AES-128-ECB'), 'refused'],
  ['a cipher without an IV, spaces ending the line', encrypted('AES-128-ECB   '), 'refused'],
  ['a cipher without an IV, a space and text', encrypted('AES-128-ECB x'), 'encrypted'],
  ['a cipher without an IV, a comma', encrypted(`AES-128-ECB,${IV}`), 'refused'],
  ['a cipher without an IV, a space and a comma', encrypted(`AES-128-ECB ,${IV}`), 'refused'],
];

/** Every cipher name in the reader's table */
export const CIPHER_NAMES = [...PEM_CIPHERS.keys()];
const SPACES = ['', '', ' ', '\t', '  '];
// what sanitize_line takes off a line's end, and what it doesn't
const LINE_ENDS = ['', '', '', '', ' ', '\t ', '\r', '\v', ...(UNSIGNED_CHAR ? [] : ['é']), '\0', ' x', ':'];

/** `usual` most of the time, else one of `others` */
const mostly = (r: Random, usual: string, others: readonly string[]): string =>
  r.int(10) === 0 ? r.pick(others) : usual;

/**
 * A header close to an encryption header, taken by OpenSSL about half of the time, its cipher one of `names`: a test that
 * asks OpenSSL gives those the binary lists (helpers.ts hostCiphers)
 */
export function randomHeader(r: Random, names: readonly string[] = CIPHER_NAMES): string {
  const name = mostly(r, r.pick(names), ['', 'NO-SUCH-CIPHER', 'AES-128', 'SHA256']);
  const ivLength = PEM_CIPHERS.get(name)?.[1] ?? 16;
  const digits = 2 * ivLength + Number(mostly(r, '0', ['-1', '1', '-2', '2']));
  const iv = Array.from({ length: Math.max(0, digits) }, () => '0123456789abcdefABCDEF'.charAt(r.int(22))).join('');
  const comma = ivLength > 0 ? mostly(r, ',', ['', ' ,', ', ', ',,']) : mostly(r, ' ', ['', ',', ' ,', '\t', ' x']);
  const procType = [
    mostly(r, 'Proc-Type:', ['proc-type:', 'Proc-Type :', ' Proc-Type:', 'X:']),
    r.pick(SPACES),
    mostly(r, '4,', ['4', '5,', '4 ,', '04,']),
    r.pick(SPACES),
    mostly(r, 'ENCRYPTED', ['encrypted', 'ENCRYPTE', 'ENCRYPTEDX', 'MIC-ONLY']),
    r.pick(LINE_ENDS),
  ];
  const dekInfo = [
    mostly(r, 'DEK-Info:', ['dek-info:', 'DEK-Info', 'DEK-Info :', 'Comment:']),
    r.pick(SPACES),
    r.bool() ? name.toUpperCase() : name,
    comma,
    mostly(r, iv, [iv.replace(/^./, 'g'), `${iv} trailing`, ` ${iv}`]),
    r.pick(LINE_ENDS),
  ];
  const lines = [procType.join(''), dekInfo.join('')];
  if (r.int(12) === 0) lines.splice(r.int(3), 0, r.pick(['X: y', 'text', '\0', 'x'.repeat(254)]));
  if (r.int(20) === 0) lines.pop();
  return lines.join('\n');
}

/** `pem` with one thing changed in its text: a header, its lines or its base64 */
export function damagedBlock(r: Random, pem: string): string {
  const lines = pem.trimEnd().split('\n');
  const line = 1 + r.int(lines.length - 2);
  const at = pem.indexOf('\n') + 1 + r.int(lines.slice(1, -1).join('\n').length);
  switch (r.int(9)) {
    case 0:
      return withHeader(pem, randomHeader(r));
    case 1:
      return withHeader(pem, r.pick(['', 'A: b', ':', 'X', 'Comment: x']));
    case 2:
      lines.splice(line, 0, '');
      return `${lines.join('\n')}\n`;
    case 3:
      return pem.slice(0, at) + pem.slice(at + r.pick([1, 4]));
    case 4:
      return pem.slice(0, at) + r.pick(['\0', '=', '-', '#', ':', ' ', 'é', '\r', '\n', 'A', 'AAAA']) + pem.slice(at);
    case 5: {
      const data = lines.slice(1, -1).join('');
      const wrapped = data.match(new RegExp(`.{1,${r.pick([1, 3, 63, 76, 253, 254, 255, 5000])}}`, 'g')) ?? [];
      return [lines[0], ...wrapped, lines.at(-1), ''].join('\n');
    }
    case 6:
      return pem.replaceAll('\n', () => r.pick(['\n', ' \n', '\r\n', '\v\n']));
    case 7:
      return pem.slice(0, at) + r.pick(['A', '/', '-']) + pem.slice(at + 1);
    default:
      // the END line too
      lines.splice(1 + r.int(lines.length - 1), 1);
      return `${lines.join('\n')}\n`;
  }
}
