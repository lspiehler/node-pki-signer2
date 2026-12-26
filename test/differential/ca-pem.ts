// CA certificates whose PEM text is damaged, for the comparisons with cert3: the damage the reader's fuzz makes
// (test/parse/damage-text.ts), and more often what a file read with fgets() decides, NULs and short headers.
import { damageText } from '../parse/damage-text.ts';
import type { Random } from './random.ts';

// either side of the longest header OpenSSL ignores, 10 bytes with its line feed
const HEADERS = ['A: b', 'A: 123456', 'A: 1234567', 'Proc-Type:', 'A: b\nB: c', 'A: b\nB: cd'];

/** A NUL, with or without text after it, at a line's start, at its end or inside it */
function withNul(random: Random, pem: string): string {
  const lines = pem.split('\n');
  const index = random.int(lines.length);
  const line = lines[index] ?? '';
  const at = random.pick([0, line.length, random.int(line.length + 1)]);
  lines[index] = `${line.slice(0, at)}\0${random.pick(['', 'x', line.slice(at)])}`;
  return lines.join('\n');
}

const withHeader = (random: Random, pem: string): string =>
  pem.replace('-----\n', () => `-----\n${random.pick(HEADERS)}\n\n`);

/** Another base64 character in a line, so other bytes: the block is still read, and refused only for what it holds */
function withOtherBytes(random: Random, pem: string): string {
  const lines = pem.split('\n');
  const index = random.int(lines.length);
  const line = lines[index] ?? '';
  if (!/^[A-Za-z0-9+/]+=*$/.test(line)) return pem;
  const at = random.int(line.length);
  lines[index] = `${line.slice(0, at)}${random.pick(['A', '/', '+', 'x'])}${line.slice(at + 1)}`;
  return lines.join('\n');
}

const DAMAGES = [withNul, withHeader, withOtherBytes, (random: Random, pem: string) => damageText(random, pem, [pem])];

/** The PEM with one or two damages, chosen at random */
export function damageCaPem(random: Random, pem: string): string {
  const once = random.pick(DAMAGES)(random, pem);
  return random.bool() ? random.pick(DAMAGES)(random, once) : once;
}
