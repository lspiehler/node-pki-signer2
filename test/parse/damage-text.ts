// Damage to PEM text, for the fuzz tests: line endings and lengths, NULs, a BOM, headers, labels, padding, other blocks.

/** The random choices a damage takes, from a seeded generator */
interface Choices {
  /** a whole number from 0 up to, but not including, `below` */
  int(below: number): number;
  pick<T>(items: readonly T[]): T;
}

const CHARACTERS = [
  '\0',
  '\r',
  '\t',
  ' ',
  '\v',
  '\f',
  '-',
  '=',
  ':',
  '\n',
  '\uFEFF',
  'é',
  '\u0085',
  'A',
  '/',
  '+',
  '#',
];
const LABELS = [
  'CERTIFICATE REQUEST',
  'NEW CERTIFICATE REQUEST',
  'CERTIFICATE',
  'X509 CERTIFICATE',
  'TRUSTED CERTIFICATE',
  'X509 CRL',
  'PRIVATE KEY',
  'FOO',
  'certificate request',
  'CERTIFICATE  REQUEST',
  '',
];
const HEADERS = [
  'Proc-Type: 4,ENCRYPTED',
  'Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF',
  'Proc-Type: 4,MIC-ONLY',
  'Foo: bar',
  ':',
  'Comment: x',
];
const WIDTHS = [1, 3, 4, 5, 63, 64, 65, 76, 200, 253, 254, 255, 256, 300, 509, 100000];

const splitLines = (text: string) => text.split('\n');

function rewrap(pem: string, width: number): string {
  const lines = splitLines(pem);
  const begin = lines.findIndex((line) => line.startsWith('-----BEGIN'));
  const end = lines.findIndex((line, i) => i > begin && line.startsWith('-----END'));
  if (begin < 0 || end < 0) return pem;
  const body = lines.slice(begin + 1, end).join('');
  const wrapped = body.match(new RegExp(`.{1,${width}}`, 'gs')) ?? [];
  return [...lines.slice(0, begin + 1), ...wrapped, ...lines.slice(end)].join('\n');
}

/** One damage to the text, chosen at random. */
export function damageText(r: Choices, pem: string, others: string[]): string {
  const at = r.int(pem.length + 1);
  const lines = splitLines(pem);
  const line = r.int(lines.length);
  switch (r.int(17)) {
    case 0:
      return pem.slice(0, at) + r.pick(CHARACTERS) + pem.slice(at);
    case 1:
      return pem.slice(0, at) + pem.slice(at + 1);
    case 2:
      return pem.slice(0, at) + r.pick(CHARACTERS) + pem.slice(at + 1);
    case 3:
      lines.splice(line, 0, lines[line] ?? '');
      return lines.join('\n');
    case 4:
      lines.splice(line, 1);
      return lines.join('\n');
    case 5:
      lines.splice(line, 2, (lines[line] ?? '') + (lines[line + 1] ?? ''));
      return lines.join('\n');
    case 6:
      return rewrap(pem, r.pick(WIDTHS));
    case 7: {
      const begin = lines.findIndex((l) => l.startsWith('-----BEGIN'));
      lines.splice(begin + 1, 0, ...(r.int(2) ? [r.pick(HEADERS)] : []), ...(r.int(3) ? [''] : []));
      return lines.join('\n');
    }
    case 8: {
      const label = r.pick(LABELS);
      const which = r.int(3);
      return pem
        .replace(/-----BEGIN [^-]*-----/, (m) => (which !== 1 ? `-----BEGIN ${label}-----` : m))
        .replace(/-----END [^-]*-----/, (m) => (which !== 0 ? `-----END ${label}-----` : m));
    }
    case 9:
      return r.pick(['junk\n', 'Certificate:\n    Data:\n', '\n\n', '-----BEGIN', 'x~\n', '\0\n', '\uFEFF']) + pem;
    case 10:
      return pem + r.pick(['junk\n', '\n', '\0', '-----END CERTIFICATE-----\n', ...others]);
    case 11:
      return r.pick(others) + pem;
    case 12:
      return pem.replace(/\n/g, '\r\n');
    case 13:
      return pem.replace(/=/g, '') + (r.int(2) ? '' : '=');
    case 14:
      lines.splice(line, 0, '');
      return lines.join('\n');
    case 15:
      return pem.replace(/\n/g, () => r.pick([' \n', '\t\n', '\n', '\n', ' \n']));
    default:
      // the same object twice, the first one damaged
      return damageText(r, pem, others) + pem;
  }
}
