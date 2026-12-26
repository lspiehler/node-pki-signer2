// Which CSR blocks count as encrypted (src/parse/pem.ts getCipherInfo, openssl-ciphers.ts): each input is a CSR block
// with a header, then the same CSR in DER. OpenSSL asks for a pass phrase for an encrypted block, so parseCsr refuses the
// input there, as `openssl req` without one and node-openssl-cert3 do. After any other header the DER is read.
// HEADERFUZZ_CASES sets the number of random headers (default 300), HEADERFUZZ_SEED their seed.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { availableParallelism } from 'node:os';
import { describe, test } from 'node:test';
import { Signer2Error } from '../../src/errors.ts';
import { PEM_CIPHERS } from '../../src/parse/openssl-ciphers.ts';
import { csrHeldEncoding } from '../../src/parse/read.ts';
import { seeded } from '../differential/random.ts';
import { crossDifference } from './cross.ts';
import { CIPHER_NAMES, HEADERS, randomHeader, withHeader } from './encryption-headers.ts';
import {
  eightOctetHeader,
  hostCiphers,
  opensslRead,
  pemToDer,
  refusesEightOctetHeader,
  withEightOctetHeader,
} from './helpers.ts';

const CASES = Number(process.env.HEADERFUZZ_CASES ?? 300);
const SEED = process.env.HEADERFUZZ_SEED ?? 'signer2 encryption headers';

// its DER holds no 0x1a byte and no CR LF, which openssl reads otherwise on Windows (pem.test.ts)
const csr = await readFile(new URL('corpus/csr-ec.pem', import.meta.url), 'utf8');
const input = (header: string) => Buffer.concat([Buffer.from(withHeader(csr, header)), pemToDer(csr)]);

type Read = 'read' | 'refused';

const native = (bytes: Uint8Array): Read => {
  try {
    csrHeldEncoding(bytes);
    return 'read';
  } catch (error) {
    if (!(error instanceof Signer2Error && error.code === 'UNREADABLE_INPUT')) throw error;
    return 'refused';
  }
};
const reference = async (bytes: Uint8Array): Promise<Read> =>
  (await opensslRead('csr', bytes)) === undefined ? 'refused' : 'read';

/** Runs `check` on every item, a few at a time; the differences it gives */
async function differences<T>(items: readonly T[], check: (item: T) => Promise<string | undefined>): Promise<string[]> {
  const found: string[] = [];
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const difference = await check(items[next++] as T);
      if (difference !== undefined) found.push(difference);
    }
  };
  await Promise.all(Array.from({ length: availableParallelism() }, worker));
  return found;
}

describe('a CSR block with a header, then the CSR in DER', () => {
  for (const [name, header, kind] of HEADERS) {
    test(`${name}: ${kind === 'encrypted' ? 'encrypted, so refused' : 'not encrypted, so the DER is read'}`, async () => {
      const bytes = input(header);
      const expected = kind === 'encrypted' ? 'refused' : 'read';
      assert.equal(await reference(bytes), expected, 'openssl');
      assert.equal(native(bytes), expected, 'native');
      assert.equal(await crossDifference('csr', bytes), undefined);
    });
  }

  test('every cipher name the openssl binary lists, and its object identifier: encrypted where OpenSSL takes it, with an IV of the cipher’s length', async (t) => {
    const names = [...(await hostCiphers())];
    const zeros = (bytes: number) => '00'.repeat(bytes);
    const headers = names.flatMap((name) => {
      const ivLength = PEM_CIPHERS.get(name)?.[1];
      const values =
        ivLength === undefined || ivLength === 0
          ? // a name the table doesn't have, or has without an IV: with an IV longer than any cipher takes, and with none
            [`${name},${zeros(32)}`, `${name} -`]
          : [`${name},${zeros(ivLength)}`, `${name},${zeros(ivLength - 1)}`];
      return values.map((dekInfo) => `Proc-Type: 4,ENCRYPTED\nDEK-Info: ${dekInfo}`);
    });
    let encrypted = 0;
    const found = await differences(headers, async (header) => {
      const bytes = input(header);
      const [theirs, ours] = [await reference(bytes), native(bytes)];
      if (theirs === 'refused') encrypted++;
      return theirs === ours ? undefined : `${JSON.stringify(header)}: openssl ${theirs}, native ${ours}`;
    });
    const known = names.filter((name) => PEM_CIPHERS.has(name)).length;
    t.diagnostic(`${names.length} names, ${known} of the table's ${PEM_CIPHERS.size}, ${encrypted} headers encrypted`);
    assert.deepEqual(found, []);
    // each name in the table once: with its IV, or with none
    assert.equal(encrypted, known);
    assert.ok(known > 100, `the binary lists only ${known} of the table's names`);
  });

  test('the CSR in DER with an outer header of 8 octets, where the PEM read stopped: read, as OpenSSL 3.5.10 reads it (listed where the binary refuses it)', async () => {
    const long = withEightOctetHeader(pemToDer(csr));
    const [begin = '', end = ''] = csr.match(/^-----.*$/gm) ?? [];
    const expected = (await refusesEightOctetHeader()) ? 'refused' : 'read';
    for (const [before, after] of [
      [withHeader(csr, 'Proc-Type: 4,ENCRYPTED'), ''],
      // a line that starts with a NUL ends the PEM read: outside a block, and inside one
      ['\0\n', ''],
      [`${begin}\n\0\n`, `\n${end}\n`],
    ] as const) {
      const bytes = Buffer.concat([Buffer.from(before), long, Buffer.from(after)]);
      const label = JSON.stringify(before);
      assert.equal(native(bytes), 'read', label);
      assert.equal(await reference(bytes), expected, `openssl, ${label}`);
      assert.equal(await crossDifference('csr', bytes), undefined, label);
      assert.ok(eightOctetHeader('csr', bytes), label);
    }
    // after a CSR block OpenSSL reads, the DER isn't read, so it is no reason for a difference
    assert.equal(eightOctetHeader('csr', Buffer.concat([Buffer.from(csr), long])), false);
  });

  test(`${CASES} random headers (seed ${SEED})`, async (t) => {
    const r = seeded(SEED);
    const host = await hostCiphers();
    const names = CIPHER_NAMES.filter((name) => host.has(name));
    const headers = Array.from({ length: CASES }, (_, index) => randomHeader(r.fork(index), names));
    const counts = { read: 0, refused: 0 };
    const found = await differences(headers, async (header) => {
      const bytes = input(header);
      const [theirs, ours] = [await reference(bytes), native(bytes)];
      counts[theirs]++;
      const difference = theirs === ours ? await crossDifference('csr', bytes) : `openssl ${theirs}, native ${ours}`;
      return difference === undefined ? undefined : `${JSON.stringify(header)}: ${difference}`;
    });
    t.diagnostic(`${counts.refused} encrypted, ${counts.read} not`);
    assert.deepEqual(found, []);
    assert.ok(Math.min(counts.read, counts.refused) > CASES / 5, `${JSON.stringify(counts)}: too few of one kind`);
  });
});
