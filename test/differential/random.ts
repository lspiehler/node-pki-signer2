// A seeded random generator for the generated corpora, so a failing input can be made again from its seed and index.
// sfc32 (Chris Doty-Humphrey's small fast counter), seeded from SHA-256 of the seed text.
import { createHash } from 'node:crypto';

export interface Random {
  /** a whole number from 0 up to, but not including, `below` */
  int(below: number): number;
  /** one item of the list */
  pick<T>(items: readonly T[]): T;
  bool(): boolean;
  bytes(length: number): Uint8Array;
  /** a generator for one item of a corpus, the same for the same seed and index whatever came before */
  fork(index: number): Random;
}

export function seeded(seed: string): Random {
  const words = createHash('sha256').update(seed).digest();
  let a = words.readUInt32LE(0);
  let b = words.readUInt32LE(4);
  let c = words.readUInt32LE(8);
  let d = words.readUInt32LE(12);
  const next = (): number => {
    const t = (((a + b) | 0) + d) | 0;
    d = (d + 1) | 0;
    a = b ^ (b >>> 9);
    b = (c + (c << 3)) | 0;
    c = (c << 21) | (c >>> 11);
    c = (c + t) | 0;
    return t >>> 0;
  };
  // the first outputs of a fresh state are weak
  for (let i = 0; i < 12; i++) next();
  const random: Random = {
    int(below) {
      if (!Number.isInteger(below) || below < 1 || below > 2 ** 32) throw new RangeError(`int(${below})`);
      // rejection sampling, so every value is equally likely
      const limit = 2 ** 32 - (2 ** 32 % below);
      let value = next();
      while (value >= limit) value = next();
      return value % below;
    },
    pick(items) {
      if (items.length === 0) throw new RangeError('pick from an empty list');
      return items[random.int(items.length)] as (typeof items)[number];
    },
    bool: () => (next() & 1) === 1,
    bytes(length) {
      const out = new Uint8Array(length);
      for (let i = 0; i < length; i++) out[i] = next() & 0xff;
      return out;
    },
    fork: (index) => seeded(`${seed}/${index}`),
  };
  return random;
}
