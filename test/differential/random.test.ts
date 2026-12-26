import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { seeded } from './random.ts';

describe('seeded random generator', () => {
  test('the same seed gives the same values, another seed others', () => {
    const draw = (seed: string) => {
      const random = seeded(seed);
      return [random.int(1000), random.int(7), random.bool(), [...random.bytes(8)], random.pick(['a', 'b', 'c'])];
    };
    assert.deepEqual(draw('subjects'), draw('subjects'));
    assert.notDeepEqual(draw('subjects'), draw('extensions'));
  });

  test('a fork depends only on the seed and its index', () => {
    const used = seeded('corpus');
    used.int(10);
    used.bytes(100);
    assert.deepEqual([...used.fork(3).bytes(16)], [...seeded('corpus').fork(3).bytes(16)]);
    assert.notDeepEqual([...seeded('corpus').fork(3).bytes(16)], [...seeded('corpus').fork(4).bytes(16)]);
  });

  test('int stays in its range and reaches every value', () => {
    const random = seeded('range');
    const seen = new Set<number>();
    for (let i = 0; i < 2000; i++) {
      const value = random.int(10);
      assert.ok(Number.isInteger(value) && value >= 0 && value < 10);
      seen.add(value);
    }
    assert.equal(seen.size, 10);
    assert.throws(() => random.int(0), RangeError);
    assert.throws(() => random.pick([]), RangeError);
  });
});
