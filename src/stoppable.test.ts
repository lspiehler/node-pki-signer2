// A call signer2 leaves behind when it takes too long or the caller stops, on its own.
import assert from 'node:assert/strict';
import { getEventListeners } from 'node:events';
import { describe, test } from 'node:test';
import { rejectsWith } from '../test/differential/refusals.ts';
import { stoppable } from './stoppable.ts';

const late = (timeout: number) => `nothing within ${timeout} ms; try again`;
const never = () => new Promise<never>(() => undefined);
const timers = () => process.getActiveResourcesInfo().filter((resource) => resource === 'Timeout').length;
const aborted = rejectsWith('ABORTED', 'ask', /^ask: stopped by the caller$/);

describe('stoppable', { timeout: 10_000 }, () => {
  test('gives the answer or the failure, and leaves no timer or listener', async () => {
    const { signal } = new AbortController();
    const before = timers();
    assert.equal(await stoppable('ask', () => Promise.resolve('answer'), late, 60_000, signal), 'answer');
    const failure = new Error('failed');
    for (const start of [
      () => Promise.reject(failure),
      () => {
        throw failure;
      },
    ]) {
      await assert.rejects(stoppable('ask', start, late, 60_000, signal), failure);
    }
    assert.equal(timers(), before);
    assert.equal(getEventListeners(signal, 'abort').length, 0);
  });

  test('TIMEOUT with the caller’s text', async () => {
    await assert.rejects(
      stoppable('ask', never, late, 20, undefined),
      rejectsWith('TIMEOUT', 'ask', /^ask: nothing within 20 ms; try again$/),
    );
  });

  test('an abort while it waits: ABORTED at once, and no timer that keeps the process alive', async () => {
    const before = timers();
    const controller = new AbortController();
    const asked = stoppable('ask', never, late, 60_000, controller.signal);
    assert.equal(timers(), before + 1);
    controller.abort();
    await assert.rejects(asked, aborted);
    assert.equal(timers(), before);
  });

  test('a signal already aborted starts nothing', async () => {
    let started = 0;
    const start = () => {
      started++;
      return never();
    };
    await assert.rejects(stoppable('ask', start, late, 60_000, AbortSignal.abort()), aborted);
    assert.equal(started, 0);
  });

  test('a signal aborted by the call as it starts, whatever the call then does', async () => {
    for (const then of [
      never,
      () => Promise.resolve('answer'),
      () => {
        throw new Error('failed');
      },
    ]) {
      const controller = new AbortController();
      const start = () => {
        controller.abort();
        return then();
      };
      // a rejection nothing handles would fail this test
      await assert.rejects(stoppable<string>('ask', start, late, 60_000, controller.signal), aborted);
    }
  });
});
