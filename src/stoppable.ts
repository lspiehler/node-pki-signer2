// A call signer2 can't stop itself, such as one to KMS: it is left behind when it takes too long or the caller stops.
import { aborted } from './aborted.ts';
import { Signer2Error } from './errors.ts';

/**
 * What `start` gives, or TIMEOUT or ABORTED at `step` as soon as `timeout` milliseconds pass or `signal` aborts; the
 * call itself is abandoned. An aborted signal starts nothing, and one aborted by `start` itself counts too. No timer
 * is left behind, which would keep the process alive. `late` is TIMEOUT's text, given the milliseconds.
 */
export async function stoppable<T>(
  step: string,
  start: () => Promise<T>,
  late: (timeout: number) => string,
  timeout: number,
  signal: AbortSignal | undefined,
): Promise<T> {
  const stopped = Promise.withResolvers<never>();
  const onAbort = () => {
    if (signal !== undefined) stopped.reject(aborted(step, signal));
  };
  if (signal?.aborted) onAbort();
  signal?.addEventListener('abort', onAbort, { once: true });
  const timer = setTimeout(() => {
    stopped.reject(new Signer2Error('TIMEOUT', step, late(timeout)));
  }, timeout);
  try {
    // `start` in an async function: one that throws after it aborted the signal leaves no rejection unhandled
    return await (signal?.aborted ? stopped.promise : Promise.race([stopped.promise, (async () => start())()]));
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', onAbort);
  }
}
