// The one refusal of a call the caller's signal stopped, whatever it was doing.
import { Signer2Error } from './errors.ts';

/** node-openssl-cert3's ABORTED: the same message, and the signal's reason as the cause */
export function aborted(step: string, signal: AbortSignal): Signer2Error {
  return new Signer2Error('ABORTED', step, 'stopped by the caller', { cause: signal.reason });
}

/** Stops before the next step when the caller's signal is already aborted */
export function stopIfAborted(step: string, signal: AbortSignal | undefined): void {
  if (signal?.aborted) throw aborted(step, signal);
}
