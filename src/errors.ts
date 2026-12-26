import { ERROR_CODES, Refusal, type ErrorCode as SchemaErrorCode } from 'node-pki-schema';

/**
 * Every way an operation can fail; callers branch on the code, never on the message. The codes node-pki-schema
 * lists are shared with node-openssl-cert3, so the same failure has the same code whichever library runs. The others
 * are signer2's own, for what only an in-process signer meets.
 */
export type ErrorCode =
  | SchemaErrorCode
  | 'KEY_BACKEND_FAILED' // the key's backend (node:crypto, openssl, a PKCS#11 token, a cloud key service) failed to sign
  | 'SIGNATURE_MISMATCH' // a signature didn't verify with the public key it should belong to
  | 'UNSUPPORTED'; // the key's backend can't sign this way, or a package it needs isn't installed

/** signer2's own codes, in the order they are listed above */
export const SIGNER2_ERROR_CODES: readonly ErrorCode[] = ['KEY_BACKEND_FAILED', 'SIGNATURE_MISMATCH', 'UNSUPPORTED'];

/** Every code: node-pki-schema's, then signer2's own */
export const ALL_ERROR_CODES: readonly ErrorCode[] = [...ERROR_CODES, ...SIGNER2_ERROR_CODES];

/** The one error type every function rejects with: a code, the step that failed, and a message that ends with the fix */
export class Signer2Error extends Error {
  override readonly name = 'Signer2Error';
  readonly code: ErrorCode;
  /** the step that failed, for example 'sign certificate' or 'PKCS#11 login' */
  readonly step: string;

  constructor(code: ErrorCode, step: string, message: string, options?: { cause?: unknown }) {
    super(`${step}: ${message}`, options?.cause === undefined ? undefined : { cause: options.cause });
    this.code = code;
    this.step = step;
  }
}

/**
 * A refusal from node-pki-schema's checks as a Signer2Error: the same code, step and message, and the stack of the
 * check. Its cause is left behind: a cause comes from reading the caller's input, which can hold a key or a
 * passphrase, and inspecting or logging the error would print it.
 */
function asSigner2Error(error: unknown): unknown {
  if (!(error instanceof Refusal)) return error;
  const converted = new Signer2Error(error.code, error.step, error.reason);
  if (error.stack !== undefined) converted.stack = error.stack.replace(/^Refusal/, 'Signer2Error');
  return converted;
}

/** The operation, rejecting with a Signer2Error where node-pki-schema's checks refuse an option */
export function withSigner2Errors<A extends unknown[], R>(
  operation: (...args: A) => Promise<R>,
): (...args: A) => Promise<R> {
  return async (...args) => {
    try {
      return await operation(...args);
    } catch (error) {
      throw asSigner2Error(error);
    }
  };
}
