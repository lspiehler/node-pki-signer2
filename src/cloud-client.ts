// The client of a cloud key service that has one client for the whole process: its setting is a function that returns
// it, called each time a key is loaded and only then, so it must return the same client each time. A service whose
// client belongs to one key doesn't fit these texts.
import { Signer2Error } from './errors.ts';
import { invalid } from './key-kind.ts';
import type { Backend } from './signing-key.ts';
import { stoppable } from './stoppable.ts';

/** How settings and refusals name a cloud key service (ADR 0009) */
export interface CloudService {
  /** such as 'Google Cloud KMS' */
  service: string;
  backend: Backend;
  /** the setting that returns its client, such as 'googleKms' */
  setting: string;
  /** signer2's function that makes one, such as 'createGoogleKmsClient' */
  factory: string;
}

/** Refuses a setting that isn't a function */
export function checkClientSetting({ service, setting, factory }: CloudService, step: string, given: unknown): void {
  if (given !== undefined && typeof given !== 'function') {
    throw invalid(
      step,
      `settings.${setting} must be a function that returns the ${service} client, such as () => ${factory}()`,
    );
  }
}

/** The process-wide client, started by the caller's setting where it isn't running yet */
export async function cloudClient<Client>(
  { service, backend, setting }: CloudService,
  start: (() => Promise<Client>) | undefined,
  timeout: number,
  signal: AbortSignal | undefined,
): Promise<Client> {
  const step = `load ${service} client`;
  if (start === undefined) {
    throw new Signer2Error(
      'UNSUPPORTED',
      step,
      `the ${backend} backend needs settings.${setting}, which returns the process-wide ${service} client; give it`,
    );
  }
  try {
    return await stoppable(
      step,
      start,
      (ms) =>
        `settings.${setting} didn't return the ${service} client within ${ms} ms; check it, or raise settings.timeout`,
      timeout,
      signal,
    );
  } catch (error) {
    if (error instanceof Signer2Error) throw error;
    // its message may hold credentials or paths, so only the step is named
    throw new Signer2Error(
      'KEY_BACKEND_FAILED',
      step,
      `settings.${setting} failed to return the ${service} client; check the client's credentials and settings`,
    );
  }
}
