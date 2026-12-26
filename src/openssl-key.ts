// Signs with the system openssl, for keys on PKCS#11 tokens through pkcs11-provider and for PEM keys (ADR 0002).
// `openssl dgst -sign`, because `pkeyutl` can't sign ML-DSA input from a pipe. A PEM key goes through a pipe, the
// passphrase or PIN in a one-time environment variable (`-passin env:`), never a file or an argument. openssl gets
// only the variables it needs and an empty config, so neither the caller's environment nor the system's openssl.cnf
// changes the signature.
import { spawn, type ChildProcess } from 'node:child_process';
import { createPublicKey, randomBytes, type KeyObject } from 'node:crypto';
import { type SignatureChoice } from 'node-pki-schema';
import { checkFields, checkText } from 'node-pki-schema/internal';
import { aborted } from './aborted.ts';
import { signingKey } from './backend.ts';
import { Signer2Error } from './errors.ts';
import { invalid } from './key-kind.ts';
import { SEVERAL_KEYS, SEVERAL_TOKENS, checkPkcs11Uri } from './pkcs11-uri.ts';
import { readPublicKey } from './read-public-key.ts';
import type { SigningKey } from './signing-key.ts';

/** The private key openssl signs with: one PEM key block, or a key on a PKCS#11 token named by a checked URI */
export type OpenSSLKeySource =
  { pem: string; passphrase?: string } | { pkcs11: { uri: string; pin?: string; module: string } };

type TokenSource = Extract<OpenSSLKeySource, { pkcs11: unknown }>['pkcs11'];

/** How the openssl backends run openssl, from the caller's settings */
export interface OpenSSLRun {
  /** the openssl binary */
  bin: string;
  /** milliseconds a signature may take before openssl is stopped */
  timeout: number;
  /** variables the child gets besides PATH, such as SOFTHSM2_CONF for a module that needs one */
  environment: Readonly<Record<string, string>>;
}

/** The variables signer2 sets for openssl itself, which settings.environment can't replace */
export const OPENSSL_VARIABLES: readonly string[] = [
  'PATH',
  'Path',
  'SystemRoot',
  'OPENSSL_CONF',
  'PKCS11_PROVIDER_MODULE',
];

const DEFAULT_TIMEOUT = 30_000;
const MAX_TIMEOUT = 2 ** 31 - 1;

/** settings.openssl, settings.timeout and settings.environment, checked; the timeout is every backend's */
export function checkOpenSSLRun(step: string, { openssl, timeout, environment }: Record<string, unknown>): OpenSSLRun {
  if (openssl !== undefined) checkText(step, 'settings.openssl', openssl);
  if (
    timeout !== undefined &&
    (typeof timeout !== 'number' || !Number.isInteger(timeout) || timeout < 1 || timeout > MAX_TIMEOUT)
  ) {
    throw invalid(step, `settings.timeout must be a whole number of milliseconds from 1 to ${MAX_TIMEOUT}`);
  }
  const variables: Record<string, string> = {};
  if (environment !== undefined) {
    const entries = Object.entries(
      checkFields(step, 'settings.environment', environment, Object.keys(environment ?? {})),
    );
    for (const [name, value] of entries) {
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name) || OPENSSL_VARIABLES.includes(name) || name.startsWith('SIGNER2_')) {
        throw invalid(
          step,
          `settings.environment can't set ${/^[A-Za-z_][A-Za-z0-9_]*$/.test(name) ? name : 'a variable with that name'}; signer2 sets ${OPENSSL_VARIABLES.join(', ')} and SIGNER2_ variables itself`,
        );
      }
      if (typeof value !== 'string' || value.includes('\0')) {
        throw invalid(step, `settings.environment.${name} must be a string without NUL characters`);
      }
      variables[name] = value;
    }
  }
  return { bin: openssl ?? 'openssl', timeout: timeout ?? DEFAULT_TIMEOUT, environment: variables };
}

/** An empty config without a file signer2 writes: openssl reads /dev/null (NUL on Windows) as one with nothing in it */
/** The most openssl may write to stdout or stderr for one signature */
const MAX_OUTPUT = 64 * 1024;

const EMPTY_CONFIG = process.platform === 'win32' ? 'NUL' : '/dev/null';

/**
 * openssl's arguments for a signature choice, as cert3 gives them, or undefined where a token can't sign that way.
 * PSS: an RSA key is told the padding, salt and MGF1; a key restricted to PSS without parameters only the salt and
 * MGF1, since its padding is fixed; a key with its own parameters nothing, since they decide.
 */
export function opensslSignatureArgs(choice: SignatureChoice, token: boolean): string[] | undefined {
  switch (choice.scheme) {
    case 'pkcs1':
    case 'ecdsa':
      return [`-${choice.hash}`];
    case 'pss': {
      // what tokens were tested with: PKCS #1 v1.5 and ECDSA (SoftHSM); PSS isn't proven there yet
      if (token) return undefined;
      const salt = ['-sigopt', 'rsa_pss_saltlen:digest', '-sigopt', `rsa_mgf1_md:${choice.hash}`];
      if (choice.key === 'rsa') return [`-${choice.hash}`, '-sigopt', 'rsa_padding_mode:pss', ...salt];
      if (choice.key === 'restricted') return [`-${choice.hash}`, ...salt];
      return [`-${choice.hash}`];
    }
    case 'pure':
      return token ? undefined : [];
  }
}

function opensslCantSign(choice: SignatureChoice, token: boolean): Signer2Error {
  return new Signer2Error(
    'UNSUPPORTED',
    'sign with openssl',
    `the ${token ? 'openssl-pkcs11' : 'openssl'} backend signs only RSA with PKCS #1 v1.5 padding and ECDSA so far, and this asks for ${choice.scheme === 'pss' ? 'PSS' : 'a key that signs without a separate hash'}; use an RSA key without signature.padding 'pss', or an EC key`,
  );
}

/**
 * The refusal of a choice the openssl backends can't sign, or undefined for one they can: checked before a key is
 * opened, and again when it signs
 */
export const opensslRefusal = (choice: SignatureChoice, token: boolean): Signer2Error | undefined =>
  opensslSignatureArgs(choice, token) === undefined ? opensslCantSign(choice, token) : undefined;

/** openssl's whole environment, and the arguments that say where in it the passphrase or PIN is */
function opensslEnvironment(
  run: OpenSSLRun,
  secret: string | undefined,
  passinVariable: string,
): { env: Record<string, string>; passin: string[] } {
  const env: Record<string, string> = {};
  // only what finding the binary needs comes from the caller's environment
  for (const name of ['PATH', 'Path', 'SystemRoot']) {
    const value = process.env[name];
    if (value !== undefined) env[name] = value;
  }
  Object.assign(env, run.environment, { OPENSSL_CONF: EMPTY_CONFIG });
  // without a PIN or passphrase there is no -passin, and openssl may ask for one: there is no terminal, so it reads its
  // standard input, which must never hold anything but a PIN
  const passin = secret === undefined ? [] : ['-passin', `env:${passinVariable}`];
  if (secret !== undefined) env[passinVariable] = secret;
  return { env, passin };
}

const PKCS11_PROVIDER = ['-provider', 'pkcs11', '-provider', 'default'];

/** A program, its arguments and its whole environment */
interface OpenSSLCommand {
  command: string;
  args: string[];
  env: Record<string, string>;
}

/**
 * Runs openssl with its standard input empty and the data in a pipe it reads as a file. openssl asks for a PIN it
 * wasn't given on standard input, so data there would reach the token as a PIN and cost it one of its tries.
 */
const DATA_AS_FILE = 'cat 2>/dev/null | exec "$@" /dev/fd/4 4<&0 </dev/null';

/** What sh exits with when a program it ran was ended by SIGSEGV: 128 and the signal's number */
const SH_SIGSEGV = 128 + 11;

/** The command for one signature */
export function opensslCommand(
  source: OpenSSLKeySource,
  digest: string[],
  run: OpenSSLRun,
  passinVariable: string,
): OpenSSLCommand {
  const secret = 'pkcs11' in source ? source.pkcs11.pin : source.passphrase;
  const { env, passin } = opensslEnvironment(run, secret, passinVariable);
  if ('pkcs11' in source) {
    env.PKCS11_PROVIDER_MODULE = source.pkcs11.module;
    const dgst = ['dgst', '-binary', ...digest, '-sign', source.pkcs11.uri, ...PKCS11_PROVIDER, ...passin];
    return { command: 'sh', args: ['-c', DATA_AS_FILE, 'sh', run.bin, ...dgst], env };
  }
  // a PEM goes in on fd 3 through a pipe bash opens, since openssl can't open the socket Node passes
  return {
    command: 'bash',
    args: ['-c', 'exec "$1" dgst -binary "${@:2}" -sign <(cat <&3)', 'bash', run.bin, ...digest, ...passin],
    env,
  };
}

/**
 * UNSUPPORTED on Windows, where openssl can't read a PEM key, or the data a token signs, from a pipe: checked before
 * the key is written for openssl, so the reason given is the platform's, whatever the write would do
 */
export function refuseOnWindows(token: boolean): void {
  if (process.platform === 'win32') {
    throw new Signer2Error(
      'UNSUPPORTED',
      'load key',
      token
        ? "the openssl-pkcs11 backend can't sign on Windows, where openssl can't read the data from a pipe and could take it for the PIN; use the pkcs11 backend"
        : "the openssl backend can't take a PEM key on Windows, where openssl can't read it from a pipe and signer2 never writes a key to a file; use the software backend",
    );
  }
}

/**
 * A SigningKey that runs `openssl dgst -sign` for each signature, verifying each one against `publicKey`, the public
 * key the caller expects; `fix` ends the message when one doesn't verify. `oneTokenMatches` says this operation has
 * already asked, for its public key, whether the URI matches one token: the first signature doesn't ask again.
 */
export function opensslKey(
  source: OpenSSLKeySource,
  publicKey: KeyObject,
  fix: string,
  run: OpenSSLRun,
  oneTokenMatches = false,
): SigningKey {
  const pkcs11 = 'pkcs11' in source ? source.pkcs11 : undefined;
  refuseOnWindows(pkcs11 !== undefined);

  const backend = pkcs11 ? 'openssl-pkcs11' : 'openssl';
  let asked = oneTokenMatches;
  return signingKey({
    backend,
    publicKey,
    verify: { fix },
    async sign(data, choice, signal) {
      const digest = opensslSignatureArgs(choice, pkcs11 !== undefined);
      if (digest === undefined) throw opensslCantSign(choice, pkcs11 !== undefined);
      const step = 'sign with openssl';
      if (pkcs11 !== undefined && !asked) await refuseSeveralTokens(step, pkcs11, run, signal);
      // tokens can change before another signature
      asked = false;
      const command = opensslCommand(source, digest, run, passinVariable());
      const pem = 'pem' in source ? source.pem : undefined;
      return opensslOutput({ ...command, step, name: 'dgst' }, data, pem, run, signal, pkcs11?.uri);
    },
  });
}

const passinVariable = (): string => `SIGNER2_PASSIN_${randomBytes(8).toString('hex').toUpperCase()}`;

/** The arguments that count or list the private keys a URI matches, on every token it matches */
const storeKeys = (uri: string): string[] => ['storeutl', '-noout', '-keys', uri];

/**
 * Refuses a URI whose PIN openssl would try on more than one token. pkcs11-provider logs in to every token the URI
 * matches, one after the other, whatever the last one said, so a PIN would cost another token one of its tries. Without
 * the PIN it asks for one for each token it would log in to, naming the slot, and logs in to none: there is no
 * terminal, and nothing on standard input. A slot-id names one slot, so nothing is asked.
 */
async function refuseSeveralTokens(
  step: string,
  { uri, pin, module }: TokenSource,
  run: OpenSSLRun,
  signal: AbortSignal | undefined,
): Promise<void> {
  if (pin === undefined || checkPkcs11Uri(step, 'the PKCS#11 URI', uri).attributes.has('slot-id')) return;
  const { env } = opensslEnvironment(run, undefined, '');
  env.PKCS11_PROVIDER_MODULE = module;
  const [name = '', ...options] = storeKeys(uri);
  const command = { command: run.bin, args: [name, ...PKCS11_PROVIDER, ...options], env, step, name };
  const { out, stderr, code, killedBy } = await runOpenSSL(command, new Uint8Array(), undefined, run, signal);
  // "Enter PIN for PKCS#11 Token (Slot 1 - its description):"
  const slots = new Set(Array.from(stderr.matchAll(/ for PKCS#11 Token \(Slot (\d+) - /g), ([, slot]) => slot));
  if (slots.size > 1) throw new Signer2Error('KEY_BACKEND_FAILED', step, SEVERAL_TOKENS);
  if (slots.size === 1) return;
  // nothing asked for a PIN: the key was found on a token that needs none, or this look failed, and then a run with the
  // PIN could still reach any token
  const found = /^Total found: (\d+)\r?$/m.exec(Buffer.from(out).toString())?.[1];
  if (found !== undefined && found !== '0') return;
  const why =
    found === '0'
      ? 'no token matches the PKCS#11 URI, or none of them has the key'
      : `no token matches the PKCS#11 URI, or openssl couldn't ask them (${firstLine(stderr, uri, code, killedBy)})`;
  throw new Signer2Error(
    'KEY_BACKEND_FAILED',
    step,
    `${why}, so the PIN wasn't used; check the module, the token and the key's id or object, and name the token by token (its label), serial or slot-id`,
  );
}

/**
 * The public key of a key on a PKCS#11 token, as `openssl pkey -pubout` gives it through pkcs11-provider. openssl takes
 * the first key the URI matches, so `openssl storeutl` counts them after: a key nobody chose is refused. Counting
 * second, a wrong PIN has failed already and isn't tried again. Neither command can do both: storeutl never writes a
 * token's public key, and pkey doesn't say that more keys match.
 */
export async function opensslPublicKey(
  source: TokenSource,
  run: OpenSSLRun,
  signal: AbortSignal | undefined,
): Promise<KeyObject> {
  const step = 'read public key with openssl';
  refuseOnWindows(true);
  await refuseSeveralTokens(step, source, run, signal);
  const { uri, pin, module } = source;
  const { env, passin } = opensslEnvironment(run, pin, passinVariable());
  env.PKCS11_PROVIDER_MODULE = module;
  const openssl = ([name = '', ...options]: string[]) => {
    const args = [name, ...PKCS11_PROVIDER, ...passin, ...options];
    return opensslOutput({ command: run.bin, args, env, step, name }, new Uint8Array(), undefined, run, signal, uri);
  };
  const der = await openssl(['pkey', '-in', uri, '-pubout', '-outform', 'DER']);
  const counted = Buffer.from(await openssl(storeKeys(uri))).toString();
  if (!/^Total found: 1\r?$/m.test(counted)) throw new Signer2Error('KEY_BACKEND_FAILED', step, SEVERAL_KEYS);
  return readPublicKey(step, () => createPublicKey({ key: Buffer.from(der), format: 'der', type: 'spki' }));
}

/** openssl's command `name`, run at `step` */
type NamedCommand = OpenSSLCommand & { step: string; name: string };

/** What openssl wrote, and how it ended */
interface OpenSSLResult {
  out: Uint8Array;
  stderr: string;
  code: number | null;
  killedBy: NodeJS.Signals | null;
}

/** Runs openssl and gives what it writes to stdout, or its failure */
async function opensslOutput(
  command: NamedCommand,
  data: Uint8Array,
  pem: string | undefined,
  run: OpenSSLRun,
  signal: AbortSignal | undefined,
  uri: string | undefined,
): Promise<Uint8Array> {
  const { out, stderr, code, killedBy } = await runOpenSSL(command, data, pem, run, signal);
  // pkcs11-provider can crash unloading a module that uses OpenSSL itself (SoftHSM, libkmsp11) after the
  // signature or public key is out, which is verified, or signed with, anyway. Where the host keeps core dumps, the
  // one of that crash holds the process's environment, the PIN included
  if ((code === 0 || killedBy === 'SIGSEGV') && out.length > 0) return out;
  // it asked on its empty standard input, so the token got nothing: "Enter pass phrase for PKCS#11 Token (Slot 1 - …):"
  if (uri !== undefined && /^Enter .* for PKCS#11 Token /m.test(stderr)) {
    throw new Signer2Error(
      'KEY_BACKEND_FAILED',
      command.step,
      command.args.includes('-passin')
        ? "the token asks for the PIN again for this key, which signer2 can't give it; use a key that signs after one login, so not one in a YubiKey's slot 9c"
        : 'the token asks for a PIN, and the key has none; give its pin',
    );
  }
  throw new Signer2Error(
    'KEY_BACKEND_FAILED',
    command.step,
    `openssl ${command.name} failed: ${firstLine(stderr, uri, code, killedBy)}; check the key and its passphrase or PIN`,
  );
}

/** Runs openssl to its end, whatever its exit code; rejects where it can't be started or is stopped */
function runOpenSSL(
  { command, args, env, step }: NamedCommand,
  data: Uint8Array,
  pem: string | undefined,
  run: OpenSSLRun,
  signal: AbortSignal | undefined,
): Promise<OpenSSLResult> {
  const notFound = () =>
    new Signer2Error(
      'OPENSSL_NOT_FOUND',
      step,
      `${run.bin} couldn't be started; install OpenSSL 3.5 or later, or set settings.openssl`,
    );
  return new Promise((resolve, reject) => {
    let child: ChildProcess;
    try {
      child = spawn(command, args, {
        stdio: ['pipe', 'pipe', 'pipe', 'pipe'],
        env,
        windowsHide: true,
        // no controlling terminal: openssl can't stop to ask for a passphrase or PIN on /dev/tty
        detached: process.platform !== 'win32',
      });
    } catch (error) {
      reject(
        new Signer2Error(
          'KEY_BACKEND_FAILED',
          step,
          `couldn't start ${command}: ${(error as Error).message}; check settings.openssl`,
        ),
      );
      return;
    }
    const out: Buffer[] = [];
    let outBytes = 0;
    let stderr = '';
    let failure: Signer2Error | undefined;
    let settled = false;
    const settle = (result: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      result();
    };
    // the call ends at once: a process that left openssl's group can't keep it waiting on the pipes
    const stop = (error: Signer2Error) => {
      failure ??= error;
      kill(child);
      for (const stream of child.stdio) stream?.destroy();
      settle(() => {
        reject(error);
      });
    };
    const timer = setTimeout(() => {
      stop(
        new Signer2Error(
          'TIMEOUT',
          step,
          `openssl didn't finish within ${run.timeout} ms and was stopped; check the token, or raise settings.timeout`,
        ),
      );
    }, run.timeout);
    const onAbort = () => {
      if (signal !== undefined) stop(aborted(step, signal));
    };
    signal?.addEventListener('abort', onAbort, { once: true });
    if (signal?.aborted) onAbort();
    // a signature is a few KiB at most (ML-DSA-87 is 4627 bytes): more means something else is talking
    child.stdout?.on('data', (chunk: Buffer) => {
      outBytes += chunk.length;
      if (outBytes > MAX_OUTPUT) {
        stop(
          new Signer2Error(
            'KEY_BACKEND_FAILED',
            step,
            `openssl wrote more than ${MAX_OUTPUT} bytes; check settings.openssl`,
          ),
        );
      } else out.push(chunk);
    });
    child.stderr?.on('data', (chunk: Buffer) => {
      if (stderr.length < MAX_OUTPUT) stderr += chunk.toString().slice(0, MAX_OUTPUT - stderr.length);
    });
    // openssl may exit before reading everything; its exit status says why
    for (const stream of child.stdio.slice(0, 4)) stream?.on('error', () => undefined);
    child.on('error', (error: NodeJS.ErrnoException) => {
      settle(() => {
        if (!['ENOENT', 'EACCES', 'ENOTDIR', 'EISDIR', 'ENOEXEC', 'EPERM'].includes(error.code ?? '')) {
          reject(new Signer2Error('KEY_BACKEND_FAILED', step, `${error.code ?? 'error'}; check settings.openssl`));
        } else if (command === 'bash') {
          reject(
            new Signer2Error(
              'UNSUPPORTED',
              step,
              "the openssl backend needs bash for the key's pipe, and bash couldn't be started; install bash, or use the software backend",
            ),
          );
        } else if (command === 'sh') {
          reject(
            new Signer2Error(
              'UNSUPPORTED',
              step,
              "the openssl-pkcs11 backend needs sh for the data's pipe, and sh couldn't be started; install it, or use the pkcs11 backend",
            ),
          );
        } else {
          reject(notFound());
        }
      });
    });
    child.on('close', (code, killedBy) => {
      settle(() => {
        if (failure) reject(failure);
        // the shell's exec exits 127 when the binary isn't there and 126 when it can't be run
        else if (['bash', 'sh'].includes(command) && (code === 126 || code === 127)) reject(notFound());
        else {
          // sh gives a signal that ended openssl as an exit code
          const crashed = command === 'sh' && code === SH_SIGSEGV;
          resolve({ out: new Uint8Array(Buffer.concat(out)), stderr, code, killedBy: crashed ? 'SIGSEGV' : killedBy });
        }
      });
    });
    const [stdin, , , key] = child.stdio as unknown as (NodeJS.WritableStream | null)[];
    key?.end(pem ?? '');
    stdin?.end(data);
  });
}

/** openssl's first line names the failure; the key and passphrase never reach stderr, and the URI is left out too */
function firstLine(
  stderr: string,
  uri: string | undefined,
  code: number | null,
  killedBy: NodeJS.Signals | null,
): string {
  const line = stderr
    .split(/\r?\n/)
    .map((text) => text.trim())
    .find((text) => text !== '');
  const text = line ?? killedBy ?? `exit code ${String(code)}`;
  return uri === undefined ? text : text.split(uri).join('the PKCS#11 URI');
}

/** Kills openssl and, on Linux and macOS, everything it started (it runs in its own process group) */
function kill(child: ChildProcess): void {
  if (process.platform !== 'win32' && child.pid !== undefined) {
    try {
      process.kill(-child.pid, 'SIGKILL');
      return;
    } catch {
      // the group is already gone; fall through to the process itself
    }
  }
  child.kill('SIGKILL');
}
