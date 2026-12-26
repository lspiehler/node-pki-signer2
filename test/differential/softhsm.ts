// A SoftHSM token for the PKCS#11 backends' tests, in a temporary directory (copied from node-pki-signer): the test
// keys are imported into it, so the token backends and the software backend sign with the same key.
import { execFile } from 'node:child_process';
import { randomBytes, type KeyObject } from 'node:crypto';
import { access, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import type { Pkcs11Key } from '../../src/pkcs11-reference.ts';

const run = promisify(execFile);

const modulePaths = ['/usr/lib/softhsm/libsofthsm2.so', '/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so'];
const providerPath = '/usr/lib/x86_64-linux-gnu/ossl-modules/pkcs11.so';

/** The SoftHSM module, or why the PKCS#11 tests can't run here. */
export async function findSoftHSM(): Promise<{ modulePath: string } | { missing: string }> {
  for (const modulePath of modulePaths) {
    try {
      await access(modulePath);
      await access(providerPath);
      return { modulePath };
    } catch {
      // try the next path
    }
  }
  return { missing: `SoftHSM (${modulePaths.join(' or ')}) and pkcs11-provider (${providerPath})` };
}

export interface Token {
  /** imports a private key once and returns its reference */
  importKey(key: KeyObject): Promise<Pkcs11Key>;
  /** imports a private key under this CKA_LABEL and CKA_ID, which other keys may share */
  importAs(key: KeyObject, label: string, id: Uint8Array): Promise<void>;
  /** initializes one more token beside this one, for the same module, with a PIN of its own */
  another(label: string): Promise<{ pin: string; importAs: Token['importAs'] }>;
  pin: string;
  /** what openssl-pkcs11's child needs to find the token: SoftHSM reads its config from SOFTHSM2_CONF */
  environment: Record<string, string>;
  remove(): Promise<void>;
}

/** Initializes a token; sets SOFTHSM2_CONF for this process, so call it before loading SoftHSM. */
export async function createToken(modulePath: string): Promise<Token> {
  const dir = await mkdtemp(join(tmpdir(), 'pki-signer-softhsm-'));
  await mkdir(join(dir, 'tokens'));
  await writeFile(join(dir, 'softhsm2.conf'), `directories.tokendir = ${join(dir, 'tokens')}\nlog.level = ERROR\n`);
  process.env.SOFTHSM2_CONF = join(dir, 'softhsm2.conf');
  const initialize = async (label: string): Promise<string> => {
    const pin = randomBytes(6).toString('hex');
    await run('softhsm2-util', ['--init-token', '--free', '--label', label, '--pin', pin, '--so-pin', pin]);
    return pin;
  };
  const label = 'signer-test';
  const pin = await initialize(label);
  const imported = new Map<KeyObject, Promise<Pkcs11Key>>();
  let queue = Promise.resolve();
  const importTo = async (
    [token, pin]: [string, string],
    privateKey: KeyObject,
    object: string,
    id: Uint8Array,
  ): Promise<void> => {
    const file = join(dir, 'import.pem');
    // softhsm2-util reads only files: a throwaway test key, removed once imported
    const key = privateKey.export({ type: 'pkcs8', format: 'pem' });
    // softhsm2-util writes the token's files, so one import at a time
    const done = queue.then(async () => {
      try {
        await writeFile(file, key, { mode: 0o600 });
        await run('softhsm2-util', [
          ...['--import', file, '--token', token],
          ...['--label', object, '--id', Buffer.from(id).toString('hex'), '--pin', pin],
        ]);
      } finally {
        await rm(file, { force: true });
      }
    });
    queue = done.catch(() => undefined);
    return done;
  };
  const importAs: Token['importAs'] = (key, object, id) => importTo([label, pin], key, object, id);
  return {
    pin,
    environment: { SOFTHSM2_CONF: join(dir, 'softhsm2.conf') },
    importAs,
    async another(label) {
      const pin = await initialize(label);
      return { pin, importAs: (key, object, id) => importTo([label, pin], key, object, id) };
    },
    importKey(privateKey) {
      let ref = imported.get(privateKey);
      if (!ref) {
        const number = imported.size + 1;
        const id = number.toString(16).padStart(2, '0');
        ref = importAs(privateKey, `ca${id}`, Uint8Array.of(number)).then(() => ({
          uri: `pkcs11:token=${label};id=%${id};type=private`,
          pin,
          module: modulePath,
        }));
        imported.set(privateKey, ref);
      }
      return ref;
    },
    remove: () => rm(dir, { recursive: true, force: true }),
  };
}
