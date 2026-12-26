// Signs a digest that is already made, as a cloud key service does, for the stand-in clients: node:crypto can only make
// the digest itself.
import type { KeyObject } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { opensslRun } from '../parse/helpers.ts';

/** The signature `openssl pkeyutl` makes of the digest, with more `-pkeyopt` options where the scheme needs them */
export async function signDigest(
  key: KeyObject,
  hash: string,
  digest: Uint8Array,
  options: readonly string[] = [],
): Promise<Uint8Array> {
  const dir = await mkdtemp(join(tmpdir(), 'signer2-digest-'));
  try {
    await writeFile(join(dir, 'key.pem'), key.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
    const pkeyopts = [`digest:${hash}`, ...options].flatMap((option) => ['-pkeyopt', option]);
    const args = ['pkeyutl', '-sign', '-inkey', join(dir, 'key.pem'), ...pkeyopts];
    const { code, stdout, stderr } = await opensslRun(args, digest);
    if (code !== 0) throw new Error(`3 INVALID_ARGUMENT: ${stderr}`);
    return new Uint8Array(stdout);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}
