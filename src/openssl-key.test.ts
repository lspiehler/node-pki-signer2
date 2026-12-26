import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { chmod, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, test } from 'node:test';
import type { SignatureChoice } from 'node-pki-schema';
import { Signer2Error } from './errors.ts';
import { opensslCommand, opensslKey, opensslSignatureArgs, type OpenSSLRun } from './openssl-key.ts';

const run: OpenSSLRun = { bin: 'openssl', timeout: 30_000, environment: { SOFTHSM2_CONF: '/tmp/softhsm2.conf' } };
const pss = (key: 'rsa' | 'restricted' | 'restrictedWithParameters'): SignatureChoice => ({
  scheme: 'pss',
  hash: 'sha384',
  key,
});

describe('openssl arguments', () => {
  test('PSS follows the key as cert3 does', () => {
    const salt = ['-sigopt', 'rsa_pss_saltlen:digest', '-sigopt', 'rsa_mgf1_md:sha384'];
    assert.deepEqual(opensslSignatureArgs(pss('rsa'), false), ['-sha384', '-sigopt', 'rsa_padding_mode:pss', ...salt]);
    assert.deepEqual(opensslSignatureArgs(pss('restricted'), false), ['-sha384', ...salt]);
    assert.deepEqual(opensslSignatureArgs(pss('restrictedWithParameters'), false), ['-sha384']);
    // not proven on tokens yet
    assert.equal(opensslSignatureArgs(pss('rsa'), true), undefined);
    assert.equal(opensslSignatureArgs({ scheme: 'pure', type: 'ed25519' }, true), undefined);
    assert.deepEqual(opensslSignatureArgs({ scheme: 'pure', type: 'ed25519' }, false), []);
  });

  test('the secret goes in a one-time variable, never an argument, and nothing else of the caller reaches openssl', () => {
    process.env.SIGNER2_TEST_LEAK = 'leak';
    try {
      const pkcs11 = opensslCommand(
        { pkcs11: { uri: 'pkcs11:token=a', pin: 'the-pin', module: '/m.so' } },
        ['-sha256'],
        run,
        'SIGNER2_PASSIN_AB',
      );
      // openssl may ask for a PIN on standard input, so the data is in a pipe of its own
      assert.equal(pkcs11.command, 'sh');
      assert.match(pkcs11.args[1] ?? '', /\/dev\/fd\/4 4<&0 <\/dev\/null$/);
      assert.deepEqual(pkcs11.args.slice(2, 5), ['sh', 'openssl', 'dgst']);
      assert.deepEqual(pkcs11.args.slice(-2), ['-passin', 'env:SIGNER2_PASSIN_AB']);
      assert.ok(!pkcs11.args.some((arg) => arg.includes('the-pin')));
      assert.equal(pkcs11.env.SIGNER2_PASSIN_AB, 'the-pin');
      assert.equal(pkcs11.env.PKCS11_PROVIDER_MODULE, '/m.so');
      assert.equal(pkcs11.env.SOFTHSM2_CONF, '/tmp/softhsm2.conf');
      assert.equal(pkcs11.env.OPENSSL_CONF, process.platform === 'win32' ? 'NUL' : '/dev/null');
      assert.equal(pkcs11.env.SIGNER2_TEST_LEAK, undefined);
      const allowed = ['PATH', 'Path', 'SystemRoot', 'OPENSSL_CONF', 'PKCS11_PROVIDER_MODULE', 'SOFTHSM2_CONF'];
      assert.deepEqual(
        Object.keys(pkcs11.env).filter((name) => !allowed.includes(name)),
        ['SIGNER2_PASSIN_AB'],
      );
      const pem = opensslCommand({ pem: 'KEY' }, ['-sha256'], run, 'SIGNER2_PASSIN_CD');
      assert.equal(pem.command, 'bash');
      assert.ok(!pem.args.includes('-passin'));
      assert.equal(pem.env.SIGNER2_PASSIN_CD, undefined);
      assert.ok(!pem.args.some((arg) => arg.includes('KEY')));
    } finally {
      delete process.env.SIGNER2_TEST_LEAK;
    }
  });

  test('openssl takes the empty config on this platform, which a config that changes digests would break', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'signer2-conf-'));
    try {
      // a config that asks for FIPS implementations the default provider doesn't have: dgst fails under it
      const breaking = join(dir, 'fips.cnf');
      await writeFile(
        breaking,
        'openssl_conf = openssl_init\n[openssl_init]\nalg_section = evp\n[evp]\ndefault_properties = fips=yes\n',
      );
      const digest = (env: NodeJS.ProcessEnv) =>
        new Promise<string>((resolve, reject) => {
          const child = execFile('openssl', ['dgst', '-sha256', '-hex', '-r'], { env }, (error, stdout, stderr) => {
            if (error) reject(new Error(stderr || error.message));
            else resolve(stdout.split(' ')[0] ?? '');
          });
          // openssl fails under the breaking config before it reads stdin, and writing then fails with EPIPE
          child.stdin?.on('error', () => undefined);
          child.stdin?.end('abc');
        });
      const base = { PATH: process.env.PATH, Path: process.env.Path, SystemRoot: process.env.SystemRoot };
      await assert.rejects(digest({ ...base, OPENSSL_CONF: breaking }), 'the control config breaks dgst');
      // given to the command as if it came from the caller, without changing this process's environment, which
      // tests running beside this one share: signer2's empty config replaces it
      const given = { ...run, environment: { ...run.environment, OPENSSL_CONF: breaking } };
      const { env } = opensslCommand({ pkcs11: { uri: 'pkcs11:token=a', module: '/m.so' } }, [], given, 'X');
      assert.notEqual(env.OPENSSL_CONF, breaking);
      assert.equal(await digest(env), createHash('sha256').update('abc').digest('hex'));
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  test(
    'a token openssl that is not a program is OPENSSL_NOT_FOUND, as on the PEM path',
    { skip: process.platform === 'win32' && 'openssl-pkcs11 is refused on Windows' },
    async () => {
      const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      const dir = await mkdtemp(join(tmpdir(), 'signer2-bin-'));
      try {
        const notProgram = join(dir, 'openssl');
        await writeFile(notProgram, 'not a program');
        for (const bin of [join(dir, 'missing'), notProgram, dir]) {
          const key = opensslKey({ pkcs11: { uri: 'pkcs11:token=a', module: '/m.so' } }, publicKey, 'fix', {
            ...run,
            bin,
          });
          await assert.rejects(
            key.sign(Buffer.from('x'), { scheme: 'ecdsa', hash: 'sha256', hashGiven: false }),
            (error) => {
              assert.ok(error instanceof Signer2Error, String(error));
              assert.equal(error.code, 'OPENSSL_NOT_FOUND', `${bin}: ${error.message}`);
              return true;
            },
          );
        }
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    },
  );
});

describe(
  'openssl runs',
  { skip: process.platform === 'win32' ? 'no PEM keys through openssl on Windows' : false },
  () => {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const source = { pem: privateKey.export({ type: 'pkcs8', format: 'pem' }) as string };
    const choice: SignatureChoice = { scheme: 'pure', type: 'ed25519' };
    const code = (expected: string) => (error: unknown) => {
      assert.ok(error instanceof Signer2Error, String(error));
      assert.equal(error.code, expected, error.message);
      assert.equal(error.step, 'sign with openssl');
      return true;
    };

    test('stops at the timeout and when the caller aborts', async () => {
      const slow = { ...run, timeout: 1 };
      await assert.rejects(opensslKey(source, publicKey, 'fix', slow).sign(Buffer.from('x'), choice), code('TIMEOUT'));
      const controller = new AbortController();
      const signing = opensslKey(source, publicKey, 'fix', run).sign(Buffer.from('x'), choice, {
        signal: controller.signal,
      });
      controller.abort(new Error('the reason'));
      await assert.rejects(signing, (error: Error) => {
        assert.equal(error.message, 'sign with openssl: stopped by the caller');
        assert.equal((error.cause as Error).message, 'the reason');
        return code('ABORTED')(error);
      });
    });

    test("the timeout ends the call even when a process left openssl's group, and output is capped", async () => {
      const dir = await mkdtemp(join(tmpdir(), 'signer2-fake-'));
      try {
        const escape = join(dir, 'escape');
        await writeFile(escape, '#!/bin/sh\nsetsid sleep 8 &\nsleep 300\n');
        const chatty = join(dir, 'chatty');
        await writeFile(chatty, '#!/bin/sh\nhead -c 200000 /dev/zero\nhead -c 200000 /dev/zero >&2\nsleep 300\n');
        await Promise.all([chmod(escape, 0o755), chmod(chatty, 0o755)]);
        const started = Date.now();
        await assert.rejects(
          opensslKey(source, publicKey, 'fix', { ...run, bin: escape, timeout: 300 }).sign(Buffer.from('x'), choice),
          code('TIMEOUT'),
        );
        assert.ok(Date.now() - started < 3000, `took ${Date.now() - started} ms`);
        await assert.rejects(
          opensslKey(source, publicKey, 'fix', { ...run, bin: chatty }).sign(Buffer.from('x'), choice),
          (error) => {
            code('KEY_BACKEND_FAILED')(error);
            assert.match((error as Error).message, /more than 65536 bytes/);
            return true;
          },
        );
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    });

    test('a binary that is missing or not a program is OPENSSL_NOT_FOUND', async () => {
      for (const bin of ['/nonexistent/openssl', '/etc/hostname', 'no-such-openssl']) {
        await assert.rejects(
          opensslKey(source, publicKey, 'fix', { ...run, bin }).sign(Buffer.from('x'), choice),
          code('OPENSSL_NOT_FOUND'),
          bin,
        );
      }
    });
  },
);
