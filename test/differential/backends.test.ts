// Every key backend signs the same bytes with the same key as the software backend: the signatures verify, and where
// the signature is deterministic (RSA PKCS #1 v1.5, Ed25519) they are the same bytes. PKCS#11 keys live on a SoftHSM
// token, signed through pkcs11js and through openssl with pkcs11-provider. KMS keys are signed by a stand-in client
// (fake-google-kms.ts), so this checks the requests and signatures, not Google's service.
import assert from 'node:assert/strict';
import { createPublicKey, randomBytes, type KeyObject } from 'node:crypto';
import { copyFile, mkdtemp, rm, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import type { SignatureChoice } from 'node-pki-schema';
import type * as Pkcs11js from 'pkcs11js';
import {
  Pkcs11Sessions,
  openSigningKey,
  type Backend,
  type GoogleKmsClient,
  type SigningKey,
} from '../../src/index.ts';
import { GOOGLE_KMS_PROVEN, googleKmsKey } from '../../src/google-kms-key.ts';
import { REFUSED_PIN_MEMORY_MS } from '../../src/pkcs11-key.ts';
import { verifySignature } from '../../src/signature.ts';
import { isDeterministic } from './compare.ts';
import { FakeGoogleKms, googleKmsSupports } from './fake-google-kms.ts';
import { SIGNING_CASES, choiceFor, otherKey, pem, testKey, type KeyKind } from './keys.ts';
import { rejectsWith } from './refusals.ts';
import { createToken, findSoftHSM, type Token } from './softhsm.ts';

type Pkcs11Module = typeof Pkcs11js;

const data = randomBytes(300);

async function signs(key: SigningKey, choice: SignatureChoice, privateKey: KeyObject): Promise<Uint8Array> {
  const signature = await key.sign(data, choice);
  assert.ok(await verifySignature(data, signature, choice, createPublicKey(privateKey)), 'the signature verifies');
  return signature;
}

async function software(privateKey: KeyObject): Promise<SigningKey> {
  return openSigningKey('test', 'key', { pem: pem(privateKey) }, { backends: ['software'] });
}

const posix = process.platform === 'win32' ? 'openssl takes no PEM key on Windows' : false;

describe('software and openssl backends', { skip: posix }, () => {
  for (const c of SIGNING_CASES) {
    test(c.name, async () => {
      const privateKey = await testKey(c.kind);
      const choice = choiceFor(privateKey, c.signature);
      const openssl = await openSigningKey('test', 'key', { pem: pem(privateKey) }, { backends: ['openssl'] });
      assert.equal(openssl.backend, 'openssl');
      const [mine, theirs] = [
        await signs(await software(privateKey), choice, privateKey),
        await signs(openssl, choice, privateKey),
      ];
      if (isDeterministic(choice)) assert.deepEqual(theirs, mine, 'the same signature');
    });
  }

  test('an encrypted key goes to openssl with any passphrase the schema takes', async () => {
    const privateKey = await testKey('EC-P256');
    for (const passphrase of ['simple', 'ab\ncd', '\nabc', 'abc\r', 'a\tb', 'x'.repeat(1024), 'ünïcödé']) {
      const encrypted = privateKey.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase });
      const key = await openSigningKey(
        'test',
        'key',
        { pem: String(encrypted), passphrase },
        { backends: ['openssl'] },
      );
      await signs(key, choiceFor(privateKey, {}), privateKey);
    }
  });

  test('a missing openssl is OPENSSL_NOT_FOUND, and the message never holds the key', async () => {
    const privateKey = await testKey('ED25519');
    const key = await openSigningKey(
      'test',
      'key',
      { pem: pem(privateKey) },
      { backends: ['openssl'], openssl: '/nonexistent/openssl' },
    );
    await assert.rejects(key.sign(data, choiceFor(privateKey, {})), (error) => {
      rejectsWith('OPENSSL_NOT_FOUND', 'sign with openssl')(error);
      assert.ok(!(error as Error).message.includes('PRIVATE KEY'));
      return true;
    });
  });
});

describe('software backend on every platform', () => {
  for (const c of SIGNING_CASES) {
    test(c.name, async () => {
      const privateKey = await testKey(c.kind);
      await signs(await software(privateKey), choiceFor(privateKey, c.signature), privateKey);
    });
  }
});

// SoftHSM and pkcs11-provider are in the CI image; elsewhere the PKCS#11 tests need them installed
const softhsm = await findSoftHSM();
const skip = 'missing' in softhsm && !process.env.CI ? `needs ${softhsm.missing}` : false;

// what SoftHSM 2.6 signs: RSA with PKCS #1 v1.5 and ECDSA
const TOKEN_CASES = SIGNING_CASES.filter(
  (c) => ['RSA-2048', 'EC-P256', 'EC-P384', 'EC-P521'].includes(c.kind) && c.signature.padding !== 'pss',
);

describe('PKCS#11 backends', { skip: process.platform === 'win32' ? 'no SoftHSM on Windows' : skip }, () => {
  let token: Token;
  let modulePath: string;
  const sessions = new Pkcs11Sessions();
  let pkcs11js: Pkcs11Module;
  // every C_Login pkcs11js makes in this process, by PIN, to prove a wrong PIN goes to the token once
  const logins: string[] = [];

  before(async () => {
    if ('missing' in softhsm) throw new Error(`needs ${softhsm.missing}`);
    modulePath = softhsm.modulePath;
    token = await createToken(modulePath);
    pkcs11js = ((await import('pkcs11js')) as { default: Pkcs11Module }).default;
    const prototype = pkcs11js.PKCS11.prototype as unknown as Record<string, (...args: unknown[]) => unknown>;
    const login = prototype.C_Login;
    assert.ok(login);
    prototype.C_Login = function (this: unknown, ...args: unknown[]) {
      logins.push(String(args[2]));
      return login.apply(this, args);
    };
  });
  after(async () => {
    await sessions.close();
    await token.remove();
  });

  const settings = (backend: Backend | Backend[]) => ({
    backends: Array.isArray(backend) ? backend : [backend],
    pkcs11: sessions,
    environment: token.environment,
  });

  async function onToken(
    kind: KeyKind,
    backend: Backend | Backend[],
    pin?: string | null,
  ): Promise<{ key: SigningKey; privateKey: KeyObject }> {
    const privateKey = await testKey(kind);
    const ref = await token.importKey(privateKey);
    const expected = { publicKey: createPublicKey(privateKey), from: 'ca.certificate' };
    const pkcs11 = pin === undefined ? ref : pin === null ? { uri: ref.uri, module: ref.module } : { ...ref, pin };
    const key = await openSigningKey('test', 'ca.key', { pkcs11 }, settings(backend), expected);
    if (!Array.isArray(backend)) assert.equal(key.backend, backend);
    return { key, privateKey };
  }

  // one case at a time: several processes using a SoftHSM token at once sometimes don't find its keys
  // (node-pki-signer ADR 0003)
  for (const backend of ['pkcs11', 'openssl-pkcs11'] as const) {
    describe(backend, () => {
      for (const c of TOKEN_CASES) {
        test(c.name, async () => {
          const { key, privateKey } = await onToken(c.kind, backend);
          const choice = choiceFor(privateKey, c.signature);
          const signature = await signs(key, choice, privateKey);
          if (isDeterministic(choice)) {
            assert.deepEqual(
              signature,
              await signs(await software(privateKey), choice, privateKey),
              'the same signature',
            );
          }
        });
      }

      test('refuses PSS and a choice made for another key, without signing', async () => {
        const { key, privateKey } = await onToken('RSA-2048', backend);
        const step = backend === 'pkcs11' ? 'PKCS#11 sign' : 'sign with openssl';
        await assert.rejects(
          key.sign(data, choiceFor(privateKey, { padding: 'pss' })),
          rejectsWith('UNSUPPORTED', step),
        );
        await assert.rejects(key.sign(data, { scheme: 'pure', type: 'ed25519' }), rejectsWith('UNSUPPORTED', 'sign'));
      });

      test("refuses a token key that isn't the expected one", async () => {
        const privateKey = await testKey('RSA-2048');
        const wrong = await token.importKey(await otherKey('RSA-2048'));
        const expected = { publicKey: createPublicKey(privateKey), from: 'ca.certificate' };
        const key = await openSigningKey('test', 'ca.key', { pkcs11: wrong }, settings(backend), expected);
        await assert.rejects(key.sign(data, choiceFor(privateKey, {})), (error) => {
          rejectsWith('SIGNATURE_MISMATCH', 'verify signature')(error);
          assert.match((error as Error).message, /check that ca\.key is the key of ca\.certificate/);
          return true;
        });
      });

      test('a token that matches nothing fails at its step, without the URI in the message', async () => {
        const privateKey = await testKey('EC-P256');
        const ref = await token.importKey(privateKey);
        const expected = { publicKey: createPublicKey(privateKey), from: 'ca.certificate' };
        const missing = { ...ref, uri: 'pkcs11:token=no-such-token;id=%01;type=private' };
        const opening = openSigningKey('test', 'ca.key', { pkcs11: missing }, settings(backend), expected);
        if (backend === 'pkcs11') {
          await assert.rejects(opening, rejectsWith('KEY_BACKEND_FAILED', 'find PKCS#11 token'));
          return;
        }
        await assert.rejects((await opening).sign(data, choiceFor(privateKey, {})), (error) => {
          rejectsWith('KEY_BACKEND_FAILED', 'sign with openssl')(error);
          assert.ok(!(error as Error).message.includes('no-such-token'), (error as Error).message);
          return true;
        });
      });
    });
  }

  test('a wrong PIN goes to the token once, is refused again without C_Login, and never falls back', async () => {
    const wrongPin = 'wrong-pin-0000';
    const { key, privateKey } = await onToken('EC-P256', 'pkcs11');
    for (let attempt = 0; attempt < 3; attempt++) {
      await assert.rejects(onToken('EC-P256', ['pkcs11', 'openssl-pkcs11'], wrongPin), (error) => {
        rejectsWith('KEY_BACKEND_FAILED', 'PKCS#11 login')(error);
        assert.match((error as Error).message, attempt === 0 ? /CKR_PIN_INCORRECT/ : /refused this PIN before/);
        assert.ok(!(error as Error).message.includes(wrongPin));
        assert.ok(!(error as Error).message.includes(token.pin));
        return true;
      });
    }
    assert.equal(logins.filter((pin) => pin === wrongPin).length, 1);
    // the key opened with the right PIN still signs, logging in again after the one wrong try
    await signs(key, choiceFor(privateKey, {}), privateKey);
    const again = await onToken('EC-P256', 'pkcs11');
    await signs(again.key, choiceFor(privateKey, {}), privateKey);
  });

  test('logs in again once when something else logged the token out, then signs', async () => {
    const { key, privateKey } = await onToken('RSA-2048', 'pkcs11');
    await signs(key, choiceFor(privateKey, {}), privateKey);
    // a second handle on the same module, as another library in the process would hold, logs the token out
    const other = new pkcs11js.PKCS11();
    other.load(modulePath);
    try {
      other.C_Initialize();
    } catch {
      // already initialized by signer2, as expected
    }
    const slot = other.C_GetSlotList(true).find((s) => other.C_GetTokenInfo(s).label.trim() === 'signer-test');
    assert.ok(slot);
    const session = other.C_OpenSession(slot, pkcs11js.CKF_SERIAL_SESSION);
    other.C_Logout(session);
    other.C_CloseSession(session);
    const counted = logins.length;
    await signs(key, choiceFor(privateKey, {}), privateKey);
    assert.equal(logins.length, counted + 1, 'one login again');
  });

  test('openssl-pkcs11: a wrong PIN or none fails cleanly and never repeats the PIN', async () => {
    const wrongPin = 'wrong-pin-0001';
    for (const pin of [wrongPin, null]) {
      const { key, privateKey } = await onToken('EC-P256', 'openssl-pkcs11', pin);
      await assert.rejects(key.sign(data, choiceFor(privateKey, {})), (error) => {
        rejectsWith('KEY_BACKEND_FAILED', 'sign with openssl')(error);
        assert.ok(!(error as Error).message.includes(wrongPin));
        assert.ok(!(error as Error).message.includes(token.pin));
        return true;
      });
    }
  });

  // a copy of the module, so a Pkcs11Sessions can be its only user and really finalize and unload it
  async function ownModule(): Promise<{ path: string; link: string }> {
    const dir = await mkdtemp(join(tmpdir(), 'signer2-module-'));
    copies.push(dir);
    const path = join(dir, 'libsofthsm2-copy.so');
    await copyFile(modulePath, path);
    const link = join(dir, 'link.so');
    await symlink(path, link);
    return { path, link };
  }
  const copies: string[] = [];
  after(async () => {
    for (const dir of copies) await rm(dir, { recursive: true, force: true });
  });

  async function openOn(sessions: Pkcs11Sessions, module: string, privateKey: KeyObject): Promise<SigningKey> {
    const ref = await token.importKey(privateKey);
    const expected = { publicKey: createPublicKey(privateKey), from: 'ca.certificate' };
    return openSigningKey(
      'test',
      'ca.key',
      { pkcs11: { ...ref, module } },
      { backends: ['pkcs11'], pkcs11: sessions },
      expected,
    );
  }

  test('closing waits for the signatures running, then unloads, and keys of closed sessions refuse to sign', async () => {
    const { path } = await ownModule();
    const own = new Pkcs11Sessions();
    const privateKey = await testKey('RSA-2048');
    const key = await openOn(own, path, privateKey);
    const running = Array.from({ length: 8 }, () => key.sign(data, choiceFor(privateKey, {})));
    await own.close();
    // every signature started before close() finished, with a signature that verifies
    for (const signature of await Promise.all(running)) {
      assert.ok(await verifySignature(data, signature, choiceFor(privateKey, {}), createPublicKey(privateKey)));
    }
    await assert.rejects(key.sign(data, choiceFor(privateKey, {})), (error) => {
      rejectsWith('KEY_BACKEND_FAILED', 'PKCS#11 sign')(error);
      assert.match((error as Error).message, /these Pkcs11Sessions were closed/);
      return true;
    });
    // the module was finalized and unloaded: a new Pkcs11Sessions loads it afresh and signs
    const again = new Pkcs11Sessions();
    await signs(await openOn(again, path, privateKey), choiceFor(privateKey, {}), privateKey);
    await again.close();
  });

  test('an open while the last user closes the module waits, then loads it afresh', async () => {
    const { path } = await ownModule();
    const privateKey = await testKey('EC-P256');
    const first = new Pkcs11Sessions();
    const key = await openOn(first, path, privateKey);
    const running = Array.from({ length: 8 }, () => key.sign(data, choiceFor(privateKey, {})));
    const closing = first.close();
    const second = new Pkcs11Sessions();
    const opening = openOn(second, path, privateKey);
    await closing;
    await Promise.all(running);
    await signs(await opening, choiceFor(privateKey, {}), privateKey);
    // and later instances still find the module initialized
    const third = new Pkcs11Sessions();
    await signs(await openOn(third, path, privateKey), choiceFor(privateKey, {}), privateKey);
    await Promise.all([second.close(), third.close()]);
  });

  test('two spellings of one module path share one entry, so closing one user leaves the other signing', async () => {
    const { path, link } = await ownModule();
    const privateKey = await testKey('EC-P256');
    const [a, b] = [new Pkcs11Sessions(), new Pkcs11Sessions()];
    await openOn(a, path, privateKey);
    const keyB = await openOn(b, link, privateKey);
    await a.close();
    await signs(keyB, choiceFor(privateKey, {}), privateKey);
    await b.close();
  });

  test('a refused PIN is asked again after the time limit', async (t) => {
    const wrongPin = 'wrong-pin-0002';
    const asked = () => logins.filter((pin) => pin === wrongPin).length;
    const tryWrong = () =>
      assert.rejects(onToken('EC-P256', 'pkcs11', wrongPin), rejectsWith('KEY_BACKEND_FAILED', 'PKCS#11 login'));
    await tryWrong();
    await tryWrong();
    assert.equal(asked(), 1);
    t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
    t.mock.timers.tick(REFUSED_PIN_MEMORY_MS + 1);
    await tryWrong();
    assert.equal(asked(), 2);
    t.mock.timers.reset();
  });
});

describe('google-kms backend (stand-in client)', () => {
  const kms = new FakeGoogleKms();
  const settings = { backends: ['google-kms'] as Backend[], googleKms: () => Promise.resolve(kms) };
  const fix = 'check that ca.key is the key of ca.certificate';

  async function onGoogleKms(kind: KeyKind): Promise<{ key: SigningKey; privateKey: KeyObject; keyVersion: string }> {
    const privateKey = await testKey(kind);
    const keyVersion = kms.add(privateKey);
    const expected = { publicKey: createPublicKey(privateKey), from: 'ca.certificate' };
    return {
      key: await openSigningKey('test', 'ca.key', { googleKms: { keyVersion } }, settings, expected),
      privateKey,
      keyVersion,
    };
  }

  test('RSA PKCS #1 sha256, the one kind tested against Google, signs as the software backend does', async () => {
    const { key, privateKey, keyVersion } = await onGoogleKms('RSA-2048');
    const choice = choiceFor(privateKey, {});
    assert.deepEqual(await signs(key, choice, privateKey), await signs(await software(privateKey), choice, privateKey));
    assert.deepEqual(kms.requests.at(-1), { name: keyVersion, digest: 'sha256' });
  });

  test('refuses every other kind without asking KMS', async () => {
    for (const c of SIGNING_CASES) {
      const { key, privateKey } = await onGoogleKms(c.kind);
      const choice = choiceFor(privateKey, c.signature);
      if (GOOGLE_KMS_PROVEN(choice)) continue;
      const asked = kms.requests.length;
      await assert.rejects(
        key.sign(data, choice),
        rejectsWith('UNSUPPORTED', 'Google Cloud KMS asymmetricSign'),
        c.name,
      );
      assert.equal(kms.requests.length, asked, c.name);
    }
  });

  // the code paths for the kinds not proven yet, so they are ready when a live test passes
  for (const c of SIGNING_CASES.filter((c) => c.signature.padding !== 'pss' && !c.kind.startsWith('RSA-PSS'))) {
    test(`digests and messages as KMS takes them: ${c.name}`, async (t) => {
      const privateKey = await testKey(c.kind);
      const choice = choiceFor(privateKey, c.signature);
      const hash = choice.scheme === 'pkcs1' || choice.scheme === 'ecdsa' ? choice.hash : null;
      if (!googleKmsSupports(privateKey.asymmetricKeyType ?? '', privateKey.asymmetricKeyDetails?.namedCurve, hash)) {
        t.skip('KMS has no such key');
        return;
      }
      const key = googleKmsKey(kms, kms.add(privateKey), createPublicKey(privateKey), fix, 30_000, () => true);
      await signs(key, choice, privateKey);
    });
  }

  test('passes KMS refusals on', async () => {
    const privateKey = await testKey('EC-P256');
    const key = googleKmsKey(kms, kms.add(privateKey), createPublicKey(privateKey), fix, 30_000, () => true);
    await assert.rejects(key.sign(data, choiceFor(privateKey, { hash: 'sha384' })), (error) => {
      rejectsWith('KEY_BACKEND_FAILED', 'Google Cloud KMS asymmetricSign')(error);
      assert.match((error as Error).message, /3 INVALID_ARGUMENT/);
      return true;
    });
  });

  test("refuses a KMS key that isn't the expected one, even through googleKmsKey itself", async () => {
    const privateKey = await testKey('RSA-2048');
    const keyVersion = kms.add(await otherKey('RSA-2048'));
    const expected = { publicKey: createPublicKey(privateKey), from: 'ca.certificate' };
    const key = await openSigningKey('test', 'ca.key', { googleKms: { keyVersion } }, settings, expected);
    await assert.rejects(
      key.sign(data, choiceFor(privateKey, {})),
      rejectsWith('SIGNATURE_MISMATCH', 'verify signature'),
    );
    const direct = googleKmsKey(kms, keyVersion, createPublicKey(privateKey), fix, 30_000);
    await assert.rejects(
      direct.sign(data, choiceFor(privateKey, {})),
      rejectsWith('SIGNATURE_MISMATCH', 'verify signature'),
    );
  });

  test('takes a base64 signature, refuses an empty one, passes the deadline, stops on timeout and abort', async () => {
    const privateKey = await testKey('RSA-2048');
    const publicKey = createPublicKey(privateKey);
    const choice = choiceFor(privateKey, {});
    const real = await signs(await software(privateKey), choice, privateKey);
    const timeouts: (number | undefined)[] = [];
    const answering = (signature: Uint8Array | string | null): Pick<GoogleKmsClient, 'asymmetricSign'> => ({
      asymmetricSign: (_request, options) => {
        timeouts.push(options?.timeout);
        return Promise.resolve([{ signature }]);
      },
    });
    const name = 'projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1';
    const base64 = Buffer.from(real).toString('base64');
    assert.deepEqual(await googleKmsKey(answering(base64), name, publicKey, fix, 1234).sign(data, choice), real);
    assert.deepEqual(timeouts, [1234]);
    for (const empty of [null, '', new Uint8Array()]) {
      await assert.rejects(
        googleKmsKey(answering(empty), name, publicKey, fix, 1234).sign(data, choice),
        rejectsWith('KEY_BACKEND_FAILED', 'Google Cloud KMS asymmetricSign'),
      );
    }
    const silent: Pick<GoogleKmsClient, 'asymmetricSign'> = { asymmetricSign: () => new Promise(() => undefined) };
    await assert.rejects(
      googleKmsKey(silent, name, publicKey, fix, 50).sign(data, choice),
      rejectsWith('TIMEOUT', 'Google Cloud KMS asymmetricSign'),
    );
    const controller = new AbortController();
    const stopped = googleKmsKey(silent, name, publicKey, fix, 30_000).sign(data, choice, {
      signal: controller.signal,
    });
    controller.abort(new Error('the reason'));
    await assert.rejects(stopped, (error: Error) => {
      rejectsWith('ABORTED', 'Google Cloud KMS asymmetricSign', /: stopped by the caller$/)(error);
      assert.equal((error.cause as Error).message, 'the reason');
      return true;
    });
    await assert.rejects(
      googleKmsKey(silent, name, publicKey, fix, 30_000).sign(data, choice, { signal: AbortSignal.abort() }),
      rejectsWith('ABORTED', 'sign with google-kms', /^sign with google-kms: stopped by the caller$/),
    );
  });
});
