// key.generate with a stand-in for node:crypto's generateKeyPair, which never finishes until the test says so: an
// abort that only took effect once the key was done would hang these tests instead of passing them.
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import type { KeyAlgorithm } from 'node-pki-schema';
import { Signer2Error } from './errors.ts';
import { RSA_AT_ONCE, keysWith, type Encodings, type KeyPair } from './key.ts';

interface Pending {
  algorithm: KeyAlgorithm;
  encodings: Encodings;
  finish(): void;
  fail(error: unknown): void;
}

/** A generator that records each key it is asked for and makes it only when the test finishes it */
function standIn(): { started: Pending[]; keys: ReturnType<typeof keysWith> } {
  const started: Pending[] = [];
  const keys = keysWith(
    (algorithm, encodings) =>
      new Promise<KeyPair>((resolve, reject) => {
        started.push({
          algorithm,
          encodings,
          finish: () => {
            resolve({ privateKey: 'private', publicKey: 'public' });
          },
          fail: reject,
        });
      }),
  );
  return { started, keys };
}

const tick = () => new Promise((resolve) => setImmediate(resolve));

async function rejection(promise: Promise<unknown>): Promise<Signer2Error> {
  const error = await promise.then(
    () => assert.fail('expected a rejection'),
    (caught: unknown) => caught,
  );
  assert.ok(error instanceof Signer2Error, String(error));
  return error;
}

const RSA = { algorithm: 'RSA', bits: 4096 } as const;

describe('key.generate: aborting and the RSA queue', () => {
  test('an abort while the key is being made rejects at once, with the reason, though the key is not done', async () => {
    const { started, keys } = standIn();
    const controller = new AbortController();
    const making = keys.generate({ algorithm: 'ED25519', signal: controller.signal });
    await tick();
    assert.equal(started.length, 1);
    const reason = new Error('timed out');
    controller.abort(reason);
    const error = await rejection(making);
    assert.equal(error.code, 'ABORTED');
    assert.equal(error.message, 'generate key: stopped by the caller');
    assert.equal(error.cause, reason);
    // the key finishing later changes nothing, and its failure goes nowhere
    started[0]?.fail(new Error('late'));
    await tick();
  });

  test(`makes ${RSA_AT_ONCE} RSA keys at once; the next waits and starts when one is done`, async () => {
    const { started, keys } = standIn();
    const first = keys.generate(RSA);
    const second = keys.generate(RSA);
    const third = keys.generate(RSA);
    await tick();
    assert.equal(started.length, RSA_AT_ONCE);
    // other key types don't wait behind RSA
    const ec = keys.generate({ algorithm: 'EC', curve: 'P-256' });
    await tick();
    assert.equal(started.length, RSA_AT_ONCE + 1);
    started[RSA_AT_ONCE]?.finish();
    assert.deepEqual(await ec, { privateKey: 'private', publicKey: 'public' });
    started[0]?.finish();
    await first;
    await tick();
    assert.equal(started.length, RSA_AT_ONCE + 2, 'the third starts');
    started[1]?.finish();
    started[3]?.finish();
    await Promise.all([second, third]);
  });

  test('a call aborted while it waits leaves the queue and never starts a key', async () => {
    const { started, keys } = standIn();
    const running = [keys.generate(RSA), keys.generate(RSA)];
    const controller = new AbortController();
    const waiting = keys.generate({ ...RSA, signal: controller.signal });
    const after = keys.generate(RSA);
    await tick();
    controller.abort();
    assert.equal((await rejection(waiting)).code, 'ABORTED');
    started[0]?.finish();
    await tick();
    // the place went to the call after it: the aborted one never reached the generator
    assert.equal(started.length, 3);
    started[1]?.finish();
    started[2]?.finish();
    await Promise.all([...running, after]);
    assert.equal(started.length, 3);
  });

  test('a signal already aborted starts no key, RSA or not', async () => {
    const { started, keys } = standIn();
    for (const algorithm of [RSA, { algorithm: 'ED25519' } as const]) {
      assert.equal((await rejection(keys.generate({ ...algorithm, signal: AbortSignal.abort() }))).code, 'ABORTED');
    }
    await tick();
    assert.equal(started.length, 0);
  });

  test("a waiting call leaves the queue on abort even when its signal's own addEventListener does nothing", async () => {
    const { started, keys } = standIn();
    const running = [keys.generate(RSA), keys.generate(RSA)];
    const controller = new AbortController();
    Object.defineProperty(controller.signal, 'addEventListener', { value: () => undefined });
    const waiting = keys.generate({ ...RSA, signal: controller.signal });
    const after = keys.generate(RSA);
    await tick();
    controller.abort();
    assert.equal((await rejection(waiting)).code, 'ABORTED');
    started[0]?.finish();
    await tick();
    // the place went to the call after it
    assert.equal(started.length, 3);
    started[1]?.finish();
    started[2]?.finish();
    await Promise.all([...running, after]);
  });

  test('an aborted RSA key keeps its place until it is done, since its thread is still busy', async () => {
    const { started, keys } = standIn();
    const controller = new AbortController();
    const aborted = keys.generate({ ...RSA, signal: controller.signal });
    const other = keys.generate(RSA);
    const waiting = keys.generate(RSA);
    await tick();
    controller.abort();
    assert.equal((await rejection(aborted)).code, 'ABORTED');
    await tick();
    assert.equal(started.length, RSA_AT_ONCE, 'the aborted key still holds its place');
    started[0]?.finish();
    await tick();
    assert.equal(started.length, RSA_AT_ONCE + 1);
    started[1]?.finish();
    started[2]?.finish();
    await Promise.all([other, waiting]);
  });

  test("node:crypto's failure is KEY_BACKEND_FAILED with its code only, never its message", async () => {
    const { started, keys } = standIn();
    const making = keys.generate({ algorithm: 'ML-DSA-65', passphrase: 'the passphrase' });
    await tick();
    started[0]?.fail(Object.assign(new Error('bad options: the passphrase'), { code: 'ERR_OSSL_TEST' }));
    const error = await rejection(making);
    assert.equal(error.code, 'KEY_BACKEND_FAILED');
    assert.equal(
      error.message,
      "generate key: node:crypto couldn't generate the key (ERR_OSSL_TEST); check that this Node.js build supports ML-DSA-65 keys",
    );
    assert.ok(!('cause' in error));
    const thrown = keysWith(() => {
      throw new Error('thrown at once');
    });
    const sync = await rejection(thrown.generate({ algorithm: 'ED25519' }));
    assert.equal(sync.code, 'KEY_BACKEND_FAILED');
    // node-pki-schema's errorCode: 'error' where there is no code node:crypto writes
    assert.equal(
      sync.message,
      "generate key: node:crypto couldn't generate the key (error); check that this Node.js build supports ED25519 keys",
    );
  });

  test('an abort is never taken for a node:crypto failure', async () => {
    const { started, keys } = standIn();
    const controller = new AbortController();
    const making = keys.generate({ ...RSA, signal: controller.signal });
    await tick();
    controller.abort();
    started[0]?.fail(new Error('after the abort'));
    assert.equal((await rejection(making)).code, 'ABORTED');
  });

  test('the generator gets the passphrase only as the encryption of the private key', async () => {
    const { started, keys } = standIn();
    const making = keys.generate({ algorithm: 'ED25519', passphrase: 'p' });
    await tick();
    assert.deepEqual(started[0]?.encodings, {
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'p' },
    });
    started[0].finish();
    await making;
  });
});
