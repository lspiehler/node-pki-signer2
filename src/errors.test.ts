import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ERROR_CODES, Refusal } from 'node-pki-schema';
import { ALL_ERROR_CODES, SIGNER2_ERROR_CODES, Signer2Error, withSigner2Errors } from './errors.ts';

describe('errors', () => {
  test('a schema refusal becomes a Signer2Error with the same code, step and message, and without its cause', async () => {
    const cause = new Error('inner');
    const refusing = withSigner2Errors(() =>
      Promise.reject(new Refusal('sign certificate', 'subject is wrong; fix it', { cause })),
    );
    await assert.rejects(refusing(), (error) => {
      assert.ok(error instanceof Signer2Error);
      assert.equal(error.code, 'INVALID_OPTION');
      assert.equal(error.step, 'sign certificate');
      assert.equal(error.message, 'sign certificate: subject is wrong; fix it');
      assert.ok(!('cause' in error));
      assert.match(error.stack ?? '', /^Signer2Error: sign certificate: subject is wrong/);
      return true;
    });
  });

  test('other errors pass through unchanged', async () => {
    const thrown = new Signer2Error('KEY_BACKEND_FAILED', 'PKCS#11 login', 'CKR_PIN_INCORRECT; check the PIN');
    await assert.rejects(withSigner2Errors(() => Promise.reject(thrown))(), (error) => error === thrown);
    const plain = new TypeError('bug');
    await assert.rejects(withSigner2Errors(() => Promise.reject(plain))(), (error) => error === plain);
  });

  test('the result and the arguments pass through', async () => {
    const add = withSigner2Errors((a: number, b: number) => Promise.resolve(a + b));
    assert.equal(await add(2, 3), 5);
  });

  test("signer2's codes come after the schema's, none of them twice", () => {
    assert.deepEqual(ALL_ERROR_CODES, [...ERROR_CODES, ...SIGNER2_ERROR_CODES]);
    assert.equal(new Set(ALL_ERROR_CODES).size, ALL_ERROR_CODES.length);
  });

  test('without a cause there is none', () => {
    const error = new Signer2Error('UNSUPPORTED', 'step', 'message');
    assert.equal(error.cause, undefined);
    assert.equal(error.name, 'Signer2Error');
  });
});
