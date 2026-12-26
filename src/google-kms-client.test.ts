// createGoogleKmsClient's one client per process, in a test process of its own. @google-cloud/kms is replaced by a class
// that takes no credentials: missing at first, then failing once as it is made.
import assert from 'node:assert/strict';
import { registerHooks } from 'node:module';
import { test } from 'node:test';
import { rejectsWith } from '../test/differential/refusals.ts';
import { createGoogleKmsClient } from './google-kms-key.ts';

const CLIENT = `let made = 0;
export class KeyManagementServiceClient {
  constructor() {
    if (++made === 1) throw new Error('no credentials');
    this.made = made;
  }
}`;

test('one client for the process, and a start that failed is tried again', async () => {
  let installed = false;
  registerHooks({
    resolve(specifier, context, next) {
      if (specifier !== '@google-cloud/kms') return next(specifier, context);
      if (!installed) throw new Error('not installed');
      return { url: `data:text/javascript,${encodeURIComponent(CLIENT)}`, shortCircuit: true };
    },
  });
  const step = 'load Google Cloud KMS client';
  await assert.rejects(createGoogleKmsClient(), rejectsWith('UNSUPPORTED', step, /not installed/));
  installed = true;
  // two calls at once share the start that fails, too
  const [first, second] = [createGoogleKmsClient(), createGoogleKmsClient()];
  assert.equal(first, second);
  await assert.rejects(first, rejectsWith('KEY_BACKEND_FAILED', step, /check the Application Default Credentials/));

  const kept = createGoogleKmsClient();
  assert.notEqual(kept, first);
  assert.equal(createGoogleKmsClient(), kept);
  const client = await kept;
  assert.equal(createGoogleKmsClient(), kept, 'after it started too');
  assert.equal(await createGoogleKmsClient(), client);
  assert.deepEqual({ ...client }, { made: 2 });
});
