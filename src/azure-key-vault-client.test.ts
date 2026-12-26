// createAzureKeyVaultClient, in a test process of its own. @azure/keyvault-keys is replaced by classes that note what
// they are asked: missing at first.
import assert from 'node:assert/strict';
import { registerHooks } from 'node:module';
import { test } from 'node:test';
import { rejectsWith } from '../test/differential/refusals.ts';
import { createAzureKeyVaultClient, type AzureCredential } from './azure-key-vault-key.ts';

const SDK = `export const calls = [];
export class CryptographyClient {
  constructor(key, credential) { calls.push(['CryptographyClient', key, credential]); }
  sign(algorithm, digest, options) { calls.push(['sign', algorithm, digest, options]); return Promise.resolve({ result: Buffer.from('signature') }); }
}
export class KeyClient {
  constructor(vaultUrl, credential) { calls.push(['KeyClient', vaultUrl, credential]); }
  getKey(name, options) { calls.push(['getKey', name, options]); return Promise.resolve({ key: { kty: 'RSA' } }); }
}`;
const SDK_URL = `data:text/javascript,${encodeURIComponent(SDK)}`;
const VERSION = '0123456789abcdef0123456789abcdef';
const keyId = `https://v-1.vault.azure.net/keys/ca-1/${VERSION}`;
const credential = (): AzureCredential => ({ getToken: () => Promise.resolve(null) });

test('one client for each credential, a start that failed is tried again, and what the client asks for', async () => {
  let installed = false;
  registerHooks({
    resolve(specifier, context, next) {
      if (specifier !== '@azure/keyvault-keys') return next(specifier, context);
      if (!installed) throw new Error('not installed');
      return { url: SDK_URL, shortCircuit: true };
    },
  });
  const step = 'load Azure Key Vault client';
  const mine = credential();
  await assert.rejects(createAzureKeyVaultClient(mine), rejectsWith('UNSUPPORTED', step, /not installed; install it/));
  installed = true;
  const client = await createAzureKeyVaultClient(mine);
  assert.equal(await createAzureKeyVaultClient(mine), client);
  assert.notEqual(await createAzureKeyVaultClient(credential()), client);

  const { calls } = (await import(SDK_URL)) as { calls: unknown[][] };
  assert.deepEqual(calls, [], 'nothing is asked for before a key is used');
  const options = { abortSignal: new AbortController().signal };
  const digest = Buffer.alloc(32);
  for (let i = 0; i < 2; i++) assert.equal(String(await client.sign(keyId, 'RS256', digest, options)), 'signature');
  assert.deepEqual(await client.getPublicKey(keyId, options), { kty: 'RSA' });
  assert.deepEqual(calls, [
    [
      'CryptographyClient',
      { id: keyId, name: 'ca-1', properties: { name: 'ca-1', vaultUrl: new URL(keyId).origin } },
      mine,
    ],
    ['sign', 'RS256', digest, options],
    ['sign', 'RS256', digest, options],
    ['KeyClient', 'https://v-1.vault.azure.net', mine],
    ['getKey', 'ca-1', { ...options, version: VERSION }],
  ]);
});

test('a credential has to be given', async () => {
  for (const wrong of [undefined, null, {}, 'secret']) {
    await assert.rejects(
      createAzureKeyVaultClient(wrong as never),
      rejectsWith('INVALID_OPTION', 'load Azure Key Vault client', /needs a credential, such as/),
    );
  }
});
