// createAzureKeyVaultClient with the real @azure/keyvault-keys, in a test process of its own. Its requests go to a vault
// on this machine instead of Azure, which asks for a token as Azure does and counts what it is asked.
import assert from 'node:assert/strict';
import { constants, createPublicKey, privateEncrypt, randomBytes } from 'node:crypto';
import http, { type RequestOptions } from 'node:http';
import https from 'node:https';
import type { AddressInfo } from 'node:net';
import { after, before, beforeEach, describe, mock, test } from 'node:test';
import { choiceFor, testKey } from '../test/differential/keys.ts';
import { rejects } from '../test/differential/refusals.ts';
import {
  azureKeyVaultKey,
  azureKeyVaultPublicKey,
  createAzureKeyVaultClient,
  type AzureCredential,
} from './azure-key-vault-key.ts';

const data = randomBytes(300);
const keyId = (n = 0) => `https://v-1.vault.azure.net/keys/ca/${String(n).padStart(32, '0')}`;
const SHA256_PREFIX = Buffer.from('3031300d060960864801650304020105000420', 'hex');
// Azure's own words for a login without the permission
const FORBIDDEN =
  "Caller is not authorized to perform action on resource.\r\nCaller: appid=1;oid=2\r\nAction: 'Microsoft.KeyVault/vaults/keys/sign/action'";

describe('the client with the real SDK', () => {
  const asked: string[] = [];
  /** The paths asked for, which name the key, its version and the operation */
  const paths = new Set<string>();
  /** What the vault answers a signed-in request to sign with, instead of a signature */
  let refusal: [status: number, message: string] | undefined;
  const server = http.createServer((request, response) => {
    const chunks: Buffer[] = [];
    request.on('data', (chunk: Buffer) => chunks.push(chunk));
    request.on('end', () => {
      const { method = '', headers, url = '' } = request;
      paths.add(url.replace(/\?.*/, ''));
      const signedIn = headers.authorization !== undefined;
      asked.push(`${method}${signedIn ? '' : ' without a token'}`);
      const send = (status: number, body: object) => {
        response.writeHead(status, {
          'content-type': 'application/json',
          'www-authenticate':
            'Bearer authorization="https://login.microsoftonline.com/tenant", resource="https://vault.azure.net"',
        });
        response.end(JSON.stringify(body));
      };
      if (!signedIn) {
        send(401, { error: { code: 'Unauthorized', message: 'Request is missing a Bearer or PoP token.' } });
      } else if (refusal !== undefined) {
        send(refusal[0], { error: { code: 'Refused', message: refusal[1] } });
      } else {
        void answer(method, Buffer.concat(chunks).toString()).then((body) => {
          send(200, body);
        });
      }
    });
  });

  async function answer(method: string, body: string): Promise<object> {
    const key = await testKey('RSA-2048');
    if (method === 'GET') {
      // a key that expired long ago, which the client has no opinion about
      const { n, e } = createPublicKey(key).export({ format: 'jwk' });
      return { key: { kid: keyId(), kty: 'RSA-HSM', key_ops: ['sign'], n, e }, attributes: { enabled: true, exp: 1 } };
    }
    const { alg, value } = JSON.parse(body) as { alg: string; value: string };
    assert.equal(alg, 'RS256');
    const digest = Buffer.concat([SHA256_PREFIX, Buffer.from(value, 'base64url')]);
    const signature = privateEncrypt({ key, padding: constants.RSA_PKCS1_PADDING }, digest);
    return { kid: keyId(), value: signature.toString('base64url') };
  }

  before(async () => {
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address() as AddressInfo;
    mock.method(https, 'request', (options: RequestOptions, callback: (response: http.IncomingMessage) => void) => {
      assert.equal(options.hostname, 'v-1.vault.azure.net');
      const local = { ...options, protocol: 'http:', hostname: '127.0.0.1', port, agent: http.globalAgent };
      return http.request(local, callback);
    });
  });
  after(() => {
    mock.restoreAll();
    server.close();
    server.closeAllConnections();
  });
  beforeEach(() => {
    asked.length = 0;
    paths.clear();
    refusal = undefined;
  });

  /** A credential that notes the signals it is given */
  function credential(getToken?: () => Promise<never>): AzureCredential & { signals: (AbortSignal | undefined)[] } {
    const signals: (AbortSignal | undefined)[] = [];
    return {
      signals,
      getToken: (_, options) => {
        signals.push((options as { abortSignal?: AbortSignal } | undefined)?.abortSignal);
        return getToken?.() ?? Promise.resolve({ token: 'token', expiresOnTimestamp: Date.now() + 3_600_000 });
      },
    };
  }

  async function signWith(from: AzureCredential, id = keyId(), timeout = 10_000): Promise<Uint8Array> {
    const key = await testKey('RSA-2048');
    const signer = azureKeyVaultKey(await createAzureKeyVaultClient(from), id, createPublicKey(key), 'fix', timeout);
    return signer.sign(data, choiceFor(key, {}));
  }

  test('signs without reading the key, so an expiry date it once had never counts, and logs in once', async () => {
    const mine = credential();
    await signWith(mine, keyId(7));
    assert.deepEqual(asked, ['POST without a token', 'POST']);
    assert.deepEqual([...paths], [`${new URL(keyId(7)).pathname}/sign`]);
    await signWith(mine, keyId(7));
    assert.deepEqual(asked.slice(2), ['POST']);
    assert.ok(mine.signals.length > 0);
    assert.ok(
      mine.signals.every((signal) => signal?.aborted === false),
      'a request that was answered is not stopped: the SDK may still renew the token with its signal',
    );
  });

  test('remembers the last 100 keys', async () => {
    const mine = credential();
    for (let n = 0; n < 100; n++) await signWith(mine, keyId(n));
    asked.length = 0;
    await signWith(mine, keyId(0));
    assert.deepEqual(asked, ['POST'], 'the first is still there, and is now the one used last');
    await signWith(mine, keyId(100));
    asked.length = 0;
    await signWith(mine, keyId(0));
    assert.deepEqual(asked, ['POST']);
    await signWith(mine, keyId(1));
    assert.deepEqual(asked.slice(1), ['POST without a token', 'POST'], 'the one used longest ago was dropped');
  });

  test('a key that never signed takes no place, and neither does another spelling of one that did', async () => {
    const mine = credential();
    await signWith(mine, keyId(0));
    refusal = [404, 'No such key'];
    for (let n = 1; n <= 100; n++) await assert.rejects(signWith(mine, keyId(n)), { code: 'KEY_BACKEND_FAILED' });
    refusal = undefined;
    asked.length = 0;
    await signWith(mine, keyId(0).replace('v-1.', 'V-1.').replace('/ca/', '/CA/'));
    assert.deepEqual(asked, ['POST']);
  });

  test('reads a public key', async () => {
    const client = await createAzureKeyVaultClient(credential());
    const publicKey = await azureKeyVaultPublicKey(client, keyId(7), 10_000, undefined);
    assert.ok(publicKey.equals(createPublicKey(await testKey('RSA-2048'))));
    assert.deepEqual(asked, ['GET without a token', 'GET']);
    assert.deepEqual([...paths], [new URL(keyId(7)).pathname]);
  });

  test("the vault's refusal, and a credential's", async () => {
    refusal = [403, FORBIDDEN];
    await assert.rejects(
      signWith(credential()),
      rejects(
        'KEY_BACKEND_FAILED',
        /not authorized .* Action: 'Microsoft\.KeyVault.*'; check the credential's permissions/,
      ),
    );
    // the second is what a credential gives that sends its requests as the SDK does
    for (const name of ['Error', 'RestError']) {
      const failed = Object.assign(new Error('no login at /secret/login.pem'), { name });
      await assert.rejects(
        signWith(credential(() => Promise.reject(failed))),
        rejects(
          'KEY_BACKEND_FAILED',
          /^Azure Key Vault sign: no access token for the vault; check the credential [^/]*$/,
        ),
        name,
      );
    }
  });

  test("a timeout stops the SDK's repeats too", async () => {
    refusal = [503, 'Busy'];
    const mine = credential();
    await assert.rejects(signWith(mine, keyId(), 300), rejects('TIMEOUT', /didn't answer within 300 ms/));
    const count = asked.length;
    await new Promise((resolve) => setTimeout(resolve, 1500));
    assert.equal(asked.length, count);
  });
});
