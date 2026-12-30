// The azure-key-vault backend with the stand-in client: what it asks for, what it refuses before it asks, and what it
// makes of Azure's errors, whose texts here are Azure's own.
import assert from 'node:assert/strict';
import { createPublicKey, generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto';
import { describe, test } from 'node:test';
import { inspect } from 'node:util';
import type { SignatureOptions } from 'node-pki-schema';
import { FakeAzureKeyVault, azurePublicKey, restError } from '../test/differential/fake-azure-key-vault.ts';
import { SIGNING_CASES, choiceFor, otherKey, testKey } from '../test/differential/keys.ts';
import { rejects, rejectsWith } from '../test/differential/refusals.ts';
import { azureKeyVaultKey, azureKeyVaultPublicKey, type AzureKeyVaultClient } from './azure-key-vault-key.ts';
import { checkSigningKey, openSigningKey, prepareSigningKey, type KeySettings } from './key-reference.ts';

const SIGN = 'Azure Key Vault sign';
const VERSION = 'a'.repeat(32);
const keyId = `https://signer2-test.vault.azure.net/keys/ca/${VERSION}`;
const data = randomBytes(300);

const open = (id: unknown, settings: KeySettings, key?: KeyObject) =>
  openSigningKey(
    'test',
    'ca.key',
    { azureKeyVault: { keyId: id as string } },
    settings,
    key && { publicKey: createPublicKey(key), from: 'ca.certificate' },
  );

/** What Azure can sign: RSA with any hash and padding, and each curve with its own hash */
const ALGORITHMS: Record<string, string> = {
  'RSA-2048 PKCS #1 sha256': 'RS256',
  'RSA-2048 PKCS #1 sha384': 'RS384',
  'RSA-2048 PKCS #1 sha512': 'RS512',
  'RSA-2048 PSS sha256': 'PS256',
  'RSA-2048 PSS sha384': 'PS384',
  'RSA-2048 PSS sha512': 'PS512',
  'RSA-3072 default': 'RS256',
  'EC-P256 default': 'ES256',
  'EC-P384 sha384': 'ES384',
  'EC-P521 sha512': 'ES512',
};

describe('azure-key-vault backend (stand-in client)', () => {
  for (const { name, kind, signature } of SIGNING_CASES) {
    const algorithm = ALGORITHMS[name];
    test(`${name}: ${algorithm ?? 'refused, without asking Azure'}`, async () => {
      const vault = new FakeAzureKeyVault();
      const privateKey = await testKey(kind);
      const id = vault.add(privateKey);
      const key = await open(id, { azureKeyVault: () => Promise.resolve(vault) }, privateKey);
      const choice = choiceFor(privateKey, signature);
      const signed = key.sign(data, choice);
      if (algorithm === undefined) {
        await assert.rejects(signed, rejectsWith('UNSUPPORTED', SIGN));
        assert.deepEqual(vault.requests, []);
        return;
      }
      // the backend verified it
      assert.ok((await signed).length > 0);
      assert.deepEqual(vault.requests, [{ keyId: id, algorithm, bytes: Number(algorithm.slice(2)) / 8 }]);
    });
  }

  test('a refusal says what to change', async () => {
    const vault = new FakeAzureKeyVault();
    const settings = { azureKeyVault: () => Promise.resolve(vault) };
    const refusal = async (key: KeyObject, signature: SignatureOptions, message: RegExp) =>
      assert.rejects(
        (await open(keyId, settings, key)).sign(data, choiceFor(key, signature)),
        rejects('UNSUPPORTED', message),
      );
    await refusal(
      await testKey('EC-P384'),
      {},
      /secp384r1 only with sha384, not sha256; set signature\.hash to 'sha384'$/,
    );
    await refusal(await testKey('ED25519'), {}, /has no ed25519 keys; use an RSA or EC key$/);
    await refusal(await testKey('RSA-PSS-2048'), {}, /has no RSA-PSS keys; use an RSA or EC key$/);
  });

  test('a choice Azure has no signature for is refused before the client is asked for', async () => {
    const key = await testKey('EC-P384');
    const prepared = prepareSigningKey(
      'test',
      'ca.key',
      checkSigningKey(
        'test',
        'ca.key',
        { azureKeyVault: { keyId } },
        { azureKeyVault: () => assert.fail('asked for the client') },
      ),
    );
    const expected = { publicKey: createPublicKey(key), from: 'ca.certificate' };
    assert.throws(
      () => prepared.select(choiceFor(key, {}), expected),
      rejects('UNSUPPORTED', /set signature\.hash to 'sha384'$/),
    );
  });

  test("a key that isn't the expected one", async () => {
    const vault = new FakeAzureKeyVault();
    const id = vault.add(await otherKey('EC-P256'));
    const key = await open(id, { azureKeyVault: () => Promise.resolve(vault) }, await testKey('EC-P256'));
    await assert.rejects(
      key.sign(data, choiceFor(await testKey('EC-P256'), {})),
      rejectsWith('SIGNATURE_MISMATCH', 'verify signature', /check that ca\.key is the key of ca\.certificate$/),
    );
  });

  test('key identifiers', async () => {
    const vault = new FakeAzureKeyVault();
    const settings = { azureKeyVault: () => Promise.resolve(vault) };
    const key = await testKey('EC-P256');
    for (const id of [
      keyId,
      keyId.replace('azure.net', 'azure.cn'),
      keyId.replace('azure.net', 'usgovcloudapi.net'),
      keyId.replace('signer2-test', 'Signer2-Test'),
    ]) {
      assert.equal((await open(id, settings, key)).backend, 'azure-key-vault', id);
    }
    for (const id of [
      keyId.replace(`/${VERSION}`, ''),
      `${keyId}/`,
      `${keyId}?x=1`,
      `${keyId}#x`,
      keyId.replace('https', 'http'),
      keyId.replace('.net/', '.net:8443/'),
      keyId.replace('.net/', '.net.example.com/'),
      keyId.replace('signer2-test.vault', 'example.com/x.vault'),
      keyId.replace('https://', 'https://user@'),
      keyId.replace('https://', 'https://example.com#'),
      keyId.replace('vault.azure.net', 'managedhsm.azure.net'),
      keyId.replace('/keys/', '/secrets/'),
      keyId.replace('/ca/', '/../'),
      '',
      'ca',
      5,
      undefined,
    ]) {
      await assert.rejects(
        open(id, settings, key),
        rejectsWith('INVALID_OPTION', 'test', /^test: ca\.key\.azureKeyVault\.keyId /),
        String(id),
      );
    }
    assert.deepEqual(vault.read, []);
  });

  test('the client: missing, not a function, failing, and never there', async () => {
    const key = await testKey('EC-P256');
    const step = 'load Azure Key Vault client';
    await assert.rejects(
      open(keyId, {}, key),
      rejectsWith('UNSUPPORTED', step, /needs settings\.azureKeyVault, which returns the Azure Key Vault client/),
    );
    await assert.rejects(
      open(keyId, { azureKeyVault: 5 as never }, key),
      rejects('INVALID_OPTION', /such as \(\) => createAzureKeyVaultClient\(credential\)$/),
    );
    await assert.rejects(
      open(keyId, { azureKeyVault: () => Promise.reject(new Error('/secret/login.pem')) }, key),
      (error: unknown) => {
        rejectsWith('KEY_BACKEND_FAILED', step, /settings\.azureKeyVault failed/)(error);
        assert.doesNotMatch(inspect(error), /secret/);
        return true;
      },
    );
    await assert.rejects(open(keyId, { azureKeyVault: () => new Promise(() => undefined), timeout: 20 }, key), {
      code: 'TIMEOUT',
    });
  });
});

describe('what Azure answers', () => {
  const failing = (error: Error): AzureKeyVaultClient => ({
    sign: () => Promise.reject(error),
    getPublicKey: () => Promise.reject(error),
  });
  const message = async (error: Error): Promise<string> => {
    const key = await testKey('EC-P256');
    const signed = azureKeyVaultKey(failing(error), keyId, createPublicKey(key), 'fix', 1000).sign(
      data,
      choiceFor(key, {}),
    );
    const refusals = await Promise.all(
      [signed, azureKeyVaultPublicKey(failing(error), keyId, 1000, undefined)].map((asked) =>
        asked.then(
          () => assert.fail('expected a refusal'),
          (caught: unknown) => caught,
        ),
      ),
    );
    for (const refusal of refusals)
      assert.equal((refusal as Error).cause, undefined, 'the error itself is not passed on');
    const [first, second] = refusals.map(String);
    rejectsWith('KEY_BACKEND_FAILED', SIGN)(refusals[0]);
    rejectsWith('KEY_BACKEND_FAILED', 'Azure Key Vault getKey')(refusals[1]);
    assert.equal(second?.replace('getKey', 'sign'), first, 'both calls say the same');
    return first ?? '';
  };

  test('its own message, with what to do about it, on one line and not longer than it needs to be', async () => {
    assert.match(
      await message(restError(404, `A key with (name/id) ca/${VERSION} was not found in this key vault.`)),
      /was not found in this key vault; check the key identifier$/,
    );
    assert.match(
      await message(restError(403, 'Caller is not authorized to perform action on resource.\r\nAction: sign')),
      /on resource\. Action: sign; check the credential's permissions on the key, the vault's firewall, and that/,
    );
    assert.match(await message(restError(429, 'Too many')), /Too many; the vault is asked too often; try again later$/);
    assert.match(await message(restError(503, 'Busy.')), /Busy; try again$/);
    assert.match(
      await message(restError(undefined, 'getaddrinfo ENOTFOUND v-1.vault.azure.net')),
      /ENOTFOUND v-1\.vault\.azure\.net; check the network and the name of the vault$/,
    );
    assert.ok((await message(restError(400, 'x'.repeat(5000)))).length < 700);
  });

  test("a credential that gives no token: Microsoft's error number, and nothing else of its message", async () => {
    const failed = Object.assign(new Error('invalid_client: AADSTS7000215: Invalid client secret for /secret/login'), {
      name: 'AuthenticationRequiredError',
    });
    assert.match(await message(failed), /no access token for the vault \(AADSTS7000215\); check the credential/);
    assert.doesNotMatch(await message(failed), /secret/);
    for (const other of [new Error('/secret/login'), '/secret/login', undefined, null]) {
      const text = await message(other as Error);
      assert.match(
        text,
        /no access token for the vault; check the credential given to createAzureKeyVaultClient, and that it is of the/,
      );
      assert.doesNotMatch(text, /secret/);
    }
  });

  test('no signature', async () => {
    const key = await testKey('RSA-2048');
    for (const empty of [undefined, new Uint8Array(), 'text']) {
      const client = { sign: () => Promise.resolve(empty as Uint8Array) };
      await assert.rejects(
        azureKeyVaultKey(client, keyId, createPublicKey(key), 'fix', 1000).sign(data, choiceFor(key, {})),
        rejectsWith('KEY_BACKEND_FAILED', SIGN, /returned no signature/),
      );
    }
  });

  test('an ECDSA signature of another length than r and s have is refused', async () => {
    for (const [kind, hash, size] of [
      ['EC-P256', 'sha256', 64],
      ['EC-P384', 'sha384', 96],
      ['EC-P521', 'sha512', 132],
    ] as const) {
      const key = await testKey(kind);
      const raw = sign(hash, data, { key, dsaEncoding: 'ieee-p1363' });
      const half = size / 2;
      const signWith = (signature: Uint8Array) =>
        azureKeyVaultKey({ sign: () => Promise.resolve(signature) }, keyId, createPublicKey(key), 'fix', 1000).sign(
          data,
          choiceFor(key, { hash }),
        );
      assert.ok((await signWith(raw)).length > 0);
      // the first one's halves are r and s all the same, with a zero octet too many
      const odd = Buffer.concat([raw.subarray(0, half), Buffer.of(0), raw.subarray(half)]);
      for (const wrong of [odd, raw.subarray(1), sign(hash, data, key)]) {
        await assert.rejects(
          signWith(wrong),
          rejectsWith('KEY_BACKEND_FAILED', SIGN, new RegExp(`of ${wrong.length} bytes instead of ${size}; check`)),
          kind,
        );
      }
    }
  });

  /** A request the vault never answers, which notes its signal and ends as the SDK does, with an error of its own */
  const unanswered = (signals: AbortSignal[], abortSignal: AbortSignal) => {
    signals.push(abortSignal);
    return new Promise<never>((_, reject) => {
      abortSignal.addEventListener('abort', () => {
        reject(new Error('The operation was aborted.'));
      });
    });
  };

  test('a timeout and an abort end either call at once, and stop the request', async () => {
    const key = await testKey('RSA-2048');
    const publicKey = createPublicKey(key);
    const signals: AbortSignal[] = [];
    const client: AzureKeyVaultClient = {
      sign: (...[, , , { abortSignal }]) => unanswered(signals, abortSignal),
      getPublicKey: (_, { abortSignal }) => unanswered(signals, abortSignal),
    };
    const calls: [step: string, call: (timeout: number, signal?: AbortSignal) => Promise<unknown>][] = [
      [
        SIGN,
        (timeout, signal) =>
          azureKeyVaultKey(client, keyId, publicKey, 'fix', timeout).sign(
            data,
            choiceFor(key, {}),
            signal && { signal },
          ),
      ],
      ['Azure Key Vault getKey', (timeout, signal) => azureKeyVaultPublicKey(client, keyId, timeout, signal)],
    ];
    for (const [step, call] of calls) {
      signals.length = 0;
      await assert.rejects(call(20), rejectsWith('TIMEOUT', step, /didn't answer within 20 ms/));
      const controller = new AbortController();
      const reason = new Error('enough');
      setTimeout(() => {
        controller.abort(reason);
      }, 20);
      await assert.rejects(call(5000, controller.signal), (error: unknown) => {
        rejectsWith('ABORTED', step)(error);
        assert.equal((error as Error).cause, reason);
        return true;
      });
      assert.deepEqual(
        signals.map(({ aborted }) => aborted),
        [true, true],
      );
    }
  });

  test('a request the vault refused is not stopped: the SDK may still renew the token with its signal', async () => {
    const key = await testKey('RSA-2048');
    const signals: AbortSignal[] = [];
    const client = {
      sign: (...[, , , { abortSignal }]: Parameters<AzureKeyVaultClient['sign']>) => {
        signals.push(abortSignal);
        return Promise.reject(restError(403, 'Forbidden'));
      },
    };
    await assert.rejects(
      azureKeyVaultKey(client, keyId, createPublicKey(key), 'fix', 1000).sign(data, choiceFor(key, {})),
      { code: 'KEY_BACKEND_FAILED' },
    );
    assert.deepEqual(
      signals.map(({ aborted }) => aborted),
      [false],
    );
  });
});

describe('the public key a vault gives', () => {
  const read = (answer: unknown) =>
    azureKeyVaultPublicKey({ getPublicKey: () => Promise.resolve(answer as never) }, keyId, 1000, undefined);

  test('RSA and EC keys, in software or in an HSM', async () => {
    for (const kind of ['RSA-2048', 'EC-P256', 'EC-P384', 'EC-P521'] as const) {
      const key = createPublicKey(await testKey(kind));
      const given = azurePublicKey(key);
      for (const kty of [given.kty, `${given.kty}-HSM`]) assert.ok((await read({ ...given, kty })).equals(key), kind);
    }
  });

  test('a key on secp256k1 is refused by its name, and one that is no public key by its error', async () => {
    const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
    await assert.rejects(
      read({ ...azurePublicKey(publicKey), crv: 'P-256K' }),
      rejectsWith('UNSUPPORTED', 'Azure Key Vault getKey', /secp256k1, which can't be used here; use a key on P-256/),
    );
    for (const answer of [{}, { kty: 'oct-HSM' }, { kty: 'RSA' }]) {
      await assert.rejects(
        read(answer),
        rejectsWith('KEY_BACKEND_FAILED', 'Azure Key Vault getKey', /couldn't read the public key it gave/),
      );
    }
  });
});
