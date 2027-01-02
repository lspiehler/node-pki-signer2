// Keys in Azure Key Vault, signing with the API's sign (ADR 0010): the digest is made here and one request goes to the
// vault for each signature. A client belongs to one credential, and its keys can be in any vault the credential reaches.
import { createHash, createPublicKey, type KeyObject } from 'node:crypto';
import type { Hash, SignatureChoice } from 'node-pki-schema';
import { checkFields, checkText } from 'node-pki-schema/internal';
import { signingKey } from './backend.ts';
import { checkClientSetting, cloudClient, type CloudService } from './cloud-client.ts';
import { ecdsaSignature } from './der-writer.ts';
import { Signer2Error, withSigner2Errors } from './errors.ts';
import { fixFor, invalid, needExpected, type KeyKind } from './key-kind.ts';
import { readPublicKey } from './read-public-key.ts';
import type { SigningKey } from './signing-key.ts';
import { stoppable } from './stoppable.ts';

/** An Azure Key Vault key version */
export interface AzureKeyVaultKey {
  /** the key identifier Azure gives, with its version: `https://VAULT.vault.azure.net/keys/NAME/VERSION` */
  keyId: string;
}

/** The JSON Web Algorithms signer2 asks Azure Key Vault for */
export type AzureKeyVaultAlgorithm = `${'RS' | 'PS' | 'ES'}${'256' | '384' | '512'}`;

/** A public key as @azure/keyvault-keys gives it: a JSON Web Key whose numbers are bytes */
export interface AzureKeyVaultPublicKey {
  /** `RSA`, `EC`, `RSA-HSM` or `EC-HSM` */
  kty?: string;
  crv?: string;
  n?: Uint8Array;
  e?: Uint8Array;
  x?: Uint8Array;
  y?: Uint8Array;
}

/** What the azure-key-vault backend asks of Azure, as createAzureKeyVaultClient's client does it */
export interface AzureKeyVaultClient {
  /** The signature of a digest: PKCS #1 or PSS for an RSA key, r and s one after the other for an EC key */
  sign(
    keyId: string,
    algorithm: AzureKeyVaultAlgorithm,
    digest: Uint8Array,
    options: { abortSignal: AbortSignal },
  ): Promise<Uint8Array>;
  /** for csr.create and selfSign, whose public key comes from the vault */
  getPublicKey(keyId: string, options: { abortSignal: AbortSignal }): Promise<AzureKeyVaultPublicKey>;
}

/** A credential of @azure/identity, or anything else that is a TokenCredential of @azure/core-auth */
export interface AzureCredential {
  getToken(scopes: string | string[], options?: object): Promise<{ token: string; expiresOnTimestamp: number } | null>;
}

/** What an Azure Key Vault key needs of KeySettings, which documents it */
export interface AzureKeyVaultSettings {
  azureKeyVault?: () => Promise<AzureKeyVaultClient>;
}

const SERVICE: CloudService = {
  service: 'Azure Key Vault',
  backend: 'azure-key-vault',
  setting: 'azureKeyVault',
  factory: 'createAzureKeyVaultClient(credential)',
};

/** An Azure Key Vault key as a kind of key reference */
export const azureKeyVaultKeys: KeyKind<{ azureKeyVault: AzureKeyVaultKey }, AzureKeyVaultSettings> = {
  name: 'azureKeyVault',

  checkSetting(step, given) {
    checkClientSetting(SERVICE, step, given);
    return { azureKeyVault: given as AzureKeyVaultSettings['azureKeyVault'] };
  },

  checkReference(step, path, reference) {
    const fields = checkFields(step, path, reference, ['azureKeyVault']);
    const { keyId: given } = checkFields(step, `${path}.azureKeyVault`, fields.azureKeyVault, ['keyId']);
    const keyId = checkKeyId(step, `${path}.azureKeyVault.keyId`, given);
    return ({ azureKeyVault, timeout }) => {
      const client = (signal: AbortSignal | undefined) => cloudClient(SERVICE, azureKeyVault, timeout, signal);
      return {
        readers: [
          ['azure-key-vault', async (signal) => azureKeyVaultPublicKey(await client(signal), keyId, timeout, signal)],
        ],
        candidates(expectedKey) {
          const expected = needExpected(step, path, expectedKey);
          const fix = fixFor(path, expected);
          return [
            [
              'azure-key-vault',
              async (signal) => azureKeyVaultKey(await client(signal), keyId, expected.publicKey, fix, timeout),
              (choice) => azureKeyVaultRefusal(choice, expected.publicKey),
            ],
          ];
        },
      };
    };
  },
};

// The vaults of Azure's public cloud, of Azure in China and of Azure Government. The host is checked because the client
// sends requests to it: a key identifier can't make it call any other server, in a key reference or given to the client.
const KEY_ID =
  /^https:\/\/[a-z0-9-]{3,24}\.vault\.(?:azure\.net|azure\.cn|usgovcloudapi\.net)\/keys\/[a-z0-9-]{1,127}\/[a-f0-9]{32}$/i;

function checkKeyId(step: string, path: string, keyId: unknown): string {
  checkText(step, path, keyId);
  if (!KEY_ID.test(keyId)) {
    throw invalid(
      step,
      `${path} must be a key identifier with its version, https://VAULT.vault.azure.net/keys/NAME/VERSION`,
    );
  }
  return keyId;
}

const SIGN = 'Azure Key Vault sign';
const GET_KEY = 'Azure Key Vault getKey';

// the one hash Azure signs with for each curve (ES256, ES384 and ES512), and how many bytes r and s have together
const CURVES: Readonly<Record<string, { hash: Hash; signature: number }>> = {
  prime256v1: { hash: 'sha256', signature: 64 },
  secp384r1: { hash: 'sha384', signature: 96 },
  secp521r1: { hash: 'sha512', signature: 132 },
};

const curveOf = (publicKey: KeyObject) => publicKey.asymmetricKeyDetails?.namedCurve ?? 'an unnamed curve';

/** How Azure names a signature choice, or its refusal of one it can't sign with this key */
function algorithmFor(choice: SignatureChoice, publicKey: KeyObject): AzureKeyVaultAlgorithm | Signer2Error {
  if (choice.scheme === 'pure' || publicKey.asymmetricKeyType === 'rsa-pss') {
    return new Signer2Error(
      'UNSUPPORTED',
      SIGN,
      `Azure Key Vault has no ${choice.scheme === 'pure' ? choice.type : 'RSA-PSS'} keys; use an RSA or EC key`,
    );
  }
  const bits = choice.hash.slice(3) as '256' | '384' | '512';
  if (choice.scheme !== 'ecdsa') return `${choice.scheme === 'pss' ? 'PS' : 'RS'}${bits}`;
  const curve = curveOf(publicKey);
  const hash = CURVES[curve]?.hash;
  if (hash === choice.hash) return `ES${bits}`;
  return new Signer2Error(
    'UNSUPPORTED',
    SIGN,
    hash === undefined
      ? `Azure Key Vault keys on ${curve} aren't supported; use a key on P-256, P-384 or P-521`
      : `Azure Key Vault signs with a key on ${curve} only with ${hash}, not ${choice.hash}; set signature.hash to '${hash}'`,
  );
}

/** The refusal of a choice Azure can't sign with this key, or undefined: checked before the client is asked for */
export function azureKeyVaultRefusal(choice: SignatureChoice, publicKey: KeyObject): Signer2Error | undefined {
  const algorithm = algorithmFor(choice, publicKey);
  return typeof algorithm === 'string' ? undefined : algorithm;
}

/**
 * A SigningKey for a key version in a vault. Each signature is verified against `publicKey`, and `fix` ends the message
 * when one doesn't verify
 */
export function azureKeyVaultKey(
  client: Pick<AzureKeyVaultClient, 'sign'>,
  keyId: string,
  publicKey: KeyObject,
  fix: string,
  timeout: number,
): SigningKey {
  return signingKey({
    backend: 'azure-key-vault',
    publicKey,
    verify: { fix },
    async sign(data, choice, signal) {
      const algorithm = algorithmFor(choice, publicKey);
      if (typeof algorithm !== 'string') throw algorithm;
      // only a pure signature has no hash, and algorithmFor refused it
      const { hash } = choice as Exclude<SignatureChoice, { scheme: 'pure' }>;
      const digest = createHash(hash).update(data).digest();
      const signature = await ask(SIGN, timeout, signal, (abortSignal) =>
        client.sign(keyId, algorithm, digest, { abortSignal }),
      );
      if (!(signature instanceof Uint8Array) || signature.length === 0) {
        throw new Signer2Error('KEY_BACKEND_FAILED', SIGN, 'Azure Key Vault returned no signature; try again');
      }
      if (choice.scheme !== 'ecdsa') return signature;
      const size = CURVES[curveOf(publicKey)]?.signature;
      if (signature.length !== size) {
        throw new Signer2Error(
          'KEY_BACKEND_FAILED',
          SIGN,
          `Azure Key Vault returned a signature of ${signature.length} bytes instead of ${size}; check settings.azureKeyVault, whose client must give r and s one after the other`,
        );
      }
      return ecdsaSignature(signature);
    },
  });
}

/** The public key of a key version, as its vault gives it */
export async function azureKeyVaultPublicKey(
  client: Pick<AzureKeyVaultClient, 'getPublicKey'>,
  keyId: string,
  timeout: number,
  signal: AbortSignal | undefined,
): Promise<KeyObject> {
  const given = await ask(GET_KEY, timeout, signal, (abortSignal) => client.getPublicKey(keyId, { abortSignal }));
  return readPublicKey(GET_KEY, () => createPublicKey({ key: jsonWebKey(given), format: 'jwk' }));
}

/** The key as node:crypto reads one. A key in an HSM has a kty of its own, and secp256k1 the name Azure gave it first */
function jsonWebKey({ kty, crv, n, e, x, y }: AzureKeyVaultPublicKey) {
  const text = (bytes: Uint8Array | undefined) =>
    bytes === undefined ? undefined : Buffer.from(bytes).toString('base64url');
  return {
    kty: kty?.replace(/-HSM$/, ''),
    crv: crv === 'P-256K' ? 'secp256k1' : crv,
    n: text(n),
    e: text(e),
    x: text(x),
    y: text(y),
  };
}

/** One request to Azure, which is stopped when it takes too long or the caller stops it, its repeats too */
async function ask<T>(
  step: string,
  timeout: number,
  signal: AbortSignal | undefined,
  request: (abortSignal: AbortSignal) => Promise<T>,
): Promise<T> {
  const givenUp = new AbortController();
  try {
    return await stoppable(
      step,
      () => request(givenUp.signal),
      (ms) => `Azure Key Vault didn't answer within ${ms} ms; try again, or raise settings.timeout`,
      timeout,
      signal,
    );
  } catch (error) {
    // Only a request nobody waits for any more: after an answer, a refusal too, the SDK may still renew the
    // credential's token with the request's signal, and once that is aborted it would try again every 3 seconds
    if (error instanceof Signer2Error && (error.code === 'TIMEOUT' || error.code === 'ABORTED')) givenUp.abort();
    throw azureKeyVaultFailure(step, error);
  }
}

/** What each answer of the service needs from the caller */
const FIXES: Readonly<Record<number, string>> = {
  400: 'check the key and its algorithm',
  401: "check that the vault is in the credential's tenant",
  403: "check the credential's permissions on the key, the vault's firewall, and that the key is enabled and not expired",
  404: 'check the key identifier',
  429: 'the vault is asked too often; try again later',
};

function azureKeyVaultFailure(step: string, error: unknown): Signer2Error {
  if (error instanceof Signer2Error) return error;
  const { name, message, statusCode } = (error instanceof Error ? error : {}) as Partial<Error> & {
    statusCode?: unknown;
  };
  // Azure's answers and network errors name the key and the caller, never a credential. Any other error comes from the
  // credential, or from the SDK as it asks for a token. A credential can be anyone's code, so its message can hold paths
  // and settings, and only Microsoft's error number is kept.
  if (name === 'RestError') {
    const text = (message ?? '').replace(/\s+/g, ' ').trim().replace(/\.$/, '').slice(0, 500);
    const fix = typeof statusCode === 'number' ? FIXES[statusCode] : 'check the network and the name of the vault';
    return new Signer2Error('KEY_BACKEND_FAILED', step, `${text}; ${fix ?? 'try again'}`);
  }
  const number = /\bAADSTS\d+\b/.exec(message ?? '')?.[0];
  return new Signer2Error(
    'KEY_BACKEND_FAILED',
    step,
    `no access token for the vault${number === undefined ? '' : ` (${number})`}; check the credential given to createAzureKeyVaultClient, and that it is of the vault's tenant or may be used for it`,
  );
}

/** The parts of @azure/keyvault-keys used here */
interface KeyVaultKeys {
  KeyClient: new (
    vaultUrl: string,
    credential: AzureCredential,
  ) => {
    getKey(
      name: string,
      options: { version: string; abortSignal: AbortSignal },
    ): Promise<{ key?: AzureKeyVaultPublicKey }>;
  };
  CryptographyClient: new (
    key: { id: string; name: string; properties: { name: string; vaultUrl: string } },
    credential: AzureCredential,
  ) => {
    sign(algorithm: string, digest: Uint8Array, options: { abortSignal: AbortSignal }): Promise<{ result: Uint8Array }>;
  };
}

const clients = new WeakMap<AzureCredential, Promise<AzureKeyVaultClient>>();

/**
 * The client for a credential of @azure/identity: made by the first call with that credential, and the same one returned
 * by every later call. After a failure the next call tries again. The credential is always the caller's choice: signer2
 * looks for none by itself.
 */
export function createAzureKeyVaultClient(credential: AzureCredential): Promise<AzureKeyVaultClient> {
  if (typeof (credential as Partial<AzureCredential> | undefined)?.getToken !== 'function') {
    return Promise.reject(
      new Signer2Error(
        'INVALID_OPTION',
        'load Azure Key Vault client',
        'createAzureKeyVaultClient needs a credential, such as new ClientCertificateCredential(…) of @azure/identity',
      ),
    );
  }
  let client = clients.get(credential);
  if (client === undefined) {
    client = startClient(credential).catch((error: unknown) => {
      clients.delete(credential);
      throw error;
    });
    clients.set(credential, client);
  }
  return client;
}

/** A key identifier's parts, checked here too: the client is exported, so its caller may have checked nothing */
function partsOf(step: string, keyId: string): { vault: string; name: string; version: string } {
  const { origin, pathname } = new URL(checkKeyId(step, 'keyId', keyId));
  const [, , name = '', version = ''] = pathname.split('/');
  return { vault: origin, name, version };
}

/** How many keys a client remembers: key identifiers can come from users, and each remembered one takes about 16 KB */
const MAX_KEYS = 100;

/**
 * The credential as the SDK gets it. Its errors lose their name: one called RestError, from a credential that sends
 * requests of its own, would pass for the vault's, whose message is kept
 */
const loginOf = (credential: AzureCredential): AzureCredential => ({
  async getToken(scopes, options) {
    try {
      return await credential.getToken(scopes, options);
    } catch (error) {
      throw new Error(error instanceof Error ? error.message : 'no token', { cause: error });
    }
  },
});

async function startClient(credential: AzureCredential): Promise<AzureKeyVaultClient> {
  let azure: KeyVaultKeys;
  try {
    azure = await import('@azure/keyvault-keys');
  } catch {
    throw new Signer2Error(
      'UNSUPPORTED',
      'load Azure Key Vault client',
      '@azure/keyvault-keys is not installed; install it beside node-pki-signer2',
    );
  }
  const { CryptographyClient, KeyClient } = azure;
  const login = loginOf(credential);
  // The SDK's objects for the keys signed with last. Each keeps its login to the vault, which saves a request.
  const keys = new Map<string, InstanceType<typeof CryptographyClient>>();
  // Those of keys that haven't signed yet, while a signature is under way: the ones started beside it share its login
  const starting = new Map<string, InstanceType<typeof CryptographyClient>>();
  return {
    sign: withSigner2Errors(async (keyId, algorithm, digest, options) => {
      const { vault, name } = partsOf(SIGN, keyId);
      // Azure reads an identifier in any case
      const id = keyId.toLowerCase();
      // Given only the identifier, the SDK reads the key first and from then on refuses by the dates and operations it
      // had then, also after its owner changed them. Given a key without any, it leaves that to the vault.
      const key =
        keys.get(id) ??
        starting.get(id) ??
        new CryptographyClient({ id: keyId, name, properties: { name, vaultUrl: vault } }, login);
      if (!keys.has(id)) starting.set(id, key);
      let result: Uint8Array;
      try {
        ({ result } = await key.sign(algorithm, digest, options));
      } finally {
        if (starting.get(id) === key) starting.delete(id);
      }
      // Only a key that signed is remembered, so identifiers that don't work push out none that do. The one used last
      // goes to the end.
      keys.delete(id);
      keys.set(id, key);
      for (const oldest of keys.keys()) {
        if (keys.size <= MAX_KEYS) break;
        keys.delete(oldest);
      }
      return result;
    }),
    getPublicKey: withSigner2Errors(async (keyId, options) => {
      const { vault, name, version } = partsOf(GET_KEY, keyId);
      return (await new KeyClient(vault, login).getKey(name, { ...options, version })).key ?? {};
    }),
  };
}
