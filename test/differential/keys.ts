// Throwaway keys for the backend tests, one of each kind, made once per test process with node:crypto.
import { generateKeyPair, generateKeyPairSync, type KeyObject } from 'node:crypto';
import { promisify } from 'node:util';
import { chooseSignature, type SignatureChoice, type SignatureOptions } from 'node-pki-schema';

const generate = promisify(generateKeyPair) as (
  type: string,
  options: Record<string, unknown>,
) => Promise<{ privateKey: KeyObject; publicKey: KeyObject }>;

export type KeyKind =
  | 'RSA-2048'
  | 'RSA-3072'
  | 'RSA-PSS-2048 sha256'
  | 'RSA-PSS-2048'
  | 'EC-P256'
  | 'EC-P384'
  | 'EC-P521'
  | 'ED25519'
  | 'ML-DSA-44'
  | 'ML-DSA-65'
  | 'ML-DSA-87';

const KINDS: Record<KeyKind, [type: string, options: Record<string, unknown>]> = {
  'RSA-2048': ['rsa', { modulusLength: 2048 }],
  'RSA-3072': ['rsa', { modulusLength: 3072 }],
  'RSA-PSS-2048 sha256': [
    'rsa-pss',
    { modulusLength: 2048, hashAlgorithm: 'sha256', mgf1HashAlgorithm: 'sha256', saltLength: 32 },
  ],
  'RSA-PSS-2048': ['rsa-pss', { modulusLength: 2048 }],
  'EC-P256': ['ec', { namedCurve: 'prime256v1' }],
  'EC-P384': ['ec', { namedCurve: 'secp384r1' }],
  'EC-P521': ['ec', { namedCurve: 'secp521r1' }],
  ED25519: ['ed25519', {}],
  'ML-DSA-44': ['ml-dsa-44', {}],
  'ML-DSA-65': ['ml-dsa-65', {}],
  'ML-DSA-87': ['ml-dsa-87', {}],
};

const made = new Map<KeyKind, Promise<KeyObject>>();

/** The private key of this kind, the same one for the whole test process */
export function testKey(kind: KeyKind): Promise<KeyObject> {
  let key = made.get(kind);
  if (key === undefined) {
    const [type, options] = KINDS[kind];
    key = generate(type, options).then(({ privateKey }) => privateKey);
    made.set(kind, key);
  }
  return key;
}

/** Another key of the same kind, for the tests that sign with the wrong key */
export async function otherKey(kind: KeyKind): Promise<KeyObject> {
  const [type, options] = KINDS[kind];
  return (await generate(type, options)).privateKey;
}

/**
 * Encrypted keys, each with its passphrase, that no library here signs with. What is wrong with one shows only once it
 * is decrypted, after the refusals cert3 makes for OpenSSL's config alone
 */
export function unusableKeys(): [name: string, key: { pem: string; passphrase: string }][] {
  const passphrase = 'right';
  const encoding = { type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase } as const;
  return [
    ['a key on P-224', generateKeyPairSync('ec', { namedCurve: 'secp224r1' })] as const,
    ['a key on secp256k1', generateKeyPairSync('ec', { namedCurve: 'secp256k1' })] as const,
    ['an X25519 key', generateKeyPairSync('x25519')] as const,
    ['a DSA key', generateKeyPairSync('dsa', { modulusLength: 1024, divisorLength: 160 })] as const,
  ].map(([name, { privateKey }]) => [name, { pem: privateKey.export(encoding) as string, passphrase }]);
}

export const pem = (key: KeyObject): string => key.export({ type: 'pkcs8', format: 'pem' }) as string;

export interface SigningCase {
  name: string;
  kind: KeyKind;
  signature: SignatureOptions;
}

/** Every key kind with the signature options cert3 takes for it */
export const SIGNING_CASES: readonly SigningCase[] = [
  ...(['sha256', 'sha384', 'sha512'] as const).flatMap((hash): SigningCase[] => [
    { name: `RSA-2048 PKCS #1 ${hash}`, kind: 'RSA-2048', signature: { hash } },
    { name: `RSA-2048 PSS ${hash}`, kind: 'RSA-2048', signature: { hash, padding: 'pss' } },
  ]),
  { name: 'RSA-3072 default', kind: 'RSA-3072', signature: {} },
  { name: 'RSA-PSS-2048 restricted to sha256', kind: 'RSA-PSS-2048 sha256', signature: {} },
  { name: 'RSA-PSS-2048 without parameters, sha384', kind: 'RSA-PSS-2048', signature: { hash: 'sha384' } },
  { name: 'EC-P256 default', kind: 'EC-P256', signature: {} },
  { name: 'EC-P256 sha512', kind: 'EC-P256', signature: { hash: 'sha512' } },
  { name: 'EC-P384 default', kind: 'EC-P384', signature: {} },
  { name: 'EC-P384 sha384', kind: 'EC-P384', signature: { hash: 'sha384' } },
  { name: 'EC-P521 sha512', kind: 'EC-P521', signature: { hash: 'sha512' } },
  { name: 'ED25519', kind: 'ED25519', signature: {} },
  { name: 'ML-DSA-44', kind: 'ML-DSA-44', signature: {} },
  { name: 'ML-DSA-65', kind: 'ML-DSA-65', signature: {} },
  { name: 'ML-DSA-87', kind: 'ML-DSA-87', signature: {} },
];

/** The signature node-pki-schema chooses for the key and options, as an operation will */
export function choiceFor(key: KeyObject, signature: SignatureOptions): SignatureChoice {
  return chooseSignature('test', signature, {
    type: key.asymmetricKeyType,
    details: key.asymmetricKeyDetails ?? {},
  });
}
