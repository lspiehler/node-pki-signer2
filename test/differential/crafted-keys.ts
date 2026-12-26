// Keys crafted to reach the edges of key opening, for the tests that hold signer2's refusals to cert3's: keys
// node:crypto opens but can't write, EC private keys outside 1..n-1 or written in more bytes than their curve's, and
// keys of algorithms or curves that can't sign here. Each is given plain and encrypted, the EC keys in every form.
import { createCipheriv, createHash, generateKeyPairSync, pbkdf2Sync, randomBytes, type KeyObject } from 'node:crypto';

/** A DER value: a tag and its content, with the length in the shortest form */
export function tlv(tag: number, ...content: Uint8Array[]): Buffer {
  const body = Buffer.concat(content);
  const length = body.length;
  const header = length < 0x80 ? [length] : length < 0x100 ? [0x81, length] : [0x82, length >> 8, length & 0xff];
  return Buffer.concat([Buffer.from([tag, ...header]), body]);
}

function armour(der: Uint8Array, label: string, headers = ''): string {
  const body = (
    Buffer.from(der)
      .toString('base64')
      .match(/.{1,64}/g) ?? []
  ).join('\n');
  return `-----BEGIN ${label}-----\n${headers}${body}\n-----END ${label}-----\n`;
}

const oid = (hex: string) => Buffer.from(hex, 'hex');
const EC_PUBLIC_KEY = oid('06072a8648ce3d0201');
const CURVES = {
  'P-256': {
    oid: oid('06082a8648ce3d030107'),
    order: 'ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551',
  },
  'P-384': {
    oid: oid('06052b81040022'),
    order: 'ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973',
  },
  'P-521': {
    oid: oid('06052b81040023'),
    order:
      '01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409',
  },
} as const;

export type Curve = keyof typeof CURVES;

/** The curve's order n as big-endian bytes, as long as the curve's private keys */
export function order(curve: Curve): Buffer {
  return Buffer.from(CURVES[curve].order, 'hex');
}

/** n plus `delta`, written in as many bytes as n */
export function nearOrder(curve: Curve, delta: bigint): Buffer {
  const n = order(curve);
  const value = BigInt(`0x${n.toString('hex')}`) + delta;
  return Buffer.from(value.toString(16).padStart(n.length * 2, '0'), 'hex');
}

/** An ECPrivateKey on the curve with this private key as it is written, and the public key's bytes if given */
export function ecPrivateKey(curve: Curve, scalar: Uint8Array, publicKey?: Uint8Array): Buffer {
  return tlv(
    0x30,
    tlv(0x02, Buffer.from([1])),
    tlv(0x04, scalar),
    tlv(0xa0, CURVES[curve].oid),
    ...(publicKey === undefined ? [] : [tlv(0xa1, tlv(0x03, Buffer.from([0]), publicKey))]),
  );
}

/** The ECPrivateKey wrapped in a PrivateKeyInfo, the curve named outside it */
export function ecPkcs8(curve: Curve, ecKey: Uint8Array): Buffer {
  return tlv(0x30, tlv(0x02, Buffer.from([0])), tlv(0x30, EC_PUBLIC_KEY, CURVES[curve].oid), tlv(0x04, ecKey));
}

export const sec1Pem = (der: Uint8Array): string => armour(der, 'EC PRIVATE KEY');
export const pkcs8Pem = (der: Uint8Array): string => armour(der, 'PRIVATE KEY');

/**
 * A PrivateKeyInfo encrypted as openssl pkcs8 -topk8 -v2 aes-256-cbc writes it (PBES2, PBKDF2 with HMAC-SHA256,
 * 2,048 iterations), without node:crypto opening the key first, so keys it can't write can be encrypted too
 */
export function encryptedPkcs8Pem(info: Uint8Array, passphrase: string): string {
  const salt = randomBytes(16);
  const iv = randomBytes(16);
  const iterations = 2048;
  const key = pbkdf2Sync(passphrase, salt, iterations, 32, 'sha256');
  const cipher = createCipheriv('aes-256-cbc', key, iv);
  const encrypted = Buffer.concat([cipher.update(info), cipher.final()]);
  const pbkdf2 = tlv(
    0x30,
    oid('06092a864886f70d01050c'),
    tlv(
      0x30,
      tlv(0x04, salt),
      tlv(0x02, Buffer.from([0x08, 0x00])),
      tlv(0x30, oid('06082a864886f70d0209'), Buffer.from([0x05, 0x00])),
    ),
  );
  const aes = tlv(0x30, oid('060960864801650304012a'), tlv(0x04, iv));
  const algorithm = tlv(0x30, oid('06092a864886f70d01050d'), tlv(0x30, pbkdf2, aes));
  return armour(tlv(0x30, algorithm, tlv(0x04, encrypted)), 'ENCRYPTED PRIVATE KEY');
}

/** A traditional PEM key encrypted as OpenSSL writes one with AES-256-CBC (its MD5 key derivation) */
export function traditionalPem(label: string, der: Uint8Array, passphrase: string): string {
  const iv = randomBytes(16);
  const salt = iv.subarray(0, 8);
  const first = createHash('md5').update(passphrase).update(salt).digest();
  const second = createHash('md5').update(first).update(passphrase).update(salt).digest();
  const cipher = createCipheriv('aes-256-cbc', Buffer.concat([first, second]), iv);
  const body = Buffer.concat([cipher.update(der), cipher.final()]);
  return armour(body, label, `Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,${iv.toString('hex').toUpperCase()}\n\n`);
}

export interface CraftedKey {
  name: string;
  key: { pem: string; passphrase?: string };
  /** a part of the refusal both give, or undefined for a key both read */
  refused?: string;
}

const NOT_ON_CURVE = (curve: Curve) => `holds an EC private key that isn't from 1 to one less than ${curve}'s order`;
const CANT_WRITE = (code: string) => `but can't write its key (${code}), so it can't be used here`;

/** Every crafted key, plain and encrypted with `passphrase` */
export function craftedKeys(passphrase: string): CraftedKey[] {
  const keys: CraftedKey[] = [];
  /** the key plain as SEC1 and PKCS#8, and encrypted both ways */
  const everyForm = (name: string, curve: Curve, ecKey: Buffer, refused: string | undefined, encrypted = refused) => {
    keys.push(
      { name: `${name}, SEC1`, key: { pem: sec1Pem(ecKey) }, refused },
      { name: `${name}, PKCS#8`, key: { pem: pkcs8Pem(ecPkcs8(curve, ecKey)) }, refused },
      {
        name: `${name}, encrypted PKCS#8`,
        key: { pem: encryptedPkcs8Pem(ecPkcs8(curve, ecKey), passphrase), passphrase },
        refused: encrypted,
      },
      {
        name: `${name}, traditionally encrypted`,
        key: { pem: traditionalPem('EC PRIVATE KEY', ecKey, passphrase), passphrase },
        refused: encrypted,
      },
    );
  };
  // node:crypto opens a P-256 key whose public key is the point at infinity, and can't write it
  everyForm(
    'public key at infinity',
    'P-256',
    ecPrivateKey('P-256', Buffer.alloc(32, 7), Buffer.from([0])),
    CANT_WRITE('ERR_OSSL_EC_INVALID_FORM'),
  );
  // a 64-byte private key on P-256: refused by its length before it is opened, and once an encrypted one is
  // decrypted, node:crypto can't write it
  everyForm(
    'P-256 private key of 64 bytes',
    'P-256',
    ecPrivateKey('P-256', Buffer.alloc(64, 7)),
    'holds an EC private key of 64 bytes, more than the 32 a P-256 key has',
    CANT_WRITE('ERR_OSSL_EC_BUFFER_TOO_SMALL'),
  );
  for (const curve of Object.keys(CURVES) as Curve[]) {
    const length = order(curve).length;
    everyForm(`${curve} private key 0`, curve, ecPrivateKey(curve, Buffer.alloc(length)), NOT_ON_CURVE(curve));
    everyForm(`${curve} private key n`, curve, ecPrivateKey(curve, order(curve)), NOT_ON_CURVE(curve));
    everyForm(`${curve} private key n + 1`, curve, ecPrivateKey(curve, nearOrder(curve, 1n)), NOT_ON_CURVE(curve));
    everyForm(
      `${curve} private key one byte longer than the curve's`,
      curve,
      ecPrivateKey(curve, Buffer.concat([Buffer.from([1]), Buffer.alloc(length)])),
      `holds an EC private key of ${length + 1} bytes, more than the ${length} a ${curve} key has`,
      // decrypted, it is one node:crypto can't write, so that refusal comes first
      CANT_WRITE('ERR_OSSL_EC_BUFFER_TOO_SMALL'),
    );
    // read by both: the largest key, and the same written with two leading zeros, as OpenSSL reads it
    everyForm(`${curve} private key n - 1`, curve, ecPrivateKey(curve, nearOrder(curve, -1n)), undefined);
    everyForm(
      `${curve} private key n - 1 with two leading zeros`,
      curve,
      ecPrivateKey(curve, Buffer.concat([Buffer.alloc(2), nearOrder(curve, -1n)])),
      undefined,
    );
  }
  // keys that can't sign here, whatever their form
  const generate = generateKeyPairSync as (type: string, options: object) => { privateKey: KeyObject };
  const dh = generate('dh', { group: 'modp14' }).privateKey;
  const secp256k1 = generate('ec', { namedCurve: 'secp256k1' }).privateKey;
  keys.push(
    {
      name: 'DH key',
      key: { pem: dh.export({ type: 'pkcs8', format: 'pem' }) as string },
      refused: "holds a DH key (1.2.840.113549.1.3.1), which can't be used here",
    },
    {
      name: 'DH key, encrypted',
      key: {
        pem: dh.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase }) as string,
        passphrase,
      },
      refused: "holds a DH key (1.2.840.113549.1.3.1), which can't be used here",
    },
    {
      name: 'secp256k1 key',
      key: { pem: secp256k1.export({ type: 'sec1', format: 'pem' }) as string },
      refused: "holds an EC key on the curve 1.3.132.0.10, which can't be used here",
    },
    {
      name: 'secp256k1 key, encrypted',
      key: {
        pem: secp256k1.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase }) as string,
        passphrase,
      },
      refused: "holds an EC key on the curve 1.3.132.0.10, which can't be used here",
    },
  );
  // RSA-PSS keys node:crypto opens but can't write (in node-pki-schema's tests too): restricted to MD5, to a
  // negative salt length, or to trailer field 2
  const rsa = generate('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs1', format: 'der' }) as Buffer;
  const NULL = Buffer.from([0x05, 0x00]);
  const integer = (value: number) => tlv(0x02, Buffer.from([value]));
  const hash = (digest: Buffer) => tlv(0x30, digest, NULL);
  const MD5 = oid('06082a864886f70d0205');
  const SHA256 = oid('0609608648016503040201');
  const pss = (digest: Buffer, ...rest: Buffer[]) =>
    tlv(
      0x30,
      integer(0),
      tlv(
        0x30,
        oid('06092a864886f70d01010a'),
        tlv(0x30, tlv(0xa0, hash(digest)), tlv(0xa1, tlv(0x30, oid('06092a864886f70d010108'), hash(digest))), ...rest),
      ),
      tlv(0x04, rsa),
    );
  for (const [name, info, code] of [
    ['RSA-PSS key restricted to MD5', pss(MD5, tlv(0xa2, integer(16))), 'error'],
    ['RSA-PSS key with a negative salt', pss(SHA256, tlv(0xa2, integer(0xff))), 'ERR_OSSL_RSA_INVALID_SALT_LENGTH'],
    [
      'RSA-PSS key with trailer field 2',
      pss(SHA256, tlv(0xa2, integer(32)), tlv(0xa3, integer(2))),
      'ERR_OSSL_RSA_INVALID_TRAILER',
    ],
  ] as const) {
    keys.push(
      { name, key: { pem: pkcs8Pem(info) }, refused: CANT_WRITE(code) },
      {
        name: `${name}, encrypted`,
        key: { pem: encryptedPkcs8Pem(info, passphrase), passphrase },
        refused: CANT_WRITE(code),
      },
    );
  }
  return keys;
}
