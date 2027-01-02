// An RSA key's size without node:crypto's asymmetricKeyDetails, which also gives the public exponent as a number: the
// time that takes grows with the square of the exponent's length, and whoever sends a certificate or CSR picks it.
import { createPublicKey, type KeyObject } from 'node:crypto';
import { PUBLIC_KEY_OIDS } from 'node-pki-schema';
import { berChildren } from './ber.ts';
import { DerError, element, oidContent } from './der.ts';

const RSA = element(0x30, element(0x06, oidContent(PUBLIC_KEY_OIDS.RSA)), element(0x05));

/**
 * The bits in an RSA or RSA-PSS key's modulus as OpenSSL counts them (BN_num_bits): node:crypto's modulusLength. `spki`
 * is the SubjectPublicKeyInfo the key was loaded from. Node gives an RSA-PSS key no JWK, and OpenSSL can't write every
 * one it loads (another trailer field than 1), so that one is loaded again as an RSA key, without its parameters.
 */
export function rsaModulusBits(key: KeyObject, spki: Uint8Array): number {
  let plain = key;
  if (key.asymmetricKeyType === 'rsa-pss') {
    const bitString = berChildren(spki, 0)[1];
    if (bitString === undefined) throw new DerError('no key');
    const rsa = element(0x30, RSA, spki.subarray(bitString.start, bitString.end));
    plain = createPublicKey({ key: Buffer.from(rsa), format: 'der', type: 'spki' });
  }
  const modulus = Buffer.from(String(plain.export({ format: 'jwk' }).n), 'base64url');
  const first = modulus.findIndex((octet) => octet !== 0);
  return first < 0 ? 0 : (modulus.length - first) * 8 - Math.clz32(modulus[first] ?? 0) + 24;
}
