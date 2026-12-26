// Whether OpenSSL takes two names for one: node:crypto's checkIssued compares a certificate's issuer with another's
// subject by X509_NAME_cmp, so the names go into two certificates made here (their signatures aren't looked at).
import { X509Certificate, generateKeyPairSync } from 'node:crypto';
import { element } from './der.ts';

const fromHex = (hex: string) => new Uint8Array(Buffer.from(hex, 'hex'));
const spki = new Uint8Array(generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'der' }));
const ED25519 = fromHex('300506032b6570');
const VALIDITY = element(
  0x30,
  element(0x17, new Uint8Array(Buffer.from('260101000000Z'))),
  element(0x17, new Uint8Array(Buffer.from('360101000000Z'))),
);
/** CN=another name */
const OTHER = fromHex(`30173115301306035504030c0c${Buffer.from('another name').toString('hex')}`);

/** A version 1 certificate with these names, its signature 64 zero octets */
function certificate(issuer: Uint8Array, subject: Uint8Array): X509Certificate {
  const tbs = element(0x30, fromHex('020101'), ED25519, issuer, VALIDITY, subject, spki);
  return new X509Certificate(element(0x30, tbs, ED25519, element(0x03, new Uint8Array(65))));
}

/** Throws for a name OpenSSL can't read */
export const opensslMatches = (a: Uint8Array, b: Uint8Array): boolean =>
  certificate(a, OTHER).checkIssued(certificate(OTHER, b));
