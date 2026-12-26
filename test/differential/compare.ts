// How signer2's output is compared with cert3's (the reference): the signed part byte for byte always; the whole
// structure byte for byte where the signature is deterministic (RSA PKCS #1 v1.5, Ed25519, Ed448), and otherwise the
// candidate's signature verified with the issuer's key by OpenSSL, through node:crypto's X509Certificate.
import assert from 'node:assert/strict';
import { X509Certificate, createHash, createPublicKey, type KeyObject } from 'node:crypto';
import type { SignatureChoice } from 'node-pki-schema';
import { opensslRun } from '../parse/helpers.ts';
import { children, pemToDer, readTlv, signedParts, type Tlv } from './der.ts';

/** Whether the same key and input always give the same signature */
export function isDeterministic(choice: SignatureChoice): boolean {
  return (
    choice.scheme === 'pkcs1' || (choice.scheme === 'pure' && (choice.type === 'ed25519' || choice.type === 'ed448'))
  );
}

/** The SHA-1 hash of a key's public key bits, which OpenSSL writes as a key identifier */
export function keyHash(key: KeyObject): Buffer {
  const publicKey = key.type === 'private' ? createPublicKey(key) : key;
  const [, bits] = children(readTlv(publicKey.export({ type: 'spki', format: 'der' })).content) as [Tlv, Tlv];
  return createHash('sha1').update(bits.content.subarray(1)).digest();
}

export interface Comparison {
  /** the signed parts (TBSCertificate) are the same bytes */
  sameTbs: boolean;
  /** the whole certificates are the same bytes */
  identical: boolean;
  /** OpenSSL verifies the candidate's signature with the issuer's public key */
  verifies: boolean;
  /**
   * the candidate's outer signatureAlgorithm is the same DER as the one inside its TBSCertificate, and as the
   * reference's outer one
   */
  sameAlgorithm: boolean;
  /** a PEM candidate is framed as cert3 frames it: one CERTIFICATE block, 64-character lines, LF endings */
  framed: boolean;
}

/** The signature AlgorithmIdentifier inside a TBSCertificate: after the version [0] when there is one, and the serial */
function tbsAlgorithm(tbs: Uint8Array): Uint8Array | undefined {
  const fields = children(readTlv(tbs).content);
  return fields[fields[0]?.tag === 0xa0 ? 2 : 1]?.bytes;
}

/** Whether a PEM is exactly one block of this label with canonical base64 lines */
export function isCanonicalPem(pem: string, label = 'CERTIFICATE'): boolean {
  const body = Buffer.from(pemToDer(pem)).toString('base64');
  const lines = body.match(/.{1,64}/g) ?? [];
  return pem === `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

/** Fails unless OpenSSL verifies the CSR with its own key (`openssl req -verify`), and its PEM is framed as cert3's */
export async function assertCsrVerifies(csr: string, label: string): Promise<void> {
  assert.ok(isCanonicalPem(csr, 'CERTIFICATE REQUEST'), `${label}: the PEM isn't framed as cert3 frames it`);
  const { code, stdout, stderr } = await opensslRun(['req', '-verify', '-noout'], csr);
  // it exits with a failure when the signature isn't the key's; what it writes where is its own choice
  assert.equal(code, 0, `${label}: OpenSSL verifies the CSR (${stderr})`);
  assert.match(stdout.toString() + stderr, /self-signature verify OK/, `${label}: OpenSSL verifies the CSR`);
}

/**
 * Fails unless the candidate CSR matches the reference: the signed part and the signature algorithm byte for byte, and
 * the whole CSR where the signature is deterministic; otherwise OpenSSL verifies it
 */
export async function assertSameCsr(
  reference: string,
  candidate: string,
  choice: SignatureChoice,
  label: string,
): Promise<void> {
  const [theirs, mine] = [signedParts(pemToDer(reference)), signedParts(pemToDer(candidate))];
  const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex');
  assert.equal(hex(mine.tbs), hex(theirs.tbs), `${label}: the CertificationRequestInfo`);
  assert.equal(hex(mine.algorithm), hex(theirs.algorithm), `${label}: the signature algorithm`);
  // cert3's was checked by OpenSSL as it made it
  if (isDeterministic(choice)) assert.equal(candidate, reference, `${label}: the CSR`);
  else await assertCsrVerifies(candidate, label);
}

const der = (certificate: string | Uint8Array) =>
  typeof certificate === 'string' ? pemToDer(certificate) : certificate;

export function compareCertificates(
  reference: string | Uint8Array,
  candidate: string | Uint8Array,
  issuer: KeyObject,
): Comparison {
  const [a, b] = [der(reference), der(candidate)];
  const [mine, theirs] = [signedParts(b), signedParts(a)];
  const inner = tbsAlgorithm(mine.tbs);
  return {
    sameTbs: Buffer.from(theirs.tbs).equals(mine.tbs),
    identical: Buffer.from(a).equals(b),
    verifies: new X509Certificate(b).verify(issuer),
    sameAlgorithm:
      inner !== undefined && Buffer.from(mine.algorithm).equals(inner) && Buffer.from(theirs.algorithm).equals(inner),
    framed: typeof candidate !== 'string' || isCanonicalPem(candidate),
  };
}

/** Fails unless the candidate matches the reference as the harness requires for this signature choice */
export function assertMatchesReference(
  reference: string | Uint8Array,
  candidate: string | Uint8Array,
  issuer: KeyObject,
  choice: SignatureChoice,
): void {
  const comparison = compareCertificates(reference, candidate, issuer);
  assert.ok(comparison.sameTbs, 'the TBSCertificate differs from cert3');
  assert.ok(comparison.verifies, "the issuer's key doesn't verify the signature");
  assert.ok(comparison.sameAlgorithm, "the outer signatureAlgorithm isn't the TBSCertificate's, or cert3's");
  assert.ok(comparison.framed, "the PEM isn't framed as cert3 frames it");
  if (isDeterministic(choice)) assert.ok(comparison.identical, 'the certificate differs from cert3');
}

/**
 * Fails unless the candidate CRL matches the reference: the TBSCertList and the signature algorithm byte for byte, and
 * the whole CRL where the signature is deterministic; `verifies` asks OpenSSL about any other signature
 */
export async function assertSameCrl(
  reference: string,
  candidate: string,
  choice: SignatureChoice,
  label: string,
  verifies: (crl: string) => Promise<void>,
): Promise<void> {
  const [theirs, mine] = [signedParts(pemToDer(reference)), signedParts(pemToDer(candidate))];
  const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex');
  assert.equal(hex(mine.tbs), hex(theirs.tbs), `${label}: the TBSCertList`);
  assert.equal(hex(mine.algorithm), hex(theirs.algorithm), `${label}: the signature algorithm`);
  assert.ok(isCanonicalPem(candidate, 'X509 CRL'), `${label}: the PEM isn't framed as cert3 frames it`);
  if (isDeterministic(choice)) assert.equal(candidate, reference, `${label}: the CRL`);
  else await verifies(candidate);
}
