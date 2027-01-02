// What every signed structure shares, a certificate, a CSR or a CRL: the signature chosen for the key and its
// AlgorithmIdentifier, the CA's key checked against its certificate, the subject and public key as OpenSSL writes them,
// and the signature by the key's backend around the finished signed part (ADR 0006, ADR 0007, ADR 0008).
import type { KeyObject } from 'node:crypto';
import {
  chooseSignature,
  signatureAlgorithmIdentifier,
  type ParsedSignatureAlgorithm,
  type PureAlgorithm,
  type SignatureChoice,
  type SignatureOptions,
  type Subject,
} from 'node-pki-schema';
import { SIGNATURE_ALGORITHM_OIDS, type Content } from 'node-pki-schema/internal';
import { stopIfAborted } from './aborted.ts';
import type { CaCertificate, CaCertificateInput } from './certificate-inputs.ts';
import { element, hex, oid, sequence } from './der-writer.ts';
import { Signer2Error } from './errors.ts';
import type { ExpectedKey } from './key-kind.ts';
import { prepareSigningKey, type CheckedSigningKey, type LoadKey } from './key-reference.ts';
import { children, content as contentOf, readTlv, type Tlv } from './parse/der.ts';
import { writePublicKey } from './software-key.ts';
import { subjectDer } from './subject-der.ts';

/**
 * What a key's backend is asked for. A signal aborted while the key opens, gives its public key or signs is
 * node-openssl-cert3's ABORTED, whatever the backend said; node:crypto can't be stopped once it signs, so its
 * signature is dropped, as cert3's stopped openssl leaves none.
 */
export async function askBackend<T>(step: string, signal: AbortSignal | undefined, ask: () => Promise<T>): Promise<T> {
  let answer: T;
  try {
    answer = await ask();
  } catch (error) {
    stopIfAborted(step, signal);
    throw error;
  }
  stopIfAborted(step, signal);
  return answer;
}

/** The signature choice for the key, by node-pki-schema's rules */
export function choose(step: string, signature: SignatureOptions, publicKey: KeyObject): SignatureChoice {
  return chooseSignature(step, signature, {
    type: publicKey.asymmetricKeyType,
    details: publicKey.asymmetricKeyDetails ?? {},
  });
}

/**
 * node-pki-schema's name for the signature of a key of node:crypto's type ('ed448' is ED448, 'slh-dsa-sha2-128s' is
 * SLH-DSA-SHA2-128s); signatureAlgorithmIdentifier refuses a name that isn't one
 */
const pureAlgorithm = (type: string | undefined): PureAlgorithm =>
  (Object.keys(SIGNATURE_ALGORITHM_OIDS).find((name) => name.toLowerCase() === type) ?? String(type)) as PureAlgorithm;

/** The AlgorithmIdentifier the signature choice is written with, as node-openssl-cert3's OpenSSL writes it */
export function algorithmIdentifier(step: string, choice: SignatureChoice): Uint8Array {
  const algorithm: ParsedSignatureAlgorithm =
    choice.scheme === 'pure'
      ? { scheme: 'pure', algorithm: pureAlgorithm(choice.type) }
      : { scheme: choice.scheme, hash: choice.hash };
  let identifier: { oid: string; parameters?: string };
  try {
    identifier = signatureAlgorithmIdentifier(algorithm);
  } catch {
    throw new Signer2Error(
      'UNSUPPORTED',
      step,
      `node-pki-signer2 doesn't sign with ${choice.scheme === 'pure' ? (choice.type ?? 'these') : choice.scheme} keys yet; use an RSA, EC, Ed25519, Ed448, ML-DSA or SLH-DSA key, or node-openssl-cert3`,
    );
  }
  return sequence(oid(identifier.oid), ...(identifier.parameters === undefined ? [] : [hex(identifier.parameters)]));
}

/** A CA certificate and how its key signs */
export interface CaSigner {
  issuer: CaCertificate;
  choice: SignatureChoice;
  /** the choice's AlgorithmIdentifier, which goes in the signed part and beside it */
  algorithm: Uint8Array;
  load: LoadKey;
}

/**
 * The CA certificate and how its key signs, in node-openssl-cert3's order: a PEM key is decrypted after every other
 * option, and the signature chosen for the key's own public key; then the CA certificate is read and the key checked
 * against it. A key on a token or in KMS has its signature chosen for the CA certificate's public key.
 */
export function prepareCaSigner(
  step: string,
  key: CheckedSigningKey,
  caCertificate: CaCertificateInput,
  signature: SignatureOptions,
): CaSigner {
  const prepared = prepareSigningKey(step, 'ca.key', key);
  const keyChoice = prepared.publicKey && choose(step, signature, prepared.publicKey);
  const issuer = caCertificate.read();
  const choice = keyChoice ?? choose(step, signature, issuer.publicKey);
  const algorithm = algorithmIdentifier(step, choice);
  const load = prepared.select(choice, { publicKey: issuer.publicKey, from: 'ca.certificate' });
  return { issuer, choice, algorithm, load };
}

/** A SubjectPublicKeyInfo, and its subjectPublicKey bits, which a key identifier is the hash of */
export interface PublicKeyInfo {
  spki: Uint8Array;
  bits: Uint8Array;
}

/**
 * The SubjectPublicKeyInfo as OpenSSL encodes the key it loaded. node:crypto not writing a key it loaded is
 * KEY_BACKEND_FAILED, with its error code only
 */
export function publicKeyInfo(step: string, publicKey: KeyObject): PublicKeyInfo {
  const spki = writePublicKey(step, publicKey, 'der');
  // node:crypto writes SEQUENCE { AlgorithmIdentifier, BIT STRING }; the bits follow the unused-bits octet
  const [, key] = children(spki, readTlv(spki, 0, spki.length)) as [Tlv, Tlv];
  return { spki, bits: contentOf(spki, key, 0x03).subarray(1) };
}

/** A key that signs a structure holding its own public key: a CSR, or a self-signed certificate */
export interface OwnSigner {
  publicKey: PublicKeyInfo;
  choice: SignatureChoice;
  /** the choice's AlgorithmIdentifier, which goes in a certificate's signed part and beside it */
  algorithm: Uint8Array;
  load: LoadKey;
}

const NO_KEY: PublicKeyInfo = { spki: new Uint8Array(), bits: new Uint8Array() };

/**
 * The key's public key and how it signs. A PEM key is decrypted here. A key on a token or in KMS has its public key read
 * from there (ADR 0007 decision 3), and `write`, which writes the structure, is called once before that: content that
 * can't be written never logs in or starts a KMS client.
 */
export async function prepareOwnSigner(
  step: string,
  key: CheckedSigningKey,
  signature: SignatureOptions,
  write: (publicKey: PublicKeyInfo) => void,
  signal: AbortSignal | undefined,
): Promise<OwnSigner> {
  const prepared = prepareSigningKey(step, 'key', key);
  let { publicKey } = prepared;
  let expected: ExpectedKey | undefined;
  if (publicKey === undefined) {
    write(NO_KEY);
    expected = await askBackend(step, signal, () => prepared.readPublicKey(signal));
    ({ publicKey } = expected);
  }
  const choice = choose(step, signature, publicKey);
  const algorithm = algorithmIdentifier(step, choice);
  const load = prepared.select(choice, expected);
  return { publicKey: publicKeyInfo(step, publicKey), choice, algorithm, load };
}

/**
 * Each RDN's place in the caller's list, for refusals: the content's subject is the caller's RDNs, reordered by
 * node-pki-schema's orderSubject
 */
function rdnPaths(given: Subject, ordered: Subject): string[] {
  const used = new Set<number>();
  return ordered.map((rdn) => {
    const index = given.findIndex((each, i) => each === rdn && !used.has(i));
    used.add(index);
    return `subject[${index}]`;
  });
}

/** The subject as it is issued; `given` is the caller's, which refusals name an attribute's place in */
export function issuedSubject(step: string, given: Subject, content: Content): Uint8Array {
  return subjectDer(step, content.subject, rdnPaths(given, content.subject), content.stringEncoding);
}

/** What the signature is made over and put beside, and the PEM block it goes in */
export interface ToSign {
  /** the signed part: a TBSCertificate, a CertificationRequestInfo or a TBSCertList */
  tbs: Uint8Array;
  algorithm: Uint8Array;
  label: 'CERTIFICATE' | 'CERTIFICATE REQUEST' | 'X509 CRL';
}

/** The signed structure in PEM, as node-openssl-cert3 frames it, signed by the key's backend */
export async function signed(
  step: string,
  { tbs, algorithm, label }: ToSign,
  choice: SignatureChoice,
  load: LoadKey,
  signal: AbortSignal | undefined,
): Promise<string> {
  const signature = await askBackend(step, signal, async () => {
    // a signal aborted while the key opens stops every backend's sign before it starts (src/backend.ts)
    const key = await load(signal);
    return key.sign(tbs, choice, signal === undefined ? {} : { signal });
  });
  const der = sequence(tbs, algorithm, element(0x03, Uint8Array.of(0), signature));
  const lines =
    Buffer.from(der)
      .toString('base64')
      .match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}
