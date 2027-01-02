// What certificate.sign reads from the CSR and the CA certificate, read by signer2's reader (ADR 0005) as
// `openssl req -x509 -in - -verify -CA ca.pem` reads them: from the CSR only its public key, after its signature is
// checked; from the CA certificate its subject as it holds it, its public key and its subjectKeyIdentifier (ADR 0006).
import { createPublicKey, type KeyObject } from 'node:crypto';
import { EXTENSION_OIDS, type ParsedExtension } from 'node-pki-schema';
import { signatureFits } from './backend.ts';
import { caKeyIdentifier } from './ca-key-identifier.ts';
import { csrSignature } from './csr-signature.ts';
import { Signer2Error } from './errors.ts';
import { copiedOctetString } from './parse/ber.ts';
import { requestBytes } from './parse/pem.ts';
import { readCaCertificate as readCertificate, readCsrToVerify } from './parse/read.ts';
import { verifySignature, type NodeSignature } from './signature.ts';

/** node-openssl-cert3's text for a CSR whose signature OpenSSL doesn't verify */
const CSR_NOT_VERIFIED =
  "the CSR's signature doesn't match its public key: it was changed after it was signed, or signed with another key. Create a new CSR";

/**
 * The reader's refusal at this step, naming the option: the reader refuses at its own step ('parse CSR'), and the
 * caller gave the input as `path`
 */
function readAt<T>(step: string, path: string, read: () => T): T {
  try {
    return read();
  } catch (error) {
    if (!(error instanceof Signer2Error)) throw error;
    const reason = error.message.slice(error.step.length + 2);
    // no cause: what the reader failed on comes from the caller's input, and a CSR can hold a challenge password
    throw new Signer2Error(error.code, step, `${path}: ${reason}`);
  }
}

/**
 * The bytes of the CSR's PEM block. A block with a header, encrypted ones included, or with lines or base64 OpenSSL's
 * PEM read doesn't take, is refused with node-openssl-cert3's text and where cert3 refuses it: before the other options.
 */
export function readCsrBlock(step: string, pem: string): Uint8Array {
  const block = requestBytes(Buffer.from(pem, 'utf8'));
  if (block !== undefined) return block;
  throw new Signer2Error(
    'UNREADABLE_INPUT',
    step,
    "csr: OpenSSL can't read the input as a CSR: pass the CSR in PEM form (-----BEGIN CERTIFICATE REQUEST-----)",
  );
}

/** A public key as node:crypto loads it, or UNREADABLE_INPUT where OpenSSL can't load it either */
function loadPublicKey(step: string, spki: string, what: string, fix: string): KeyObject {
  try {
    return createPublicKey({ key: Buffer.from(spki, 'hex'), format: 'der', type: 'spki' });
  } catch {
    throw new Signer2Error('UNREADABLE_INPUT', step, `${what} isn't one OpenSSL can read; ${fix}`);
  }
}

/**
 * Whether the CSR's signature is one its key makes and verifies, as OpenSSL checks it: an algorithm for another
 * type of key fails, though node:crypto would check it with the key's own defaults, and so do unused bits
 * ("invalid bit string bits left")
 */
async function csrVerifies(
  signed: Uint8Array,
  bits: Uint8Array,
  algorithm: NodeSignature,
  publicKey: KeyObject,
): Promise<boolean> {
  if (bits[0] !== 0 || !signatureFits(algorithm, publicKey)) return false;
  // node:crypto runs the same OpenSSL as the openssl binary: a signature it fails to check, such as a PSS hash a
  // restricted key doesn't allow, is one OpenSSL's -verify fails too
  return verifySignature(signed, bits.subarray(1), algorithm, publicKey).catch(() => false);
}

/**
 * The public key of the CSR in its PEM block's bytes (readCsrBlock), after its signature is checked with it, as
 * `-verify` does: a CSR OpenSSL doesn't verify, its public key one OpenSSL can't load included, is
 * CSR_SIGNATURE_INVALID with node-openssl-cert3's message. Nothing else is taken from the CSR.
 */
export async function csrPublicKey(step: string, block: Uint8Array): Promise<KeyObject> {
  const read = readAt(step, 'csr', () => readCsrToVerify(block));
  const { publicKey: spki, publicKeyAlgorithm, signatureAlgorithm, signed, signature } = read;
  const notVerified = new Signer2Error('CSR_SIGNATURE_INVALID', step, CSR_NOT_VERIFIED);
  let publicKey: KeyObject;
  try {
    publicKey = createPublicKey({ key: Buffer.from(spki), format: 'der', type: 'spki' });
  } catch {
    // OpenSSL's -verify fails on a key it can't load, as on any signature it can't verify
    throw notVerified;
  }
  const algorithm = csrSignature(signatureAlgorithm, { publicKey, spki, algorithm: publicKeyAlgorithm });
  if (algorithm.kind === 'not checked') {
    // OpenSSL fails one of these with unused bits before it would verify it, and so does signer2
    if (signature[0] !== 0) throw notVerified;
    throw new Signer2Error(
      'UNSUPPORTED',
      step,
      "the CSR is signed with an algorithm OpenSSL verifies and node-pki-signer2 doesn't check yet (SM2, ecdsa-with-Recommended or -Specified, or RSASSA-PSS with another MGF1 hash on a key not restricted to it); sign it with node-openssl-cert3",
    );
  }
  if (algorithm.kind === 'not verified' || !(await csrVerifies(signed, signature, algorithm.signature, publicKey))) {
    throw notVerified;
  }
  return publicKey;
}

export interface CaCertificate {
  /** the subject as the CA certificate holds it, which OpenSSL copies into the issuer byte for byte */
  subject: Uint8Array;
  publicKey: KeyObject;
  /** its subjectKeyIdentifier's keyIdentifier, or undefined where OpenSSL finds none to copy */
  keyIdentifier: Uint8Array | undefined;
}

/** The CA certificate's first subjectKeyIdentifier, which OpenSSL reads: typed, or raw under its identifier */
function firstKeyIdentifier(extensions: readonly ParsedExtension[]): ParsedExtension | undefined {
  return extensions.find((extension) =>
    'name' in extension
      ? extension.name === 'subjectKeyIdentifier'
      : extension.oid === EXTENSION_OIDS.subjectKeyIdentifier,
  );
}

/** The CA certificate, read once: what sign takes from it, its refusals kept for the steps where cert3 refuses */
export interface CaCertificateInput {
  /**
   * Refuses where node-openssl-cert3 checks the CA certificate, before the details and the CA key: one the reader
   * can't read and cert3 can't either (caKeyIdentifier 'unreadable'), and, where `keyIdentifierUsed`, one whose first
   * subjectKeyIdentifier OpenSSL can't copy (UNCOPYABLE_KEY_IDENTIFIER), whether or not the reader reads the rest
   */
  check(keyIdentifierUsed: boolean): void;
  /**
   * what sign takes from it; throws where node-openssl-cert3's OpenSSL fails, after the CA key is opened: on a CA
   * certificate the reader can't read, or a public key OpenSSL can't load. A key identifier OpenSSL can't copy is none
   * here
   */
  read(): CaCertificate;
}

/**
 * node-openssl-cert3's refusal of a CA certificate whose first subjectKeyIdentifier OpenSSL can't decode as an
 * OCTET STRING to copy it (copiedOctetString), on which OpenSSL before 3.5.9 dies on a signal whatever the extensions:
 * another type, one cut short, the indefinite form for a primitive one, a long-form zero length at its limit (ADR 0006
 * decision 9).
 */
const UNCOPYABLE_KEY_IDENTIFIER =
  "ca.certificate's subjectKeyIdentifier isn't an OCTET STRING, and OpenSSL crashes signing with such a CA certificate; issue the CA certificate again with a subjectKeyIdentifier that is an OCTET STRING";

/** A CA certificate the reader can't read, refused where cert3 refuses it */
function unreadableCa(pem: string, error: Signer2Error, uncopyable: Signer2Error): CaCertificateInput {
  const identifier = caKeyIdentifier(pem);
  return {
    check: (keyIdentifierUsed) => {
      if (identifier === 'unreadable') throw error;
      if (identifier === 'uncopyable' && keyIdentifierUsed) throw uncopyable;
    },
    read: () => {
      throw error;
    },
  };
}

/**
 * The CA certificate as signer2's reader reads it, its refusals kept for the steps where cert3 refuses. `uncopyable` is
 * cert3's text for a subjectKeyIdentifier OpenSSL can't copy, which differs for a CRL
 */
export function readCaCertificate(
  step: string,
  pem: string,
  uncopyable: string = UNCOPYABLE_KEY_IDENTIFIER,
): CaCertificateInput {
  const notCopyable = new Signer2Error('INVALID_OPTION', step, uncopyable);
  let read: ReturnType<typeof readCertificate>;
  try {
    read = readAt(step, 'ca.certificate', () => readCertificate(pem));
  } catch (error) {
    if (!(error instanceof Signer2Error)) throw error;
    return unreadableCa(pem, error, notCopyable);
  }
  const { certificate, subject } = read;
  const identifier = firstKeyIdentifier(certificate.extensions);
  let keyIdentifier: Uint8Array | undefined;
  let copyable = true;
  if (identifier !== undefined && 'keyIdentifier' in identifier) {
    keyIdentifier = new Uint8Array(Buffer.from(identifier.keyIdentifier, 'hex'));
  } else if (identifier !== undefined && 'der' in identifier) {
    keyIdentifier = copiedOctetString(new Uint8Array(Buffer.from(identifier.der, 'hex')));
    copyable = keyIdentifier !== undefined;
  }
  return {
    check: (keyIdentifierUsed) => {
      if (!copyable && keyIdentifierUsed) throw notCopyable;
    },
    read: () => ({
      subject,
      publicKey: loadPublicKey(
        step,
        certificate.publicKey.der,
        "ca.certificate's public key",
        'give the CA certificate as PEM',
      ),
      // OpenSSL copies the first subjectKeyIdentifier; an empty one counts as none
      keyIdentifier: keyIdentifier !== undefined && keyIdentifier.length > 0 ? keyIdentifier : undefined,
    }),
  };
}
