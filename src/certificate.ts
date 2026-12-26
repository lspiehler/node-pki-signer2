// certificate.sign and certificate.selfSign: node-openssl-cert3's options, checks and certificates, the TBSCertificate
// built in-process and signed by the key's backend (ADR 0006).
import type { KeyObject } from 'node:crypto';
import { checkValidity, type CertificateContent, type SignatureOptions, type Subject } from 'node-pki-schema';
import {
  CONTENT_OPTIONS,
  checkContent,
  checkFields,
  checkSerialNumber,
  checkSignatureOptions,
  onePem,
  serialNumberContents,
  snapshot,
  type Content,
} from 'node-pki-schema/internal';
import { stopIfAborted } from './aborted.ts';
import { csrPublicKey, readCaCertificate, readCsrBlock } from './certificate-inputs.ts';
import {
  checkCaKeyIdentifier,
  checkSelfAuthority,
  extensionsDer,
  type KeyIdentifiers,
} from './certificate-extensions.ts';
import { element, integerFromContents, sequence, time } from './der-writer.ts';
import { Signer2Error, withSigner2Errors } from './errors.ts';
import { checkSigningKey, prepareSigningKey, type KeySettings, type SignerKeyReference } from './key-reference.ts';
import {
  algorithmIdentifier,
  choose,
  issuedSubject,
  prepareCaSigner,
  publicKeyInfo,
  signed,
} from './signed-structure.ts';

/** certificate.sign's options: node-openssl-cert3's, with a CA key on any backend signer2 has (ADR 0003) */
export interface SignOptions extends CertificateContent {
  /** PEM; its signature is checked, and its public key is the only thing taken from it */
  csr: string;
  ca: {
    /** PEM */
    certificate: string;
    key: SignerKeyReference;
  };
}

/** certificate.selfSign's options: node-openssl-cert3's. The key is a PEM until signer2 reads public keys from tokens and KMS */
export interface SelfSignOptions extends CertificateContent {
  key: SignerKeyReference;
}

export interface SignedCertificate {
  /** PEM, as node-openssl-cert3 returns it */
  certificate: string;
}

export interface Certificates {
  /** A certificate for the CSR's public key, signed by a CA */
  sign(options: SignOptions, settings?: KeySettings): Promise<SignedCertificate>;
  /** A certificate signed with its own key, such as a root CA's */
  selfSign(options: SelfSignOptions, settings?: KeySettings): Promise<SignedCertificate>;
}

interface Details {
  notBefore: string;
  notAfter: string;
  signature: SignatureOptions;
  serial: string;
}

/** The validity, signature options and serial number, checked in node-openssl-cert3's order */
function checkDetails(step: string, fields: Record<string, unknown>): Details {
  const { notBefore, notAfter } = checkValidity(step, fields.validity);
  const signature = checkSignatureOptions(step, fields.signature);
  return { notBefore, notAfter, signature, serial: checkSerialNumber(step, fields.serialNumber) };
}

interface Parts {
  content: Content;
  given: Subject;
  details: Details;
  /** the CA certificate's subject as it holds it, or 'subject' for a self-signed certificate */
  issuer: Uint8Array | 'subject';
  subjectKey: KeyObject;
  authority: KeyIdentifiers['authority'];
  algorithm: Uint8Array;
}

/** The TBSCertificate: everything a refusal can come from is checked here, before the key signs */
function tbsCertificate(step: string, parts: Parts): Uint8Array {
  const { content, details } = parts;
  const { spki, bits } = publicKeyInfo(step, parts.subjectKey);
  const subject = issuedSubject(step, parts.given, content);
  const extensions = extensionsDer(step, content, { subjectPublicKey: bits, authority: parts.authority });
  return sequence(
    // version 3, which OpenSSL writes whether or not there are extensions
    element(0xa0, Uint8Array.of(0x02, 0x01, 0x02)),
    integerFromContents(serialNumberContents(details.serial)),
    parts.algorithm,
    parts.issuer === 'subject' ? subject : parts.issuer,
    sequence(time(details.notBefore), time(details.notAfter)),
    subject,
    spki,
    ...(extensions === undefined ? [] : [element(0xa3, extensions)]),
  );
}

export const certificate: Certificates = {
  // node-openssl-cert3's order of refusals: the options, the CSR's PEM block and the key reference, the content, the CA
  // certificate (read, and its key identifier), the details and the signal; then the CA key, decrypted, and the
  // signature chosen for it; the CA certificate's public key, and the CA certificate against the key; the authority's
  // key identifier; the CSR's bytes and its signature; then the content's encoding. A key on a token or in KMS is
  // checked where a PEM key is opened and opened last, so a request that is refused never logs in or starts a KMS client
  sign: withSigner2Errors(async (given: SignOptions, settings: KeySettings = {}) => {
    const step = 'sign certificate';
    const fields = checkFields(step, 'options', snapshot(step, given), ['csr', 'ca', ...CONTENT_OPTIONS]);
    const csr = readCsrBlock(step, onePem(step, 'csr', fields.csr, /^(NEW )?CERTIFICATE REQUEST$/, 'CSR'));
    const ca = checkFields(step, 'ca', fields.ca, ['certificate', 'key']);
    const caCertificate = readCaCertificate(
      step,
      onePem(step, 'ca.certificate', ca.certificate, /^CERTIFICATE$/, 'certificate'),
    );
    const key = checkSigningKey(step, 'ca.key', ca.key, settings);
    const content = checkContent(step, fields, 'certificate');
    // OpenSSL dies on a key identifier it can't copy whether or not it copies it
    caCertificate.check(true);
    const details = checkDetails(step, fields);
    const signal = fields.signal as AbortSignal | undefined;
    stopIfAborted(step, signal);
    const { issuer, choice, algorithm, load } = prepareCaSigner(step, key, caCertificate, details.signature);
    checkCaKeyIdentifier(step, content.extensions, issuer.keyIdentifier);
    const tbs = tbsCertificate(step, {
      content,
      given: fields.subject as Subject,
      details,
      issuer: issuer.subject,
      subjectKey: await csrPublicKey(step, csr),
      authority: issuer.keyIdentifier,
      algorithm,
    });
    stopIfAborted(step, signal);
    return { certificate: await signed(step, { tbs, algorithm, label: 'CERTIFICATE' }, choice, load, signal) };
  }),

  selfSign: withSigner2Errors(async (given: SelfSignOptions, settings: KeySettings = {}) => {
    const step = 'self-sign certificate';
    const fields = checkFields(step, 'options', snapshot(step, given), ['key', ...CONTENT_OPTIONS]);
    const key = checkSigningKey(step, 'key', fields.key, settings);
    const content = checkContent(step, fields, 'certificate');
    checkSelfAuthority(step, content.extensions);
    const details = checkDetails(step, fields);
    const signal = fields.signal as AbortSignal | undefined;
    stopIfAborted(step, signal);
    // a PEM key, decrypted in memory
    const prepared = prepareSigningKey(step, 'key', key);
    const { publicKey } = prepared;
    if (publicKey === undefined) {
      throw new Signer2Error(
        'UNSUPPORTED',
        step,
        "key is on a PKCS#11 token or in KMS, and node-pki-signer2 can't self-sign a certificate with such a key yet, only make a CSR or sign with it as a CA key; self-sign with a PEM key",
      );
    }
    const choice = choose(step, details.signature, publicKey);
    const algorithm = algorithmIdentifier(step, choice);
    const load = prepared.select(choice, undefined);
    const tbs = tbsCertificate(step, {
      content,
      given: fields.subject as Subject,
      details,
      issuer: 'subject',
      subjectKey: publicKey,
      authority: 'self',
      algorithm,
    });
    return { certificate: await signed(step, { tbs, algorithm, label: 'CERTIFICATE' }, choice, load, signal) };
  }),
};
