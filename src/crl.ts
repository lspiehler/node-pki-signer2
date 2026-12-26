// crl.create: node-openssl-cert3's CRL options, checks and CRLs, the TBSCertList built in-process and signed by the CA
// key's backend (ADR 0008).
import { setImmediate } from 'node:timers/promises';
import { type CreateCrlOptions as Cert3CrlOptions } from 'node-pki-schema';
import {
  CRL_OPTIONS,
  checkCrl,
  checkFields,
  checkSignatureOptions,
  onePem,
  snapshot,
  type CheckedCrl,
  type CheckedCrlEntry,
} from 'node-pki-schema/internal';
import { stopIfAborted } from './aborted.ts';
import { readCaCertificate, type CaCertificate } from './certificate-inputs.ts';
import { copiesKeyIdentifier } from './certificate-extensions.ts';
import { crlExtensionsDer, entryWriter, type EncodedIssuers } from './crl-extensions.ts';
import { refuseRepeatedCertificates } from './crl-repeats.ts';
import { element, elementOf, sequence, time } from './der-writer.ts';
import { withSigner2Errors } from './errors.ts';
import { checkSigningKey, type KeySettings, type SignerKeyReference } from './key-reference.ts';
import { prepareCaSigner, signed } from './signed-structure.ts';

/** node-openssl-cert3's crl.create options, with a CA key on any backend signer2 has (ADR 0003) */
export interface CreateCrlOptions extends Omit<Cert3CrlOptions, 'ca'> {
  ca: {
    /** PEM; the CRL's issuer name is taken from it */
    certificate: string;
    key: SignerKeyReference;
  };
}

export interface CreatedCrl {
  /** PEM, as node-openssl-cert3 returns it */
  crl: string;
}

export interface Crls {
  /** A CRL signed by the CA, listing the entries given */
  create(options: CreateCrlOptions, settings?: KeySettings): Promise<CreatedCrl>;
}

/** node-openssl-cert3's text for a subjectKeyIdentifier an authorityKeyIdentifier can't copy, in a CRL */
const UNCOPYABLE_KEY_IDENTIFIER =
  "ca.certificate's subjectKeyIdentifier isn't an OCTET STRING, which OpenSSL can't copy into authorityKeyIdentifier; give authorityKeyIdentifier a keyIdentifier";

/**
 * Entries compared or written before the event loop gets a turn: a CRL can hold millions, and each takes a few
 * microseconds. An entry counts once for each name of its certificateIssuer, as those take the time where it has many
 */
const BATCH = 2000;

/** Awaited after each entry: every BATCH of them other work gets a turn, and a signal aborted meanwhile stops the call */
function turnTaker(step: string, signal: AbortSignal | undefined): (entry: CheckedCrlEntry) => Promise<void> {
  let count = 0;
  return async ({ certificateIssuer }) => {
    count += certificateIssuer?.length ?? 1;
    if (count < BATCH) return;
    count = 0;
    await setImmediate();
    stopIfAborted(step, signal);
  };
}

/** revokedCertificates, or nothing when no certificate is revoked (RFC 5280 5.1.2.6) */
async function revokedCertificates(
  step: string,
  entries: readonly CheckedCrlEntry[],
  issuer: Uint8Array,
  encoded: EncodedIssuers,
  signal: AbortSignal | undefined,
): Promise<Uint8Array[]> {
  if (entries.length === 0) return [];
  const write = entryWriter(step, issuer, encoded);
  const turn = turnTaker(step, signal);
  const written: Uint8Array[] = [];
  for (const entry of entries) {
    written.push(write(entry));
    await turn(entry);
  }
  return [elementOf(0x30, written)];
}

/** The TBSCertList: everything a refusal can come from is checked here, before the key signs */
async function tbsCertList(
  step: string,
  crl: CheckedCrl,
  encoded: EncodedIssuers,
  issuer: CaCertificate,
  algorithm: Uint8Array,
  signal: AbortSignal | undefined,
): Promise<Uint8Array> {
  const extensions = crlExtensionsDer(step, crl, issuer.keyIdentifier);
  return sequence(
    // version 2: every CRL has a CRL number
    Uint8Array.of(0x02, 0x01, 0x01),
    algorithm,
    issuer.subject,
    time(crl.thisUpdate),
    time(crl.nextUpdate),
    ...(await revokedCertificates(step, crl.entries, issuer.subject, encoded, signal)),
    element(0xa0, extensions),
  );
}

export const crl: Crls = {
  // node-openssl-cert3's order of refusals: the options and the key reference, the CRL's content, the CA certificate
  // (its key identifier only where it is copied), the signature options; then the CA key, decrypted, and the signature
  // chosen for it; the CA certificate, and the key against it; then the extensions' encoding, and a CA certificate with
  // no key identifier to copy. An aborted signal comes before the content, which can take long to check. A key on a
  // token or in KMS is opened last, as certificate.sign opens it
  create: withSigner2Errors(async (given: CreateCrlOptions, settings: KeySettings = {}) => {
    const step = 'create CRL';
    const fields = checkFields(step, 'options', snapshot(step, given), CRL_OPTIONS);
    const ca = checkFields(step, 'ca', fields.ca, ['certificate', 'key']);
    const caCertificate = readCaCertificate(
      step,
      onePem(step, 'ca.certificate', ca.certificate, /^CERTIFICATE$/, 'certificate'),
      UNCOPYABLE_KEY_IDENTIFIER,
    );
    // the options and the settings are copied by now: what the caller changes while this waits isn't seen
    const key = checkSigningKey(step, 'ca.key', ca.key, settings);
    const signal = fields.signal as AbortSignal | undefined;
    // copying a long list and checking it each take a while. Two turns: from a timer or I/O the first comes before
    // any other timer
    await setImmediate();
    await setImmediate();
    stopIfAborted(step, signal);
    const content = checkCrl(step, fields);
    // `openssl ca` reads the CA certificate's key identifier only to copy it
    caCertificate.check(copiesKeyIdentifier(content.extensions));
    const ownName = () => caCertificate.read().subject;
    const encoded = await refuseRepeatedCertificates(step, content.entries, ownName, turnTaker(step, signal));
    const signature = checkSignatureOptions(step, fields.signature);
    const { issuer, choice, algorithm, load } = prepareCaSigner(step, key, caCertificate, signature);
    const tbs = await tbsCertList(step, content, encoded, issuer, algorithm, signal);
    return { crl: await signed(step, { tbs, algorithm, label: 'X509 CRL' }, choice, load, signal) };
  }),
};
