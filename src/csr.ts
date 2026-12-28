// csr.create: node-openssl-cert3's options, checks and CSR, the CertificationRequestInfo built in-process and signed by
// the key's backend (ADR 0007).
import {
  CSR_ATTRIBUTE_OIDS,
  stringValueDer,
  type CreateCsrOptions as SchemaCreateCsrOptions,
  type Subject,
} from 'node-pki-schema';
import {
  CSR_ATTRIBUTE_OPTIONS,
  CSR_OPTIONS,
  checkChallengePassword,
  checkChallengePasswordEncoding,
  checkContent,
  checkFields,
  checkSignatureOptions,
  checkText,
  snapshot,
  type Content,
} from 'node-pki-schema/internal';
import { stopIfAborted } from './aborted.ts';
import { extensionsDer } from './certificate-extensions.ts';
import { hex, integer, oid, sequence, setOf } from './der-writer.ts';
import { withSigner2Errors } from './errors.ts';
import type { ExpectedKey } from './key-kind.ts';
import { checkSigningKey, prepareSigningKey, type KeySettings, type SignerKeyReference } from './key-reference.ts';
import {
  algorithmIdentifier,
  askBackend,
  choose,
  issuedSubject,
  publicKeyInfo,
  signed,
  type PublicKeyInfo,
} from './signed-structure.ts';
import { attributeValueDer } from './subject-der.ts';

/** csr.create's options: node-openssl-cert3's, with a key on any backend signer2 has (ADR 0003) */
export interface CreateCsrOptions extends Omit<SchemaCreateCsrOptions, 'key'> {
  key: SignerKeyReference;
}

export interface CreatedCsr {
  /** PEM, as node-openssl-cert3 returns it. A secret where it holds a challenge password */
  csr: string;
}

export interface Csrs {
  /** A CSR for the key's public key, signed with the key */
  create(options: CreateCsrOptions, settings?: KeySettings): Promise<CreatedCsr>;
}

type Attributes = NonNullable<SchemaCreateCsrOptions['attributes']>;

/** The attributes, checked with node-pki-schema's checks in node-openssl-cert3's order */
function checkAttributes(step: string, given: unknown): Attributes {
  const { challengePassword, challengePasswordEncoding, unstructuredName } = checkFields(
    step,
    'attributes',
    given === undefined ? {} : given,
    CSR_ATTRIBUTE_OPTIONS,
  );
  if (challengePassword !== undefined) checkChallengePassword(step, challengePassword);
  checkChallengePasswordEncoding(step, challengePassword, challengePasswordEncoding);
  if (unstructuredName !== undefined) checkText(step, 'attributes.unstructuredName', unstructuredName);
  return {
    ...(challengePassword === undefined ? {} : { challengePassword }),
    ...(challengePasswordEncoding === undefined ? {} : { challengePasswordEncoding }),
    ...(unstructuredName === undefined ? {} : { unstructuredName }),
  };
}

/** What a CSR holds beside its public key */
interface Parts {
  content: Content;
  /** the caller's subject, in the order given */
  given: Subject;
  attributes: Attributes;
}

/** An Attribute: its type and its one value */
const attribute = (type: string, value: Uint8Array): Uint8Array => sequence(oid(type), setOf([value]));

/**
 * The CertificationRequestInfo, as OpenSSL writes it: version 0, and the attributes as a SET OF, so sorted by their
 * encodings, the field there when it is empty too
 */
function requestInfo(step: string, { content, given, attributes }: Parts, { spki, bits }: PublicKeyInfo): Uint8Array {
  const subject = issuedSubject(step, given, content);
  const { stringEncoding } = content;
  const texts = (['challengePassword', 'unstructuredName'] as const).flatMap((name) => {
    const type = CSR_ATTRIBUTE_OIDS[name];
    const value = attributes[name];
    if (value === undefined) return [];
    const path = `attributes.${name}`;
    const encoding = name === 'challengePassword' ? attributes.challengePasswordEncoding : undefined;
    return [
      attribute(
        type,
        encoding === undefined
          ? attributeValueDer(step, path, { type, value }, stringEncoding)
          : hex(stringValueDer(step, path, encoding, value)),
      ),
    ];
  });
  // node-pki-schema refuses an authorityKeyIdentifier in a CSR, so there is no authority to name
  const extensions = extensionsDer(step, content, { subjectPublicKey: bits, authority: undefined });
  const requested = extensions === undefined ? [] : [attribute(CSR_ATTRIBUTE_OIDS.extensionRequest, extensions)];
  return sequence(integer(0), subject, spki, setOf([...texts, ...requested], 0xa0));
}

const NO_KEY: PublicKeyInfo = { spki: new Uint8Array(), bits: new Uint8Array() };

export const csr: Csrs = {
  // node-openssl-cert3's order of refusals: the options and the key reference, the content, the signature options, the
  // attributes and the signal; then the key, decrypted, and the signature chosen for it; then the content's encoding.
  // The content is written before a key on a token or in KMS is opened for its public key, so one that can't be
  // written never logs in or starts a KMS client
  create: withSigner2Errors(async (given: CreateCsrOptions, settings: KeySettings = {}) => {
    const step = 'create CSR';
    const fields = checkFields(step, 'options', snapshot(step, given), CSR_OPTIONS);
    const key = checkSigningKey(step, 'key', fields.key, settings);
    const content = checkContent(step, fields, 'request');
    const signature = checkSignatureOptions(step, fields.signature);
    const attributes = checkAttributes(step, fields.attributes);
    const parts = { content, given: fields.subject as Subject, attributes };
    const signal = fields.signal as AbortSignal | undefined;
    stopIfAborted(step, signal);
    const prepared = prepareSigningKey(step, 'key', key);
    let { publicKey } = prepared;
    let expected: ExpectedKey | undefined;
    if (publicKey === undefined) {
      requestInfo(step, parts, NO_KEY);
      expected = await askBackend(step, signal, () => prepared.readPublicKey(signal));
      ({ publicKey } = expected);
    }
    const choice = choose(step, signature, publicKey);
    const algorithm = algorithmIdentifier(step, choice);
    const load = prepared.select(choice, expected);
    const tbs = requestInfo(step, parts, publicKeyInfo(step, publicKey));
    return { csr: await signed(step, { tbs, algorithm, label: 'CERTIFICATE REQUEST' }, choice, load, signal) };
  }),
};
