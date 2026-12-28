// parseCertificate and parseCsr (ADR 0005): node-pki-signer 0.5's reader (its ADR 0007), which
// finds and decodes a certificate or CSR exactly as `openssl x509` and `openssl req` 3.5 read their standard input,
// with its old-shape output replaced by node-pki-schema 0.2's parse results (its ADR 0003). certificate.sign's CA
// certificate is found as `openssl req -x509 -CA` finds it in a file instead (ADR 0006 decision 11). The parse fails only where
// OpenSSL refuses the input; what a typed form can't hold comes back raw, with the bytes OpenSSL holds.
import { createPublicKey } from 'node:crypto';
import {
  CSR_ATTRIBUTE_OIDS,
  PARSE_STEPS,
  PUBLIC_KEY_OIDS,
  Refusal,
  type ParsedCertificate,
  type ParsedCsr,
  type ParsedCsrAttributes,
  type ParsedEncoding,
  type ParsedExtension,
  type ParsedPublicKey,
  type ParsedSignatureAlgorithm,
  type ParsedSubject,
} from 'node-pki-schema';
import {
  STRING_TAGS,
  checkChallengePassword,
  MAX_CHALLENGE_PASSWORD_BYTES,
  checkText,
  publicKeyAlgorithmFrom,
  readStringValue,
  readTime,
  readVersion,
  serialText,
  signatureAlgorithmFrom,
} from 'node-pki-schema/internal';
import { Signer2Error, withSigner2Errors } from '../errors.ts';
import {
  ANY,
  anyOf,
  berChildren,
  berToDER,
  sequence,
  sequenceOf,
  setOf,
  value,
  writtenAtAny,
  type BerValue,
  type Shape,
} from './ber.ts';
import { DerError, children, element, hex, oidText, readTlv, whole, type Tlv } from './der.ts';
import { readExtension } from './extensions.ts';
import { NameValueError, readHeldName } from './names.ts';
import {
  PemError,
  readCaCertificateFile as findCaCertificate,
  readCertificate as findCertificate,
  readRequest as findRequest,
} from './pem.ts';

// certificates and CSRs as OpenSSL's templates read them (crypto/x509/x_x509.c, x_req.c, x_name.c, x_pubkey.c,
// x_exten.c, x_attrib.c, crypto/asn1/x_algor.c, a_time.c), for ber.ts
const BOOLEAN = value(1);
const INTEGER = value(2);
const BIT_STRING = value(3);
const OCTET_STRING = value(4);
const OID = value(6);
// ASN1_TIME and ASN1_PRINTABLE (a name's values) are multi-strings: a value of one of these universal types; a
// SEQUENCE in a name is kept as sent
const TIME = value(23, 24);
const PRINTABLE = anyOf([3, 7, 8, 9, 11, 12, 13, 14, 15, 16, 18, 19, 20, 22, 28, 29, 30]);
const ALGORITHM = sequence(OID, { shape: ANY, optional: true });
export const NAME = sequenceOf(setOf(sequence(OID, PRINTABLE)));
const PUBLIC_KEY_INFO = sequence(ALGORITHM, BIT_STRING);
const EXTENSION = sequence(OID, { shape: BOOLEAN, optional: true }, OCTET_STRING);
/** A certificate's or CSR's extensions, as X509_EXTENSIONS reads them */
export const EXTENSIONS = sequenceOf(EXTENSION);
const TBS_CERTIFICATE = sequence(
  { shape: INTEGER, tag: { number: 0, explicit: true }, optional: true },
  INTEGER,
  ALGORITHM,
  NAME,
  sequence(TIME, TIME),
  NAME,
  PUBLIC_KEY_INFO,
  { shape: BIT_STRING, tag: { number: 1, explicit: false }, optional: true },
  { shape: BIT_STRING, tag: { number: 2, explicit: false }, optional: true },
  { shape: EXTENSIONS, tag: { number: 3, explicit: true }, optional: true },
);
const REQUEST_INFO = sequence(INTEGER, NAME, PUBLIC_KEY_INFO, {
  shape: setOf(sequence(OID, setOf(ANY))),
  tag: { number: 0, explicit: false },
  optional: true,
});
const signed = (body: Shape): Shape => sequence(body, ALGORITHM, BIT_STRING);

// x509_name_ex_d2i decodes a name from at most this many bytes
const X509_NAME_MAX = 1024 * 1024;

/** Why OpenSSL refuses the input, in the reader's own words: never a quote of the input */
class Unreadable extends Error {
  override name = 'Unreadable';
}

/** Where the signed part's fields are: in the DER ber.ts made, and in the bytes as sent */
interface Fields {
  der: Uint8Array;
  sent: Uint8Array;
  /** each field of the signed part in `der` */
  at: Tlv[];
  /** each field of the signed part in `sent`, in the same order */
  sentAt: { start: number; end: number }[];
}

/** A certificate or CSR as OpenSSL's decoder reads it, with the names it refuses to load already read */
interface Decoded {
  fields: Fields;
  names: ParsedSubject[];
}

/** What is read: its step, how OpenSSL finds it, its shape, the fields that are names, and what fixes it */
interface Kind {
  step: string;
  name: string;
  pemLabel: string;
  /** whether OpenSSL reads it as DER too: openssl req reads DER only after a PEM block it couldn't read */
  der: boolean;
  find: <T>(input: Uint8Array, decode: (der: Uint8Array) => T) => T;
  shape: Shape;
  /** the names to read as OpenSSL loads them, by their place among the signed part's fields, and what each is called */
  names: (at: Tlv[]) => { index: number; path: string }[];
  fix: string;
}

const CERTIFICATE: Kind = {
  step: PARSE_STEPS.certificate,
  name: 'certificate',
  pemLabel: 'CERTIFICATE',
  der: true,
  find: findCertificate,
  shape: signed(TBS_CERTIFICATE),
  // [0] version is optional; then serial, signature, issuer, validity, subject
  names: (at) => {
    const offset = at[0]?.identifier === 0xa0 ? 1 : 0;
    return [
      { index: offset + 2, path: 'issuer' },
      { index: offset + 4, path: 'subject' },
    ];
  },
  fix: 'it is damaged or not a certificate; get a fresh copy from its issuer',
};

const CSR: Kind = {
  step: PARSE_STEPS.csr,
  name: 'CSR',
  pemLabel: 'CERTIFICATE REQUEST',
  der: false,
  find: findRequest,
  shape: signed(REQUEST_INFO),
  names: () => [{ index: 1, path: 'subject' }],
  fix: 'it is damaged or not a CSR; create a new one',
};

/** The fields of the signed part (the first element of the outer SEQUENCE), in the DER and in the bytes as sent */
function signedFields(der: Uint8Array, sent: Uint8Array): Fields {
  const outer = readTlv(der, 0, der.length);
  const [body] = children(der, outer);
  const [sentBody] = berChildren(sent, 0);
  if (body === undefined || sentBody === undefined) throw new Unreadable('no signed part');
  return { der, sent, at: children(der, body), sentAt: berChildren(sent, sentBody.start) };
}

/**
 * The object of `kind` OpenSSL reads from `input`: decoded as OpenSSL's decoder does, which refuses what OpenSSL
 * refuses, so OpenSSL goes on to the next object where it does. Every failure is a Signer2Error with code
 * UNREADABLE_INPUT, or UNSUPPORTED where what else the input holds is what this reader doesn't follow (ADR 0005).
 */
function find(input: Uint8Array, kind: Kind): Decoded {
  const decode = (bytes: Uint8Array): Decoded => {
    // up to the end of the first value: a trusted certificate's trust settings follow it
    const read = berToDER(bytes, 0, bytes.length, kind.shape);
    const fields = signedFields(read.der, bytes.subarray(0, read.end));
    const names = kind.names(fields.at).map(({ index, path }) => {
      const name = fields.at[index];
      const sentName = fields.sentAt[index];
      if (name === undefined || sentName === undefined) throw new Unreadable(`no ${path}`);
      if (sentName.end - sentName.start > X509_NAME_MAX) {
        throw new Unreadable(`the ${path} is longer than OpenSSL reads (1 MiB)`);
      }
      try {
        return readHeldName(read.der, name, fields.sent, sentName.start, berChildren);
      } catch (error) {
        if (error instanceof NameValueError) throw new Unreadable(`${path}${error.message}`);
        throw error;
      }
    });
    return { fields, names };
  };
  try {
    return kind.find(input, decode);
  } catch (error) {
    const cause = error as Error;
    if (cause instanceof PemError && cause.noObject) {
      throw new Signer2Error(
        'UNREADABLE_INPUT',
        kind.step,
        `no ${kind.name} found: pass the ${kind.name} in PEM form (-----BEGIN ${kind.pemLabel}-----)${kind.der ? ' or as DER' : ''}`,
      );
    }
    if (cause instanceof PemError && cause.otherContent) {
      throw new Signer2Error(
        'UNSUPPORTED',
        kind.step,
        `${cause.message}, which node-pki-signer2 doesn't follow: send the ${kind.name} on its own, in PEM or DER form`,
      );
    }
    throw new Signer2Error(
      'UNREADABLE_INPUT',
      kind.step,
      `the ${kind.name} can't be read (${cause.message}): ${kind.fix}`,
      {
        cause,
      },
    );
  }
}

/**
 * The input as bytes: a string is read as UTF-8, as it would be written to OpenSSL's standard input. Empty input is
 * refused as the caller's mistake, before any reading, as node-openssl-cert3 refuses it.
 */
function inputBytes(step: string, input: unknown, kind: Kind): Uint8Array {
  const bytes =
    typeof input === 'string'
      ? new Uint8Array(Buffer.from(input, 'utf8'))
      : input instanceof Uint8Array
        ? input
        : undefined;
  if (bytes === undefined) {
    const forms = kind.der ? 'a string (PEM) or a Uint8Array (PEM or DER)' : 'a string or a Uint8Array, in PEM form';
    throw new Refusal(step, `input must be ${forms}: pass the ${kind.name} as one`);
  }
  if (bytes.length === 0) {
    throw new Refusal(
      step,
      `input is empty: pass the ${kind.name} in PEM form (-----BEGIN ${kind.pemLabel}-----)${kind.der ? ' or as DER' : ''}`,
    );
  }
  return bytes;
}

// --- the parts of a result ---

const at = (fields: Fields, index: number): Tlv => {
  const tlv = fields.at[index];
  if (tlv === undefined) throw new DerError('missing field');
  return tlv;
};

/** An element's content */
export const contentOf = (bytes: Uint8Array, tlv: Tlv): Uint8Array => bytes.subarray(tlv.contentStart, tlv.contentEnd);

/** The bytes as sent of the field at `index`, which the signed part holds as it was sent */
function sentField(fields: Fields, index: number): Uint8Array {
  const sent = fields.sentAt[index];
  if (sent === undefined) throw new DerError('missing field');
  return fields.sent.subarray(sent.start, sent.end);
}

/** An AlgorithmIdentifier: the OID from the DER, the parameters from `parameters` (the bytes OpenSSL holds) */
function algorithm(
  der: Uint8Array,
  tlv: Tlv,
  parameters: Uint8Array | undefined,
): { oid: string; parameters: string | undefined } {
  const [oid] = children(der, tlv);
  if (oid === undefined) throw new DerError('no algorithm');
  return { oid: oidText(contentOf(der, oid)), parameters: parameters === undefined ? undefined : hex(parameters) };
}

/** The parameters element of the AlgorithmIdentifier sent at `start`, as sent */
function sentParameters(sent: Uint8Array, start: number): Uint8Array | undefined {
  const parameters = berChildren(sent, start)[1];
  return parameters === undefined ? undefined : sent.subarray(parameters.start, parameters.end);
}

/** The signature algorithm, named by signatureAlgorithmFrom */
function signatureAlgorithm(der: Uint8Array, tlv: Tlv, parameters: Uint8Array | undefined): ParsedSignatureAlgorithm {
  const { oid, parameters: given } = algorithm(der, tlv, parameters);
  return signatureAlgorithmFrom(oid, given);
}

const RSA_OIDS = new Set<string>([PUBLIC_KEY_OIDS.RSA, PUBLIC_KEY_OIDS['RSA-PSS']]);

/**
 * An RSA key's modulus bits as OpenSSL counts them (BN_num_bits), from the key Node's OpenSSL loads as the openssl
 * binary loads it, or undefined when it can't load the key or its modulus is zero. Node gives RSA-PSS keys no JWK, so
 * the count is the loaded key's modulusLength.
 */
function rsaBits(spki: Uint8Array): number | undefined {
  try {
    const bits = createPublicKey({ key: Buffer.from(spki), format: 'der', type: 'spki' }).asymmetricKeyDetails
      ?.modulusLength;
    return bits === undefined || bits === 0 ? undefined : bits;
  } catch {
    return undefined;
  }
}

/** A SubjectPublicKeyInfo's algorithm: the OID from the DER, the parameters as sent */
export interface KeyAlgorithm {
  oid: string;
  parameters: Uint8Array | undefined;
}

/** The algorithm of the SubjectPublicKeyInfo at `index` */
function keyAlgorithm(fields: Fields, index: number): KeyAlgorithm {
  const [algorithmTlv, keyTlv] = children(fields.der, at(fields, index));
  if (algorithmTlv === undefined || keyTlv === undefined) throw new DerError('no key');
  const sent = sentField(fields, index);
  const sentAlgorithm = berChildren(sent, 0)[0];
  const parameters = sentAlgorithm === undefined ? undefined : sentParameters(sent, sentAlgorithm.start);
  return { oid: algorithm(fields.der, algorithmTlv, parameters).oid, parameters };
}

/** The public key: its type by publicKeyAlgorithmFrom, and the SubjectPublicKeyInfo as the signed part holds it */
function publicKey(fields: Fields, index: number): ParsedPublicKey {
  const { der } = fields;
  const sent = sentField(fields, index);
  const { oid, parameters } = keyAlgorithm(fields, index);
  // keyAlgorithm found the AlgorithmIdentifier
  const [algorithmTlv] = children(der, at(fields, index)) as [Tlv];
  const details: { curve?: string; bits?: number; parameters?: string } = {};
  if (parameters !== undefined) details.parameters = hex(parameters);
  // the curve from the parameters as OpenSSL decoded them, so a high-tag form or a long-form length names it too
  const decoded = children(der, algorithmTlv)[1];
  if (oid === PUBLIC_KEY_OIDS.EC && decoded?.identifier === 0x06) {
    try {
      details.curve = oidText(contentOf(der, decoded));
    } catch {
      // an identifier oidText can't read: an EC key without a named curve
    }
  }
  if (RSA_OIDS.has(oid)) {
    const bits = rsaBits(sent);
    if (bits !== undefined) details.bits = bits;
  }
  return { ...publicKeyAlgorithmFrom(oid, details), der: hex(sent) };
}

/** readVersion of an INTEGER's content, or versionDer where it isn't a safe integer */
function version(content: Uint8Array): { version: number } | { versionDer: string } {
  const read = readVersion(hex(content));
  return read === undefined ? { versionDer: hex(content) } : { version: read };
}

/**
 * A validity time as signing takes it, and its TLV as sent where signing wouldn't write those bytes: text signing
 * writes otherwise, or a header that isn't the short primitive one (a long-form or indefinite length, a constructed
 * or high-tag form)
 */
function time(der: Uint8Array, tlv: Tlv, sent: Uint8Array): { time?: string; der?: string } {
  const content = contentOf(der, tlv);
  const read = readTime(tlv.identifier, hex(content));
  const asWritten = read.canonical && Buffer.from(sent).equals(element(tlv.identifier, content));
  return { ...(read.time !== undefined && { time: read.time }), ...(!asWritten && { der: hex(sent) }) };
}

function validity(fields: Fields, index: number): ParsedCertificate['validity'] {
  const { der } = fields;
  const [notBefore, notAfter] = children(der, at(fields, index));
  const sent = sentField(fields, index);
  const [sentBefore, sentAfter] = berChildren(sent, 0);
  if (!notBefore || !notAfter || !sentBefore || !sentAfter) throw new DerError('no validity');
  const before = time(der, notBefore, sent.subarray(sentBefore.start, sentBefore.end));
  const after = time(der, notAfter, sent.subarray(sentAfter.start, sentAfter.end));
  return {
    ...(before.time !== undefined && { notBefore: before.time }),
    ...(after.time !== undefined && { notAfter: after.time }),
    ...(before.der !== undefined && { notBeforeDer: before.der }),
    ...(after.der !== undefined && { notAfterDer: after.der }),
  };
}

/** A list of extensions (SEQUENCE OF Extension) in DER, each typed or raw */
function extensions(der: Uint8Array, list: Tlv): ParsedExtension[] {
  return children(der, list).map((extension) => {
    const [oid, ...rest] = children(der, extension);
    const flag = rest.length === 2 ? rest[0] : undefined;
    const value = rest.at(-1);
    if (oid === undefined || value === undefined) throw new DerError('not an extension');
    // OpenSSL reads any BOOLEAN value but zero as true
    const critical = flag !== undefined && (der[flag.contentStart] ?? 0) !== 0;
    return readExtension(oidText(contentOf(der, oid)), critical, contentOf(der, value));
  });
}

// --- certificates ---

function certificate({ fields, names }: Decoded): ParsedCertificate {
  const { der } = fields;
  const [issuer = [], subject = []] = names;
  const versioned = fields.at[0]?.identifier === 0xa0;
  const offset = versioned ? 1 : 0;
  let versionField: { version: number } | { versionDer: string } = { version: 1 };
  if (versioned) {
    const [integer] = children(der, at(fields, 0));
    if (integer === undefined) throw new DerError('no version');
    versionField = version(contentOf(der, integer));
  }
  const sentSignature = fields.sentAt[offset + 1];
  if (sentSignature === undefined) throw new DerError('no signature algorithm');
  const result: ParsedCertificate = {
    subject,
    validity: validity(fields, offset + 3),
    extensions: [],
    ordering: 'asGiven',
    ...versionField,
    serialNumber: serialText(hex(contentOf(der, at(fields, offset)))),
    signatureAlgorithm: signatureAlgorithm(
      der,
      at(fields, offset + 1),
      sentParameters(fields.sent, sentSignature.start),
    ),
    issuer,
    publicKey: publicKey(fields, offset + 5),
  };
  fields.at.slice(offset + 6).forEach((field, i) => {
    const index = offset + 6 + i;
    if (field.identifier === 0x81) result.issuerUniqueId = hex(sentField(fields, index));
    else if (field.identifier === 0x82) result.subjectUniqueId = hex(sentField(fields, index));
    else if (field.identifier === 0xa3) {
      const [list] = children(der, field);
      if (list === undefined) throw new DerError('no extensions');
      result.extensions = extensions(der, list);
    }
  });
  return result;
}

/**
 * The certificate in `input` as `openssl x509` 3.5 reads it from standard input: the first object, PEM or DER, that is
 * a certificate it can decode. A string is read as UTF-8; a Uint8Array may hold PEM or DER. Rejects with a
 * Signer2Error: UNREADABLE_INPUT where OpenSSL refuses the input, UNSUPPORTED where the input holds what this reader
 * doesn't follow (an encrypted block and no certificate after it, a Microsoft key blob header),
 * INVALID_OPTION for input that is
 * neither a string nor a Uint8Array.
 */
export const parseCertificate = withSigner2Errors((input: string | Uint8Array): Promise<ParsedCertificate> =>
  // withSigner2Errors turns what this throws into a rejection
  Promise.resolve(certificate(find(inputBytes(PARSE_STEPS.certificate, input, CERTIFICATE), CERTIFICATE))),
);

// --- CSRs ---

interface Attribute {
  oid: string;
  /** each value's TLV in hex, as sent */
  values: string[];
  /** each value as ber.ts made it DER, for reading a string */
  der: Uint8Array[];
  /** each value as sent */
  sent: Uint8Array[];
}

function attributes(fields: Fields): Attribute[] {
  const index = fields.at.findIndex((field) => field.identifier === 0xa0);
  if (index === -1) return [];
  const { der, sent } = fields;
  const sentSet = fields.sentAt[index];
  if (sentSet === undefined) throw new DerError('no attributes');
  const sentAttributes = berChildren(sent, sentSet.start);
  return children(der, at(fields, index)).map((attribute, i) => {
    const [oid, set] = children(der, attribute);
    const sentAttribute = sentAttributes[i];
    if (oid === undefined || set === undefined || sentAttribute === undefined) throw new DerError('not an attribute');
    const sentSetOfValues = berChildren(sent, sentAttribute.start)[1];
    if (sentSetOfValues === undefined) throw new DerError('no attribute values');
    const sentValues = berChildren(sent, sentSetOfValues.start).map(({ start, end }) => sent.subarray(start, end));
    return {
      oid: oidText(contentOf(der, oid)),
      values: sentValues.map(hex),
      der: children(der, set).map((value) => whole(der, value)),
      sent: sentValues,
    };
  });
}

/**
 * A string attribute's text where it is one value, sent primitive, of a STRING_TAGS type readStringValue reads and
 * `check` takes, with its string type. A string sent in pieces stays in attributes.other with its bytes as sent, as a
 * name's does. No string type takes more than 4 octets for a character, so one over 4 times `maxBytes`, the longest
 * text `check` takes as UTF-8, can't pass, and its text isn't made.
 */
function text(
  attribute: Attribute,
  check: (value: string) => void,
  maxBytes = Infinity,
): { value: string; encoding: ParsedEncoding } | undefined {
  const [value, ...rest] = attribute.der;
  const [sent] = attribute.sent;
  if (value === undefined || sent === undefined || rest.length > 0 || (sent[0] ?? 0) & 0x20) return undefined;
  const encoding = (Object.keys(STRING_TAGS) as ParsedEncoding[]).find((each) => STRING_TAGS[each] === value[0]);
  if (encoding === undefined) return undefined;
  try {
    const content = contentOf(value, readTlv(value, 0, value.length));
    if (content.length > 4 * maxBytes) return undefined;
    const read = readStringValue(encoding, hex(content));
    check(read);
    return { value: read, encoding };
  } catch {
    return undefined;
  }
}

/**
 * The extensions an extension request holds, as OpenSSL 3.5 reads them (get_extensions_by_nid): undefined where
 * OpenSSL can't use it (no value, a value that isn't a SEQUENCE of extensions), so the CSR has no extensions
 */
function requested(attribute: Attribute): ParsedExtension[] | undefined {
  const [value] = attribute.sent;
  if (value === undefined) return undefined;
  try {
    const { der } = berToDER(value, 0, value.length, EXTENSIONS);
    return extensions(der, readTlv(der, 0, der.length));
  } catch {
    return undefined;
  }
}

function csrAttributes(
  all: Attribute[],
): Pick<ParsedCsr, 'requestedExtensions' | 'requestedExtensionsFrom' | 'attributes'> {
  // X509_REQ_get_extensions: PKCS #9's first, then Microsoft's when PKCS #9's is missing or holds none; one OpenSSL
  // can't use ends the search with no extensions
  let used: Attribute | undefined;
  let requestedExtensions: ParsedExtension[] = [];
  let requestedExtensionsFrom: ParsedCsr['requestedExtensionsFrom'];
  for (const [from, oid] of [
    ['pkcs9', CSR_ATTRIBUTE_OIDS.extensionRequest],
    ['microsoft', CSR_ATTRIBUTE_OIDS.microsoftExtensionRequest],
  ] as const) {
    const attribute = all.find((each) => each.oid === oid);
    if (attribute === undefined) continue;
    const read = requested(attribute);
    if (read === undefined) break;
    if (read.length > 0) {
      used = attribute;
      requestedExtensions = read;
      requestedExtensionsFrom = from;
      break;
    }
  }
  const typed: Pick<ParsedCsrAttributes, 'challengePassword' | 'challengePasswordEncoding' | 'unstructuredName'> = {};
  const once = (oid: string) => {
    const copies = all.filter((each) => each.oid === oid);
    return copies.length === 1 ? copies[0] : undefined;
  };
  const password = once(CSR_ATTRIBUTE_OIDS.challengePassword);
  const challengePassword =
    password &&
    text(
      password,
      (value) => {
        checkChallengePassword('parse CSR', value);
      },
      MAX_CHALLENGE_PASSWORD_BYTES,
    );
  if (challengePassword !== undefined) {
    typed.challengePassword = challengePassword.value;
    typed.challengePasswordEncoding = challengePassword.encoding;
  }
  const unstructured = once(CSR_ATTRIBUTE_OIDS.unstructuredName);
  const unstructuredName =
    unstructured &&
    text(unstructured, (value) => {
      checkText('parse CSR', 'value', value);
    });
  if (unstructuredName !== undefined) typed.unstructuredName = unstructuredName.value;
  const other = all
    .filter(
      (attribute) =>
        !(attribute === used && attribute.values.length === 1) &&
        !(challengePassword !== undefined && attribute === password) &&
        !(unstructuredName !== undefined && attribute === unstructured),
    )
    .map(({ oid, values }) => ({ oid, values }));
  return {
    requestedExtensions,
    ...(requestedExtensionsFrom !== undefined && { requestedExtensionsFrom }),
    attributes: { ...typed, other },
  };
}

function csr({ fields, names }: Decoded): ParsedCsr {
  const { der, sent } = fields;
  const [subject = []] = names;
  // the signature algorithm outside the signed part, its parameters as sent, as a certificate's are
  const outer = readTlv(der, 0, der.length);
  const [, signatureTlv] = children(der, outer);
  const [, sentAlgorithm] = berChildren(sent, 0);
  if (signatureTlv === undefined || sentAlgorithm === undefined) throw new DerError('no signature algorithm');
  const parameters = sentParameters(sent, sentAlgorithm.start);
  return {
    subject,
    ...csrAttributes(attributes(fields)),
    ordering: 'asGiven',
    ...version(contentOf(der, at(fields, 0))),
    publicKey: publicKey(fields, 2),
    signatureAlgorithm: signatureAlgorithm(der, signatureTlv, parameters),
  };
}

/**
 * The CSR in `input` as `openssl req` 3.5 reads it from standard input: the first PEM block named CERTIFICATE REQUEST or
 * NEW CERTIFICATE REQUEST. OpenSSL reads DER only after a PEM block it couldn't read, since the PEM read takes the rest
 * of standard input, so a CSR is sent as PEM. A string is read as UTF-8, a Uint8Array as the bytes of the input. The signature isn't
 * checked. The result can hold a challenge password, a secret: never log it whole. Rejects as parseCertificate does.
 */
export const parseCsr = withSigner2Errors((input: string | Uint8Array): Promise<ParsedCsr> =>
  Promise.resolve(csr(find(inputBytes(PARSE_STEPS.csr, input, CSR), CSR))),
);

// --- the DER OpenSSL writes, for the differential tests ---

/**
 * The DER OpenSSL writes for a certificate or CSR it read (i2d, `-outform DER`): the signed part as it was sent, which
 * OpenSSL keeps for the signature, then the signature algorithm and signature, encoded again as OpenSSL decoded them,
 * in a SEQUENCE with a DER length. The same bytes as sent for one that was DER.
 */
function heldEncoding({ fields }: Decoded): Uint8Array {
  const { der, sent } = fields;
  const [signedPart, sentAlgorithm] = berChildren(sent, 0);
  const [, algorithmTlv, signature] = children(der, readTlv(der, 0, der.length));
  if (!signedPart || !sentAlgorithm || !algorithmTlv || !signature) throw new DerError('not a signed object');
  const [oid] = children(der, algorithmTlv);
  if (oid === undefined) throw new DerError('no algorithm');
  const parameter = berChildren(sent, sentAlgorithm.start)[1];
  return element(
    0x30,
    sent.subarray(signedPart.start, signedPart.end),
    element(0x30, whole(der, oid), ...(parameter ? [writtenAtAny(sent, parameter.start, parameter.end)] : [])),
    whole(der, signature),
  );
}

/** The DER `openssl x509 -outform DER` writes for the certificate in `input`; throws as parseCertificate rejects */
export const certificateHeldEncoding = (input: string | Uint8Array): Uint8Array =>
  heldEncoding(find(inputBytes(PARSE_STEPS.certificate, input, CERTIFICATE), CERTIFICATE));

/** The DER `openssl req -outform DER` writes for the CSR in `input`; throws as parseCsr rejects */
export const csrHeldEncoding = (input: string | Uint8Array): Uint8Array =>
  heldEncoding(find(inputBytes(PARSE_STEPS.csr, input, CSR), CSR));

// --- what certificate.sign reads (ADR 0006) ---

/** What `openssl req -verify` checks in a CSR, read as parseCsr reads it; its attributes are never decoded */
export interface CsrToVerify {
  /** the SubjectPublicKeyInfo as the signed part holds it */
  publicKey: Uint8Array;
  publicKeyAlgorithm: KeyAlgorithm;
  signatureAlgorithm: ParsedSignatureAlgorithm;
  /** the signed part as it was sent, which OpenSSL verifies the signature over */
  signed: Uint8Array;
  /** the signature BIT STRING's content: its unused-bits octet, then the signature */
  signature: Uint8Array;
}

/** The CA certificate as `openssl req -x509 -CA` reads its file: PEM only, as node-openssl-cert3 takes it */
const CA_CERTIFICATE: Kind = {
  ...CERTIFICATE,
  der: false,
  find: findCaCertificate,
  fix: 'it is damaged or not a certificate; give it as OpenSSL writes it, its base64 lines alone between the BEGIN and END lines, or get a fresh copy from its issuer',
};

/** The CSR in the bytes of its PEM block (pem.ts requestBytes), as certificate.sign reads it */
const CSR_BLOCK: Kind = { ...CSR, find: (der, decode) => decode(der) };

/** The CSR in a CSR block's bytes read for certificate.sign to verify; throws as parseCsr rejects */
export function readCsrToVerify(block: Uint8Array): CsrToVerify {
  const { fields } = find(block, CSR_BLOCK);
  const { der, sent } = fields;
  // find() read the signed shape: the signed part, the algorithm and the signature are there
  const [signedPart, sentAlgorithm] = berChildren(sent, 0) as [BerValue, BerValue];
  const [, algorithmTlv, signatureTlv] = children(der, readTlv(der, 0, der.length)) as [Tlv, Tlv, Tlv];
  return {
    publicKey: sentField(fields, 2),
    publicKeyAlgorithm: keyAlgorithm(fields, 2),
    signatureAlgorithm: signatureAlgorithm(der, algorithmTlv, sentParameters(sent, sentAlgorithm.start)),
    signed: sent.subarray(signedPart.start, signedPart.end),
    signature: contentOf(der, signatureTlv),
  };
}

/** A CA certificate decoded as parseCertificate decodes one, with its subject as OpenSSL holds it */
export interface CaCertificateRead {
  certificate: ParsedCertificate;
  /** the subject as it was sent, which OpenSSL keeps and copies into the issuer of what the CA signs */
  subject: Uint8Array;
}

/**
 * The bytes of the certificate in `input`, found as readCaCertificate finds it but not decoded, or undefined where none
 * is found: for ca-key-identifier.ts, which walks a CA certificate this reader can't read
 */
export function caCertificateBytes(input: string): Uint8Array | undefined {
  try {
    return CA_CERTIFICATE.find(inputBytes(PARSE_STEPS.certificate, input, CA_CERTIFICATE), (bytes) => bytes);
  } catch {
    return undefined;
  }
}

/**
 * The CA certificate in `input`, found as `openssl req -x509 -CA` finds it. Throws UNREADABLE_INPUT, for an encrypted
 * block too.
 */
export function readCaCertificate(input: string): CaCertificateRead {
  const decoded = find(inputBytes(PARSE_STEPS.certificate, input, CA_CERTIFICATE), CA_CERTIFICATE);
  // [0] version is optional; then serial, signature, issuer, validity, subject
  const subjectIndex = decoded.fields.at[0]?.identifier === 0xa0 ? 5 : 4;
  return { certificate: certificate(decoded), subject: sentField(decoded.fields, subjectIndex) };
}
