// A subject as the DER Name OpenSSL 3.5 writes for `openssl req -utf8` with node-openssl-cert3's string_mask: each
// RDN a SET OF sorted by its encodings, each value in the string type OpenSSL's string table (crypto/asn1/a_strnid.c)
// gives it, or the one the attribute asks for, or the AttributeValue given as DER (ADR 0006).
import {
  stringValueDer,
  type Attribute,
  type ParsedEncoding,
  type Rdn,
  type StringEncoding,
  type Subject,
} from 'node-pki-schema';
import { attributeOid, naturalEncoding } from 'node-pki-schema/internal';
import { elementOf, hex, oid, sequence, setOf } from './der-writer.ts';
import { Signer2Error } from './errors.ts';

// OpenSSL's string type bits (B_ASN1_*)
const NUMERIC = 0x0001;
const PRINTABLE = 0x0002;
const T61 = 0x0004;
const IA5 = 0x0010;
const UNIVERSAL = 0x0100;
const BMP = 0x0800;
const UTF8 = 0x2000;
const DIRSTRING = PRINTABLE | T61 | BMP | UTF8;
const PKCS9STRING = DIRSTRING | IA5;

/** OpenSSL's string_mask for each stringEncoding, as cert3 sets it: utf8only, or PrintableString and UTF8String */
const GLOBAL_MASK: Record<StringEncoding, number> = { default: UTF8, printableWherePossible: PRINTABLE | UTF8 };

interface TableEntry {
  /** in characters; 0 for no limit */
  min: number;
  max: number;
  mask: number;
  /** STABLE_NO_MASK: string_mask doesn't narrow the mask */
  fixed: boolean;
}

/**
 * The entries of OpenSSL 3.5's string table (crypto/asn1/tbl_standard.h) for the types node-pki-schema has no name
 * for. The named types follow the same table through node-pki-schema's naturalEncoding and SUBJECT_LIMITS.
 */
const STRING_TABLE: ReadonlyMap<string, TableEntry> = new Map([
  ['1.2.840.113549.1.9.7', { min: 1, max: 0, mask: PKCS9STRING, fixed: false }], // challengePassword
  ['1.2.840.113549.1.9.20', { min: 0, max: 0, mask: BMP, fixed: true }], // friendlyName
  ['2.5.4.41', { min: 1, max: 32768, mask: DIRSTRING, fixed: false }], // name
  ['1.3.6.1.4.1.311.17.1', { min: 0, max: 0, mask: BMP, fixed: true }], // Microsoft CSP name
  ['1.2.643.3.131.1.1', { min: 1, max: 12, mask: NUMERIC, fixed: true }], // INN
  ['1.2.643.100.1', { min: 1, max: 13, mask: NUMERIC, fixed: true }], // OGRN
  ['1.2.643.100.3', { min: 1, max: 11, mask: NUMERIC, fixed: true }], // SNILS
  ['2.5.4.98', { min: 3, max: 3, mask: PRINTABLE, fixed: true }], // countryCode3c
  ['2.5.4.99', { min: 3, max: 3, mask: NUMERIC, fixed: true }], // countryCode3n
  ['2.5.4.100', { min: 0, max: 0, mask: UTF8, fixed: true }], // dnsName
  ['1.3.6.1.5.5.7.8.9', { min: 1, max: 128, mask: UTF8, fixed: true }], // SmtpUTF8Mailbox
]);

const ENCODING_BITS: Record<ParsedEncoding, number> = {
  numeric: NUMERIC,
  printable: PRINTABLE,
  ia5: IA5,
  teletex: T61,
  bmp: BMP,
  universal: UNIVERSAL,
  utf8: UTF8,
};

// the order OpenSSL picks a string type in (ASN1_mbstring_ncopy): the first the mask still holds
const PREFERENCE: readonly ParsedEncoding[] = ['numeric', 'printable', 'ia5', 'teletex', 'bmp', 'universal', 'utf8'];

const NAMES: Record<number, string> = {
  [NUMERIC]: 'a NumericString (digits and space)',
  [PRINTABLE]: "a PrintableString (letters, digits, space and ' ( ) + , - . / : = ?)",
  [BMP]: 'a BMPString (characters up to U+FFFF)',
  [UTF8]: 'a UTF8String',
};

/** The types a character still allows, as OpenSSL's type_str narrows them */
function narrow(mask: number, character: number): number {
  let types = mask;
  const ascii = character < 0x80 ? String.fromCharCode(character) : '';
  if (!/^[0-9 ]$/.test(ascii)) types &= ~NUMERIC;
  if (!/^[A-Za-z0-9 '()+,\-./:=?]$/.test(ascii)) types &= ~PRINTABLE;
  if (character > 0x7f) types &= ~IA5;
  if (character > 0xff) types &= ~T61;
  if (character > 0xffff) types &= ~BMP;
  return types;
}

/**
 * The string type OpenSSL writes a value of a type outside node-pki-schema's names as (ASN1_STRING_set_by_NID), or
 * the one the attribute asks for, after OpenSSL's size limits for the type. Refuses what OpenSSL refuses.
 */
function tableEncoding(
  step: string,
  path: string,
  type: string,
  value: string,
  asked: ParsedEncoding | undefined,
  stringEncoding: StringEncoding,
): ParsedEncoding {
  const entry = STRING_TABLE.get(type);
  const characters = Array.from(value, (character) => character.codePointAt(0) ?? 0);
  if (entry !== undefined) {
    const { min, max } = entry;
    if ((min > 0 && characters.length < min) || (max > 0 && characters.length > max)) {
      const allowed = min === max ? `exactly ${min}` : max === 0 ? `at least ${min}` : `${min} to ${max}`;
      throw new Signer2Error(
        'INVALID_OPTION',
        step,
        `${path}.value is ${characters.length} characters, and OpenSSL's string table allows ${allowed} for ${type}; give a value of that length`,
      );
    }
  }
  if (asked !== undefined) return asked;
  let mask = entry === undefined ? DIRSTRING & GLOBAL_MASK[stringEncoding] : entry.mask;
  if (entry !== undefined && !entry.fixed) mask &= GLOBAL_MASK[stringEncoding];
  const allowed = characters.reduce(narrow, mask);
  const chosen = PREFERENCE.find((encoding) => (allowed & ENCODING_BITS[encoding]) !== 0);
  if (chosen === undefined) {
    throw new Signer2Error(
      'INVALID_OPTION',
      step,
      `${path}.value has characters ${type} can't hold: OpenSSL writes it as ${NAMES[mask] ?? 'a string type of its own'}; change the value, or give an encoding`,
    );
  }
  return chosen;
}

/**
 * An attribute's value, in a subject or as a CSR attribute of the same type: OpenSSL writes both by its string table
 * (ASN1_STRING_set_by_NID)
 */
export function attributeValueDer(
  step: string,
  path: string,
  attribute: Attribute,
  stringEncoding: StringEncoding,
): Uint8Array {
  if ('der' in attribute) return hex(attribute.der);
  const natural = naturalEncoding(attribute, stringEncoding);
  const encoding =
    natural === undefined
      ? tableEncoding(step, path, attributeOid(attribute.type), attribute.value, attribute.encoding, stringEncoding)
      : (attribute.encoding ?? natural);
  return hex(stringValueDer(step, path, encoding, attribute.value));
}

/** One AttributeTypeAndValue */
const attributeDer = (step: string, path: string, attribute: Attribute, stringEncoding: StringEncoding): Uint8Array =>
  sequence(oid(attributeOid(attribute.type)), attributeValueDer(step, path, attribute, stringEncoding));

/** One RDN, a SET OF sorted by its encodings; `tag` is another one it is implicitly tagged with */
export const rdnDer = (
  step: string,
  path: string,
  rdn: Rdn,
  stringEncoding: StringEncoding,
  tag?: number,
): Uint8Array =>
  setOf(
    rdn.map((attribute, j) => attributeDer(step, `${path}[${j}]`, attribute, stringEncoding)),
    tag,
  );

/**
 * The Name for a subject in the order it is issued. `paths` gives each RDN's place in the caller's list, so a
 * refusal names an attribute where the caller put it.
 */
export function subjectDer(
  step: string,
  subject: Subject,
  paths: readonly string[],
  stringEncoding: StringEncoding,
): Uint8Array {
  return elementOf(
    0x30,
    subject.map((rdn, i) => rdnDer(step, paths[i] ?? 'subject', rdn, stringEncoding)),
  );
}
