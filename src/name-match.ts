// Which names a verifier takes for the same one: X509_NAME_cmp of OpenSSL 3.5, which compares names in the form
// x509_name_canon (crypto/x509/x_name.c) makes of them. test/differential/name-match.test.ts holds this to OpenSSL.
import { setOf, sequence } from './der-writer.ts';
import { BerError, berChildren, berToDER, writtenAtAny } from './parse/ber.ts';
import { element, hex, onlyTlv } from './parse/der.ts';
import { NAME } from './parse/read.ts';

const UTF8_STRING = 0x0c;
/**
 * The string types OpenSSL makes UTF-8 before it compares (ASN1_MASK_CANON), by the octets a character takes. It also
 * lists VisibleString, which OpenSSL doesn't read in a name
 */
const CHARACTER_OCTETS: Readonly<Record<number, 1 | 2 | 4>> = {
  // PrintableString, T61String (read as Latin-1) and IA5String
  0x13: 1,
  0x14: 1,
  0x16: 1,
  // UniversalString and BMPString
  0x1c: 4,
  0x1e: 2,
};

/** The text of a string type in UTF-8, or undefined for another type, or one that holds what isn't a character */
function utf8Of(tag: number, value: Uint8Array): Buffer | undefined {
  if (tag === UTF8_STRING) return Buffer.from(value);
  const width = CHARACTER_OCTETS[tag];
  if (width === undefined || value.length % width !== 0) return undefined;
  const bytes = Buffer.from(value);
  const characters: string[] = [];
  for (let at = 0; at < bytes.length; at += width) {
    const character = bytes.readUIntBE(at, width);
    if (character > 0x10ffff || (character >= 0xd800 && character <= 0xdfff)) return undefined;
    characters.push(String.fromCodePoint(character));
  }
  return Buffer.from(characters.join(''), 'utf8');
}

/** Letters in lower case and spaces as one, none at either end: only the ASCII ones, as OpenSSL compares them */
function folded(utf8: Buffer): Buffer {
  // one character an octet, so octets beyond ASCII stay as they are
  const text = utf8
    .toString('latin1')
    .replace(/[\t-\r ]+/g, ' ')
    .replace(/[A-Z]+/g, (letters) => letters.toLowerCase());
  const start = text.startsWith(' ') ? 1 : 0;
  return Buffer.from(text.slice(start, text.endsWith(' ') ? Math.max(start, text.length - 1) : undefined), 'latin1');
}

/** The attribute at `offset`, as OpenSSL decodes it from BER, in the form it is compared in */
function matchedAttribute(name: Uint8Array, offset: number): Uint8Array {
  const [type, value] = berChildren(name, offset).map(({ start, end }) => writtenAtAny(name, start, end));
  if (type === undefined || value === undefined) throw new BerError('not a type and a value');
  const { identifier, contentStart, contentEnd } = onlyTlv(value);
  const utf8 = utf8Of(identifier, value.subarray(contentStart, contentEnd));
  return sequence(type, utf8 === undefined ? value : element(UTF8_STRING, folded(utf8)));
}

/** A Name as a key: two names OpenSSL's X509_NAME_cmp takes for the same have the same one, in DER or in BER */
export function matchedName(name: Uint8Array): string {
  try {
    // refuses what OpenSSL's template for a Name does
    if (berToDER(name, 0, name.length, NAME).end !== name.length) throw new BerError('more than one element');
    const rdns = berChildren(name, 0)
      .map((rdn) => berChildren(name, rdn.start).map(({ start }) => matchedAttribute(name, start)))
      // OpenSSL keeps a list of attributes, so an RDN without any isn't there
      .filter((attributes) => attributes.length > 0);
    return `name ${rdns.map((attributes) => hex(setOf(attributes))).join('')}`;
  } catch (error) {
    // one OpenSSL can't read, which only a raw name can hold: the same one only byte for byte
    if (error instanceof BerError) return `bytes ${hex(name)}`;
    throw error;
  }
}
