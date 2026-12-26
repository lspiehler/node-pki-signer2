// The DER of certificates and CRLs, element by element, with the reader's writing helpers
// (src/parse/der.ts). Every part is built from bytes the caller or node-pki-schema decided, so a raw value given as DER
// is put in exactly as given, and a SET OF is sorted as DER requires (ADR 0006).
import { element, elementOf, integerContent, oidContent } from './parse/der.ts';

export { element, elementOf };

export const sequence = (...content: Uint8Array[]): Uint8Array => elementOf(0x30, content);

/**
 * A SET OF, its elements in ascending order of their encodings (X.690 11.6), compared as OpenSSL compares them: byte
 * by byte, and a shorter encoding that is the start of a longer one first; `tag` is another one it is implicitly
 * tagged with
 */
export function setOf(items: readonly Uint8Array[], tag = 0x31): Uint8Array {
  return elementOf(
    tag,
    [...items].sort((a, b) => Buffer.compare(a, b)),
  );
}

export const oid = (dotted: string): Uint8Array => element(0x06, oidContent(dotted));

/** Text node-pki-schema checked is ASCII (IA5String, PrintableString, VisibleString, a time), one octet a character */
export const ascii = (text: string): Uint8Array => new Uint8Array(Buffer.from(text, 'latin1'));

export const octetString = (content: Uint8Array): Uint8Array => element(0x04, content);

/** DER writes only TRUE: a FALSE that is the default is left out by the callers */
export const TRUE = Uint8Array.of(0x01, 0x01, 0xff);

/** An Extension (RFC 5280 4.1): critical is left out when false, and `value` is the extnValue's content */
export const extension = (identifier: string, critical: boolean, value: Uint8Array): Uint8Array =>
  sequence(oid(identifier), ...(critical ? [TRUE] : []), octetString(value));

/** An INTEGER from the contents of a positive value in hex, as node-pki-schema's serialNumberContents gives it */
export const integerFromContents = (hex: string): Uint8Array => element(0x02, Buffer.from(hex, 'hex'));

/** A non-negative whole number as an INTEGER: the fewest octets, and a zero octet in front of a high bit */
export const integer = (value: number): Uint8Array => element(0x02, integerContent(value));

/** A non-negative INTEGER from its octets, the first the highest: zeros in front are left out, but one before a high bit */
export function unsignedInteger(octets: Uint8Array): Uint8Array {
  const first = octets.findIndex((octet) => octet !== 0);
  if (first === -1) return integer(0);
  const value = octets.subarray(first);
  return (value[0] ?? 0) < 0x80 ? element(0x02, value) : element(0x02, Uint8Array.of(0), value);
}

/**
 * The ECDSA-Sig-Value X.509 has (RFC 3279 2.2.3) of a signature a token or cloud service gives as r and s side by side,
 * each as long as the curve
 */
export function ecdsaSignature(raw: Uint8Array): Uint8Array {
  const half = raw.length / 2;
  return sequence(unsignedInteger(raw.subarray(0, half)), unsignedInteger(raw.subarray(half)));
}

/**
 * A time as RFC 5280 4.1.2.5 writes it, from the YYYYMMDDHHMMSSZ form node-pki-schema's checkValidity gives: UTCTime
 * for the years 1950 to 2049, GeneralizedTime for any other
 */
export function time(compact: string): Uint8Array {
  const year = Number(compact.slice(0, 4));
  const utc = year >= 1950 && year < 2050;
  return element(utc ? 0x17 : 0x18, Buffer.from(utc ? compact.slice(2) : compact, 'latin1'));
}

/** Bytes from hex the schema already checked */
export const hex = (value: string): Uint8Array => new Uint8Array(Buffer.from(value, 'hex'));
