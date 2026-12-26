// GeneralName (RFC 5280 4.2.1.6) as OpenSSL 3.5 writes each form node-openssl-cert3's config gives it, and a raw name
// byte for byte: one writer for signing and for the reader's check that a typed name gives the bytes it read (ADR 0006
// decision 4), in subjectAltName, nameConstraints, crlDistributionPoints and authorityInfoAccess.
import { type GeneralName, type OtherNameValue, type StringEncoding, type Subject } from 'node-pki-schema';
import { ipOctets } from 'node-pki-schema/internal';
import { ascii, element, elementOf, hex, oid } from './der-writer.ts';
import { oidContent } from './parse/der.ts';
import { subjectDer } from './subject-der.ts';

/** A general name whose directory name is of type D: a signing option's Subject, or a parse result's */
export type GeneralNameOf<D> = Exclude<GeneralName, { type: 'dirName' }> | { type: 'dirName'; value: D };

/**
 * Writes a general name of an extension that has them in several places. `at` is its place in the extension
 * ('points[0].fullName[1]', 'permitted[0]'), so signing can name it in a refusal. Signing and the reader hold a
 * directory name in different types, so N is the caller's.
 */
export type WriteName<N> = (name: N, at: string) => Uint8Array;

/**
 * An otherName's value, the element inside its [0], as OpenSSL's ASN1_generate_nconf writes cert3's string for it:
 * text read as UTF-8 (FORMAT:UTF8) for UTF8String and BMPString, as it is for the others; der as given
 */
export function otherNameValueDer(value: OtherNameValue): Uint8Array {
  if ('utf8' in value) return element(0x0c, Buffer.from(value.utf8, 'utf8'));
  if ('ia5' in value) return element(0x16, ascii(value.ia5));
  if ('printable' in value) return element(0x13, ascii(value.printable));
  if ('bmp' in value) return element(0x1e, Buffer.from(value.bmp, 'utf16le').swap16());
  if ('octetString' in value) return element(0x04, hex(value.octetString));
  if ('utcTime' in value) return element(0x17, ascii(value.utcTime));
  if ('generalizedTime' in value) return element(0x18, ascii(value.generalizedTime));
  if ('permanentIdentifier' in value) {
    // PermanentIdentifier ::= SEQUENCE { identifierValue UTF8String OPTIONAL, assigner OBJECT IDENTIFIER OPTIONAL }
    const { identifierValue, assigner } = value.permanentIdentifier;
    return element(
      0x30,
      ...(identifierValue === undefined ? [] : [element(0x0c, Buffer.from(identifierValue, 'utf8'))]),
      ...(assigner === undefined ? [] : [oid(assigner)]),
    );
  }
  return hex(value.der);
}

/**
 * One GeneralName, each form in its context tag: rfc822Name [1], dNSName [2] and URI [6] as IA5String, iPAddress [7]
 * as its 4 or 16 octets (a name constraint's range as the address, then its mask), registeredID [8] as an identifier's
 * content, directoryName [4] around the Name `directoryName` writes, otherName [0] around the identifier and the value
 * in its own [0], and a raw name as given
 */
export function generalNameDer<D>(name: GeneralNameOf<D>, directoryName: (value: D) => Uint8Array): Uint8Array {
  switch (name.type) {
    case 'email':
      return element(0x81, ascii(name.value));
    case 'dns':
      return element(0x82, ascii(name.value));
    case 'uri':
      return element(0x86, ascii(name.value));
    case 'ip':
      return element(0x87, hex(ipOctets(name.value)));
    case 'registeredId':
      return element(0x88, oidContent(name.value));
    case 'dirName':
      return element(0xa4, directoryName(name.value));
    case 'otherName':
      return element(0xa0, oid(name.oid), element(0xa0, otherNameValueDer(name.value)));
    case 'raw':
      return hex(name.der);
  }
}

/**
 * A signing option's GeneralName at `path`. A directory name is written by the subject's rules (src/subject-der.ts):
 * OpenSSL makes it with the same string table and string_mask as the subject, its RDNs in the order given; a value the
 * table can't hold is refused with the value's path.
 */
export function signingGeneralName(
  step: string,
  path: string,
  name: GeneralName,
  stringEncoding: StringEncoding,
): Uint8Array {
  return generalNameDer(name, (subject: Subject) =>
    subjectDer(
      step,
      subject,
      subject.map((_, i) => `${path}.value[${i}]`),
      stringEncoding,
    ),
  );
}

/** A signing option's GeneralNames at `path`, as a SEQUENCE OF in the order given */
export function signingGeneralNames(
  step: string,
  path: string,
  names: readonly GeneralName[],
  stringEncoding: StringEncoding,
): Uint8Array {
  return elementOf(
    0x30,
    names.map((name, i) => signingGeneralName(step, `${path}[${i}]`, name, stringEncoding)),
  );
}
