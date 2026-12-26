// Names as a parse result gives them (ADR 0003 decision 3): each value as nameValueForm gives it from the value's
// whole TLV as the certificate holds it, the type by its name in SUBJECT_OIDS or its identifier, RDNs and their
// attributes in the order they were sent. And a directory name written as signing writes it, so the reader can tell
// whether a typed directory name gives the bytes the certificate holds.
import {
  SUBJECT_OIDS,
  stringValueDer,
  type ParsedAttribute,
  type ParsedSubject,
  type SubjectType,
} from 'node-pki-schema';
import { attributeOid, nameValueForm } from 'node-pki-schema/internal';
import { DerError, childrenOf, element, elementOf, hex, oidContent, oidText, whole, type Tlv } from './der.ts';

const TYPES = new Map(Object.entries(SUBJECT_OIDS).map(([type, oid]) => [oid, type as SubjectType]));

/** An attribute type's name in SUBJECT_OIDS, or its identifier */
const attributeType = (oid: string): string => TYPES.get(oid) ?? oid;

/** Where an attribute's value OpenSSL can't load was found, as the path a message names, never the value */
export class NameValueError extends Error {
  override name = 'NameValueError';
  readonly rdn: number;
  readonly attribute: number;
  constructor(rdn: number, attribute: number) {
    super(`[${rdn}][${attribute}] has a value OpenSSL can't read`);
    this.rdn = rdn;
    this.attribute = attribute;
  }
}

/**
 * One attribute from its type identifier and its value's whole TLV in hex, as the certificate holds it. Throws a
 * NameValueError where nameValueForm refuses it.
 */
function attribute(oid: string, value: string, rdn: number, index: number): ParsedAttribute {
  const form = nameValueForm(value);
  if (form === undefined) throw new NameValueError(rdn, index);
  const type = attributeType(oid);
  return 'der' in form ? { type, der: form.der } : { type, value: form.value, encoding: form.encoding };
}

/**
 * A Name, read from `bytes` where every element has a definite length: the reader of a directory name inside an
 * extension, and of a subject or issuer, whose bytes ber.ts has checked. Each attribute is SEQUENCE { OID, value } and
 * each RDN a SET; anything else throws a DerError, and a value nameValueForm refuses a NameValueError.
 */
export function readName(bytes: Uint8Array, name: Tlv): ParsedSubject {
  return childrenOf(bytes, name, 0x30).map((rdn, i) =>
    childrenOf(bytes, rdn, 0x31).map((pair, j) => {
      const [type, value, ...rest] = childrenOf(bytes, pair, 0x30);
      if (type === undefined || value === undefined || rest.length > 0) throw new DerError('not a type and a value');
      if (type.identifier !== 0x06) throw new DerError('attribute type is not an OBJECT IDENTIFIER');
      return attribute(oidText(bytes.subarray(type.contentStart, type.contentEnd)), hex(whole(bytes, value)), i, j);
    }),
  );
}

/**
 * A subject or issuer from the DER ber.ts made (`der`, where `name` is) and the bytes as sent (`sent`, where `sentName`
 * is): the types from the DER, each value from the bytes as sent, which OpenSSL keeps (a value sent in pieces, a BER
 * SEQUENCE). `children` lists what a constructed element sent as BER holds (ber.ts's berChildren).
 */
export function readHeldName(
  der: Uint8Array,
  name: Tlv,
  sent: Uint8Array,
  sentName: number,
  children: (bytes: Uint8Array, offset: number) => { start: number; end: number }[],
): ParsedSubject {
  const sentValues = children(sent, sentName).map((rdn) =>
    children(sent, rdn.start).map((pair) => children(sent, pair.start)[1]),
  );
  return childrenOf(der, name, 0x30).map((rdn, i) =>
    childrenOf(der, rdn, 0x31).map((pair, j) => {
      const [type] = childrenOf(der, pair, 0x30);
      const sentValue = sentValues[i]?.[j];
      if (type === undefined || sentValue === undefined) throw new DerError('name entries differ');
      const value = hex(sent.subarray(sentValue.start, sentValue.end));
      return attribute(oidText(der.subarray(type.contentStart, type.contentEnd)), value, i, j);
    }),
  );
}

/** A subject's value as signing writes it: text in its string type, der as it is */
function valueBytes(value: ParsedAttribute): Uint8Array {
  const der = 'der' in value ? value.der : stringValueDer('write name', 'value', value.encoding, value.value);
  return new Uint8Array(Buffer.from(der, 'hex'));
}

/** A Name as signing writes it: each RDN a SET, its attributes in DER order */
export function writeName(subject: ParsedSubject): Uint8Array {
  return elementOf(
    0x30,
    subject.map((rdn) =>
      elementOf(
        0x31,
        rdn
          .map((value) => element(0x30, element(0x06, oidContent(attributeOid(value.type))), valueBytes(value)))
          .sort((a, b) => Buffer.compare(a, b)),
      ),
    ),
  );
}

/** The Name inside a directory name's [4] or [4]-tagged constraint: the one element it holds */
export function readDirectoryName(bytes: Uint8Array, tagged: Tlv): ParsedSubject {
  const [name, ...rest] = childrenOf(bytes, tagged, 0xa4);
  if (name === undefined || rest.length > 0) throw new DerError('a directory name holds one Name');
  return readName(bytes, name);
}
