// What an extension that holds general names must hold where OpenSSL's config can't write one of them
// (DIFFERENCES.generalNameConfig), and a subject with one type in two string types (DIFFERENCES.commandLineOnly): cert3
// refuses the extension or the subject whole, so there is no certificate to compare with. Every part OpenSSL can write
// is taken from a certificate cert3 issues for it: the extension with a numbered URI in the place of each name its
// config can't write, and each directory name value as a subject, which OpenSSL reads as UTF-8 and writes by the same
// string table and string_mask. The rest is put together here, not with signer2's name writers: a raw name and an
// otherName's der as given, and a Name's SETs and SEQUENCEs. Only an attribute's and an otherName's identifier go
// through src/der-writer.ts oid(), which the subjects and registeredIds hold to OpenSSL.
import {
  type Attribute,
  type Extension,
  type GeneralName,
  type NameConstraint,
  type StringEncoding,
  type Subject,
} from 'node-pki-schema';
import { attributeOid } from 'node-pki-schema/internal';
import { oid } from '../../src/der-writer.ts';
import { children, element, readTlv, type Tlv } from './der.ts';

/** Issues a certificate with cert3 for this subject and these extensions, and gives its DER */
export type Issue = (content: {
  subject: Subject;
  extensions?: Extension[];
  stringEncoding: StringEncoding;
}) => Promise<Uint8Array>;

const fromHex = (hex: string): Uint8Array => new Uint8Array(Buffer.from(hex, 'hex'));
const sequence = (...items: Uint8Array[]): Uint8Array => element(0x30, ...items);

/**
 * Whether OpenSSL's config writes the name, whatever its value. A name given as der, which alone can have a tag of more
 * than one octet, is never among them, so the certificate expectedValue takes apart has only the one-octet tags readTlv
 * (der.ts) reads.
 */
const configWrites = (name: GeneralName | NameConstraint): boolean =>
  name.type !== 'raw' && name.type !== 'dirName' && !(name.type === 'otherName' && 'der' in name.value);

const NAMING = ['subjectAltName', 'nameConstraints', 'crlDistributionPoints', 'authorityInfoAccess'] as const;

/** An extension that holds general names */
export type Naming = Extract<Extension, { name: (typeof NAMING)[number] }>;

export const isNaming = (extension: Extension): extension is Naming =>
  'name' in extension && (NAMING as readonly string[]).includes(extension.name);

/** The extension with each of its names exchanged by `exchange`, which gives a URI in place of a name or the name */
function withNames(extension: Naming, exchange: <N extends GeneralName | NameConstraint>(name: N) => N | Uri): Naming {
  switch (extension.name) {
    case 'subjectAltName':
      return { ...extension, names: extension.names.map(exchange) };
    case 'nameConstraints':
      return {
        ...extension,
        ...(extension.permitted && { permitted: extension.permitted.map(exchange) }),
        ...(extension.excluded && { excluded: extension.excluded.map(exchange) }),
      };
    case 'crlDistributionPoints':
      return {
        ...extension,
        points: extension.points.map((point) => ({
          ...point,
          ...(point.fullName && { fullName: point.fullName.map(exchange) }),
          ...(point.crlIssuer && { crlIssuer: point.crlIssuer.map(exchange) }),
        })),
      };
    case 'authorityInfoAccess':
      return {
        ...extension,
        access: extension.access.map((each) => ({ ...each, location: exchange(each.location) })),
      };
  }
}

interface Uri {
  type: 'uri';
  value: string;
}

// a host, as a name constraint takes it, that no test uses for a name of its own
const PLACEHOLDER = /^exchanged-name-(\d+)$/;

/**
 * The value of an extension that holds general names: the one OpenSSL writes with a numbered URI in the place of each
 * name its config can't write, and then each of those exchanged for its name. So everything else is OpenSSL's own: the
 * other names, and the lists, points, reasons, access methods and tags around them all.
 */
export async function expectedValue(
  extension: Naming,
  stringEncoding: StringEncoding,
  issue: Issue,
): Promise<Uint8Array> {
  const names: (GeneralName | NameConstraint)[] = [];
  const template = withNames(extension, (name) =>
    configWrites(name) ? name : { type: 'uri', value: `exchanged-name-${names.push(name) - 1}` },
  );
  const written: Uint8Array[] = [];
  for (const name of names) written.push(await nameDer(name, stringEncoding, issue));
  // the places of the names exchanged, in the order OpenSSL wrote them
  const exchanged: number[] = [];
  const exchange = (tlv: Tlv): Uint8Array => {
    const index = tlv.tag === 0x86 ? PLACEHOLDER.exec(Buffer.from(tlv.content).toString('latin1'))?.[1] : undefined;
    const name = index === undefined ? undefined : written[Number(index)];
    if (name !== undefined) {
      exchanged.push(Number(index));
      return name;
    }
    return (tlv.tag & 0x20) === 0 ? tlv.bytes : element(tlv.tag, ...children(tlv.content).map(exchange));
  };
  const value = exchange(await writtenValue(template, stringEncoding, issue));
  if (exchanged.length !== names.length || new Set(exchanged).size !== names.length) {
    throw new Error(`names 0 to ${names.length - 1} must each be exchanged once, not ${exchanged.join(', ')}`);
  }
  return value;
}

/** The value OpenSSL writes for the extension from its config */
async function writtenValue(extension: Naming, stringEncoding: StringEncoding, issue: Issue): Promise<Tlv> {
  // name constraints are only for a CA
  const ca: Extension[] = extension.name === 'nameConstraints' ? [{ name: 'basicConstraints', ca: true }] : [];
  const der = await issue({
    subject: [[{ type: 'commonName', value: 'x' }]],
    extensions: [...ca, extension],
    stringEncoding,
  });
  // the last field, [3], the last extension, its last field, extnValue, and the element inside
  const list = readTlv(nth(tbsFields(der), -1).content);
  return readTlv(nth(children(nth(children(list.content), -1).content), -1).content);
}

/** A general name OpenSSL's config can't write */
async function nameDer(
  name: GeneralName | NameConstraint,
  stringEncoding: StringEncoding,
  issue: Issue,
): Promise<Uint8Array> {
  if (name.type === 'raw') return fromHex(name.der);
  if (name.type === 'dirName') return element(0xa4, await expectedName(name.value, stringEncoding, issue));
  if (name.type === 'otherName' && 'der' in name.value) {
    return element(0xa0, oid(name.oid), element(0xa0, fromHex(name.value.der)));
  }
  throw new Error(`OpenSSL's config writes a ${name.type} name`);
}

/** The Name with these RDNs, in the order given, each a SET OF sorted by its encodings */
export async function expectedName(name: Subject, stringEncoding: StringEncoding, issue: Issue): Promise<Uint8Array> {
  const rdns: Uint8Array[] = [];
  for (const rdn of name) {
    const attributes: Uint8Array[] = [];
    // each attribute is a subject of its own, so one type asked for in two string types is written as each asks; one
    // at a time, since each starts openssl
    for (const attribute of rdn) attributes.push(await attributeDer(attribute, stringEncoding, issue));
    rdns.push(element(0x31, ...attributes.sort((a, b) => Buffer.compare(a, b))));
  }
  return sequence(...rdns);
}

async function attributeDer(attribute: Attribute, stringEncoding: StringEncoding, issue: Issue): Promise<Uint8Array> {
  if ('der' in attribute) return sequence(oid(attributeOid(attribute.type)), fromHex(attribute.der));
  // version, serialNumber, signature, issuer, validity, subject
  const subject = nth(tbsFields(await issue({ subject: [[attribute]], stringEncoding })), 5);
  return readTlv(readTlv(subject.content).content).bytes;
}

const tbsFields = (der: Uint8Array): Tlv[] => children(readTlv(readTlv(der).content).content);

export function nth<T>(list: readonly T[], index: number): T {
  const item = list.at(index);
  if (item === undefined) throw new Error(`no element ${index} of ${list.length}`);
  return item;
}
