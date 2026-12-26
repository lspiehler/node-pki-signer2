// What node-openssl-cert3 makes of a CA certificate before OpenSSL runs (its src/issuer-key-identifier.ts
// caKeyIdentifier, ADR 0007 decision 7), for a CA certificate signer2's reader can't read: certificate.sign then
// refuses it at the step cert3 does (ADR 0006 decision 7). The answers and each step's rule are cert3's, and
// test/differential/ca-key-identifier.test.ts holds them to cert3's own function.
import { EXTENSION_OIDS } from 'node-pki-schema';
import { hasCutZeroLength } from 'node-pki-schema/internal';
import { berChildren, berToDER, copiedOctetString, ifReadable, type BerValue } from './parse/ber.ts';
import { children, hex, oidContent, onlyTlv, type Tlv } from './parse/der.ts';
import { EXTENSIONS, caCertificateBytes, contentOf } from './parse/read.ts';

const SUBJECT_KEY_IDENTIFIER = hex(oidContent(EXTENSION_OIDS.subjectKeyIdentifier));

/** What cert3 makes of a CA certificate's first subjectKeyIdentifier, which OpenSSL copies into authorityKeyIdentifier */
export type CaKeyIdentifier =
  /** none found, or one OpenSSL decodes as an OCTET STRING: any other damage is left to OpenSSL */
  | 'copyable'
  /** one OpenSSL can't decode (copiedOctetString) */
  | 'uncopyable'
  /** no certificate, no TBSCertificate, or an Extensions list OpenSSL 3.5.0 to 3.5.8 can't read */
  | 'unreadable';

interface Extension {
  /** its identifier's content, in hex */
  oid: string;
  value: Uint8Array;
}

/** The values inside the one at `offset`: none for a primitive one, or one whose content can't be read */
function valuesIn(der: Uint8Array, offset: number): BerValue[] {
  if (((der[offset] ?? 0) & 0x20) === 0) return [];
  return ifReadable(() => berChildren(der, offset)) ?? [];
}

/** Whether the extension's value, or a piece of it, has a long-form zero length at its limit (hasCutZeroLength) */
function hasCutValue(der: Uint8Array, extension: BerValue): boolean {
  const value = berChildren(der, extension.start).at(-1);
  // an indefinite extension's end-of-contents octets follow the value, which then never reaches the extension's end
  return value !== undefined && hasCutZeroLength(der, value.start, extension.end);
}

/** The Extensions list as X509_EXTENSIONS reads it, in either form, or undefined where it can't be read */
function readExtensions(der: Uint8Array, list: BerValue): Extension[] | undefined {
  return ifReadable(() => {
    const read = berToDER(der, list.start, list.end, EXTENSIONS).der;
    if (berChildren(der, list.start).some((extension) => hasCutValue(der, extension))) return undefined;
    return children(read, onlyTlv(read)).map((extension) => {
      // berToDER read an identifier, a critical flag where there is one, and the value
      const parts = children(read, extension) as [Tlv, Tlv, Tlv?];
      return { oid: hex(contentOf(read, parts[0])), value: contentOf(read, parts[2] ?? parts[1]) };
    });
  });
}

/** cert3's answer for the CA certificate in `input`, found as signer2's reader finds it (caCertificateBytes) */
export function caKeyIdentifier(input: string): CaKeyIdentifier {
  const der = caCertificateBytes(input);
  if (der === undefined) return 'unreadable';
  const [tbs] = valuesIn(der, 0);
  if (tbs === undefined) return 'unreadable';
  const field = valuesIn(der, tbs.start).find(
    ({ header }) => header.tagClass === 0x80 && header.number === 3 && header.constructed,
  );
  if (field === undefined) return 'copyable';
  const [list] = valuesIn(der, field.start);
  const extensions = list === undefined ? undefined : readExtensions(der, list);
  if (extensions === undefined) return 'unreadable';
  const identifier = extensions.find(({ oid }) => oid === SUBJECT_KEY_IDENTIFIER);
  return identifier === undefined || copiedOctetString(identifier.value) !== undefined ? 'copyable' : 'uncopyable';
}
