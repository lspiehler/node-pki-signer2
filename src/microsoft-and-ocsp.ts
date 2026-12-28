// Microsoft's certificate extensions and the OCSP no-check extension as signing writes them, and as the reader writes a
// typed value again to compare it with the bytes it read (node-pki-schema ADR 0006).
import { OTHER_NAME_OIDS, type TemplateNameEncoding } from 'node-pki-schema';
import { ascii, element, integer, octetString, oid, sequence } from './der-writer.ts';

/** CertificateTemplateOID: the template's identifier, then its major and minor version where it has them */
export const templateInformationDer = (information: {
  template: string;
  majorVersion?: number;
  minorVersion?: number;
}): Uint8Array =>
  sequence(
    oid(information.template),
    ...[information.majorVersion, information.minorVersion].flatMap((version) =>
      version === undefined ? [] : [integer(version)],
    ),
  );

export const utf8String = (text: string): Uint8Array => element(0x0c, Buffer.from(text, 'utf8'));

/** The text as a BMPString; the checks refuse a character beyond U+FFFF */
export const bmpString = (text: string): Uint8Array => element(0x1e, Buffer.from(text, 'utf16le').swap16());

export const templateNameDer = (templateName: string, encoding: TemplateNameEncoding = 'bmp'): Uint8Array =>
  encoding === 'utf8' ? utf8String(templateName) : bmpString(templateName);

/** GeneralNames of one otherName, whose value is an OCTET STRING of the SID's text */
export const sidDer = (sid: string): Uint8Array =>
  sequence(element(0xa0, oid(OTHER_NAME_OIDS.microsoftSid), element(0xa0, octetString(ascii(sid)))));

/** OCSPNoCheck: NULL */
export const NO_CHECK = Uint8Array.of(0x05, 0x00);
