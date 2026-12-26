// A CRL's extensions and its entries as OpenSSL 3.5 writes them for node-openssl-cert3's `openssl ca -gencrl`, and as
// node-pki-schema's encoding notes say for what that command can't write (ADR 0008).
import { REVOCATION_REASONS, type CrlExtension, type GeneralName } from 'node-pki-schema';
import {
  CRL_EXTENSION_OIDS,
  serialNumberContents,
  type CheckedCrl,
  type CheckedCrlEntry,
} from 'node-pki-schema/internal';
import { authorityKeyIdentifierDer, caIdentifier, copiesKeyIdentifier } from './certificate-extensions.ts';
import {
  TRUE,
  ascii,
  element,
  elementOf,
  extension as extensionDer,
  hex,
  integerFromContents,
  sequence,
  time,
} from './der-writer.ts';
import { signingGeneralName, signingGeneralNames } from './general-names.ts';
import { crlDistributionPointsDer, fullNameDer, reasonFlagsDer } from './policies-and-locations.ts';
import { rdnDer } from './subject-der.ts';

type IssuingDistributionPoint = Extract<CrlExtension, { name: 'issuingDistributionPoint' }>;

/** Directory and relative names take a subject's string types with this stringEncoding: a CRL has no option for it */
const STRING_ENCODING = 'default';

/**
 * IssuingDistributionPoint (RFC 5280 5.2.5), every field under its own tag. A flag that is false is its default, so DER
 * leaves it out
 */
function issuingDistributionPointDer(step: string, path: string, scope: IssuingDistributionPoint): Uint8Array {
  const { fullName, nameRelativeToCRLIssuer: relative, onlySomeReasons } = scope;
  const flag = (tag: number, value: boolean | undefined) => (value === true ? [element(tag, TRUE.subarray(2))] : []);
  return sequence(
    ...(fullName === undefined
      ? []
      : [fullNameDer(fullName, `${path}.fullName`, (name, at) => signingGeneralName(step, at, name, STRING_ENCODING))]),
    // the DistributionPointName's [1], a RelativeDistinguishedName
    ...(relative === undefined
      ? []
      : [element(0xa0, rdnDer(step, `${path}.nameRelativeToCRLIssuer`, relative, STRING_ENCODING, 0xa1))]),
    ...flag(0x81, scope.onlyContainsUserCerts),
    ...flag(0x82, scope.onlyContainsCACerts),
    ...(onlySomeReasons === undefined ? [] : [reasonFlagsDer(0x83, onlySomeReasons)]),
    ...flag(0x84, scope.indirectCRL),
    ...flag(0x85, scope.onlyContainsAttributeCerts),
  );
}

/** One of the CRL's extensions, with the criticality RFC 5280 gives it, which node-pki-schema holds the options to */
function crlExtensionDer(step: string, path: string, extension: CrlExtension, keyIdentifier: Uint8Array): Uint8Array {
  if (!('name' in extension)) return extensionDer(extension.oid, extension.critical, hex(extension.der));
  const oid = CRL_EXTENSION_OIDS[extension.name];
  switch (extension.name) {
    case 'authorityKeyIdentifier': {
      const given = extension.keyIdentifier;
      return extensionDer(oid, false, authorityKeyIdentifierDer(given === undefined ? keyIdentifier : hex(given)));
    }
    case 'issuingDistributionPoint':
      return extensionDer(oid, true, issuingDistributionPointDer(step, path, extension));
    case 'deltaCRLIndicator':
      return extensionDer(oid, true, integerFromContents(serialNumberContents(extension.baseCrlNumber)));
    case 'freshestCRL':
      return extensionDer(
        oid,
        false,
        crlDistributionPointsDer(extension.points, (name: GeneralName, at) =>
          signingGeneralName(step, `${path}.${at}`, name, STRING_ENCODING),
        ),
      );
  }
}

/**
 * crlExtensions' list: the extensions in the order given, then the CRL number, never critical. A CA certificate without
 * a key identifier to copy is refused only once every extension is written, as OpenSSL tries them all before it copies
 * one
 */
export function crlExtensionsDer(
  step: string,
  { extensions, number }: CheckedCrl,
  keyIdentifier: Uint8Array | undefined,
): Uint8Array {
  const written = extensions.map((extension, i) =>
    crlExtensionDer(step, `extensions[${i}]`, extension, keyIdentifier ?? new Uint8Array()),
  );
  if (copiesKeyIdentifier(extensions)) caIdentifier(step, keyIdentifier);
  const cRLNumber = integerFromContents(serialNumberContents(number));
  return elementOf(0x30, [...written, extensionDer(CRL_EXTENSION_OIDS.cRLNumber, false, cRLNumber)]);
}

/** Each reason's reasonCode extension, an ENUMERATED: there are ten, and a CRL can hold millions of entries */
const REASON_EXTENSIONS = Object.fromEntries(
  Object.entries(REVOCATION_REASONS).map(([reason, code]) => [
    reason,
    extensionDer(CRL_EXTENSION_OIDS.reasonCode, false, element(0x0a, Uint8Array.of(code))),
  ]),
) as Record<keyof typeof REVOCATION_REASONS, Uint8Array>;

/** An entry's certificateIssuer; `index` is the entry's place in the options */
export const certificateIssuerDer = (step: string, index: number, names: readonly GeneralName[]): Uint8Array =>
  signingGeneralNames(step, `entries[${index}].certificateIssuer`, names, STRING_ENCODING);

/** The entries' certificateIssuers that are encoded already */
export type EncodedIssuers = ReadonlyMap<CheckedCrlEntry, Uint8Array>;

/**
 * Writes the CRL's entries, one after another in the order they are issued (RFC 5280 5.1.2.6 and 5.3): the serial
 * number, the date, and the extensions reasonCode, invalidityDate and certificateIssuer, left out when there are none.
 *
 * An entry's issuer is its certificateIssuer, or else the CRL's own, whose name is `subject`; it is written, critical,
 * where it isn't the issuer of the entry before (5.3.3, node-pki-schema ADR 0002 decision 9). Issuers are one here when
 * they are encoded the same: one more certificateIssuer than a verifier needs says the same.
 */
export function entryWriter(
  step: string,
  subject: Uint8Array,
  encoded: EncodedIssuers,
): (entry: CheckedCrlEntry) => Uint8Array {
  const own = sequence(element(0xa4, subject));
  let last = own;
  return (entry) => {
    const given = entry.certificateIssuer;
    const issuer = given === undefined ? own : (encoded.get(entry) ?? certificateIssuerDer(step, entry.index, given));
    const extensions = [
      ...(entry.reason === undefined ? [] : [REASON_EXTENSIONS[entry.reason]]),
      // always a GeneralizedTime (RFC 5280 5.3.2)
      ...(entry.invalidityDate === undefined
        ? []
        : [extensionDer(CRL_EXTENSION_OIDS.invalidityDate, false, element(0x18, ascii(entry.invalidityDate)))]),
      ...(Buffer.compare(issuer, last) === 0 ? [] : [extensionDer(CRL_EXTENSION_OIDS.certificateIssuer, true, issuer)]),
    ];
    last = issuer;
    return sequence(
      integerFromContents(serialNumberContents(entry.serialNumber)),
      time(entry.revocationDate),
      ...(extensions.length === 0 ? [] : [elementOf(0x30, extensions)]),
    );
  };
}
