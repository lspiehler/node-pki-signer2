// certificatePolicies, crlDistributionPoints, authorityInfoAccess and tlsFeature as OpenSSL 3.5 writes them from
// node-openssl-cert3's config: one writer each, for signing and for the reader's check that a typed value gives the
// bytes it read (ADR 0006 decision 4). Everything is written in the order given, and nothing is left out.
import {
  CRL_REASONS,
  TLS_FEATURES,
  type CertificatePolicy,
  type CrlReason,
  type PolicyQualifier,
  type TlsFeature,
  type UserNotice,
} from 'node-pki-schema';
import { ACCESS_METHOD_OIDS, POLICY_QUALIFIER_OIDS } from 'node-pki-schema/internal';
import { ascii, element, elementOf, integer, oid, sequence } from './der-writer.ts';
import type { WriteName } from './general-names.ts';
import { bmpString, utf8String } from './microsoft-and-ocsp.ts';
import { bitStringContent } from './parse/der.ts';

/** A distribution point or an access description with general names of type N */
export interface PointOf<N> {
  fullName?: readonly N[];
  reasons?: readonly CrlReason[];
  crlIssuer?: readonly N[];
}
export interface AccessOf<N> {
  method: string;
  location: N;
}

/** CertificatePolicies (RFC 5280 4.2.1.4): a policy without qualifiers is its identifier alone */
export function certificatePoliciesDer(policies: readonly CertificatePolicy[]): Uint8Array {
  return elementOf(
    0x30,
    policies.map(({ oid: policy, qualifiers }) =>
      sequence(oid(policy), ...(qualifiers === undefined ? [] : [elementOf(0x30, qualifiers.map(qualifierDer))])),
    ),
  );
}

function qualifierDer(qualifier: PolicyQualifier): Uint8Array {
  return 'cps' in qualifier
    ? sequence(oid(POLICY_QUALIFIER_OIDS.cps), element(0x16, ascii(qualifier.cps)))
    : sequence(oid(POLICY_QUALIFIER_OIDS.userNotice), noticeDer(qualifier.userNotice));
}

/**
 * UserNotice ::= SEQUENCE { noticeRef OPTIONAL, explicitText OPTIONAL }. The organization is an IA5String, as cert3's
 * 'ia5org' asks. An organization without notice numbers has an empty list, since NoticeReference has no way to leave
 * the list out.
 */
function noticeDer({ explicitText, encoding, organization, noticeNumbers = [] }: UserNotice): Uint8Array {
  const reference =
    organization === undefined
      ? []
      : [sequence(element(0x16, ascii(organization)), elementOf(0x30, noticeNumbers.map(integer)))];
  const text =
    explicitText === undefined
      ? []
      : [
          encoding === 'visible'
            ? element(0x1a, ascii(explicitText))
            : encoding === 'bmp'
              ? bmpString(explicitText)
              : utf8String(explicitText),
        ];
  return sequence(...reference, ...text);
}

/**
 * A DistributionPointName's fullName in the [0] a distribution point and an issuingDistributionPoint both put it in;
 * `at` is the field's place in the extension
 */
export const fullNameDer = <N>(names: readonly N[], at: string, write: WriteName<N>): Uint8Array =>
  element(0xa0, namesDer(0xa0, names, at, write));

/** GeneralNames under an implicit tag, in the order given */
const namesDer = <N>(tag: number, names: readonly N[], at: string, write: WriteName<N>): Uint8Array =>
  elementOf(
    tag,
    names.map((name, j) => write(name, `${at}[${j}]`)),
  );

/**
 * ReasonFlags under an implicit tag: a BIT STRING without trailing zero bits. A reason's bit is its place in the list
 * plus one: bit 0 is unused
 */
export const reasonFlagsDer = (tag: number, reasons: readonly CrlReason[]): Uint8Array =>
  element(tag, bitStringContent(reasons.map((reason) => CRL_REASONS.indexOf(reason) + 1)));

/**
 * CRLDistributionPoints (RFC 5280 4.2.1.13): each point's fullName in [0] inside the DistributionPointName's own
 * [0], its reasons in [1] as a BIT STRING without trailing zero bits, and its cRLIssuer in [2]
 */
export function crlDistributionPointsDer<N>(points: readonly PointOf<N>[], write: WriteName<N>): Uint8Array {
  return elementOf(
    0x30,
    points.map(({ fullName, reasons, crlIssuer }, i) =>
      sequence(
        ...(fullName === undefined ? [] : [fullNameDer(fullName, `points[${i}].fullName`, write)]),
        ...(reasons === undefined ? [] : [reasonFlagsDer(0x81, reasons)]),
        ...(crlIssuer === undefined ? [] : [namesDer(0xa2, crlIssuer, `points[${i}].crlIssuer`, write)]),
      ),
    ),
  );
}

/** AuthorityInfoAccessSyntax (RFC 5280 4.2.2.1): each method's identifier and its one location */
export function authorityInfoAccessDer<N>(access: readonly AccessOf<N>[], write: WriteName<N>): Uint8Array {
  return elementOf(
    0x30,
    access.map(({ method, location }, i) =>
      sequence(
        oid(Object.hasOwn(ACCESS_METHOD_OIDS, method) ? ACCESS_METHOD_OIDS[method as 'ocsp'] : method),
        write(location, `access[${i}].location`),
      ),
    ),
  );
}

/** Features (RFC 7633): the TLS extension numbers as INTEGERs, in the order given */
export function tlsFeatureDer(features: readonly (TlsFeature | number)[]): Uint8Array {
  return elementOf(
    0x30,
    features.map((feature) => integer(typeof feature === 'number' ? feature : TLS_FEATURES[feature])),
  );
}
