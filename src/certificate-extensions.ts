// A certificate's or a CSR's extensions as OpenSSL 3.5 writes them for node-openssl-cert3's config: in the order given or
// recommended, each critical as asked or by default, the key identifiers computed as OpenSSL computes them, and an
// extension given as { oid, critical, der } written byte for byte (ADR 0006).
import { createHash } from 'node:crypto';
import {
  EXTENDED_KEY_USAGE_OIDS,
  KEY_USAGES,
  extensionOid,
  findExtension,
  type CrlExtension,
  type Extension,
  type GeneralName,
  type NameConstraint,
} from 'node-pki-schema';
import { defaultCritical, orderExtensions, type Content } from 'node-pki-schema/internal';
import { inhibitAnyPolicyDer, nameConstraintsDer, policyConstraintsDer } from './ca-constraints.ts';
import {
  TRUE,
  element,
  elementOf,
  extension as extensionDer,
  hex,
  integer,
  octetString,
  oid,
  sequence,
} from './der-writer.ts';
import { Signer2Error } from './errors.ts';
import { signingGeneralName, signingGeneralNames, type WriteName } from './general-names.ts';
import { NO_CHECK, sidDer, templateInformationDer, templateNameDer } from './microsoft-and-ocsp.ts';
import { copiedOctetString } from './parse/ber.ts';
import {
  authorityInfoAccessDer,
  certificatePoliciesDer,
  crlDistributionPointsDer,
  tlsFeatureDer,
} from './policies-and-locations.ts';
import { timestampList } from './signed-certificate-timestamps.ts';

/** What the key identifiers are computed from */
export interface KeyIdentifiers {
  /** the subjectPublicKey BIT STRING's content without its unused-bits octet: the certificate's or CSR's own key */
  subjectPublicKey: Uint8Array;
  /**
   * the authority's key identifier for authorityKeyIdentifier without a keyIdentifier: the CA certificate's
   * subjectKeyIdentifier, or for a self-signed certificate its own (`self`). None for a CSR, which can't have one
   */
  authority: Uint8Array | 'self' | undefined;
}

/** SHA-1 of the public key's bits, as RFC 5280 4.2.1.2 method 1 and OpenSSL's 'hash' compute it */
function keyHash(subjectPublicKey: Uint8Array): Uint8Array {
  return new Uint8Array(createHash('sha1').update(subjectPublicKey).digest());
}

/**
 * The keyIdentifier of the subjectKeyIdentifier listed with the extensions, as an authorityKeyIdentifier of a
 * self-signed certificate copies it (OpenSSL prefers the identifier already in the certificate), or the key's hash
 * when none is listed or the listed one is an empty OCTET STRING, as OpenSSL 3.5 computes it then. checkSelfAuthority
 * refused one given as der that isn't an OCTET STRING.
 */
function ownIdentifier(extensions: readonly Extension[], subjectPublicKey: Uint8Array): Uint8Array {
  const listed = findExtension(extensions, 'subjectKeyIdentifier')?.extension;
  if (listed !== undefined && 'name' in listed && listed.name === 'subjectKeyIdentifier') {
    return listed.keyIdentifier === undefined ? keyHash(subjectPublicKey) : hex(listed.keyIdentifier);
  }
  if (listed !== undefined && 'der' in listed) {
    const content = copiedOctetString(hex(listed.der));
    if (content !== undefined && content.length > 0) return content;
  }
  return keyHash(subjectPublicKey);
}

/** Whether a certificate's or a CRL's authorityKeyIdentifier is listed by name without a keyIdentifier, so it copies one */
export const copiesKeyIdentifier = (extensions: readonly (Extension | CrlExtension)[]): boolean =>
  extensions.some(
    (extension) =>
      'name' in extension && extension.name === 'authorityKeyIdentifier' && extension.keyIdentifier === undefined,
  );

/**
 * The keyIdentifier an authorityKeyIdentifier without one copies: the CA certificate's, or a self-signed
 * certificate's own
 */
function copiedKeyIdentifier(step: string, extensions: readonly Extension[], keys: KeyIdentifiers): Uint8Array {
  if (keys.authority === 'self') return ownIdentifier(extensions, keys.subjectPublicKey);
  return caIdentifier(step, keys.authority);
}

/**
 * The CA certificate's key identifier for an authorityKeyIdentifier to copy. A CA certificate without one is refused
 * with node-openssl-cert3's text for OpenSSL's "unable to get issuer keyid"
 */
export function caIdentifier(step: string, authority: Uint8Array | undefined): Uint8Array {
  if (authority !== undefined) return authority;
  throw new Signer2Error(
    'INVALID_OPTION',
    step,
    'ca.certificate has no subjectKeyIdentifier to copy into authorityKeyIdentifier; give its keyIdentifier, or leave the extension out',
  );
}

/** Refuses, before the CSR is checked or the CA key opened, an authorityKeyIdentifier the CA certificate can't fill */
export function checkCaKeyIdentifier(
  step: string,
  extensions: readonly Extension[],
  authority: Uint8Array | undefined,
): void {
  if (copiesKeyIdentifier(extensions)) {
    copiedKeyIdentifier(step, extensions, { subjectPublicKey: new Uint8Array(), authority });
  }
}

/**
 * node-openssl-cert3's refusal of a self-signed authorityKeyIdentifier that would copy a subjectKeyIdentifier given as
 * der that OpenSSL can't decode as an OCTET STRING (copiedOctetString), by the rule it copies a CA certificate's by:
 * OpenSSL can't copy it, and 3.5.5 crashes on some. An empty OCTET STRING is copied as the key's hash.
 */
export function checkSelfAuthority(step: string, extensions: readonly Extension[]): void {
  if (!copiesKeyIdentifier(extensions)) return;
  const subject = findExtension(extensions, 'subjectKeyIdentifier')?.extension;
  if (subject !== undefined && 'der' in subject && copiedOctetString(hex(subject.der)) === undefined) {
    throw new Signer2Error(
      'INVALID_OPTION',
      step,
      "authorityKeyIdentifier repeats the subjectKeyIdentifier in a self-signed certificate, and the subjectKeyIdentifier given as der isn't an OCTET STRING OpenSSL can copy; give authorityKeyIdentifier a keyIdentifier, or as der",
    );
  }
}

/** AuthorityKeyIdentifier: SEQUENCE { [0] keyIdentifier } alone, in a certificate and in a CRL */
export const authorityKeyIdentifierDer = (identifier: Uint8Array): Uint8Array => sequence(element(0x80, identifier));

/** The KeyUsage BIT STRING: trailing zero octets left out, the unused bits counted in the last one (X.690 11.2.2) */
function keyUsageBits(usages: readonly string[]): Uint8Array {
  const octets = [0, 0];
  for (const usage of usages) {
    const bit = (KEY_USAGES as readonly string[]).indexOf(usage);
    octets[bit >> 3] = (octets[bit >> 3] ?? 0) | (0x80 >> (bit & 7));
  }
  while (octets.length > 0 && octets[octets.length - 1] === 0) octets.pop();
  const last = octets[octets.length - 1] ?? 0;
  let unused = 0;
  while (unused < 8 && last !== 0 && (last & (1 << unused)) === 0) unused++;
  return element(0x03, Uint8Array.of(unused, ...octets));
}

/** The extnValue's content of a named extension */
function value(
  step: string,
  path: string,
  extension: Exclude<Extension, { oid: string }>,
  content: Content,
  keys: KeyIdentifiers,
): Uint8Array {
  const writeName: WriteName<GeneralName | NameConstraint> = (name, at) =>
    signingGeneralName(step, `${path}.${at}`, name, content.stringEncoding);
  switch (extension.name) {
    case 'subjectAltName':
      // the names keep their order, whatever the ordering
      return signingGeneralNames(step, `${path}.names`, extension.names, content.stringEncoding);
    case 'basicConstraints':
      return sequence(
        ...(extension.ca ? [TRUE] : []),
        ...(extension.pathLength === undefined ? [] : [integer(extension.pathLength)]),
      );
    case 'keyUsage':
      return keyUsageBits(extension.usages);
    case 'extendedKeyUsage':
      return elementOf(
        0x30,
        extension.usages.map((usage) =>
          oid(Object.hasOwn(EXTENDED_KEY_USAGE_OIDS, usage) ? EXTENDED_KEY_USAGE_OIDS[usage as 'serverAuth'] : usage),
        ),
      );
    case 'subjectKeyIdentifier':
      return octetString(
        extension.keyIdentifier === undefined ? keyHash(keys.subjectPublicKey) : hex(extension.keyIdentifier),
      );
    case 'authorityKeyIdentifier': {
      const identifier =
        extension.keyIdentifier === undefined
          ? copiedKeyIdentifier(step, content.extensions, keys)
          : hex(extension.keyIdentifier);
      return authorityKeyIdentifierDer(identifier);
    }
    case 'nameConstraints':
      return nameConstraintsDer(extension, writeName);
    case 'policyConstraints':
      return policyConstraintsDer(extension);
    case 'inhibitAnyPolicy':
      return inhibitAnyPolicyDer(extension);
    case 'certificatePolicies':
    case 'microsoftApplicationPolicies':
      return certificatePoliciesDer(extension.policies);
    case 'crlDistributionPoints':
      return crlDistributionPointsDer(extension.points, writeName);
    case 'authorityInfoAccess':
      return authorityInfoAccessDer(extension.access, writeName);
    case 'tlsFeature':
      return tlsFeatureDer(extension.features);
    case 'microsoftTemplateInformation':
      return templateInformationDer(extension);
    case 'microsoftTemplateName':
      return templateNameDer(extension.templateName, extension.encoding);
    case 'microsoftSid':
      return sidDer(extension.sid);
    case 'ocspNoCheck':
      return NO_CHECK;
    case 'signedCertificateTimestamps':
      return octetString(timestampList(extension.timestamps));
  }
}

/**
 * The Extensions list of a TBSCertificate's [3] or a CSR's extensionRequest, or undefined when there are none: OpenSSL
 * leaves the field or the attribute out then
 */
export function extensionsDer(step: string, content: Content, keys: KeyIdentifiers): Uint8Array | undefined {
  const { extensions, ordering, subject } = content;
  if (extensions.length === 0) return undefined;
  const written = orderExtensions([...extensions], ordering).map(({ extension, index }) => {
    const path = `extensions[${index}]`;
    // subjectAltName is critical by default when the subject is empty (RFC 5280 4.2.1.6)
    const critical =
      'name' in extension ? (extension.critical ?? defaultCritical(extension, subject)) : extension.critical;
    const extnValue = 'name' in extension ? value(step, path, extension, content, keys) : hex(extension.der);
    return extensionDer(extensionOid(extension), critical, extnValue);
  });
  return elementOf(0x30, written);
}
