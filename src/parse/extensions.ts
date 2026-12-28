// Extensions as a parse result gives them (ADR 0003 decision 5): a part is typed exactly when it passes its own check
// once its subjects are made signable, and writing it as signing writes it gives the bytes the certificate holds.
// Otherwise the smallest part around it that has a raw form is raw, with the bytes as sent: an otherName's value, then
// the general name, then the whole extension. Each part is read, checked and written again here, so the choice never
// depends on how a decoder happens to read odd bytes.
import {
  CRL_REASONS,
  EXTENDED_KEY_USAGE_OIDS,
  EXTENSION_OIDS,
  KEY_USAGES,
  OTHER_NAME_OIDS,
  TLS_FEATURES,
  checkExtension,
  type CertificatePolicy,
  type ExtensionName,
  type OtherNameValue,
  type ParsedAccessDescription,
  type ParsedDistributionPoint,
  type ParsedExtension,
  type ParsedGeneralName,
  type ParsedNameConstraint,
  type PolicyQualifier,
  type UserNotice,
} from 'node-pki-schema';
import {
  ACCESS_METHOD_OIDS,
  MAX_DISPLAY_TEXT,
  POLICY_QUALIFIER_OIDS,
  ipRangeText,
  ipText,
  readStringValue,
  signingExtension,
  withRawStandIns,
} from 'node-pki-schema/internal';
import {
  DerError,
  bitPositions,
  bitStringContent,
  children,
  childrenOf,
  content,
  element,
  elementOf,
  hex,
  integerContent,
  oidContent,
  oidText,
  onlyTlv,
  smallInteger,
  take,
  whole,
  withOidContents,
  type Tlv,
} from './der.ts';
import { inhibitAnyPolicyDer, nameConstraintsDer, policyConstraintsDer } from '../ca-constraints.ts';
import { generalNameDer, otherNameValueDer } from '../general-names.ts';
import { NO_CHECK, sidDer, templateInformationDer, templateNameDer } from '../microsoft-and-ocsp.ts';
import {
  authorityInfoAccessDer,
  certificatePoliciesDer,
  crlDistributionPointsDer,
  tlsFeatureDer,
} from '../policies-and-locations.ts';
import { readTimestamps, timestampList } from '../signed-certificate-timestamps.ts';
import { readDirectoryName, writeName } from './names.ts';

// the step the checks name in a refusal, which the reader catches and never shows
const STEP = 'parse extension';

const NAMES = new Map<string, ExtensionName>(
  Object.entries(EXTENSION_OIDS).map(([name, oid]) => [oid, name as ExtensionName]),
);
const EXTENDED_KEY_USAGES = new Map<string, string>(
  Object.entries(EXTENDED_KEY_USAGE_OIDS).map(([name, oid]) => [oid, name]),
);
const ACCESS_METHODS = new Map<string, string>(Object.entries(ACCESS_METHOD_OIDS).map(([name, oid]) => [oid, name]));
const FEATURES = new Map(Object.entries(TLS_FEATURES).map(([name, number]) => [number as number, name]));

type Named = Exclude<ParsedExtension, { oid: string }>;

const latin1 = (bytes: Uint8Array): string => Buffer.from(bytes).toString('latin1');
const same = (a: Uint8Array, b: Uint8Array): boolean => Buffer.from(a).equals(b);

/**
 * Whether the extension passes checkExtension once its subjects are made signable (signingExtension), as
 * signOptionsFrom makes them, with a small stand-in for every raw part (withRawStandIns): the rules about raw bytes are
 * signing's and never decide what a parse gives, so a raw part stays the smallest one (ADR 0003 decision 5). An
 * authorityKeyIdentifier is checked as it is: signingExtension drops its value, which signing computes from the CA, and
 * its value must still be one checkExtension takes.
 */
function passes(extension: Named): boolean {
  try {
    const signable =
      extension.name === 'authorityKeyIdentifier'
        ? extension
        : signingExtension(withRawStandIns(extension), 'extension');
    checkExtension(STEP, 'extension', signable);
    return true;
  } catch {
    return false;
  }
}

/** Where a general name is: a subjectAltName's own check refuses the emails copy and move, which any other place takes */
type NamePlace = 'subjectAltName' | 'elsewhere';

/**
 * Whether one general name passes the check of the place it is in (node-pki-schema ADR 0003 decisions 5 and 24), in an
 * extension that holds it alone: a subjectAltName, or an authorityInfoAccess, which asks only checkGeneralName of its
 * location
 */
const namePasses = (name: ParsedGeneralName, place: NamePlace): boolean =>
  passes(
    place === 'subjectAltName'
      ? { name: 'subjectAltName', critical: false, names: [name] }
      : { name: 'authorityInfoAccess', critical: false, access: [{ method: 'ocsp', location: name }] },
  );

// --- general names ---

/** An otherName's value as typed, by its tag; one with no typed form comes back as der */
function otherNameValue(bytes: Uint8Array, value: Tlv, oid: string): OtherNameValue {
  const inside = bytes.subarray(value.contentStart, value.contentEnd);
  const asDer = (): OtherNameValue => ({ der: hex(whole(bytes, value)) });
  try {
    switch (value.identifier) {
      case 0x0c:
        return { utf8: readStringValue('utf8', hex(inside)) };
      case 0x16:
        return { ia5: latin1(inside) };
      case 0x13:
        return { printable: latin1(inside) };
      case 0x1e:
        return { bmp: readStringValue('bmp', hex(inside)) };
      case 0x04:
        return { octetString: hex(inside) };
      case 0x17:
        return { utcTime: latin1(inside) };
      case 0x18:
        return { generalizedTime: latin1(inside) };
      case 0x30: {
        if (oid !== OTHER_NAME_OIDS.permanentIdentifier) return asDer();
        const fields = children(bytes, value);
        const identifier = take(fields, 0x0c);
        const assigner = take(fields, 0x06);
        if (fields.length > 0) return asDer();
        return {
          permanentIdentifier: {
            ...(identifier && {
              identifierValue: readStringValue(
                'utf8',
                hex(bytes.subarray(identifier.contentStart, identifier.contentEnd)),
              ),
            }),
            ...(assigner && { assigner: oidText(bytes.subarray(assigner.contentStart, assigner.contentEnd)) }),
          },
        };
      }
      default:
        return asDer();
    }
  } catch {
    // readStringValue or oidText couldn't read it
    return asDer();
  }
}

/** A general name as signing writes it, a directory name by its encodings as read */
export const writeGeneralName = (name: ParsedGeneralName): Uint8Array => generalNameDer(name, writeName);

/** A general name's typed form, before it is checked; throws where it has none */
function decodeGeneralName(bytes: Uint8Array, name: Tlv): ParsedGeneralName {
  const inside = () => bytes.subarray(name.contentStart, name.contentEnd);
  switch (name.identifier) {
    case 0x81:
      return { type: 'email', value: latin1(inside()) };
    case 0x82:
      return { type: 'dns', value: latin1(inside()) };
    case 0x86:
      return { type: 'uri', value: latin1(inside()) };
    case 0x87:
      // 4 or 16 octets, else ipText throws
      return { type: 'ip', value: ipText(hex(inside())) };
    case 0x88:
      return { type: 'registeredId', value: oidText(inside()) };
    case 0xa4:
      return { type: 'dirName', value: readDirectoryName(bytes, name) };
    case 0xa0: {
      const [type, tagged, ...rest] = children(bytes, name);
      if (type?.identifier !== 0x06 || tagged === undefined || rest.length > 0) throw new DerError('not an otherName');
      const [value, ...more] = childrenOf(bytes, tagged, 0xa0);
      if (value === undefined || more.length > 0) throw new DerError('an otherName holds one value');
      const oid = oidText(bytes.subarray(type.contentStart, type.contentEnd));
      const typed: ParsedGeneralName = { type: 'otherName', oid, value: otherNameValue(bytes, value, oid) };
      // the value is typed by the same rule as everything else: checked, as an otherName is in every place, and written
      // back to the same bytes
      if ('der' in typed.value) return typed;
      if (namePasses(typed, 'elsewhere') && same(otherNameValueDer(typed.value), whole(bytes, value))) return typed;
      return { type: 'otherName', oid, value: { der: hex(whole(bytes, value)) } };
    }
    default:
      // x400Address, ediPartyName and anything else have no typed form
      throw new DerError('no typed form');
  }
}

/** One general name: typed when it is checked and written back to the same bytes, else raw */
export function readGeneralName(bytes: Uint8Array, name: Tlv, place: NamePlace): ParsedGeneralName {
  try {
    const typed = decodeGeneralName(bytes, name);
    if (namePasses(typed, place) && same(writeGeneralName(typed), whole(bytes, name))) return typed;
  } catch {
    // no typed form, or one that can't be written
  }
  return { type: 'raw', der: hex(whole(bytes, name)) };
}

/** The names of a distribution point's fullName or crlIssuer */
const readNames = (bytes: Uint8Array, list: Tlv): ParsedGeneralName[] =>
  children(bytes, list).map((name) => readGeneralName(bytes, name, 'elsewhere'));

// --- each named extension: read, then written as signing writes it ---

/** The items of the one SEQUENCE an extension's value holds */
function items(value: Uint8Array): Tlv[] {
  return childrenOf(value, onlyTlv(value), 0x30);
}

const inner = (bytes: Uint8Array, tlv: Tlv, identifier: number) => content(bytes, tlv, identifier);

function readPolicy(bytes: Uint8Array, policy: Tlv): CertificatePolicy {
  const [id, qualifiers, ...rest] = childrenOf(bytes, policy, 0x30);
  if (id === undefined || rest.length > 0) throw new DerError('not a PolicyInformation');
  const oid = oidText(inner(bytes, id, 0x06));
  if (qualifiers === undefined) return { oid };
  return { oid, qualifiers: childrenOf(bytes, qualifiers, 0x30).map((qualifier) => readQualifier(bytes, qualifier)) };
}

/**
 * A DisplayText's content. One longer than 4 octets a character allows can't pass the schema's check, so it is refused
 * before its text is made, which for a long one would take memory many times its size.
 */
function displayText(bytes: Uint8Array, tlv: Tlv, identifier: number): Uint8Array {
  const text = inner(bytes, tlv, identifier);
  if (text.length > 4 * MAX_DISPLAY_TEXT) throw new DerError('DisplayText too long');
  return text;
}

function readQualifier(bytes: Uint8Array, qualifier: Tlv): PolicyQualifier {
  const [id, value, ...rest] = childrenOf(bytes, qualifier, 0x30);
  if (id === undefined || value === undefined || rest.length > 0) throw new DerError('not a PolicyQualifierInfo');
  const oid = oidText(inner(bytes, id, 0x06));
  if (oid === POLICY_QUALIFIER_OIDS.cps) return { cps: latin1(inner(bytes, value, 0x16)) };
  if (oid !== POLICY_QUALIFIER_OIDS.userNotice) throw new DerError('a qualifier with no typed form');
  const fields = childrenOf(bytes, value, 0x30);
  const notice: UserNotice = {};
  const reference = take(fields, 0x30);
  if (reference !== undefined) {
    const [organization, numbers, ...more] = children(bytes, reference);
    if (organization === undefined || numbers === undefined || more.length > 0)
      throw new DerError('not a NoticeReference');
    notice.organization = latin1(displayText(bytes, organization, 0x16));
    const noticeNumbers = childrenOf(bytes, numbers, 0x30).map((number) => smallInteger(inner(bytes, number, 0x02)));
    // an empty list is left out, which signing writes as the empty list again
    if (noticeNumbers.length > 0) notice.noticeNumbers = noticeNumbers;
  }
  const text = fields.shift();
  if (text !== undefined) {
    if (text.identifier === 0x0c) {
      notice.explicitText = readStringValue('utf8', hex(displayText(bytes, text, 0x0c)));
      notice.encoding = 'utf8';
    } else if (text.identifier === 0x1e) {
      notice.explicitText = readStringValue('bmp', hex(displayText(bytes, text, 0x1e)));
      notice.encoding = 'bmp';
    } else {
      notice.explicitText = latin1(displayText(bytes, text, 0x1a));
      notice.encoding = 'visible';
    }
  }
  if (fields.length > 0) throw new DerError('not a UserNotice');
  return { userNotice: notice };
}

function readPoint(bytes: Uint8Array, point: Tlv): ParsedDistributionPoint {
  const fields = childrenOf(bytes, point, 0x30);
  const result: ParsedDistributionPoint = {};
  const pointName = take(fields, 0xa0);
  if (pointName !== undefined) {
    const [name, ...rest] = children(bytes, pointName);
    // a relative name ([1]) has no typed form
    if (name?.identifier !== 0xa0 || rest.length > 0) throw new DerError('not a fullName');
    result.fullName = readNames(bytes, name);
  }
  const reasons = take(fields, 0x81);
  if (reasons !== undefined) {
    const positions = bitPositions(inner(bytes, reasons, 0x81));
    result.reasons = positions.map((position) => {
      const reason = CRL_REASONS[position - 1];
      if (reason === undefined) throw new DerError('a reason with no name');
      return reason;
    });
  }
  const crlIssuer = take(fields, 0xa2);
  if (crlIssuer !== undefined) result.crlIssuer = readNames(bytes, crlIssuer);
  if (fields.length > 0) throw new DerError('not a DistributionPoint');
  return result;
}

function readAccess(bytes: Uint8Array, description: Tlv): ParsedAccessDescription {
  const [method, location, ...rest] = childrenOf(bytes, description, 0x30);
  if (method === undefined || location === undefined || rest.length > 0) throw new DerError('not an AccessDescription');
  const oid = oidText(inner(bytes, method, 0x06));
  return { method: ACCESS_METHODS.get(oid) ?? oid, location: readGeneralName(bytes, location, 'elsewhere') };
}

function readConstraint(bytes: Uint8Array, subtree: Tlv): ParsedNameConstraint {
  // a minimum or maximum has no typed form
  const [base, ...rest] = childrenOf(bytes, subtree, 0x30);
  if (base === undefined || rest.length > 0) throw new DerError('a subtree with a minimum or maximum');
  const inside = bytes.subarray(base.contentStart, base.contentEnd);
  switch (base.identifier) {
    case 0x81:
      return { type: 'email', value: latin1(inside) };
    case 0x82:
      return { type: 'dns', value: latin1(inside) };
    case 0x86:
      return { type: 'uri', value: latin1(inside) };
    case 0x87:
      return { type: 'ip', value: ipRangeText(hex(inside)) };
    case 0xa4:
      return { type: 'dirName', value: readDirectoryName(bytes, base) };
    default:
      throw new DerError('a constraint with no typed form');
  }
}

/** The typed form of a named extension's value, before it is checked; throws where it has none */
function decode(name: ExtensionName, critical: boolean, value: Uint8Array): Named {
  switch (name) {
    case 'subjectAltName': {
      const list = onlyTlv(value);
      return {
        name,
        critical,
        names: childrenOf(value, list, 0x30).map((each) => readGeneralName(value, each, 'subjectAltName')),
      };
    }
    case 'keyUsage': {
      const positions = bitPositions(inner(value, onlyTlv(value), 0x03));
      return {
        name,
        critical,
        usages: positions.map((position) => {
          const usage = KEY_USAGES[position];
          if (usage === undefined) throw new DerError('a key usage with no name');
          return usage;
        }),
      };
    }
    case 'extendedKeyUsage':
      return {
        name,
        critical,
        usages: items(value).map((usage) => {
          const oid = oidText(inner(value, usage, 0x06));
          return EXTENDED_KEY_USAGES.get(oid) ?? oid;
        }),
      };
    case 'basicConstraints': {
      const fields = items(value);
      let ca = false;
      const cA = take(fields, 0x01);
      if (cA !== undefined) {
        const flag = inner(value, cA, 0x01);
        if (flag.length !== 1) throw new DerError('BOOLEAN is wrong length');
        // OpenSSL reads any value but zero as true
        ca = flag[0] !== 0;
      }
      const integer = take(fields, 0x02);
      const pathLength = integer === undefined ? undefined : smallInteger(inner(value, integer, 0x02));
      if (fields.length > 0) throw new DerError('not a BasicConstraints');
      return { name, critical, ca, ...(pathLength === undefined ? {} : { pathLength }) };
    }
    case 'subjectKeyIdentifier':
      return { name, critical, keyIdentifier: hex(inner(value, onlyTlv(value), 0x04)) };
    case 'authorityKeyIdentifier': {
      // an issuer and serial number have no typed form
      const [identifier, ...rest] = items(value);
      if (identifier === undefined || rest.length > 0) throw new DerError('not a key identifier alone');
      return { name, critical, keyIdentifier: hex(inner(value, identifier, 0x80)) };
    }
    case 'certificatePolicies':
    case 'microsoftApplicationPolicies':
      return { name, critical, policies: items(value).map((policy) => readPolicy(value, policy)) };
    case 'crlDistributionPoints':
      return { name, critical, points: items(value).map((point) => readPoint(value, point)) };
    case 'authorityInfoAccess':
      return { name, critical, access: items(value).map((description) => readAccess(value, description)) };
    case 'tlsFeature':
      return {
        name,
        critical,
        features: items(value).map((feature) => {
          const number = smallInteger(inner(value, feature, 0x02));
          return (FEATURES.get(number) as keyof typeof TLS_FEATURES | undefined) ?? number;
        }),
      };
    case 'nameConstraints': {
      const fields = items(value);
      const list = (identifier: number) => {
        const subtrees = take(fields, identifier);
        return subtrees === undefined
          ? undefined
          : children(value, subtrees).map((subtree) => readConstraint(value, subtree));
      };
      const permitted = list(0xa0);
      const excluded = list(0xa1);
      if (fields.length > 0) throw new DerError('not a NameConstraints');
      return { name, critical, ...(permitted && { permitted }), ...(excluded && { excluded }) };
    }
    case 'policyConstraints': {
      const fields = items(value);
      const number = (identifier: number) => {
        const integer = take(fields, identifier);
        return integer === undefined ? undefined : smallInteger(inner(value, integer, identifier));
      };
      const requireExplicitPolicy = number(0x80);
      const inhibitPolicyMapping = number(0x81);
      if (fields.length > 0) throw new DerError('not a PolicyConstraints');
      return {
        name,
        critical,
        ...(requireExplicitPolicy === undefined ? {} : { requireExplicitPolicy }),
        ...(inhibitPolicyMapping === undefined ? {} : { inhibitPolicyMapping }),
      };
    }
    case 'inhibitAnyPolicy':
      return { name, critical, skipCerts: smallInteger(inner(value, onlyTlv(value), 0x02)) };
    case 'microsoftTemplateInformation': {
      const [type, ...versions] = items(value);
      if (type === undefined || versions.length > 2) throw new DerError('not a CertificateTemplateOID');
      const [majorVersion, minorVersion] = versions.map((version) => smallInteger(inner(value, version, 0x02)));
      return {
        name,
        critical,
        template: oidText(inner(value, type, 0x06)),
        ...(majorVersion === undefined ? {} : { majorVersion }),
        ...(minorVersion === undefined ? {} : { minorVersion }),
      };
    }
    case 'microsoftTemplateName': {
      const text = onlyTlv(value);
      const encoding = text.identifier === 0x1e ? 'bmp' : 'utf8';
      const inside = hex(inner(value, text, encoding === 'bmp' ? 0x1e : 0x0c));
      return { name, critical, templateName: readStringValue(encoding, inside), encoding };
    }
    case 'microsoftSid': {
      // a GeneralNames of one otherName, whose value is an OCTET STRING of the SID's text
      const [otherName, ...rest] = items(value);
      if (otherName === undefined || rest.length > 0) throw new DerError('not one name');
      const [type, tagged, ...more] = childrenOf(value, otherName, 0xa0);
      if (type === undefined || tagged === undefined || more.length > 0) throw new DerError('not an otherName');
      if (oidText(inner(value, type, 0x06)) !== OTHER_NAME_OIDS.microsoftSid) throw new DerError('not a SID');
      const [sid, ...others] = childrenOf(value, tagged, 0xa0);
      if (sid === undefined || others.length > 0) throw new DerError('an otherName holds one value');
      return { name, critical, sid: latin1(inner(value, sid, 0x04)) };
    }
    case 'ocspNoCheck':
      if (!same(value, NO_CHECK)) throw new DerError('not a NULL');
      return { name, critical };
    case 'signedCertificateTimestamps':
      return { name, critical, timestamps: readTimestamps(inner(value, onlyTlv(value), 0x04)) };
  }
}

/** A named extension's value as signing writes it (ADR 0003's table) */
export function writeExtensionValue(extension: Named): Uint8Array {
  switch (extension.name) {
    case 'subjectAltName':
      return elementOf(0x30, extension.names.map(writeGeneralName));
    case 'keyUsage':
      return element(0x03, bitStringContent(extension.usages.map((usage) => KEY_USAGES.indexOf(usage))));
    case 'extendedKeyUsage':
      return elementOf(
        0x30,
        extension.usages.map((usage) =>
          element(
            0x06,
            oidContent(
              Object.hasOwn(EXTENDED_KEY_USAGE_OIDS, usage)
                ? EXTENDED_KEY_USAGE_OIDS[usage as keyof typeof EXTENDED_KEY_USAGE_OIDS]
                : usage,
            ),
          ),
        ),
      );
    case 'basicConstraints':
      return element(
        0x30,
        ...(extension.ca ? [element(0x01, new Uint8Array([0xff]))] : []),
        ...(extension.pathLength === undefined ? [] : [element(0x02, integerContent(extension.pathLength))]),
      );
    case 'subjectKeyIdentifier':
      return element(0x04, Buffer.from(extension.keyIdentifier, 'hex'));
    case 'authorityKeyIdentifier':
      return element(0x30, element(0x80, Buffer.from(extension.keyIdentifier, 'hex')));
    case 'certificatePolicies':
    case 'microsoftApplicationPolicies':
      return certificatePoliciesDer(extension.policies);
    case 'crlDistributionPoints':
      return crlDistributionPointsDer(extension.points, writeGeneralName);
    case 'authorityInfoAccess':
      return authorityInfoAccessDer(extension.access, writeGeneralName);
    case 'tlsFeature':
      return tlsFeatureDer(extension.features);
    case 'nameConstraints':
      return nameConstraintsDer(extension, writeGeneralName);
    case 'policyConstraints':
      return policyConstraintsDer(extension);
    case 'inhibitAnyPolicy':
      return inhibitAnyPolicyDer(extension);
    case 'microsoftTemplateInformation':
      return templateInformationDer(extension);
    case 'microsoftTemplateName':
      return templateNameDer(extension.templateName, extension.encoding);
    case 'microsoftSid':
      return sidDer(extension.sid);
    case 'ocspNoCheck':
      return NO_CHECK;
    case 'signedCertificateTimestamps':
      return element(0x04, timestampList(extension.timestamps));
  }
}

/**
 * One extension from its identifier, critical flag (as read: any value but zero is true) and extnValue's content.
 * Named and typed when its typed form passes checkExtension and is written back to the same bytes; otherwise
 * { oid, critical, der } with the content as it is.
 */
export function readExtension(oid: string, critical: boolean, value: Uint8Array): ParsedExtension {
  const name = NAMES.get(oid);
  const typed =
    name === undefined
      ? undefined
      : withOidContents(() => {
          try {
            const decoded = decode(name, critical, value);
            if (passes(decoded) && same(writeExtensionValue(decoded), value)) return decoded;
          } catch {
            // no typed form, or one that can't be written
          }
          return undefined;
        });
  return typed ?? { oid, critical, der: hex(value) };
}
