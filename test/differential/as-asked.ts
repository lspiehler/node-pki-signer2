// Whether an extension the reader gives says what was asked for when it was signed. The reader has one spelling where
// an option has several: a TLS feature or access method by its name, an address in its canonical form, a text's
// encoding always given, a directory name value's string type too, an RDN's attributes in the order the SET OF has
// them. Both sides are put in one form here, so a wrong value, place or type fails even where it would be written as
// the same bytes again.
import assert from 'node:assert/strict';
import {
  CRL_REASONS,
  TLS_FEATURES,
  type Attribute,
  type CertificatePolicy,
  type Extension,
  type GeneralName,
  type NameConstraint,
  type ParsedAttribute,
  type ParsedExtension,
  type ParsedGeneralName,
  type ParsedNameConstraint,
  type StringEncoding,
} from 'node-pki-schema';
import { ACCESS_METHOD_OIDS, attributeOid, ipOctets, nameValueForm } from 'node-pki-schema/internal';
import { writeGeneralName } from '../../src/parse/extensions.ts';
import { element, oid } from '../../src/der-writer.ts';
import { subjectDer } from '../../src/subject-der.ts';
import { children, readTlv } from './der.ts';

type AnyName = GeneralName | NameConstraint | ParsedGeneralName | ParsedNameConstraint;
type Named<E, N> = Extract<E, { name: N }>;
type Checked =
  | 'nameConstraints'
  | 'certificatePolicies'
  | 'microsoftApplicationPolicies'
  | 'crlDistributionPoints'
  | 'authorityInfoAccess'
  | 'tlsFeature';

/** Fails unless the extension read is typed and has the values asked for, in the same places */
export function assertAsAsked(
  read: ParsedExtension | undefined,
  asked: Named<Extension, Checked>,
  stringEncoding: StringEncoding,
  label: string,
): void {
  const { assertName, assertNames } = namesIn(stringEncoding);
  assert.ok(read !== undefined && 'name' in read && read.name === asked.name, `${label}: ${asked.name} read typed`);
  const byDefault = asked.name === 'nameConstraints';
  assert.equal(read.critical, asked.critical ?? byDefault, `${label}: ${asked.name}'s critical flag`);
  switch (asked.name) {
    case 'nameConstraints': {
      const { permitted, excluded } = read as Named<ParsedExtension, 'nameConstraints'>;
      assertNames(permitted, asked.permitted, `${label}: permitted`);
      assertNames(excluded, asked.excluded, `${label}: excluded`);
      return;
    }
    case 'certificatePolicies':
    case 'microsoftApplicationPolicies': {
      const { policies } = read as Named<ParsedExtension, 'certificatePolicies' | 'microsoftApplicationPolicies'>;
      assert.deepEqual(policies.map(policyForm), asked.policies.map(policyForm), `${label}: policies`);
      return;
    }
    case 'crlDistributionPoints': {
      const { points } = read as Named<ParsedExtension, 'crlDistributionPoints'>;
      eachPair(points, asked.points, `${label}: points`, (point, given, place) => {
        assertNames(point.fullName, given.fullName, `${place}.fullName`);
        assertNames(point.crlIssuer, given.crlIssuer, `${place}.crlIssuer`);
        // a BIT STRING has no order: the reader gives the reasons by their bits
        const { reasons } = given;
        const byBit = reasons && CRL_REASONS.filter((reason) => reasons.includes(reason));
        assert.deepEqual(point.reasons, byBit, `${place}.reasons`);
      });
      return;
    }
    case 'authorityInfoAccess': {
      const { access } = read as Named<ParsedExtension, 'authorityInfoAccess'>;
      eachPair(access, asked.access, `${label}: access`, ({ method, location }, given, place) => {
        assert.equal(methodOid(method), methodOid(given.method), `${place}.method`);
        assertName(location, given.location, `${place}.location`);
      });
      return;
    }
    case 'tlsFeature': {
      const { features } = read as Named<ParsedExtension, 'tlsFeature'>;
      const numbers = (list: typeof features) =>
        list.map((each) => (typeof each === 'number' ? each : TLS_FEATURES[each]));
      assert.deepEqual(numbers(features), numbers(asked.features), `${label}: features`);
    }
  }
}

const methodOid = (method: string): string =>
  Object.hasOwn(ACCESS_METHOD_OIDS, method) ? ACCESS_METHOD_OIDS[method as keyof typeof ACCESS_METHOD_OIDS] : method;

/** A policy with each explicitText's encoding said, and an empty list of notice numbers left out */
const policyForm = ({ oid: policy, qualifiers }: CertificatePolicy) => ({
  policy,
  qualifiers: qualifiers?.map((qualifier) => {
    if ('cps' in qualifier) return qualifier;
    const { explicitText, encoding = 'utf8', organization, noticeNumbers = [] } = qualifier.userNotice;
    return { text: explicitText && { explicitText, encoding }, organization, noticeNumbers };
  }),
});

/** Checks each item read with the one asked for in the same place; fails where one list is longer, or missing */
function eachPair<R, A>(
  read: readonly R[] | undefined,
  asked: readonly A[] | undefined,
  label: string,
  check: (read: R, asked: A, label: string) => void,
): void {
  assert.equal(read?.length, asked?.length, `${label}: how many`);
  for (const [i, item] of (read ?? []).entries()) {
    const given = asked?.[i];
    assert.ok(given !== undefined, `${label}[${i}] was asked for`);
    check(item, given, `${label}[${i}]`);
  }
}

/** The checks of a name and of a list of names, asked for with this string encoding */
function namesIn(stringEncoding: StringEncoding) {
  const assertName = (read: AnyName, asked: AnyName, label: string): void => {
    // a name asked for as der is typed where the reader has a form for it: only its bytes say which name it is
    const given =
      asked.type === 'raw'
        ? asked.der
        : asked.type === 'otherName' && 'der' in asked.value
          ? Buffer.from(element(0xa0, oid(asked.oid), element(0xa0, Buffer.from(asked.value.der, 'hex')))).toString(
              'hex',
            )
          : undefined;
    if (given !== undefined) {
      assert.equal(Buffer.from(writeGeneralName(read as ParsedGeneralName)).toString('hex'), given, label);
      return;
    }
    const askedForm = nameForm(asked, (attribute) => askedAttribute(attribute, stringEncoding));
    assert.deepEqual(nameForm(read, readAttribute), askedForm, label);
  };
  const assertNames = (read: readonly AnyName[] | undefined, asked: readonly AnyName[] | undefined, label: string) => {
    eachPair(read, asked, label, assertName);
  };
  return { assertName, assertNames };
}

type AnyAttribute = Attribute | ParsedAttribute;

function nameForm(name: AnyName, attributeForm: (attribute: AnyAttribute) => unknown): unknown {
  if (name.type === 'ip') return { type: 'ip', octets: ipOctets(name.value) };
  if (name.type !== 'dirName') return name;
  const inOrder = (rdn: readonly AnyAttribute[]) => rdn.map((each) => JSON.stringify(attributeForm(each))).sort();
  return { type: 'dirName', rdns: name.value.map(inOrder) };
}

/** An attribute as the reader gives it: its identifier, and its text and string type, or its der where that is no text */
function readAttribute(attribute: AnyAttribute): unknown {
  const type = attributeOid(attribute.type);
  return 'der' in attribute
    ? { type, der: attribute.der }
    : { type, value: attribute.value, encoding: attribute.encoding };
}

/**
 * An attribute asked for, in the form the reader has for it. One given as der is text of its own string type, or der
 * where it is no text. Text without an encoding has the string type signing gives it for this string encoding
 * (src/subject-der.ts), which the subject tests hold to OpenSSL's string table.
 */
function askedAttribute(attribute: AnyAttribute, stringEncoding: StringEncoding): unknown {
  const type = attributeOid(attribute.type);
  if ('der' in attribute) return { type, ...(nameValueForm(attribute.der) ?? { der: attribute.der }) };
  if (attribute.encoding !== undefined) return readAttribute(attribute);
  // Name, RDN, AttributeTypeAndValue, and the value after the identifier
  const name = subjectDer('as asked', [[attribute]], ['value'], stringEncoding);
  const inside = [0, 1].reduce((content) => readTlv(content).content, readTlv(name).content);
  const written = nameValueForm(Buffer.from(children(inside)[1]?.bytes ?? []).toString('hex'));
  assert.ok(written !== undefined && 'encoding' in written, `${type} is written as text`);
  return { type, value: attribute.value, encoding: written.encoding };
}
