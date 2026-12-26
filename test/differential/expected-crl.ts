// The TBSCertList of a request `openssl ca` can't be asked for (DIFFERENCES.crlDatabaseOnly, crlConfigOnly), so cert3
// has no CRL to compare with. Everything cert3 can issue is taken from CRLs it issues: the version, issuer, times and
// CRL number from an empty one, and each extension from one that holds it alone. A name its config can't write is put
// together from what OpenSSL writes for its parts (expected-names.ts). The entries are written here from RFC 5280, not
// with signer2's writers; the tests hold this writer to cert3's entries too.
import type { CreateCrlOptions, CrlEntry, CrlExtension, GeneralName } from 'node-pki-schema';
import { children, element, pemToDer, readTlv, signedParts, type Tlv } from './der.ts';
import { expectedName, expectedValue, nth, type Issue } from './expected-names.ts';

export interface Reference {
  /** cert3's CRL for these options, in PEM; rejects as cert3 does */
  crl: (options: CreateCrlOptions) => Promise<string>;
  /** a certificate cert3 issues, for the names in it */
  certificate: Issue;
}

const fromHex = (hex: string): Uint8Array => new Uint8Array(Buffer.from(hex, 'hex'));
const sequence = (...items: Uint8Array[]): Uint8Array => element(0x30, ...items);
const text = (tag: number, value: string): Uint8Array => element(tag, new Uint8Array(Buffer.from(value, 'latin1')));

const tbsFields = (pem: string): Tlv[] => children(readTlv(signedParts(pemToDer(pem)).tbs).content);
/** The CRL's extensions, each a whole element: its last field, [0], holds their list */
const extensionsOf = (pem: string): Tlv[] => children(readTlv(nth(tbsFields(pem), -1).content).content);

const REASON_CODES: Record<NonNullable<CrlEntry['reason']>, number> = {
  unspecified: 0,
  keyCompromise: 1,
  cACompromise: 2,
  affiliationChanged: 3,
  superseded: 4,
  cessationOfOperation: 5,
  certificateHold: 6,
  removeFromCRL: 8,
  privilegeWithdrawn: 9,
  aACompromise: 10,
};

const compact = (time: string) => time.replace(/[-:T]/g, '');

function integer(hex: string): Uint8Array {
  const digits = BigInt(`0x${hex}`).toString(16);
  const even = digits.length % 2 === 0 ? digits : `0${digits}`;
  return element(0x02, fromHex(parseInt(even.slice(0, 2), 16) > 0x7f ? `00${even}` : even));
}

const extension = (oid: string, value: Uint8Array, critical = false): Uint8Array =>
  sequence(element(0x06, fromHex(oid)), ...(critical ? [fromHex('0101ff')] : []), element(0x04, value));

/** GeneralNames as OpenSSL writes them, a subjectAltName's */
export const generalNames = (names: GeneralName[], issue: Issue): Promise<Uint8Array> =>
  expectedValue({ name: 'subjectAltName', names }, 'default', issue);

/** The entries in the order they are issued, for the CRL of the issuer with this name */
export async function expectedEntries(
  entries: readonly CrlEntry[],
  issuerName: Uint8Array,
  issue: Issue,
): Promise<Uint8Array[]> {
  const own = Buffer.from(sequence(element(0xa4, issuerName)));
  const sorted = entries
    .map((entry) => ({ entry, serial: BigInt(`0x${entry.serialNumber}`) }))
    .sort((a, b) => (a.serial < b.serial ? -1 : a.serial > b.serial ? 1 : 0));
  const written: Uint8Array[] = [];
  let before = own;
  for (const { entry } of sorted) {
    const { reason, invalidityDate, certificateIssuer, revocationDate } = entry;
    const issuer = certificateIssuer === undefined ? own : Buffer.from(await generalNames(certificateIssuer, issue));
    const extensions = [
      ...(reason === undefined ? [] : [extension('551d15', Uint8Array.of(0x0a, 1, REASON_CODES[reason]))]),
      ...(invalidityDate === undefined ? [] : [extension('551d18', text(0x18, compact(invalidityDate)))]),
      ...(issuer.equals(before) ? [] : [extension('551d1d', issuer, true)]),
    ];
    before = issuer;
    const inUtcTime = revocationDate >= '1950' && revocationDate < '2050';
    written.push(
      sequence(
        integer(entry.serialNumber),
        inUtcTime ? text(0x17, compact(revocationDate).slice(2)) : text(0x18, compact(revocationDate)),
        ...(extensions.length === 0 ? [] : [sequence(...extensions)]),
      ),
    );
  }
  return written;
}

/** An issuingDistributionPoint or freshestCRL whose names OpenSSL's config can't all write */
async function expectedExtension(
  given: Extract<CrlExtension, { name: 'issuingDistributionPoint' | 'freshestCRL' }>,
  options: CreateCrlOptions,
  reference: Reference,
): Promise<Uint8Array> {
  // a distribution point with the same fullName is written the same in a certificate
  const points = (list: { fullName: GeneralName[] }[]) =>
    expectedValue({ name: 'crlDistributionPoints', points: list }, 'default', reference.certificate);
  if (given.name === 'freshestCRL') return extension('551d2e', await points(given.points));
  const { fullName, nameRelativeToCRLIssuer: relative, ...rest } = given;
  let name: Uint8Array;
  if (fullName !== undefined) {
    name = nth(children(readTlv(await points([{ fullName }])).content), 0).content;
  } else {
    // the RDN's SET under [1]
    const subject = await expectedName([relative ?? []], 'default', reference.certificate);
    name = element(0xa0, element(0xa1, readTlv(readTlv(subject).content).content));
  }
  // the other fields as OpenSSL writes them after a name of its own
  const whole = extensionsOf(
    await reference.crl({
      ...options,
      entries: [],
      extensions: [{ ...rest, fullName: [{ type: 'uri', value: 'x' }] }],
    }),
  );
  const value = readTlv(nth(children(nth(whole, 0).content), -1).content);
  const others = children(value.content).slice(1);
  return extension('551d1c', sequence(name, ...others.map(({ bytes }) => bytes)), true);
}

/** The TBSCertList OpenSSL would write for the options, whether or not `openssl ca` can be asked for it */
export async function expectedTbs(options: CreateCrlOptions, reference: Reference): Promise<Uint8Array> {
  const empty = await reference.crl({ ...options, entries: [], extensions: [] });
  const head = tbsFields(empty)
    .slice(0, -1)
    .map(({ bytes }) => bytes);
  const number = nth(extensionsOf(empty), 0);
  const extensions: Uint8Array[] = [];
  for (const each of options.extensions ?? []) {
    const alone = await reference.crl({ ...options, entries: [], extensions: [each] }).catch(() => undefined);
    if (alone !== undefined) extensions.push(nth(extensionsOf(alone), 0).bytes);
    else if ('name' in each && (each.name === 'issuingDistributionPoint' || each.name === 'freshestCRL')) {
      extensions.push(await expectedExtension(each, options, reference));
    } else throw new Error(`cert3 issues no CRL with ${JSON.stringify(each)}`);
  }
  // version, signature, issuer, thisUpdate, nextUpdate
  const entries = await expectedEntries(options.entries, nth(head, 2), reference.certificate);
  return sequence(
    ...head,
    ...(entries.length === 0 ? [] : [sequence(...entries)]),
    element(0xa0, sequence(...extensions, number.bytes)),
  );
}
