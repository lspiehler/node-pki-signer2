// Generated CRLs from a seeded generator: mostly ones both libraries issue, some only signer2 can (what `openssl ca`
// can't write), and a few node-pki-schema refuses.
import {
  CRL_REASONS,
  REVOCATION_REASONS,
  type CreateCrlOptions,
  type CrlEntry,
  type CrlExtension,
  type GeneralName,
  type Rdn,
  type RevocationReason,
} from 'node-pki-schema';
import type { Random } from './random.ts';

type Content = Omit<CreateCrlOptions, 'ca' | 'signal' | 'signature'>;
type Attribute = Rdn[number];

const hexOf = (random: Random, length: number) => Buffer.from(random.bytes(length)).toString('hex');
const listOf = <T>(random: Random, most: number, item: () => T): T[] =>
  Array.from({ length: 1 + random.int(most) }, item);

/** A number of 0 or more in hex, often at an INTEGER's bounds, sometimes with leading zeros or in capitals */
function randomNumber(random: Random, least: 0 | 1): string {
  const drawn = random.pick([
    () => '7f',
    () => '80',
    () => 'ff',
    () => '0100',
    () => `7f${'ff'.repeat(19)}`,
    () => hexOf(random, 1 + random.int(19)),
    () => hexOf(random, 2),
  ])();
  const number = /^0*$/.test(drawn) && least === 1 ? '01' : drawn;
  const padded = random.int(6) === 0 ? `00${number}` : number;
  return random.int(6) === 0 ? padded.toUpperCase() : padded;
}

const two = (value: number) => String(value).padStart(2, '0');

function randomTime(random: Random, from: number, to: number): string {
  const year = random.int(8) === 0 ? random.pick([from, to]) : from + random.int(to - from + 1);
  const time = [random.int(24), random.int(60), random.int(60)].map(two).join(':');
  return `${String(year).padStart(4, '0')}-${two(1 + random.int(12))}-${two(1 + random.int(28))}T${time}Z`;
}

/** An attribute; `odd` allows what only signer2 can write in a CRL: der, text beyond ASCII, any string type */
function randomAttribute(random: Random, odd: boolean): Attribute {
  const value = random.pick(['a', 'Example CA', 'P 1, x=y #+', 'zz', 'x'.repeat(64), '$HOME\\n;"q"']);
  if (odd) {
    return random.pick<() => Attribute>([
      () => ({ type: 'commonName', der: random.pick(['0c0161', '1e020041', '13024341']) }),
      () => ({ type: 'organizationName', value: random.pick(['Ü', '漢字', '😀']) }),
      () => ({ type: 'commonName', value: 'plain', encoding: random.pick(['printable', 'utf8'] as const) }),
      // OpenSSL's string table takes exactly three characters
      () => ({ type: '2.5.4.98', value: random.pick(['USA', 'US']) }),
    ])();
  }
  return random.pick<() => Attribute>([
    () => ({ type: 'commonName', value }),
    () => ({ type: 'organizationalUnitName', value }),
    () => ({ type: 'countryName', value: 'DE' }),
    () => ({ type: '1.2.3.4.5', value }),
    () => ({ type: 'emailAddress', value: 'pki@example.com' }),
    () => ({ type: 'title', value: 'plain', encoding: 'printable' }),
  ])();
}

const randomRdn = (random: Random, odd: boolean): Rdn => listOf(random, 3, () => randomAttribute(random, odd));

function randomName(random: Random, odd: boolean): GeneralName {
  if (odd && random.bool()) {
    return random.pick<GeneralName>([
      { type: 'raw', der: '820161' },
      { type: 'raw', der: 'a3023000' },
      { type: 'otherName', oid: '1.2.3', value: { der: '02020001' } },
    ]);
  }
  return random.pick<() => GeneralName>([
    () => ({ type: 'uri', value: `http://pki.example.com/${random.int(1000)}.crl` }),
    () => ({ type: 'uri', value: `ldap://dc.example.com/CN=CA,O=x?certificateRevocationList;binary${random.int(9)}` }),
    () => ({ type: 'dns', value: 'Host.Example.com' }),
    () => ({ type: 'ip', value: random.pick(['192.0.2.1', '2001:DB8::1']) }),
    () => ({ type: 'email', value: 'pki@example.com' }),
    () => ({ type: 'registeredId', value: `1.2.${random.int(2 ** 31)}.4` }),
    () => ({ type: 'otherName', oid: '1.3.6.1.4.1.311.20.2.3', value: { utf8: 'user@Exämple' } }),
    () => ({ type: 'dirName', value: listOf(random, 3, () => randomRdn(random, odd)) }),
  ])();
}

const randomNames = (random: Random, odd: boolean) => listOf(random, 3, () => randomName(random, odd));

type Scope = Extract<CrlExtension, { name: 'issuingDistributionPoint' }>;

/** An issuingDistributionPoint; one in 40 says nothing or sets two flags, which node-pki-schema refuses */
function randomScope(random: Random, odd: boolean): Scope {
  const flag = random.pick([
    'onlyContainsUserCerts',
    'onlyContainsCACerts',
    'onlyContainsAttributeCerts',
    undefined,
  ] as const);
  const reasons = CRL_REASONS.filter(() => random.int(3) === 0).sort(() => random.int(3) - 1);
  const name = random.int(4);
  const scope: Scope = {
    name: 'issuingDistributionPoint',
    ...(name < 2 && { fullName: randomNames(random, odd) }),
    ...(name === 2 && { nameRelativeToCRLIssuer: randomRdn(random, odd) }),
    ...(flag && { [flag]: true }),
    ...(random.int(3) === 0 && reasons.length > 0 && { onlySomeReasons: reasons }),
    ...((odd || random.int(3) === 0) && { indirectCRL: true }),
    ...(random.int(4) === 0 && !flag && { onlyContainsUserCerts: false }),
  };
  if (random.int(40) === 0) return { ...scope, onlyContainsUserCerts: true, onlyContainsCACerts: true };
  const saysSomething = Object.entries(scope).some(([key, value]) => key !== 'name' && value !== false);
  return saysSomething || random.int(40) === 0 ? scope : { ...scope, onlyContainsCACerts: true };
}

function randomExtensions(random: Random, odd: boolean): CrlExtension[] {
  const list: CrlExtension[] = [];
  if (random.int(3) !== 0) {
    list.push({
      name: 'authorityKeyIdentifier',
      ...(random.int(3) === 0 && { keyIdentifier: hexOf(random, 1 + random.int(40)) }),
    });
  }
  if (random.bool()) list.push(randomScope(random, odd));
  const kind = random.pick(['delta', 'freshest', 'freshest', 'neither', 'neither', 'neither'] as const);
  if (kind === 'delta') list.push({ name: 'deltaCRLIndicator', baseCrlNumber: random.pick(['00', '05', '0080']) });
  if (kind === 'freshest') {
    list.push({ name: 'freshestCRL', points: listOf(random, 3, () => ({ fullName: randomNames(random, odd) })) });
  }
  if (random.int(3) === 0) {
    list.push({
      oid: `1.3.6.1.4.1.99999.${random.int(1000)}`,
      critical: random.bool(),
      der: random.pick(['0500', '04820100' + '00'.repeat(256), '30030101ff', '1f8a0500']),
    });
  }
  // any order
  return list
    .map((extension) => ({ extension, place: random.int(1000) }))
    .sort((a, b) => a.place - b.place)
    .map(({ extension }) => extension);
}

/** An entry; `odd` allows the reasons, dates and invalidity dates `openssl ca`'s database has no form for */
function randomEntry(random: Random, odd: boolean, delta: boolean, only: readonly RevocationReason[] | undefined) {
  const written = Object.keys(REVOCATION_REASONS).filter(
    (reason) =>
      (odd || !['privilegeWithdrawn', 'aACompromise'].includes(reason)) && (delta || reason !== 'removeFromCRL'),
  ) as RevocationReason[];
  const reason = only !== undefined ? random.pick(only) : random.int(4) === 0 ? undefined : random.pick(written);
  const compromise = reason === 'keyCompromise' || reason === 'cACompromise';
  const invalidity = random.int(3) === 0 && (compromise || (odd && random.bool()));
  const entry: CrlEntry = {
    serialNumber: randomNumber(random, 1),
    revocationDate: odd && random.int(4) === 0 ? randomTime(random, 0, 9999) : randomTime(random, 1950, 2049),
    ...(reason && { reason }),
    ...(invalidity && { invalidityDate: randomTime(random, 0, 9999) }),
  };
  return entry;
}

/** The names with a directory name's text in capitals, which a verifier takes for the same */
const inCapitals = (names: GeneralName[]): GeneralName[] =>
  names.map((name) =>
    name.type === 'dirName'
      ? {
          ...name,
          value: name.value.map((rdn) =>
            rdn.map((each) => ('value' in each ? { ...each, value: each.value.toUpperCase() } : each)),
          ),
        }
      : name,
  );

/** The entry, and one with its serial number: another issuer's certificate, or its own under another spelling */
function twice(random: Random, entry: CrlEntry, issuers: GeneralName[][]): CrlEntry[] {
  const [first, other] = [random.pick(issuers), random.pick(issuers)];
  return [first, inCapitals(random.bool() ? first : other)].map((certificateIssuer) => ({
    ...entry,
    certificateIssuer,
  }));
}

/** A CRL's content. One in four has parts only signer2 writes */
export function randomCrl(random: Random): Content {
  const odd = random.int(4) === 0;
  const extensions = randomExtensions(random, odd && random.bool());
  const scope = extensions.find((each): each is Scope => 'name' in each && each.name === 'issuingDistributionPoint');
  const delta = extensions.some((each) => 'name' in each && each.name === 'deltaCRLIndicator');
  // a reason outside the scope's is refused, one time in 40
  const only = random.int(40) === 0 ? undefined : scope?.onlySomeReasons;
  // a value only signer2 writes that the string table refuses is a case of its own (crl.test.ts)
  const writable = (names: GeneralName[]) => !JSON.stringify(names).includes('"US"');
  const issuers = listOf(random, 3, () => randomNames(random, random.bool())).filter(writable);
  const entries = Array.from({ length: random.pick([0, 1, 2, 5, 20]) }, (): CrlEntry => ({
    ...randomEntry(random, odd, delta, only),
    ...(odd &&
      scope?.indirectCRL &&
      issuers.length > 0 &&
      random.bool() && { certificateIssuer: random.pick(issuers) }),
  }));
  // a serial number once, but one time in 40
  const seen = new Set<bigint>();
  const once = entries.filter(({ serialNumber }) => {
    const serial = BigInt(`0x${serialNumber}`);
    if (seen.has(serial) && random.int(40) !== 0) return false;
    seen.add(serial);
    return true;
  });
  if (odd && scope?.indirectCRL && once.length > 0) {
    const directoryName = (): GeneralName[] => [{ type: 'dirName', value: [randomRdn(random, false)] }];
    const named = [...issuers, directoryName(), directoryName(), directoryName()];
    const at = random.int(once.length);
    once.splice(at, 1, ...once.slice(at, at + 1).flatMap((entry) => twice(random, entry, named)));
  }
  const from = random.int(9998);
  return {
    thisUpdate: random.bool() ? '2026-12-24T18:00:00Z' : randomTime(random, from, from),
    nextUpdate: random.bool() ? '9999-12-31T23:59:59Z' : randomTime(random, from + 1, 9999),
    // above every base number drawn, but one time in 40
    number: random.int(40) === 0 ? '05' : `01${hexOf(random, 1 + random.int(18))}`,
    entries: once,
    extensions,
  };
}

const hex4 = (value: number) => value.toString(16).padStart(4, '0');
const inUtcTime = (time: string) => time >= '1950' && time < '2050';

/** An attribute's value as OpenSSL's config takes it, in the string type every value of its type has */
function askableAttribute(attribute: Attribute): Attribute {
  const value = 'der' in attribute || /[^ -~]/.test(attribute.value) ? 'x' : attribute.value;
  return { type: attribute.type, value };
}

function askableName(name: GeneralName): GeneralName {
  if (name.type === 'dirName') return { ...name, value: name.value.map((rdn) => rdn.map(askableAttribute)) };
  const asDer = name.type === 'raw' || (name.type === 'otherName' && 'der' in name.value);
  return asDer ? { type: 'uri', value: 'http://pki.example.com/' } : name;
}

function askableExtension(extension: CrlExtension): CrlExtension {
  if (!('name' in extension)) return extension;
  if (extension.name === 'freshestCRL') {
    return { ...extension, points: extension.points.map(({ fullName }) => ({ fullName: fullName.map(askableName) })) };
  }
  if (extension.name !== 'issuingDistributionPoint') return extension;
  const { fullName, nameRelativeToCRLIssuer: relative, onlySomeReasons: reasons } = extension;
  return {
    ...extension,
    ...(fullName && { fullName: fullName.map(askableName) }),
    ...(relative && { nameRelativeToCRLIssuer: relative.map(askableAttribute) }),
    // the reason askableEntry gives
    ...(reasons && { onlySomeReasons: [...new Set([...reasons, 'keyCompromise' as const])] }),
  };
}

function askableEntry(entry: CrlEntry): CrlEntry {
  const { invalidityDate, reason, revocationDate, serialNumber } = entry;
  const compromise = reason === 'keyCompromise' || reason === 'cACompromise';
  return {
    serialNumber,
    revocationDate: inUtcTime(revocationDate) ? revocationDate : '2026-12-01T12:00:00Z',
    ...(reason && { reason: reason === 'privilegeWithdrawn' || reason === 'aACompromise' ? 'keyCompromise' : reason }),
    ...(invalidityDate && compromise && { invalidityDate }),
  };
}

/**
 * The request with what only `openssl ca`'s database or config can't take (DIFFERENCES.crlDatabaseOnly, crlConfigOnly)
 * taken out, or made what they take: any other fault stays, at the same path
 */
export function askable<T extends CreateCrlOptions>(given: T): T {
  // without their issuers, certificates of two of them can have one serial number: each serial number stays once
  const entries = given.entries.map(askableEntry);
  const issuers = given.entries.some(({ certificateIssuer }) => certificateIssuer !== undefined);
  return {
    ...given,
    entries: issuers ? entries.map((entry, i) => ({ ...entry, serialNumber: `01${hex4(i)}` })) : entries,
    ...(given.extensions && { extensions: given.extensions.map(askableExtension) }),
  };
}
