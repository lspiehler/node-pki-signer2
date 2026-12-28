// The subjects and generated inputs certificate.test.ts and csr.test.ts give both libraries: certificates and CSRs hold
// the same names and extensions
import {
  CRL_REASONS,
  KEY_USAGES,
  OTHER_NAME_OIDS,
  SUBJECT_TYPES,
  type Attribute,
  type CertificatePolicy,
  type DistributionPoint,
  type Extension,
  type GeneralName,
  type NameConstraint,
  type NameConstraints,
  type OtherNameValue,
  type PolicyQualifier,
  type SignedCertificateTimestamp,
  type Subject,
} from 'node-pki-schema';
import type { Random } from './random.ts';

export const cn = (value: string): Subject => [[{ type: 'commonName', value }]];

/** The type of a CSR's challenge password, which a name can hold too */
export const CHALLENGE_TYPE = '1.2.840.113549.1.9.7';

// every subject form: order, repeats, multi-valued RDNs, special characters, every named type, the types only
// OpenSSL's string table knows, unknown types, and each attribute's own string type
export const SUBJECTS: Record<string, Subject> = {
  empty: [],
  'special characters': [[{ type: 'commonName', value: ` /O=x+CN=y\\ "q" $HOME $ENV::PATH #,;=<> Ünï 漢 😀 ` }]],
  'repeats and multi-valued RDNs': [
    [{ type: 'organizationalUnitName', value: 'two' }],
    [{ type: 'organizationalUnitName', value: 'one' }],
    [
      { type: 'organizationName', value: 'a/b' },
      { type: 'title', value: 'c+d' },
    ],
    [
      { type: 'commonName', value: 'zzz' },
      { type: 'commonName', value: 'aaa' },
      { type: 'title', value: 'aaa' },
    ],
    [{ type: 'countryName', value: 'US' }],
    [{ type: '2.5.4.97', value: 'VATDE-1' }],
  ],
  'every named type': SUBJECT_TYPES.map((type): Attribute[] => [
    { type, value: ['countryName', 'jurisdictionCountryName'].includes(type) ? 'DE' : `${type} 1` },
  ]),
  'types by identifier': [
    [{ type: '2.5.4.3', value: 'by oid' }],
    [{ type: '2.5.4.6', value: 'FR' }],
    [{ type: '0.9.2342.19200300.100.1.3', value: 'mail@example.com' }],
    [{ type: '0.9.2342.19200300.100.1.25', value: 'example' }],
  ],
  "OpenSSL's string table": [
    [{ type: '2.5.4.98', value: 'USA' }],
    [{ type: '2.5.4.99', value: '840' }],
    [{ type: '1.2.643.3.131.1.1', value: '123456789012' }],
    [{ type: '1.2.643.100.1', value: '1234567890123' }],
    [{ type: '1.2.643.100.3', value: '12345678901' }],
    [{ type: '1.2.840.113549.1.9.20', value: 'friendly Ü' }],
    [{ type: '1.3.6.1.4.1.311.17.1', value: 'Microsoft Software Key Storage Provider' }],
    [{ type: '2.5.4.100', value: 'a.example.com' }],
    [{ type: '2.5.4.41', value: 'a name' }],
    [{ type: '1.3.6.1.5.5.7.8.9', value: 'ü@example.com' }],
    [{ type: '1.2.840.113549.1.9.7', value: 'pass word' }],
  ],
  'unknown types': [
    [{ type: '1.2.3.4.5', value: 'custom' }],
    [{ type: '1.2.3.4.6', value: 'é' }],
    [{ type: '2.999.1', value: 'a_b' }],
  ],
  'own string types': [
    [{ type: 'organizationName', value: 'Ünï' }],
    [{ type: '2.5.4.11', value: 'unit', encoding: 'printable' }],
    [{ type: 'commonName', value: 'a_b@c', encoding: 'ia5' }],
    [{ type: '1.2.3.4.5', value: 'x', encoding: 'printable' }],
    [{ type: 'countryName', value: 'US', encoding: 'printable' }],
    [{ type: '2.5.4.98', value: 'USA', encoding: 'utf8' }],
    [{ type: '1.2.643.3.131.1.1', value: '123456789012', encoding: 'ia5' }],
    [{ type: '1.2.840.113549.1.9.20', value: 'name', encoding: 'utf8' }],
    [{ type: 'title', value: 'plain', encoding: 'utf8' }],
  ],
  // an encoding that is the value's own string type sets nothing for the other name of the type
  'a challenge password’s type twice, one in its own string type': [
    [{ type: CHALLENGE_TYPE, value: 'a_b', encoding: 'utf8' }],
    [{ type: CHALLENGE_TYPE, value: 'x' }],
  ],
  'every ASCII character in every position': everyAscii('title'),
  // a type OpenSSL doesn't know, and one its string table holds as a DirectoryString: the printable set decides alike
  'every ASCII character, an unknown type': everyAscii('1.2.3.4.5'),
  'every ASCII character, name': everyAscii('2.5.4.41'),
};

/** Each printable ASCII character alone, first and last, each in its own RDN of the type */
function everyAscii(type: string): Subject {
  return Array.from({ length: 95 }, (_, i) => String.fromCharCode(32 + i)).flatMap((character) =>
    [character, `${character}a`, `a${character}`].map((value): Attribute[] => [{ type, value }]),
  );
}

/** [5] { partyName [1] EXPLICIT UTF8String 'abc' }, which OpenSSL reads as an ediPartyName */
export const EDI_PARTY_NAME = 'a507a1050c03616263';

export const constrain = (constraints: NameConstraints, critical?: boolean): Extension => ({
  name: 'nameConstraints',
  ...constraints,
  ...(critical === undefined ? {} : { critical }),
});

const TABLE_TYPES = [
  '2.5.4.98',
  '2.5.4.99',
  '1.2.643.3.131.1.1',
  '1.2.840.113549.1.9.20',
  '2.5.4.41',
  '2.5.4.100',
  '1.3.6.1.5.5.7.8.9',
  '1.2.840.113549.1.9.7',
  '1.2.643.100.1',
  '1.2.643.100.3',
  '1.3.6.1.4.1.311.17.1',
];
const PIECES = [
  'a',
  'Z',
  '0',
  '9',
  ' ',
  "'",
  '(',
  '+',
  ',',
  '-',
  '.',
  '/',
  ':',
  '=',
  '?',
  '_',
  '@',
  '*',
  '"',
  '\\',
  '$',
  '#',
  'é',
  'Ü',
  '漢',
  '😀',
  'ÿ',
  'Ā',
];

// the characters a PrintableString holds, and those an IA5String holds
const PRINTABLE_PIECES = PIECES.filter((piece) => /^[A-Za-z0-9 '()+,\-./:=?]$/.test(piece));
const ASCII_PIECES = PIECES.filter((piece) => piece.charCodeAt(0) < 0x80);
const COUNTRY_TYPES = ['countryName', 'jurisdictionCountryName', '2.5.4.6'];
const IA5_TYPES = ['domainComponent', 'mail', 'emailAddress', '0.9.2342.19200300.100.1.3'];
const PRINTABLE_TYPES = ['serialNumber', 'dnQualifier'];

/** A value from the pieces: mostly one the type can hold, so most inputs reach the comparison */
function randomValue(random: Random, pieces: readonly string[]): string {
  const kind = random.int(5);
  if (kind === 0) return Array.from({ length: 1 + random.int(4) }, () => String(random.int(10))).join('');
  if (kind === 1) return random.pick(['US', 'DE', 'USA', 'host.example.com', 'a@b.example']);
  // around the string table's bounds
  if (kind === 4)
    return random.pick(['1', 'a', 'A']).repeat(random.pick([1, 2, 3, 4, 11, 12, 13, 14, 64, 65, 128, 129]));
  return Array.from({ length: 1 + random.int(kind === 2 ? 4 : 64) }, () => random.pick(pieces)).join('');
}

/** A value drawn from every piece, for a type that holds any character */
export const randomText = (random: Random): string => randomValue(random, PIECES);

function randomAttribute(random: Random): Attribute {
  const kind = random.int(10);
  const type =
    kind < 6
      ? random.pick(SUBJECT_TYPES)
      : kind < 8
        ? random.pick(TABLE_TYPES)
        : kind === 8
          ? `1.3.6.1.4.1.${random.int(70000)}.${random.int(5)}`
          : random.pick(['2.5.4.3', '2.5.4.6', '0.9.2342.19200300.100.1.3']);
  const encoding = random.int(6) === 0 ? random.pick(['utf8', 'printable', 'ia5'] as const) : undefined;
  // one in five values is drawn from every piece, whatever the type holds
  const fitting = random.int(5) !== 0;
  let value: string;
  if (fitting && COUNTRY_TYPES.includes(type)) value = random.pick(['US', 'DE', 'FR', 'GB', 'JP']);
  else if (fitting && (encoding === 'printable' || PRINTABLE_TYPES.includes(type)))
    value = randomValue(random, PRINTABLE_PIECES);
  else if (fitting && (encoding === 'ia5' || IA5_TYPES.includes(type))) value = randomValue(random, ASCII_PIECES);
  else value = randomValue(random, PIECES);
  return encoding === undefined ? { type, value } : { type, value, encoding };
}

export function randomSubject(random: Random): Subject {
  return Array.from({ length: random.int(7) }, () =>
    Array.from({ length: random.int(5) === 0 ? 2 + random.int(2) : 1 }, () => randomAttribute(random)),
  );
}

export function randomExtensions(random: Random): Extension[] {
  const pool: (() => Extension)[] = [
    () => ({
      name: 'subjectKeyIdentifier',
      ...(random.bool() ? { keyIdentifier: hexOf(random, 1 + random.int(32)) } : {}),
    }),
    () => ({
      name: 'authorityKeyIdentifier',
      ...(random.bool() ? { keyIdentifier: hexOf(random, 1 + random.int(32)) } : {}),
    }),
    () => {
      const ca = random.bool();
      return { name: 'basicConstraints', ca, ...(ca && random.bool() ? { pathLength: random.int(300) } : {}) };
    },
    () => ({
      name: 'keyUsage',
      usages: [...new Set(Array.from({ length: 1 + random.int(4) }, () => random.pick(KEY_USAGES)))],
    }),
    () => ({
      name: 'extendedKeyUsage',
      usages: [
        ...new Set(
          Array.from({ length: 1 + random.int(4) }, () =>
            random.bool()
              ? random.pick(['serverAuth', 'clientAuth', 'codeSigning', 'OCSPSigning'])
              : `1.2.3.${random.int(50)}`,
          ),
        ),
      ],
    }),
    () => ({ oid: `1.3.6.1.4.1.99999.${random.int(1000)}`, critical: random.bool(), der: `04${hexLength(random)}` }),
    () => ({ name: 'subjectAltName', names: randomGeneralNames(random) }),
    ...POLICIES_AND_LOCATIONS.map((name) => () => randomPolicyOrLocation(random, name)),
    () => randomMicrosoftOrOcsp(random),
    () => ({ name: 'signedCertificateTimestamps', timestamps: randomTimestamps(random) }),
  ];
  // each named extension once; custom ones, each its own identifier, as many as drawn
  const chosen = new Map<string, Extension>();
  for (let i = random.int(7); i > 0; i--) {
    const extension = random.pick(pool)();
    const key = 'name' in extension ? extension.name : extension.oid;
    if ('name' in extension && random.int(3) === 0) chosen.set(key, { ...extension, critical: random.bool() });
    else chosen.set(key, extension);
  }
  const list = [...chosen.values()];
  return random.bool() ? list : list.reverse();
}

/** One of Microsoft's extensions or OCSP's, mostly one both issue */
function randomMicrosoftOrOcsp(random: Random): Extension {
  const version = () =>
    random.int(30) === 0
      ? random.pick([-1, 2 ** 32, 0.5])
      : random.pick([0, 1, 100, 127, 128, 255, 256, 2 ** 31, 2 ** 32 - 1, random.int(2 ** 32)]);
  switch (random.int(5)) {
    case 0: {
      const versions = random.int(3);
      return {
        name: 'microsoftTemplateInformation',
        template: `1.3.6.1.4.1.311.21.8.${random.int(2 ** 32)}.${random.int(300)}`,
        ...(versions > 0 && { majorVersion: version() }),
        ...(versions > 1 && { minorVersion: version() }),
      };
    }
    case 1: {
      const encoding = random.pick([undefined, 'bmp', 'utf8'] as const);
      // one in 30 of any text, whatever its string type holds
      const templateName =
        random.int(30) === 0 ? randomText(random) : random.pick(['Machine', 'Bénutzer 漢', '@x', 'é漢 '.repeat(100)]);
      return { name: 'microsoftTemplateName', templateName, ...(encoding && { encoding }) };
    }
    case 2:
      return {
        name: 'microsoftApplicationPolicies',
        policies: Array.from({ length: 1 + random.int(3) }, () => randomPolicy(random)),
      };
    case 3: {
      const parts = Array.from({ length: 1 + random.int(random.int(20) === 0 ? 17 : 6) }, () => random.int(2 ** 32));
      return { name: 'microsoftSid', sid: `S-1-${random.pick([0, 5, 2 ** 48 - 1])}-${parts.join('-')}` };
    }
    default:
      return { name: 'ocspNoCheck' };
  }
}

const randomTimestamps = (random: Random): SignedCertificateTimestamp[] =>
  Array.from({ length: 1 + random.int(4) }, () => ({
    logId: hexOf(random, 32),
    timestamp: new Date(random.pick([0, 1, random.int(2 ** 32) * 1000 + random.int(1000)])).toISOString(),
    ...(random.int(4) === 0 ? { extensions: hexOf(random, 1 + random.int(300)) } : {}),
    algorithm: random.pick(['ecdsa', 'rsa'] as const),
    signature: hexOf(random, random.pick([64, 70, 71, 72, 256])),
  }));

function hexOf(random: Random, length: number): string {
  return Buffer.from(random.bytes(length)).toString('hex');
}

/** An OCTET STRING's length and content in hex, short or in the long length form */
function hexLength(random: Random): string {
  const length = random.pick([random.int(20), 127, 128, 200, 255, 256 + random.int(300)]);
  const size = length < 128 ? [length] : length < 256 ? [0x81, length] : [0x82, length >> 8, length & 0xff];
  return `${Buffer.from(size).toString('hex')}${hexOf(random, length)}`;
}

const IP_PIECES = ['0', '1', '9', 'a', 'F', 'ff', '255', '256', '01', 'db8', '2001', 'ffff', ''];

/** An IP address text: mostly one node:net takes, in its spellings, sometimes one it doesn't */
function randomIp(random: Random): string {
  // one in 25 is pieces joined at random, which node:net mostly refuses
  if (random.int(25) === 0) {
    return Array.from({ length: 1 + random.int(9) }, () => random.pick(IP_PIECES)).join(random.pick(['.', ':', '::']));
  }
  const kind = random.int(5);
  const byte = () => String(random.pick([0, 1, 9, 10, 99, 127, 192, 255, random.int(256)]));
  const quad = () => Array.from({ length: 4 }, byte).join('.');
  const group = () => {
    const value = random.int(4) === 0 ? random.pick([0, 0xffff, 1]) : random.int(0x10000);
    const text = value.toString(16).padStart(random.bool() ? 4 : 1, '0');
    return random.bool() ? text.toUpperCase() : text;
  };
  if (kind === 0) return quad();
  const groups = Array.from({ length: 8 }, group);
  // a run of groups as ::, and an IPv4 tail in place of the last two
  const tail = kind === 4;
  const count = tail ? 6 : 8;
  if (random.bool()) {
    const start = random.int(count);
    const length = 1 + random.int(count - start);
    const before = groups.slice(0, start).join(':');
    const after = groups.slice(start + length, count).join(':');
    return `${before}::${after}${tail ? `${after === '' ? '' : ':'}${quad()}` : ''}`;
  }
  return `${groups.slice(0, count).join(':')}${tail ? `:${quad()}` : ''}`;
}

/** An object identifier: short and long arcs, sometimes one node-pki-schema refuses */
function randomOid(random: Random): string {
  if (random.int(50) === 0) return random.pick(['1', '3.1', 'a.b', '1..2', '']);
  const arcs = Array.from({ length: 1 + random.int(6) }, () =>
    random.int(5) === 0 ? `${random.int(2 ** 31)}${random.int(2 ** 31)}` : String(random.int(200)),
  );
  return `${random.int(3)}.${random.int(40)}${arcs.length > 0 ? `.${arcs.join('.')}` : ''}`;
}

/** The DER of an element ASN1_generate_nconf mostly writes exactly, sometimes one it changes or one that isn't DER */
function randomDerValue(random: Random, depth = 0): string {
  const kind = random.int(depth > 2 ? 6 : 9);
  const tlv = (tag: string, content: string) => {
    const length = content.length / 2;
    const size = length < 128 ? [length] : length < 256 ? [0x81, length] : [0x82, length >> 8, length & 0xff];
    return `${tag}${Buffer.from(size).toString('hex')}${content}`;
  };
  switch (kind) {
    case 0:
      return tlv('0c', Buffer.from(randomValue(random, PIECES), 'utf8').toString('hex'));
    case 1:
      return tlv('04', hexOf(random, random.int(40)));
    case 2:
      // an INTEGER or an ENUMERATED
      return tlv(
        random.pick(['02', '02', '0a']),
        random.pick(['00', '7f', '0080', '0001', 'ff', 'ff80', '', hexOf(random, 1 + random.int(9))]),
      );
    case 3:
      return random.pick(['0101ff', '010100', '0500', '050100', '01020000', '03020780', '030207ff', '0300', '030100']);
    case 4:
      return tlv('06', random.pick(['2a03', '2a8103', '2a80', '2a83']));
    case 5:
      return tlv(random.pick(['80', '81', '9f1f', '41', 'c1']), hexOf(random, random.int(6)));
    default: {
      const tag = random.pick(['30', '31', 'a1', 'a5', '24', '7f21', '30']);
      const inner = Array.from({ length: random.int(4) }, () => randomDerValue(random, depth + 1)).join('');
      return tlv(tag, inner);
    }
  }
}

function randomOtherNameValue(random: Random, oid: string): OtherNameValue {
  // one value in 15 is drawn from every piece, or is a time that doesn't exist, which node-pki-schema refuses
  const misfit = () => random.int(15) === 0;
  const pieces = (fitting: readonly string[]) => (misfit() ? PIECES : fitting);
  const day = () => (misfit() ? random.pick(['0229', '1301', '0001']) : random.pick(['0101', '0630', '1231']));
  const time = () => (misfit() ? '240000' : random.pick(['000000', '120000', '235959']));
  // a permanent identifier's shape only under its own identifier, so it isn't refused for that
  const drawn = random.int(9);
  const kind = oid === OTHER_NAME_OIDS.permanentIdentifier && random.bool() ? 6 : drawn === 6 ? 8 : drawn;
  switch (kind) {
    case 0:
      return { ia5: randomValue(random, pieces(ASCII_PIECES)) };
    case 1:
      return { printable: randomValue(random, pieces(PRINTABLE_PIECES)) };
    case 2:
      return { bmp: randomValue(random, pieces(PIECES.filter((piece) => piece.length === 1))) };
    case 3:
      return { octetString: hexOf(random, misfit() ? 0 : 1 + random.int(80)) };
    case 4:
      return { utcTime: `${String(random.int(100)).padStart(2, '0')}${day()}${time()}Z` };
    case 5:
      return { generalizedTime: `${String(random.int(10000)).padStart(4, '0')}${day()}${time()}Z` };
    case 6: {
      const identifierValue = random.bool() ? { identifierValue: randomValue(random, PIECES) } : {};
      const assigner = random.bool() ? { assigner: randomOid(random) } : {};
      return { permanentIdentifier: { ...identifierValue, ...assigner } };
    }
    case 7:
      return { der: randomDerValue(random) };
    default:
      return { utf8: randomValue(random, PIECES) };
  }
}

/** A directory name of at least one RDN */
function randomDirectoryName(random: Random): Subject {
  // ASCII values mostly: cert3 refuses others, since OpenSSL's config reads directory names one byte a character
  const ascii = random.int(10) !== 0;
  const subject = randomSubject(random)
    .filter((rdn) => rdn.length > 0)
    .map((rdn) =>
      rdn.map((attribute) =>
        ascii && 'value' in attribute
          ? { ...attribute, value: attribute.value.replace(/[^\x20-\x7e]/g, 'x') }
          : attribute,
      ),
    );
  return subject.length > 0 ? subject : cn('dir');
}

/**
 * Attribute values given as der that not every OpenSSL 3.5 reads in a name, and what node-pki-schema's refusal says of
 * each, which both libraries give: a type no name holds, content its type can't have, and a piece with a zero length in
 * the long form
 */
export const UNREADABLE_VALUES: [string, RegExp][] = [
  ['0500', /\.der starts with byte 05, which isn't a type OpenSSL reads in a name; give the value as text$/],
  ['0c01ff', /\.der starts with byte 0c, but its content isn't valid for that type; give valid content, in one piece$/],
  [
    '2c030c8100',
    /\.der starts with byte 2c, but its content isn't valid for that type; give valid content, in one piece$/,
  ],
];

/** The same options without the fields given as undefined */
export const withoutUndefined = <T>(given: T): T => JSON.parse(JSON.stringify(given)) as T;

const undefinedIn = (extension: unknown): { extensions: Extension[] } => ({ extensions: [extension] as Extension[] });

/** Options with fields given as undefined, which count as left out: both libraries write what they write without them */
export const UNDEFINED_FIELDS: Record<string, { subject?: Subject; extensions?: Extension[] }> = {
  'a subject value with der and encoding': {
    subject: [[{ type: 'commonName', value: 'x', der: undefined, encoding: undefined }]],
  },
  'a directory name value with der': undefinedIn({
    name: 'subjectAltName',
    names: [{ type: 'dirName', value: [[{ type: 'commonName', value: 'x', der: undefined }]] }],
  }),
  'an otherName value with the kinds it is not': undefinedIn({
    name: 'subjectAltName',
    names: [{ type: 'otherName', oid: '1.2.3', value: { utf8: 'x', ia5: undefined, der: undefined } }],
  }),
  'a policy qualifier with cps': undefinedIn({
    name: 'certificatePolicies',
    policies: [{ oid: '1.2.3', qualifiers: [{ cps: undefined, userNotice: { explicitText: 'x' } }] }],
  }),
  'a policy qualifier with userNotice': undefinedIn({
    name: 'certificatePolicies',
    policies: [{ oid: '1.2.3', qualifiers: [{ cps: 'x', userNotice: undefined }] }],
  }),
  'a distribution point with crlIssuer and reasons': undefinedIn({
    name: 'crlDistributionPoints',
    points: [{ fullName: [{ type: 'uri', value: 'http://a' }], crlIssuer: undefined, reasons: undefined }],
  }),
  'a named extension with oid and der': undefinedIn({
    name: 'keyUsage',
    usages: ['digitalSignature'],
    oid: undefined,
    der: undefined,
  }),
  'an extension as der with name': undefinedIn({ name: undefined, oid: '1.2.3.4', critical: false, der: '0500' }),
  'fields no option has': undefinedIn({
    name: 'subjectAltName',
    names: [{ type: 'dns', value: 'a.example', other: undefined }],
    other: undefined,
  }),
};

/** What leaves nothing to write once its undefined fields are left out: both refuse it with node-pki-schema's text */
export const NOTHING_LEFT: Record<string, { subject?: Subject; extensions?: Extension[] }> = {
  'a subject value': { subject: [[{ type: 'commonName', value: undefined }]] as unknown as Subject },
  'an otherName value': undefinedIn({
    name: 'subjectAltName',
    names: [{ type: 'otherName', oid: '1.2.3', value: { utf8: undefined } }],
  }),
  'a policy qualifier': undefinedIn({
    name: 'certificatePolicies',
    policies: [{ oid: '1.2.3', qualifiers: [{ cps: undefined }] }],
  }),
  'the name of an extension': undefinedIn({ name: undefined, usages: ['digitalSignature'] }),
};

/** An email copy or move in each place that isn't a subjectAltName, where OpenSSL's config writes it as it is */
export const COPY_AND_MOVE: Extension[] = [
  {
    name: 'crlDistributionPoints',
    points: [
      { fullName: [{ type: 'email', value: 'copy' }], crlIssuer: [{ type: 'email', value: 'move' }] },
      { fullName: [{ type: 'email', value: 'move' }], crlIssuer: [{ type: 'email', value: 'copy' }] },
    ],
  },
  {
    name: 'authorityInfoAccess',
    access: [
      { method: 'ocsp', location: { type: 'email', value: 'copy' } },
      { method: 'caIssuers', location: { type: 'email', value: 'move' } },
    ],
  },
];

/** This name in each place an extension holds a general name */
export const inEveryPlace = (name: GeneralName): Extension[] => [
  { name: 'subjectAltName', names: [name] },
  { name: 'crlDistributionPoints', points: [{ fullName: [name] }] },
  { name: 'crlDistributionPoints', points: [{ crlIssuer: [name] }] },
  { name: 'authorityInfoAccess', access: [{ method: 'ocsp', location: name }] },
];

/** A general name of any form, mostly one both issue; sometimes one cert3's config can't write, or none can */
function randomGeneralName(random: Random): GeneralName {
  const text = () =>
    random.int(30) === 0
      ? randomValue(random, PIECES)
      : randomValue(random, ASCII_PIECES).replace(/^(copy|move)$/, 'x');
  // one in 30 is a raw name, which cert3's config can't write
  if (random.int(30) === 0) {
    return {
      type: 'raw',
      der: random.pick(['820161', '8703010203', 'a3023000', EDI_PARTY_NAME, 'a5058103616263', '8103612062']),
    };
  }
  switch (random.int(11)) {
    case 0:
    case 1:
      return {
        type: 'dns',
        value: random.bool() ? text() : random.pick(['host.example.com', 'xn--bcher-kva.example', '*.Example.COM']),
      };
    case 2:
    case 3:
      return { type: 'ip', value: randomIp(random) };
    case 4:
      return { type: 'email', value: text() };
    case 5:
      return { type: 'uri', value: text() };
    case 6:
      return { type: 'registeredId', value: randomOid(random) };
    case 7:
      return { type: 'dirName', value: randomDirectoryName(random) };
    case 8:
    case 9: {
      const oid = random.int(3) === 0 ? random.pick(Object.values(OTHER_NAME_OIDS)) : randomOid(random);
      return { type: 'otherName', oid, value: randomOtherNameValue(random, oid) };
    }
    default:
      return {
        type: 'otherName',
        oid: OTHER_NAME_OIDS.permanentIdentifier,
        value: randomOtherNameValue(random, OTHER_NAME_OIDS.permanentIdentifier),
      };
  }
}

export function randomGeneralNames(random: Random): GeneralName[] {
  return Array.from({ length: 1 + random.int(random.int(4) === 0 ? 20 : 4) }, () => randomGeneralName(random));
}

const LABELS = ['a', 'example', 'Example', 'com', 'xn--bcher-kva', '1', 'a-b', '0a', 'a'.repeat(63)];

/** A host as a name constraint takes it, sometimes one node-pki-schema refuses */
function randomHost(random: Random): string {
  if (random.int(40) === 0)
    return random.pick(['', '.', 'a..b', '*.a', 'a.', '-a', 'a b', '10.0.0.1', 'bücher', '..a']);
  return Array.from({ length: 1 + random.int(4) }, () => random.pick(LABELS)).join('.');
}

/** An IP range: mostly one whose address has no bit past its prefix, in the spellings node:net takes */
function randomIpRange(random: Random): string {
  if (random.int(40) === 0) return `${randomIp(random)}/${random.pick(['', '08', '129', String(random.int(140))])}`;
  const size = random.bool() ? 4 : 16;
  const prefix = random.pick([0, 1, 7, 8, 9, size * 8 - 1, size * 8, random.int(size * 8 + 1)]);
  const octets = random.bytes(size).map((octet, i) => {
    const bits = Math.min(8, Math.max(0, prefix - i * 8));
    // zero octets often, for :: and IPv4 tails
    return (random.int(3) === 0 ? 0 : octet) & (0xff00 >> bits);
  });
  if (size === 4) return `${octets.join('.')}/${prefix}`;
  const groups = Array.from({ length: 8 }, (_, i) => {
    const text = Buffer.from(octets.subarray(i * 2, i * 2 + 2)).toString('hex');
    const short = random.bool() ? text : text.replace(/^0{1,3}/, '');
    return random.bool() ? short.toUpperCase() : short;
  });
  // the first run of zero groups as ::, or an IPv4 tail, which node-pki-schema takes where the prefix ends before it
  const zeros = groups.findIndex((group) => /^0+$/.test(group));
  if (zeros !== -1 && random.bool()) {
    let end = zeros + 1;
    while (/^0+$/.test(groups[end] ?? '')) end++;
    return `${groups.slice(0, zeros).join(':')}::${groups.slice(end).join(':')}/${prefix}`;
  }
  if (prefix < 96 && random.int(3) === 0)
    return `${groups.slice(0, 6).join(':')}:${octets.slice(12).join('.')}/${prefix}`;
  return `${groups.join(':')}/${prefix}`;
}

/** A name constraint of any type, mostly one both issue */
function randomConstraint(random: Random): NameConstraint {
  const dot = () => (random.bool() ? '.' : '');
  switch (random.int(9)) {
    case 0:
    case 1:
      return { type: 'dns', value: randomHost(random) };
    case 2:
      return { type: 'uri', value: `${dot()}${randomHost(random)}` };
    case 3:
      return { type: 'email', value: `${dot()}${randomHost(random)}` };
    case 4: {
      const local =
        random.int(20) === 0 ? random.pick(['', 'a b', '.a', 'a..b', 'ü']) : random.pick(['a', "o'b+c", 'a.b']);
      return { type: 'email', value: `${local}@${randomHost(random)}` };
    }
    case 5: {
      const value = randomDirectoryName(random);
      // one in ten has a value as der, which cert3's config can't write
      if (random.int(10) !== 0) return { type: 'dirName', value };
      const der: Attribute = { type: 'commonName', der: random.pick(['1e020041', '0c0161']) };
      // in an RDN of its own, or in the last one
      const alone = random.bool() || value.length === 0;
      return {
        type: 'dirName',
        value: alone ? [...value, [der]] : [...value.slice(0, -1), [...(value.at(-1) ?? []), der]],
      };
    }
    default:
      return { type: 'ip', value: randomIpRange(random) };
  }
}

/** One to three of the CA constraints, in any order */
export function randomCaConstraints(random: Random): Extension[] {
  // the INTEGER's bounds, sometimes a number node-pki-schema refuses
  const number = () =>
    random.int(50) === 0 ? random.pick([-1, 256, 1.5, 2 ** 53]) : random.pick([0, 1, 127, 128, 255, random.int(256)]);
  const constraints = () => {
    const length = 1 + random.int(random.int(4) === 0 ? 20 : 3);
    return Array.from({ length }, () => randomConstraint(random));
  };
  const either = (): [boolean, boolean] =>
    random.pick([
      [true, true],
      [true, false],
      [false, true],
    ]);
  const pool: (() => Extension)[] = [
    () => {
      const [permitted, excluded] = either();
      return constrain({
        ...(permitted && { permitted: constraints() }),
        ...(excluded && { excluded: constraints() }),
      });
    },
    () => {
      const [explicit, mapping] = either();
      return {
        name: 'policyConstraints',
        ...(explicit && { requireExplicitPolicy: number() }),
        ...(mapping && { inhibitPolicyMapping: number() }),
      };
    },
    () => ({ name: 'inhibitAnyPolicy', skipCerts: number() }),
  ];
  const chosen = pool.filter(() => random.int(3) !== 0);
  const list = (chosen.length > 0 ? chosen : pool.slice(0, 1)).map((make) => {
    const extension = make();
    return 'name' in extension && random.int(3) === 0 ? { ...extension, critical: random.bool() } : extension;
  });
  return random.bool() ? list : list.reverse();
}

export const POLICIES_AND_LOCATIONS = [
  'certificatePolicies',
  'crlDistributionPoints',
  'authorityInfoAccess',
  'tlsFeature',
] as const;

/** One of these extensions, mostly one both issue */
export function randomPolicyOrLocation(random: Random, name: (typeof POLICIES_AND_LOCATIONS)[number]): Extension {
  const list = <T>(most: number, item: () => T): T[] => Array.from({ length: 1 + random.int(most) }, item);
  switch (name) {
    case 'certificatePolicies':
      return { name, policies: list(4, () => randomPolicy(random)) };
    case 'crlDistributionPoints':
      return { name, points: list(3, () => randomPoint(random)) };
    case 'authorityInfoAccess':
      return {
        name,
        access: list(4, () => ({
          method: random.int(4) === 0 ? randomOid(random) : random.pick(['ocsp', 'caIssuers']),
          location: randomLocation(random),
        })),
      };
    case 'tlsFeature': {
      const features = list(5, () =>
        random.pick(['status_request', 'status_request_v2', 0, 5, 17, 127, 128, 255, 256, 65535, random.int(65536)]),
      );
      // one list in 20 may name a feature twice or one that doesn't exist, which node-pki-schema refuses
      if (random.int(20) === 0) return { name, features: [...features, random.pick([-1, 65536, 5, 1.5])] } as Extension;
      const number = (feature: string | number) =>
        feature === 'status_request' ? 5 : feature === 'status_request_v2' ? 17 : feature;
      return {
        name,
        features: features.filter((each, i) => features.findIndex((other) => number(other) === number(each)) === i),
      } as Extension;
    }
  }
}

function randomPolicy(random: Random): CertificatePolicy {
  const policy = random.bool()
    ? `2.23.140.1.2.${random.int(1000)}`
    : random.pick(['2.5.29.32.0', randomOid(random), `1.2.3.${random.int(1000)}`]);
  if (random.int(3) === 0) return { oid: policy };
  return { oid: policy, qualifiers: Array.from({ length: 1 + random.int(3) }, () => randomQualifier(random)) };
}

function randomQualifier(random: Random): PolicyQualifier {
  // one text in 30 is drawn from every piece, whatever its string type holds
  const ascii = () => randomValue(random, random.int(30) === 0 ? PIECES : ASCII_PIECES);
  if (random.bool()) return { cps: ascii() };
  // around the 200 characters a DisplayText may have
  const long = (piece: string) => piece.repeat(random.pick([199, 200, random.int(4) === 0 ? 201 : 198]));
  const kind = random.int(4);
  const text = random.pick([
    { explicitText: random.int(5) === 0 ? long(random.pick(['x', 'é', '😀'])) : randomValue(random, PIECES) },
    { explicitText: random.int(5) === 0 ? long('x') : ascii(), encoding: 'visible' as const },
    { explicitText: random.pick(['UTF8:x', 'BMP:x', 'VISIBLE:x', '@x']), encoding: 'utf8' as const },
    { explicitText: random.pick([ascii(), 'é漢', long('é')]), encoding: 'bmp' as const },
  ]);
  const organization = random.int(10) === 0 ? long('o') : ascii();
  const noticeNumbers = Array.from({ length: 1 + random.int(5) }, () =>
    random.pick([0, 1, 127, 128, 255, 256, 32768, 2 ** 31, 2 ** 32, Number.MAX_SAFE_INTEGER, random.int(2 ** 32)]),
  );
  if (random.int(30) === 0) noticeNumbers.push(random.pick([-1, 2 ** 53, 0.5]));
  return {
    userNotice: {
      ...(kind === 0 ? {} : text),
      ...(kind === 1 ? {} : { organization }),
      ...(kind !== 1 && random.bool() ? { noticeNumbers } : {}),
    },
  };
}

/** A name in a distribution point or access description: mostly a URI, or any other form */
function randomLocation(random: Random): GeneralName {
  return random.int(3) === 0
    ? randomGeneralName(random)
    : { type: 'uri', value: `http://a.example/${random.int(100)}` };
}

function randomPoint(random: Random): DistributionPoint {
  const names = () => Array.from({ length: 1 + random.int(3) }, () => randomLocation(random));
  const kind = random.int(4);
  const reasons = CRL_REASONS.filter(() => random.int(3) === 0).sort(() => random.int(3) - 1);
  return {
    ...(kind === 0 ? {} : { fullName: names() }),
    ...(kind > 1 ? {} : { crlIssuer: names() }),
    // an empty list is refused, so it is given only one time in 30
    ...(random.bool() && (reasons.length > 0 || random.int(30) === 0) ? { reasons } : {}),
  };
}

/** Runs the tasks with at most `limit` at once: each cert3 call starts an openssl process */
export async function inParallel<T>(
  items: readonly T[],
  limit: number,
  task: (item: T, index: number) => Promise<void>,
) {
  let next = 0;
  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, async () => {
      while (next < items.length) {
        const index = next++;
        await task(items[index] as T, index);
      }
    }),
  );
}
