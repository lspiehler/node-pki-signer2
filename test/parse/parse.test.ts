// The parse results field by field, from certificates and CSRs built byte by byte: what each part gives, typed or
// raw by ADR 0003's rules, held to the example cases the ADR names. Every input is also given to the openssl binary,
// which must read it (or refuse it, where the reader refuses), and write the DER the reader says OpenSSL holds.
import assert from 'node:assert/strict';
import { after, describe, test } from 'node:test';
import type { ParsedCertificate, ParsedCsr, ParsedExtension, ParsedGeneralName } from 'node-pki-schema';
import { Signer2Error } from '../../src/errors.ts';
import { certificateHeldEncoding, csrHeldEncoding, parseCertificate, parseCsr } from '../../src/parse/read.ts';
import { assertReadAlike, crossSummary } from './cross.ts';
import {
  SPKI,
  TRUE,
  attribute,
  certificateDer,
  commonName,
  csrDer,
  derToPem,
  element,
  extension,
  extensionRequest,
  fromHex,
  generate,
  hex,
  ia5,
  integer,
  name,
  oid,
  opensslRead,
  refusesZeroLongForm,
  sequence,
  spkiOf,
  utf8,
  type CertificateParts,
  withEightOctetHeader,
} from './helpers.ts';

/** The certificate parsed, after openssl has read it and written the DER the reader says it holds */
async function certificate(parts: CertificateParts): Promise<ParsedCertificate> {
  const der = certificateDer(parts);
  const read = await opensslRead('certificate', der);
  assert.ok(read, 'openssl x509 reads it');
  assert.equal(hex(certificateHeldEncoding(der)), hex(read));
  const pem = derToPem(der, 'CERTIFICATE');
  await assertReadAlike('certificate', pem);
  return parseCertificate(pem);
}

/** The certificate's one extension, parsed */
async function oneExtension(value: Uint8Array, identifier: string, critical?: Uint8Array): Promise<ParsedExtension> {
  const parsed = await certificate({ extensions: [extension(identifier, value, critical)] });
  assert.equal(parsed.extensions.length, 1);
  return parsed.extensions[0]!;
}

async function csr(der: Uint8Array): Promise<ParsedCsr> {
  // openssl req reads PEM from its standard input: DER only after a PEM block it couldn't read
  const pem = derToPem(der, 'CERTIFICATE REQUEST');
  const read = await opensslRead('csr', pem);
  assert.ok(read, 'openssl req reads it');
  assert.equal(hex(csrHeldEncoding(pem)), hex(read));
  await assertReadAlike('csr', pem);
  return parseCsr(pem);
}

/** Both refuse it: openssl, and the reader with UNREADABLE_INPUT in the step `step` */
async function refused(kind: 'certificate' | 'csr', der: Uint8Array): Promise<void> {
  const pem = derToPem(der, kind === 'csr' ? 'CERTIFICATE REQUEST' : 'CERTIFICATE');
  assert.equal(await opensslRead(kind, pem), undefined, 'openssl refuses it');
  await assertReadAlike(kind, pem);
  await assert.rejects(kind === 'csr' ? parseCsr(pem) : parseCertificate(pem), (error: unknown) => {
    assert.ok(error instanceof Signer2Error);
    assert.equal(error.code, 'UNREADABLE_INPUT');
    assert.equal(error.step, kind === 'csr' ? 'parse CSR' : 'parse certificate');
    return true;
  });
}

/** The code a parse was refused with; anything but a Signer2Error is thrown again */
const refusedCode = (error: unknown): string => {
  if (!(error instanceof Signer2Error)) throw error;
  return error.code;
};

const SAN = '2.5.29.17';
const raw = (identifier: string, value: Uint8Array, critical = false): ParsedExtension => ({
  oid: identifier,
  critical,
  der: hex(value),
});

describe('certificate fields', () => {
  test('a version 3 certificate: every field', async () => {
    const parsed = await certificate({});
    assert.deepEqual(parsed, {
      subject: [[{ type: 'commonName', value: 'reader test', encoding: 'utf8' }]],
      validity: { notBefore: '2026-12-24T00:00:00Z', notAfter: '2036-12-24T00:00:00Z' },
      extensions: [],
      ordering: 'asGiven',
      version: 3,
      serialNumber: '01',
      signatureAlgorithm: { scheme: 'ecdsa', hash: 'sha256' },
      issuer: [[{ type: 'commonName', value: 'reader test CA', encoding: 'utf8' }]],
      publicKey: { algorithm: 'EC', curve: 'P-256', der: hex(SPKI) },
    });
  });

  test('versions: none is 1, an explicit 0 is 1, any other number as it is, and versionDer past a safe integer', async () => {
    assert.equal((await certificate({ version: null })).version, 1);
    assert.equal((await certificate({ version: element(0xa0, integer(0)) })).version, 1);
    assert.equal((await certificate({ version: element(0xa0, integer(7)) })).version, 8);
    const huge = await certificate({ version: element(0xa0, element(0x02, fromHex('7fffffffffffffffff'))) });
    assert.equal(huge.version, undefined);
    assert.equal(huge.versionDer, '7fffffffffffffffff');
  });

  test('serial numbers: lowercase hex, 00 for zero, - and the magnitude for a negative one', async () => {
    assert.equal((await certificate({ serial: element(0x02, fromHex('00ff')) })).serialNumber, 'ff');
    assert.equal((await certificate({ serial: element(0x02, fromHex('00')) })).serialNumber, '00');
    assert.equal((await certificate({ serial: element(0x02, fromHex('ff')) })).serialNumber, '-01');
    assert.equal((await certificate({ serial: element(0x02, fromHex('ff7f')) })).serialNumber, '-81');
  });

  test('a serial number with a needless leading octet is refused, as OpenSSL refuses it', async () => {
    await refused('certificate', certificateDer({ serial: element(0x02, fromHex('0001')) }));
  });

  test('times: canonical ones as moments, others with their TLV, Bad time value with only the TLV', async () => {
    const generalized2030 = element(0x18, Buffer.from('20300101000000Z'));
    const offset = element(0x17, Buffer.from('2612240000+0100'));
    const month13 = element(0x17, Buffer.from('261324000000Z'));
    const generalized2050 = element(0x18, Buffer.from('20500101000000Z'));
    assert.deepEqual((await certificate({ notBefore: generalized2030, notAfter: generalized2050 })).validity, {
      notBefore: '2030-01-01T00:00:00Z',
      notBeforeDer: hex(generalized2030),
      notAfter: '2050-01-01T00:00:00Z',
    });
    assert.deepEqual((await certificate({ notBefore: offset, notAfter: month13 })).validity, {
      notBefore: '2026-12-23T23:00:00Z',
      notBeforeDer: hex(offset),
      notAfterDer: hex(month13),
    });
  });

  test('a UTCTime shorter than 13 characters is refused, as OpenSSL refuses it', async () => {
    await refused('certificate', certificateDer({ notBefore: element(0x17, Buffer.from('2612240000Z')) }));
  });

  test('unique identifiers: the whole field in hex', async () => {
    const parsed = await certificate({ uniqueIds: [fromHex('81020001'), fromHex('82020002')] });
    assert.equal(parsed.issuerUniqueId, '81020001');
    assert.equal(parsed.subjectUniqueId, '82020002');
  });

  test('signature algorithms: the exact encodings the signers write are typed, the rest other', async () => {
    const algorithm = async (identifier: Uint8Array) =>
      (await certificate({ signature: identifier })).signatureAlgorithm;
    const NULL = fromHex('0500');
    assert.deepEqual(await algorithm(sequence(oid('1.2.840.113549.1.1.11'), NULL)), {
      scheme: 'pkcs1',
      hash: 'sha256',
    });
    assert.deepEqual(await algorithm(sequence(oid('1.2.840.113549.1.1.11'))), {
      scheme: 'other',
      oid: '1.2.840.113549.1.1.11',
    });
    assert.deepEqual(await algorithm(sequence(oid('1.2.840.10045.4.3.3'))), { scheme: 'ecdsa', hash: 'sha384' });
    assert.deepEqual(await algorithm(sequence(oid('1.3.101.112'))), { scheme: 'pure', algorithm: 'ED25519' });
    const pss = fromHex(
      '3034a00f300d06096086480165030402010500a11c301a06092a864886f70d010108300d06096086480165030402010500a203020120',
    );
    assert.deepEqual(await algorithm(sequence(oid('1.2.840.113549.1.1.10'), pss)), { scheme: 'pss', hash: 'sha256' });
    assert.deepEqual(await algorithm(sequence(oid('1.2.840.113549.1.1.5'), NULL)), {
      scheme: 'other',
      oid: '1.2.840.113549.1.1.5',
      parameters: '0500',
    });
  });

  test('public keys: by the names generate uses, RSA bits as OpenSSL counts them, the SubjectPublicKeyInfo as held', async () => {
    const key = async (type: string, options: Record<string, unknown>) => {
      const spki = spkiOf((await generate(type, options)).publicKey);
      const { publicKey } = await certificate({ spki });
      assert.equal(publicKey.der, hex(spki));
      return Object.fromEntries(Object.entries(publicKey).filter(([field]) => field !== 'der'));
    };
    assert.deepEqual(await key('rsa', { modulusLength: 2048 }), { algorithm: 'RSA', bits: 2048 });
    assert.deepEqual(await key('rsa', { modulusLength: 2047 }), { algorithm: 'RSA', bits: 2047 });
    assert.deepEqual(await key('rsa-pss', { modulusLength: 2048 }), { algorithm: 'RSA-PSS', bits: 2048 });
    assert.deepEqual(await key('ec', { namedCurve: 'secp384r1' }), { algorithm: 'EC', curve: 'P-384' });
    assert.deepEqual(await key('ec', { namedCurve: 'secp256k1' }), { algorithm: 'EC', curve: 'secp256k1' });
    assert.deepEqual(await key('ed25519', {}), { algorithm: 'ED25519' });
    assert.deepEqual(await key('ed448', {}), { algorithm: 'ED448' });
    assert.deepEqual(await key('ml-dsa-44', {}), { algorithm: 'ML-DSA-44' });
  });

  test("a key OpenSSL can't load or name is other, and the certificate is still read", async () => {
    // an RSA key whose BIT STRING holds no RSAPublicKey
    const broken = sequence(sequence(oid('1.2.840.113549.1.1.1'), fromHex('0500')), element(0x03, fromHex('0001')));
    const { publicKey } = await certificate({ spki: broken });
    assert.deepEqual(publicKey, { algorithm: 'other', oid: '1.2.840.113549.1.1.1', der: hex(broken) });
    // Ed25519 with parameters, which RFC 8410 doesn't allow
    const withParameters = sequence(sequence(oid('1.3.101.112'), fromHex('0500')), element(0x03, new Uint8Array(33)));
    assert.equal((await certificate({ spki: withParameters })).publicKey.algorithm, 'other');
  });
});

describe('subjects', () => {
  test('RDNs and their attributes in the order sent, each value as nameValueForm gives it', async () => {
    const subject = name(
      [['2.5.4.6', element(0x13, Buffer.from('US'))]],
      [
        ['2.5.4.3', element(0x1e, Buffer.from('0041', 'hex'))],
        ['0.9.2342.19200300.100.1.3', ia5('a@b.c')],
      ],
      [['1.2.3.4', sequence(integer(1))]],
    );
    assert.deepEqual((await certificate({ subject })).subject, [
      [{ type: 'countryName', value: 'US', encoding: 'printable' }],
      [
        { type: 'commonName', value: 'A', encoding: 'bmp' },
        { type: '0.9.2342.19200300.100.1.3', value: 'a@b.c', encoding: 'ia5' },
      ],
      [{ type: '1.2.3.4', der: '3003020101' }],
    ]);
  });

  test('an empty subject is an empty list', async () => {
    assert.deepEqual((await certificate({ subject: sequence() })).subject, []);
  });

  test("a value OpenSSL can't load fails the parse, which names where it is and never the value", async () => {
    const der = certificateDer({ subject: name([['2.5.4.3', element(0x0c, fromHex('ff'))]]) });
    await refused('certificate', der);
    await assert.rejects(
      parseCertificate(derToPem(der, 'CERTIFICATE')),
      /subject\[0\]\[0\] has a value OpenSSL can't read/,
    );
  });
});

describe('extensions: typed or raw', () => {
  test('critical as sent: an explicit FALSE is false, any other value but zero is true', async () => {
    const value = sequence(fromHex('820161'));
    assert.deepEqual(await oneExtension(value, SAN, fromHex('010100')), {
      name: 'subjectAltName',
      critical: false,
      names: [{ type: 'dns', value: 'a' }],
    });
    assert.equal(((await oneExtension(value, SAN, fromHex('010101'))) as { critical: boolean }).critical, true);
  });

  test('an extnValue that is not one DER element is raw as it is', async () => {
    for (const value of [fromHex('68656c6c6f'), new Uint8Array(0), fromHex('30003000'), fromHex('308103820161')]) {
      assert.deepEqual(await oneExtension(value, SAN), raw(SAN, value));
    }
  });

  test('an extension with no name is raw', async () => {
    assert.deepEqual(await oneExtension(fromHex('0500'), '1.2.3.4'), raw('1.2.3.4', fromHex('0500')));
  });

  test("the ADR's examples come back raw", async () => {
    // an authorityKeyIdentifier with an issuer and serial number
    const aki = sequence(
      element(0x80, fromHex('0102')),
      element(0xa1, fromHex('820161')),
      element(0x82, fromHex('01')),
    );
    assert.deepEqual(await oneExtension(aki, '2.5.29.35'), raw('2.5.29.35', aki));
    // a CRL distribution point with a relative name
    const relative = sequence(sequence(element(0xa0, element(0xa1, sequence(oid('2.5.4.3'), utf8('x'))))));
    assert.deepEqual(await oneExtension(relative, '2.5.29.31'), raw('2.5.29.31', relative));
    // a policy notice in a BMPString that isn't whole characters
    const bmpNotice = sequence(
      sequence(oid('1.2.3'), sequence(sequence(oid('1.3.6.1.5.5.7.2.2'), sequence(element(0x1e, fromHex('004100')))))),
    );
    assert.deepEqual(await oneExtension(bmpNotice, '2.5.29.32'), raw('2.5.29.32', bmpNotice));
    // a name constraint with a minimum
    const minimum = sequence(element(0xa0, sequence(fromHex('820161'), element(0x80, fromHex('01')))));
    const constraints = await certificate({
      extensions: [extension('2.5.29.19', sequence(TRUE), TRUE), extension('2.5.29.30', minimum, TRUE)],
    });
    assert.deepEqual(constraints.extensions[1], raw('2.5.29.30', minimum, true));
    // a basicConstraints with an explicit cA FALSE, and with TRUE as 01
    for (const value of [sequence(fromHex('010100')), sequence(fromHex('010101'))]) {
      assert.deepEqual(await oneExtension(value, '2.5.29.19'), raw('2.5.29.19', value));
    }
  });

  test('every named extension in the form signing writes is typed', async () => {
    const parsed = await certificate({
      extensions: [
        extension('2.5.29.14', element(0x04, fromHex('0102'))),
        extension('2.5.29.35', sequence(element(0x80, fromHex('0304')))),
        extension('2.5.29.19', sequence(TRUE, integer(0)), TRUE),
        extension('2.5.29.15', element(0x03, fromHex('0186')), TRUE),
        extension('2.5.29.37', sequence(oid('1.3.6.1.5.5.7.3.1'), oid('1.2.3.4'))),
        extension(
          '2.5.29.32',
          sequence(
            sequence(oid('2.23.140.1.2.1')),
            sequence(
              oid('1.2.3'),
              sequence(
                sequence(oid('1.3.6.1.5.5.7.2.1'), ia5('http://cps')),
                sequence(
                  oid('1.3.6.1.5.5.7.2.2'),
                  sequence(sequence(ia5('Org'), sequence()), element(0x1a, Buffer.from('notice'))),
                ),
              ),
            ),
          ),
        ),
        extension(
          '2.5.29.31',
          sequence(
            sequence(
              element(0xa0, element(0xa0, element(0x86, Buffer.from('http://x/ca.crl')))),
              element(0x81, fromHex('0560')),
            ),
          ),
        ),
        extension(
          '1.3.6.1.5.5.7.1.1',
          sequence(
            sequence(oid('1.3.6.1.5.5.7.48.1'), element(0x86, Buffer.from('http://ocsp'))),
            sequence(oid('1.2.3.4'), element(0x86, Buffer.from('http://other'))),
          ),
        ),
        extension('1.3.6.1.5.5.7.1.24', sequence(integer(5), integer(9))),
        extension(
          '2.5.29.30',
          sequence(
            element(0xa0, sequence(element(0x82, Buffer.from('example.com')))),
            element(0xa1, sequence(element(0x87, fromHex('0a000000ff000000')))),
          ),
          TRUE,
        ),
        extension('2.5.29.36', sequence(element(0x80, fromHex('00')), element(0x81, fromHex('02'))), TRUE),
        extension('2.5.29.54', integer(1), TRUE),
      ],
    });
    assert.deepEqual(parsed.extensions, [
      { name: 'subjectKeyIdentifier', critical: false, keyIdentifier: '0102' },
      { name: 'authorityKeyIdentifier', critical: false, keyIdentifier: '0304' },
      { name: 'basicConstraints', critical: true, ca: true, pathLength: 0 },
      { name: 'keyUsage', critical: true, usages: ['digitalSignature', 'keyCertSign', 'cRLSign'] },
      { name: 'extendedKeyUsage', critical: false, usages: ['serverAuth', '1.2.3.4'] },
      {
        name: 'certificatePolicies',
        critical: false,
        policies: [
          { oid: '2.23.140.1.2.1' },
          {
            oid: '1.2.3',
            qualifiers: [
              { cps: 'http://cps' },
              { userNotice: { organization: 'Org', explicitText: 'notice', encoding: 'visible' } },
            ],
          },
        ],
      },
      {
        name: 'crlDistributionPoints',
        critical: false,
        points: [{ fullName: [{ type: 'uri', value: 'http://x/ca.crl' }], reasons: ['keyCompromise', 'cACompromise'] }],
      },
      {
        name: 'authorityInfoAccess',
        critical: false,
        access: [
          { method: 'ocsp', location: { type: 'uri', value: 'http://ocsp' } },
          { method: '1.2.3.4', location: { type: 'uri', value: 'http://other' } },
        ],
      },
      { name: 'tlsFeature', critical: false, features: ['status_request', 9] },
      {
        name: 'nameConstraints',
        critical: true,
        permitted: [{ type: 'dns', value: 'example.com' }],
        excluded: [{ type: 'ip', value: '10.0.0.0/8' }],
      },
      { name: 'policyConstraints', critical: true, requireExplicitPolicy: 0, inhibitPolicyMapping: 2 },
      { name: 'inhibitAnyPolicy', critical: true, skipCerts: 1 },
    ]);
  });

  test('a part signing would write otherwise makes the extension raw', async () => {
    const cases: [string, Uint8Array][] = [
      // trailing zero bits in a key usage
      ['2.5.29.15', element(0x03, fromHex('0080'))],
      // a key usage with no bit set, which signing refuses
      ['2.5.29.15', element(0x03, fromHex('00'))],
      // an empty extended key usage
      ['2.5.29.37', sequence()],
      // an empty subjectKeyIdentifier
      ['2.5.29.14', element(0x04, new Uint8Array(0))],
      // a negative pathLength without cA
      ['2.5.29.19', sequence(fromHex('0201ff'))],
      // an IP range whose mask isn't a prefix
      ['2.5.29.30', sequence(element(0xa0, sequence(element(0x87, fromHex('0a000000ff00ff00')))))],
      // an organization in a VisibleString, as OpenSSL writes it by default
      [
        '2.5.29.32',
        sequence(
          sequence(
            oid('1.2.3'),
            sequence(
              sequence(oid('1.3.6.1.5.5.7.2.2'), sequence(sequence(element(0x1a, Buffer.from('Org')), sequence()))),
            ),
          ),
        ),
      ],
      // an empty subjectAltName
      [SAN, sequence()],
    ];
    for (const [identifier, value] of cases) {
      assert.deepEqual(await oneExtension(value, identifier), raw(identifier, value), identifier);
    }
  });

  test('a noticeRef with no notice numbers leaves them out', async () => {
    const value = sequence(
      sequence(oid('1.2.3'), sequence(sequence(oid('1.3.6.1.5.5.7.2.2'), sequence(sequence(ia5('Org'), sequence()))))),
    );
    assert.deepEqual(await oneExtension(value, '2.5.29.32'), {
      name: 'certificatePolicies',
      critical: false,
      policies: [{ oid: '1.2.3', qualifiers: [{ userNotice: { organization: 'Org' } }] }],
    });
  });
});

describe('general names: the smallest raw part', () => {
  const names = async (...each: Uint8Array[]) => {
    const parsed = await oneExtension(sequence(...each), SAN);
    assert.ok('names' in parsed, JSON.stringify(parsed));
    return parsed.names;
  };

  test('each form signing writes is typed', async () => {
    assert.deepEqual(
      await names(
        fromHex('820161'),
        element(0x81, Buffer.from('a@b.c')),
        element(0x86, Buffer.from('http://a')),
        element(0x87, fromHex('c0000201')),
        element(0x87, fromHex('20010db8000000000000000000000001')),
        element(0x87, fromHex('00000000000000000000ffffc0000201')),
        element(0x88, Buffer.from('2a03', 'hex')),
        element(0xa4, commonName('dir')),
      ),
      [
        { type: 'dns', value: 'a' },
        { type: 'email', value: 'a@b.c' },
        { type: 'uri', value: 'http://a' },
        { type: 'ip', value: '192.0.2.1' },
        { type: 'ip', value: '2001:db8::1' },
        { type: 'ip', value: '::ffff:192.0.2.1' },
        { type: 'registeredId', value: '1.2.3' },
        { type: 'dirName', value: [[{ type: 'commonName', value: 'dir', encoding: 'utf8' }]] },
      ],
    );
  });

  test("an email 'copy' or 'move' is raw in a subjectAltName, whose check refuses it, and typed in every other place", async () => {
    for (const [value, text] of [
      ['copy', '636f7079'],
      ['move', '6d6f7665'],
    ] as const) {
      const email = { type: 'email', value } as const;
      assert.deepEqual(await names(fromHex(`8104${text}`), fromHex('820161')), [
        { type: 'raw', der: `8104${text}` },
        { type: 'dns', value: 'a' },
      ]);
      assert.deepEqual(await oneExtension(fromHex(`30143012a008a0068104${text}a2068104${text}`), '2.5.29.31'), {
        name: 'crlDistributionPoints',
        critical: false,
        points: [{ fullName: [email], crlIssuer: [email] }],
      });
      assert.deepEqual(await oneExtension(fromHex(`3012301006082b060105050730018104${text}`), '1.3.6.1.5.5.7.1.1'), {
        name: 'authorityInfoAccess',
        critical: false,
        access: [{ method: 'ocsp', location: email }],
      });
      assert.deepEqual(await oneExtension(fromHex(`300aa00830068104${text}`), '2.5.29.30', TRUE), {
        name: 'nameConstraints',
        critical: true,
        permitted: [email],
      });
    }
    // only the exact words are OpenSSL's instructions
    for (const value of ['Copy', ' copy', 'move ', 'copy@example.com']) {
      assert.deepEqual(await names(element(0x81, Buffer.from(value))), [{ type: 'email', value }]);
    }
  });

  test('a directory name value with no text form keeps its der, and the name around it is typed, in every place', async () => {
    // a BIT STRING, and a SEQUENCE with a broken inside
    for (const value of ['03020001', '3003020500']) {
      const der = element(0xa4, name([['2.5.4.3', fromHex(value)]]));
      const typed = { type: 'dirName', value: [[{ type: 'commonName', der: value }]] } as const;
      assert.deepEqual(await names(der), [typed], value);
      const points = sequence(sequence(element(0xa0, element(0xa0, der)), element(0xa2, der)));
      assert.deepEqual(await oneExtension(points, '2.5.29.31'), {
        name: 'crlDistributionPoints',
        critical: false,
        points: [{ fullName: [typed], crlIssuer: [typed] }],
      });
      const access = sequence(sequence(oid('1.3.6.1.5.5.7.48.1'), der));
      assert.deepEqual(await oneExtension(access, '1.3.6.1.5.5.7.1.1'), {
        name: 'authorityInfoAccess',
        critical: false,
        access: [{ method: 'ocsp', location: typed }],
      });
      assert.deepEqual(await oneExtension(sequence(element(0xa0, sequence(der))), '2.5.29.30', TRUE), {
        name: 'nameConstraints',
        critical: true,
        permitted: [typed],
      });
    }
  });

  test('otherName values: typed by their tag, der where they have no typed form', async () => {
    const other = (identifier: string, value: Uint8Array) => element(0xa0, oid(identifier), element(0xa0, value));
    const upn = '1.3.6.1.4.1.311.20.2.3';
    const permanent = '1.3.6.1.5.5.7.8.3';
    assert.deepEqual(
      await names(
        other(upn, utf8('user@example.com')),
        other('1.2.3', ia5('x')),
        other('1.2.3', element(0x13, Buffer.from('P'))),
        other('1.2.3', element(0x1e, fromHex('0041'))),
        other('1.2.3', element(0x04, fromHex('0102'))),
        other('1.2.3', element(0x17, Buffer.from('261224000000Z'))),
        other('1.2.3', element(0x18, Buffer.from('20261224000000Z'))),
        other(permanent, sequence(utf8('id'), oid('1.2.3'))),
        // text beyond ASCII, typed when it is written back as UTF-8
        other(upn, utf8('üser漢@example.com')),
        other(permanent, sequence(utf8('ïd'))),
        // a permanentIdentifier's shape under another identifier, an INTEGER, invalid UTF-8
        other('1.2.4', sequence(utf8('id'))),
        other('1.2.3', integer(1)),
        other('1.2.3', element(0x0c, fromHex('ff'))),
      ),
      [
        { type: 'otherName', oid: upn, value: { utf8: 'user@example.com' } },
        { type: 'otherName', oid: '1.2.3', value: { ia5: 'x' } },
        { type: 'otherName', oid: '1.2.3', value: { printable: 'P' } },
        { type: 'otherName', oid: '1.2.3', value: { bmp: 'A' } },
        { type: 'otherName', oid: '1.2.3', value: { octetString: '0102' } },
        { type: 'otherName', oid: '1.2.3', value: { utcTime: '261224000000Z' } },
        { type: 'otherName', oid: '1.2.3', value: { generalizedTime: '20261224000000Z' } },
        {
          type: 'otherName',
          oid: permanent,
          value: { permanentIdentifier: { identifierValue: 'id', assigner: '1.2.3' } },
        },
        { type: 'otherName', oid: upn, value: { utf8: 'üser漢@example.com' } },
        { type: 'otherName', oid: permanent, value: { permanentIdentifier: { identifierValue: 'ïd' } } },
        { type: 'otherName', oid: '1.2.4', value: { der: '3004' + '0c026964' } },
        { type: 'otherName', oid: '1.2.3', value: { der: '020101' } },
        { type: 'otherName', oid: '1.2.3', value: { der: '0c01ff' } },
      ],
    );
  });

  test('a name with no typed form, or one signing would write otherwise, is raw', async () => {
    const each = [
      // x400Address and ediPartyName
      element(0xa3, sequence()),
      element(0xa5, sequence()),
      // an IP address of 5 octets
      element(0x87, fromHex('0102030405')),
      // a non-ASCII DNS name, an empty one
      element(0x82, fromHex('e9')),
      element(0x82, new Uint8Array(0)),
      // a directory name with a value OpenSSL can't load, and one whose RDN isn't in DER order
      element(0xa4, name([['2.5.4.3', element(0x0c, fromHex('ff'))]])),
      element(
        0xa4,
        name([
          ['2.5.4.3', utf8('b')],
          ['2.5.4.3', utf8('a')],
        ]),
      ),
    ];
    assert.deepEqual(
      await names(...each),
      each.map((bytes) => ({ type: 'raw', der: hex(bytes) })),
    );
  });

  // names signing refuses (not one DER element, or a check that fails), each kept raw inside its typed extension:
  // ADR 0003 decision 5, the smallest raw part
  const refused: [string, Uint8Array][] = [
    ['a dNSName with a long-form length', fromHex('8281026161')],
    ['a dNSName with a long-form length of one octet', fromHex('82810161')],
    ['a dNSName in the high-tag form', fromHex('9f02026161')],
    ['a directory name with an indefinite length', fromHex(`a480${hex(commonName('x'))}0000`)],
    ['a directory name whose inside is broken', fromHex('a403300100')],
    [
      'a directory name with a long-form length',
      fromHex(`a481${commonName('x').length.toString(16).padStart(2, '0')}${hex(commonName('x'))}`),
    ],
    ['an empty dNSName', fromHex('8200')],
    ['an IP address of 5 octets', fromHex('87050102030405')],
  ];
  const uri = element(0x86, Buffer.from('http://a.example/'));
  const containers: [string, string, (name: Uint8Array) => Uint8Array, (name: ParsedGeneralName) => ParsedExtension][] =
    [
      [
        'subjectAltName',
        SAN,
        (name) => sequence(name, fromHex('820161')),
        (name) => ({ name: 'subjectAltName', critical: false, names: [name, { type: 'dns', value: 'a' }] }),
      ],
      [
        'authorityInfoAccess location',
        '1.3.6.1.5.5.7.1.1',
        (name) => sequence(sequence(oid('1.3.6.1.5.5.7.48.1'), name)),
        (name) => ({ name: 'authorityInfoAccess', critical: false, access: [{ method: 'ocsp', location: name }] }),
      ],
      [
        'crlDistributionPoints fullName',
        '2.5.29.31',
        (name) => sequence(sequence(element(0xa0, element(0xa0, name, uri)))),
        (name) => ({
          name: 'crlDistributionPoints',
          critical: false,
          points: [{ fullName: [name, { type: 'uri', value: 'http://a.example/' }] }],
        }),
      ],
      [
        'crlDistributionPoints crlIssuer',
        '2.5.29.31',
        (name) => sequence(sequence(element(0xa0, element(0xa0, uri)), element(0xa2, name))),
        (name) => ({
          name: 'crlDistributionPoints',
          critical: false,
          points: [{ fullName: [{ type: 'uri', value: 'http://a.example/' }], crlIssuer: [name] }],
        }),
      ],
    ];
  for (const [where, identifier, build, expected] of containers) {
    test(`a name signing refuses stays raw inside a typed ${where}`, async () => {
      for (const [label, bytes] of refused) {
        assert.deepEqual(
          await oneExtension(build(bytes), identifier),
          expected({ type: 'raw', der: hex(bytes) }),
          label,
        );
      }
    });
  }

  test('an extension whose names cannot be told apart is raw', async () => {
    // a name that runs past its list, and a list with an indefinite name that never ends
    for (const value of [fromHex('3003820261'), sequence(fromHex(`a480${hex(commonName('x'))}`))]) {
      assert.deepEqual(await oneExtension(value, SAN), raw(SAN, value));
    }
  });

  test('end-of-contents octets in a list are a raw name, as node-openssl-cert3 reads an extension value', async () => {
    assert.deepEqual(await oneExtension(fromHex('30058201610000'), SAN), {
      name: 'subjectAltName',
      critical: false,
      names: [
        { type: 'dns', value: 'a' },
        { type: 'raw', der: '0000' },
      ],
    });
  });
});

describe('CSRs', () => {
  const PKCS9 = '1.2.840.113549.1.9.14';
  const MICROSOFT = '1.3.6.1.4.1.311.2.1.14';
  const PASSWORD = '1.2.840.113549.1.9.7';
  const UNSTRUCTURED = '1.2.840.113549.1.9.2';
  const dns = extension(SAN, sequence(fromHex('820161')));
  const typedDns: ParsedExtension = { name: 'subjectAltName', critical: false, names: [{ type: 'dns', value: 'a' }] };

  test('a CSR: every field', async () => {
    assert.deepEqual(await csr(csrDer({ attributes: [extensionRequest(PKCS9, dns)] })), {
      subject: [[{ type: 'commonName', value: 'reader test', encoding: 'utf8' }]],
      requestedExtensions: [typedDns],
      requestedExtensionsFrom: 'pkcs9',
      attributes: { other: [] },
      ordering: 'asGiven',
      version: 1,
      publicKey: { algorithm: 'EC', curve: 'P-256', der: hex(SPKI) },
      signatureAlgorithm: { scheme: 'ecdsa', hash: 'sha256' },
    });
  });

  test('a challenge password and unstructured name as text when there is one value of a string type', async () => {
    const parsed = await csr(
      csrDer({
        attributes: [attribute(PASSWORD, element(0x13, Buffer.from('s3cret'))), attribute(UNSTRUCTURED, utf8('u'))],
      }),
    );
    assert.deepEqual(parsed.attributes, {
      challengePassword: 's3cret',
      challengePasswordEncoding: 'printable',
      unstructuredName: 'u',
      other: [],
    });
  });

  test('otherwise every copy stays in other, with each value as sent', async () => {
    const twice = await csr(csrDer({ attributes: [attribute(PASSWORD, utf8('a')), attribute(PASSWORD, utf8('b'))] }));
    assert.deepEqual(twice.attributes, {
      other: [
        { oid: PASSWORD, values: [hex(utf8('a'))] },
        { oid: PASSWORD, values: [hex(utf8('b'))] },
      ],
    });
    const values = await csr(
      csrDer({ attributes: [attribute(PASSWORD, utf8('a'), utf8('b')), attribute(UNSTRUCTURED, integer(1))] }),
    );
    assert.deepEqual(values.attributes, {
      other: [
        { oid: PASSWORD, values: [hex(utf8('a')), hex(utf8('b'))] },
        { oid: UNSTRUCTURED, values: ['020101'] },
      ],
    });
  });

  test('an attribute with no value stays in other', async () => {
    assert.deepEqual((await csr(csrDer({ attributes: [attribute('1.2.3')] }))).attributes, {
      other: [{ oid: '1.2.3', values: [] }],
    });
  });

  test("Microsoft's extension request when PKCS #9's is missing or empty, and the empty one stays in other", async () => {
    const microsoft = await csr(csrDer({ attributes: [extensionRequest(MICROSOFT, dns)] }));
    assert.deepEqual(microsoft.requestedExtensions, [typedDns]);
    assert.equal(microsoft.requestedExtensionsFrom, 'microsoft');
    const empty = await csr(csrDer({ attributes: [extensionRequest(PKCS9), extensionRequest(MICROSOFT, dns)] }));
    assert.deepEqual(empty.requestedExtensions, [typedDns]);
    assert.equal(empty.requestedExtensionsFrom, 'microsoft');
    assert.deepEqual(empty.attributes.other, [{ oid: PKCS9, values: ['3000'] }]);
  });

  test("an extension request OpenSSL can't use: no extensions, Microsoft's isn't looked at, both stay in other", async () => {
    const parsed = await csr(csrDer({ attributes: [attribute(PKCS9, integer(1)), extensionRequest(MICROSOFT, dns)] }));
    assert.deepEqual(parsed.requestedExtensions, []);
    assert.equal(parsed.requestedExtensionsFrom, undefined);
    assert.deepEqual(
      parsed.attributes.other.map(({ oid: identifier }) => identifier),
      [PKCS9, MICROSOFT],
    );
  });

  test('an extension request with two values: the first read, the attribute kept whole; a second copy kept', async () => {
    const two = attribute(PKCS9, sequence(dns), sequence());
    const parsed = await csr(csrDer({ attributes: [two, extensionRequest(PKCS9)] }));
    assert.deepEqual(parsed.requestedExtensions, [typedDns]);
    assert.deepEqual(parsed.attributes.other, [
      { oid: PKCS9, values: [hex(sequence(dns)), '3000'] },
      { oid: PKCS9, values: ['3000'] },
    ]);
  });

  test('versions as readVersion gives them', async () => {
    assert.equal((await csr(csrDer({ version: integer(1) }))).version, 2);
  });

  test('a CSR whose subject OpenSSL refuses is refused', async () => {
    await refused('csr', csrDer({ subject: name([['2.5.4.3', element(0x0c, fromHex('ff'))]]) }));
    await refused('csr', csrDer({ subject: name([['2.5.4.3', element(0x04, fromHex('41'))]]) }));
  });
});

describe('input', () => {
  test('a string or a Uint8Array, PEM or DER', async () => {
    const der = certificateDer();
    const pem = derToPem(der, 'CERTIFICATE');
    const expected = await parseCertificate(pem);
    assert.deepEqual(await parseCertificate(der), expected);
    assert.deepEqual(await parseCertificate(new Uint8Array(Buffer.from(pem))), expected);
  });

  test('anything else is refused as an option', async () => {
    await assert.rejects(parseCertificate(42 as unknown as string), (error: unknown) => {
      assert.ok(error instanceof Signer2Error);
      assert.equal(error.code, 'INVALID_OPTION');
      assert.match(error.message, /input must be a string \(PEM\) or a Uint8Array \(PEM or DER\): pass the/);
      return true;
    });
    await assert.rejects(parseCsr(42 as unknown as string), (error: unknown) => {
      assert.ok(error instanceof Signer2Error);
      assert.equal(error.code, 'INVALID_OPTION');
      assert.match(error.message, /input must be a string or a Uint8Array, in PEM form: pass the CSR as one/);
      return true;
    });
  });

  test('no certificate: UNREADABLE_INPUT, saying what to send', async () => {
    await assert.rejects(parseCertificate('hello'), (error: unknown) => {
      assert.ok(error instanceof Signer2Error);
      assert.equal(error.code, 'UNREADABLE_INPUT');
      assert.equal(
        error.message,
        'parse certificate: no certificate found: pass the certificate in PEM form (-----BEGIN CERTIFICATE-----) or as DER',
      );
      return true;
    });
  });

  test('the parse never changes its input', async () => {
    const der = certificateDer();
    const copy = new Uint8Array(der);
    await parseCertificate(der);
    assert.deepEqual(der, copy);
  });
});

describe('bytes as sent, and the limits OpenSSL reads within', () => {
  const ascii = (text: string) => Buffer.from(text, 'latin1');
  const utc = (text: string) => element(0x17, ascii(text));

  test('a time sent with any header but the short primitive one keeps its TLV as sent', async () => {
    const text = ascii('260101000000Z');
    for (const [label, sent] of [
      ['a long-form length', fromHex(`17810d${hex(text)}`)],
      ['the high-tag form', fromHex(`1f170d${hex(text)}`)],
      ['in pieces', element(0x37, utc('2601010'), utc('00000Z'))],
      ['in pieces with an indefinite length', fromHex(`3780${hex(utc('2601010'))}${hex(utc('00000Z'))}0000`)],
    ] as const) {
      const { validity } = await certificate({ notBefore: sent });
      assert.deepEqual(
        validity,
        { notBefore: '2026-01-01T00:00:00Z', notAfter: '2036-12-24T00:00:00Z', notBeforeDer: hex(sent) },
        label,
      );
    }
    // the short primitive form needs no TLV
    assert.deepEqual((await certificate({ notBefore: utc('260101000000Z') })).validity, {
      notBefore: '2026-01-01T00:00:00Z',
      notAfter: '2036-12-24T00:00:00Z',
    });
  });

  test('a UTCTime of 12 characters is refused, and one of 13 read', async () => {
    await refused('certificate', certificateDer({ notBefore: utc('260101000000') }));
    assert.equal(
      (await certificate({ notBefore: utc('2601010000Z00') })).validity.notBeforeDer,
      hex(utc('2601010000Z00')),
    );
  });

  test('the SubjectPublicKeyInfo, the signature parameters and the unique IDs as sent', async () => {
    const longForm = new Uint8Array(Buffer.concat([fromHex('3081'), Buffer.from([SPKI.length - 2]), SPKI.subarray(2)]));
    const parsed = await certificate({
      spki: longForm,
      signature: sequence(oid('1.2.840.113549.1.1.11'), fromHex('0481010a')),
      uniqueIds: [fromHex('81020101')],
    });
    assert.equal(parsed.publicKey.der, hex(longForm));
    assert.equal(parsed.publicKey.algorithm, 'EC');
    assert.deepEqual(parsed.signatureAlgorithm, {
      scheme: 'other',
      oid: '1.2.840.113549.1.1.11',
      parameters: '0481010a',
    });
    // the unused bit is set as sent; OpenSSL writes it cleared, which certificate() checks against openssl
    assert.equal(parsed.issuerUniqueId, '81020101');
  });

  test("a CSR's outer signature algorithm is as sent, as a certificate's is", async () => {
    const ecdsa = sequence(oid('1.2.840.10045.4.3.2'), fromHex('0481010a'));
    const sha256Rsa = (parameters: string) => sequence(oid('1.2.840.113549.1.1.11'), fromHex(parameters));
    for (const [signature, expected] of [
      [ecdsa, { scheme: 'other', oid: '1.2.840.10045.4.3.2', parameters: '0481010a' }],
      // a NULL in the high-tag form names no scheme, as in a certificate, though OpenSSL writes it back as 0500
      [sha256Rsa('1f0500'), { scheme: 'other', oid: '1.2.840.113549.1.1.11', parameters: '1f0500' }],
      [sha256Rsa('0500'), { scheme: 'pkcs1', hash: 'sha256' }],
    ] as const) {
      assert.deepEqual((await csr(csrDer({ signature }))).signatureAlgorithm, expected);
      const certificate = await parseCertificate(derToPem(certificateDer({ signature }), 'CERTIFICATE'));
      assert.deepEqual(certificate.signatureAlgorithm, expected);
    }
  });

  test('a long-form zero length at the end of its container is read, as OpenSSL 3.5.9 and later read it', async () => {
    const der = certificateDer({ signature: sequence(oid('1.2.840.113549.1.1.11'), fromHex('058100')) });
    const pem = derToPem(der, 'CERTIFICATE');
    const read = await opensslRead('certificate', pem);
    if (await refusesZeroLongForm()) assert.equal(read, undefined, 'OpenSSL before 3.5.9 refuses it');
    else assert.equal(hex(read ?? new Uint8Array()), hex(certificateHeldEncoding(pem)));
    assert.deepEqual((await parseCertificate(pem)).signatureAlgorithm, {
      scheme: 'other',
      oid: '1.2.840.113549.1.1.11',
      parameters: '058100',
    });
  });

  // each is read by OpenSSL 3.5.9 and later and by the reader; OpenSSL 3.5.5 refuses the first ones, and cert3 on it
  // leaves the extension raw or the CSR without extensions in the last ones (cross.ts lists each)
  test('a long-form zero length wherever OpenSSL reads one: read, as OpenSSL 3.5.9 and later read it', async () => {
    const ecdsa = oid('1.2.840.10045.4.3.2');
    const request = (...extensions: Uint8Array[]) => [extensionRequest('1.2.840.113549.1.9.14', ...extensions)];
    const cases: [string, 'certificate' | 'csr', Uint8Array][] = [
      ['a name value', 'certificate', certificateDer({ subject: name([['2.5.4.3', fromHex('0c8100')]]) })],
      ['an extnValue', 'certificate', certificateDer({ extensions: [fromHex('300806032a0304048100')] })],
      ["a CSR's signature parameters", 'csr', csrDer({ signature: sequence(ecdsa, fromHex('058100')) })],
      [
        'a name in a subjectAltName',
        'certificate',
        certificateDer({ extensions: [extension(SAN, sequence(fromHex('828100')))] }),
      ],
      [
        'a name in a requested subjectAltName',
        'csr',
        csrDer({ attributes: request(extension(SAN, sequence(fromHex('828100')))) }),
      ],
      ["a requested extension's extnValue", 'csr', csrDer({ attributes: request(fromHex('300806032a0304048100')) })],
      // inside a value OpenSSL keeps as sent, and inside an indefinite length, where 3.5.5 reads it too
      [
        'inside a SEQUENCE at an ANY',
        'certificate',
        certificateDer({ signature: sequence(ecdsa, sequence(fromHex('058100'))) }),
      ],
      [
        'inside an indefinite length',
        'certificate',
        certificateDer({ signature: fromHex(`3080${hex(ecdsa)}0581000000`) }),
      ],
    ];
    for (const [label, kind, der] of cases) {
      const pem = derToPem(der, kind === 'csr' ? 'CERTIFICATE REQUEST' : 'CERTIFICATE');
      await assertReadAlike(kind, pem, label);
      await (kind === 'csr' ? parseCsr(pem) : parseCertificate(pem));
    }
    // asn1_d2i_read_bio in 3.5.5 takes an outer header of 8 octets for one longer than it read; 3.5.10 reads it
    const outer = withEightOctetHeader(certificateDer());
    await assertReadAlike('certificate', outer, 'an outer header of 8 octets, in DER');
    await parseCertificate(outer);
  });

  // a universal type 0 at an ANY is read as OpenSSL reads a string (a constructed one is collected), then held as NULL
  test('a universal type 0 at an ANY: read and refused where OpenSSL reads and refuses it', async () => {
    const ecdsa = oid('1.2.840.10045.4.3.2');
    const at = (value: string) => certificateDer({ signature: sequence(ecdsa, fromHex(value)) });
    await certificate({ signature: sequence(ecdsa, fromHex('2000')) });
    await certificate({ signature: sequence(ecdsa, fromHex('200400026161')) });
    await refused('certificate', at('2003ffffff'));
    await refused('certificate', at('20020000'));
    // pieces nested 5 deep are read and 6 deep refused, as asn1_collect reads them
    await csr(csrDer({ attributes: [attribute('1.2.3.4', fromHex('200a20082006200420020400'))] }));
    await refused('csr', csrDer({ attributes: [attribute('1.2.3.4', fromHex('200e200c200a20082006200420020400'))] }));
  });

  test("an RSA key's bits come from the key OpenSSL loads, whatever encoding its RSAPublicKey has", async () => {
    const spki = spkiOf((await generate('rsa', { modulusLength: 2048 })).publicKey);
    // the RSAPublicKey inside the BIT STRING, given an indefinite length
    const at = spki.length - 270;
    const key = spki.subarray(at);
    assert.equal(hex(key.subarray(0, 4)), '3082010a');
    const indefinite = Buffer.concat([fromHex('3080'), key.subarray(4), fromHex('0000')]);
    const ber = sequence(
      sequence(oid('1.2.840.113549.1.1.1'), fromHex('0500')),
      element(0x03, Buffer.concat([fromHex('00'), indefinite])),
    );
    const { publicKey } = await certificate({ spki: ber });
    assert.deepEqual(publicKey, { algorithm: 'RSA', bits: 2048, der: hex(ber) });
  });

  test('a name of 1 MiB is read and one byte more is refused, as X509_NAME_MAX allows', async () => {
    // the Name's TLV: 25 octets of headers and the value's octets
    const subject = (length: number) => name([['2.5.4.3', element(0x0c, Buffer.alloc(length, 0x61))]]);
    assert.equal(subject(1048551).length, 1048576);
    assert.equal((await certificate({ subject: subject(1048551) })).subject.length, 1);
    await refused('certificate', certificateDer({ subject: subject(1048552) }));
  });

  test('strings nested in pieces: read and refused where OpenSSL reads and refuses them', async () => {
    const nestedString = (depth: number): Uint8Array =>
      depth === 0 ? utf8('a') : element(0x2c, nestedString(depth - 1));
    const outcomes: string[] = [];
    for (let depth = 3; depth <= 8; depth++) {
      const pem = derToPem(csrDer({ subject: name([['2.5.4.3', nestedString(depth)]]) }), 'CERTIFICATE REQUEST');
      const read = (await opensslRead('csr', pem)) !== undefined;
      const parsed = await parseCsr(pem).then(() => 'read', refusedCode);
      assert.equal(parsed, read ? 'read' : 'UNREADABLE_INPUT', `nested ${depth} deep`);
      await assertReadAlike('csr', pem, `nested ${depth} deep`);
      outcomes.push(read ? 'read' : 'refused');
    }
    // OpenSSL's limit of 5 levels of pieces inside the outer string is within these depths
    assert.deepEqual(outcomes, ['read', 'read', 'read', 'read', 'refused', 'refused']);
  });

  test('values nested past 30 levels at an ANY are read and kept as sent, as OpenSSL keeps them', async () => {
    const nested = (depth: number): Uint8Array => (depth === 0 ? fromHex('0500') : sequence(nested(depth - 1)));
    const indefinite = (depth: number) => fromHex(`${'3080'.repeat(depth)}0500${'0000'.repeat(depth)}`);
    for (const value of [nested(29), nested(31), nested(40), indefinite(31)]) {
      const parsed = await csr(csrDer({ attributes: [attribute('1.2.3.4', value)] }));
      assert.deepEqual(parsed.attributes.other, [{ oid: '1.2.3.4', values: [hex(value)] }]);
    }
  });

  test('challengePassword and unstructuredName are typed only from one primitive value their checks take', async () => {
    const PASSWORD = '1.2.840.113549.1.9.7';
    const UNSTRUCTURED = '1.2.840.113549.1.9.2';
    const typed = async (attributes: Uint8Array[]) => (await csr(csrDer({ attributes }))).attributes;
    // 16384 bytes as UTF-8 is the most checkChallengePassword takes, whatever the string type takes for it
    const longest = 'p'.repeat(16384);
    const universal = element(0x1c, Buffer.from('00000070'.repeat(16384), 'hex'));
    for (const [value, encoding] of [
      [utf8(longest), 'utf8'],
      [universal, 'universal'],
    ] as const) {
      const attributes = await typed([attribute(PASSWORD, value)]);
      assert.deepEqual(attributes, { challengePassword: longest, challengePasswordEncoding: encoding, other: [] });
    }
    for (const long of [utf8(`${longest}p`), element(0x1c, Buffer.from('00000070'.repeat(16385), 'hex'))]) {
      assert.deepEqual(await typed([attribute(PASSWORD, long)]), { other: [{ oid: PASSWORD, values: [hex(long)] }] });
    }
    // checkText refuses a control character
    const control = ia5('a\u0001');
    assert.deepEqual(await typed([attribute(UNSTRUCTURED, control)]), {
      other: [{ oid: UNSTRUCTURED, values: [hex(control)] }],
    });
    // a string in pieces stays as sent, and a primitive one with a long-form length is typed
    const pieces = fromHex('3606160161160162');
    assert.deepEqual(await typed([attribute(PASSWORD, pieces)]), { other: [{ oid: PASSWORD, values: [hex(pieces)] }] });
    assert.deepEqual(await typed([attribute(PASSWORD, fromHex('1681026162'))]), {
      challengePassword: 'ab',
      challengePasswordEncoding: 'ia5',
      other: [],
    });
  });

  test("empty input is the caller's mistake, as node-openssl-cert3 says", async () => {
    for (const input of ['', new Uint8Array()]) {
      for (const parse of [parseCertificate, parseCsr]) {
        await assert.rejects(parse(input), (error: unknown) => {
          assert.ok(error instanceof Signer2Error);
          assert.equal(error.code, 'INVALID_OPTION');
          assert.match(error.message, /^parse (certificate|CSR): input is empty: pass the/);
          return true;
        });
      }
    }
  });
});

describe('what OpenSSL keeps without looking inside, and lengths in every form', () => {
  const otherName = (value: Uint8Array) => element(0xa0, oid('1.2.3.4'), element(0xa0, value));

  test("an otherName value signing would refuse is the name's der, as sent", async () => {
    // a long-form length, which signing refuses in a der value: the value is the smallest raw part
    const value = fromHex('308103020105');
    assert.deepEqual(await oneExtension(sequence(otherName(value)), SAN), {
      name: 'subjectAltName',
      critical: false,
      names: [{ type: 'otherName', oid: '1.2.3.4', value: { der: hex(value) } }],
    });
  });

  test("an otherName value with a typed form that isn't written back to the bytes sent is the name's der", async () => {
    // a UTF8String with a long-form length where the short one fits: text the reader reads, which signing writes shorter
    const value = fromHex('0c810161');
    assert.deepEqual(await oneExtension(sequence(otherName(value)), SAN), {
      name: 'subjectAltName',
      critical: false,
      names: [{ type: 'otherName', oid: '1.2.3.4', value: { der: hex(value) } }],
    });
  });

  test("an otherName value nested 100 levels deep isn't walked: it is the name's der", async () => {
    for (const depth of [64, 65, 100]) {
      const value = fromHex(`${'3080'.repeat(depth)}0500${'0000'.repeat(depth)}`);
      assert.deepEqual(
        await oneExtension(sequence(otherName(value)), SAN),
        {
          name: 'subjectAltName',
          critical: false,
          names: [{ type: 'otherName', oid: '1.2.3.4', value: { der: hex(value) } }],
        },
        `${depth} levels`,
      );
    }
  });

  test('a length with leading zero octets is read past six octets, as OpenSSL reads it', async () => {
    const name = fromHex('82870000000000000161');
    assert.deepEqual(await oneExtension(sequence(name), SAN), {
      name: 'subjectAltName',
      critical: false,
      names: [{ type: 'raw', der: hex(name) }],
    });
  });

  test('an EC key names its curve whatever form its parameters were sent in', async () => {
    const point = element(0x03, Buffer.concat([fromHex('0004'), Buffer.alloc(64, 1)]));
    for (const parameters of ['06082a8648ce3d030107', '1f06082a8648ce3d030107', '0687000000000000082a8648ce3d030107']) {
      const spki = sequence(sequence(oid('1.2.840.10045.2.1'), fromHex(parameters)), point);
      assert.deepEqual(
        (await certificate({ spki })).publicKey,
        { algorithm: 'EC', curve: 'P-256', der: hex(spki) },
        parameters,
      );
    }
  });

  test('an RSA key with a zero modulus has no bits, so it is other', async () => {
    const spki = fromHex('301c300d06092a864886f70d0101010500030b0030080201000203010001');
    assert.deepEqual((await certificate({ spki })).publicKey, {
      algorithm: 'other',
      oid: '1.2.840.113549.1.1.1',
      der: hex(spki),
    });
  });

  test('an extnValue sent in pieces: read and refused where OpenSSL reads and refuses it', async () => {
    const value = sequence(fromHex('820161'));
    const nested = (depth: number): Uint8Array =>
      depth === 0 ? element(0x04, value) : element(0x24, nested(depth - 1));
    const outcomes: string[] = [];
    for (let depth = 4; depth <= 7; depth++) {
      const der = certificateDer({ extensions: [sequence(oid(SAN), nested(depth))] });
      const read = (await opensslRead('certificate', der)) !== undefined;
      const pem = derToPem(der, 'CERTIFICATE');
      const parsed = await parseCertificate(pem).then((certificate) => certificate.extensions, refusedCode);
      await assertReadAlike('certificate', pem, `nested ${depth} deep`);
      if (read) {
        assert.deepEqual(parsed, [{ name: 'subjectAltName', critical: false, names: [{ type: 'dns', value: 'a' }] }]);
      } else {
        assert.equal(parsed, 'UNREADABLE_INPUT', `nested ${depth} deep`);
      }
      outcomes.push(read ? 'read' : 'refused');
    }
    // OpenSSL's limit of 5 levels of pieces inside the outer string is within these depths
    assert.deepEqual(outcomes, ['read', 'read', 'read', 'refused']);
  });
});

after(() => {
  process.stdout.write(`# ${crossSummary()}\n`);
});
