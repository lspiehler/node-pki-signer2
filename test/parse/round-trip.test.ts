// A parse result signs back into the same certificate (ADR 0003 decision 6): node-openssl-cert3 issues a certificate
// with every extension and name form it can issue, the reader parses it, node-pki-schema's signOptionsFrom turns the
// result back into options, and cert3 signs them again with the same CA, CSR and serial number. The CA's key is
// Ed25519, whose signatures are deterministic, so the two certificates must be byte for byte the same.
//
// Of the raw forms node-pki-schema has for parse results, cert3 signs an otherName value as
// der and a named extension as { oid, critical, der }, so a certificate built elsewhere with those signs back through
// it too. An attribute as der and a raw general name it refuses with a message, since OpenSSL has no way to write
// them; the tests below hold both to what cert3 does.
import assert from 'node:assert/strict';
import { before, describe, test } from 'node:test';
import { createOpenSSL } from 'node-openssl-cert3';
import { signOptionsFrom, type Extension, type ParsedCertificate, type Subject } from 'node-pki-schema';
import { parseCertificate } from '../../src/parse/read.ts';
import { certificateDer, element, extension, fromHex, name, oid, sequence, type CertificateParts } from './helpers.ts';

const openssl = await createOpenSSL();
const validity = { notBefore: '2026-12-24T00:00:00Z', notAfter: '2027-12-24T00:00:00Z' };

interface Case {
  name: string;
  subject?: Subject;
  extensions: Extension[];
}

const upn = '1.3.6.1.4.1.311.20.2.3';

const CASES: Case[] = [
  {
    name: 'subjects: several types, string types and a multi-valued RDN',
    subject: [
      [{ type: 'countryName', value: 'US' }],
      [{ type: 'stateOrProvinceName', value: 'Louisiana' }],
      [{ type: 'organizationName', value: 'Example', encoding: 'printable' }],
      [
        { type: 'organizationalUnitName', value: 'b' },
        { type: 'organizationalUnitName', value: 'a' },
      ],
      [{ type: 'domainComponent', value: 'example' }],
      [{ type: 'emailAddress', value: 'admin@example.com' }],
      [{ type: 'commonName', value: 'Tëst' }],
    ],
    extensions: [{ name: 'basicConstraints', ca: false }],
  },
  {
    name: 'subjectAltName: every name form',
    extensions: [
      {
        name: 'subjectAltName',
        critical: true,
        names: [
          { type: 'dns', value: 'host01.example.com' },
          { type: 'ip', value: '192.0.2.1' },
          { type: 'ip', value: '2001:db8::1' },
          { type: 'email', value: 'user@example.com' },
          { type: 'uri', value: 'https://example.com/' },
          { type: 'registeredId', value: '1.2.3.4' },
          {
            type: 'dirName',
            value: [[{ type: 'commonName', value: 'dir' }], [{ type: 'organizationName', value: 'org' }]],
          },
          { type: 'otherName', oid: upn, value: { utf8: 'user@example.com' } },
          { type: 'otherName', oid: '1.2.3.1', value: { ia5: 'ia5' } },
          { type: 'otherName', oid: '1.2.3.2', value: { printable: 'Printable' } },
          { type: 'otherName', oid: '1.2.3.3', value: { bmp: 'bmp' } },
          { type: 'otherName', oid: '1.2.3.4', value: { octetString: '0102' } },
          { type: 'otherName', oid: '1.2.3.5', value: { utcTime: '261224000000Z' } },
          { type: 'otherName', oid: '1.2.3.6', value: { generalizedTime: '20261224000000Z' } },
          {
            type: 'otherName',
            oid: '1.3.6.1.5.5.7.8.3',
            value: { permanentIdentifier: { identifierValue: 'id-1', assigner: '1.2.3.7' } },
          },
        ],
      },
    ],
  },
  {
    name: 'usages, identifiers and TLS features',
    extensions: [
      { name: 'subjectKeyIdentifier', keyIdentifier: '0102030405' },
      { name: 'authorityKeyIdentifier' },
      { name: 'basicConstraints', ca: false, critical: true },
      { name: 'keyUsage', usages: ['digitalSignature', 'keyEncipherment', 'decipherOnly'] },
      { name: 'extendedKeyUsage', critical: true, usages: ['serverAuth', 'clientAuth', '1.2.3.4.5'] },
      { name: 'tlsFeature', features: ['status_request', 17] },
    ],
  },
  {
    name: 'certificatePolicies with CPS and user notices',
    extensions: [
      {
        name: 'certificatePolicies',
        policies: [
          { oid: '2.23.140.1.2.1' },
          {
            oid: '1.2.3.4',
            qualifiers: [
              { cps: 'https://example.com/cps' },
              { userNotice: { explicitText: 'Notice' } },
              { userNotice: { explicitText: 'Visible', encoding: 'visible' } },
            ],
          },
        ],
      },
    ],
  },
  {
    name: 'certificatePolicies with a notice reference',
    extensions: [
      {
        name: 'certificatePolicies',
        policies: [{ oid: '1.2.3.4', qualifiers: [{ userNotice: { organization: 'Org', noticeNumbers: [1, 2] } }] }],
      },
    ],
  },
  {
    name: 'crlDistributionPoints and authorityInfoAccess',
    extensions: [
      {
        name: 'crlDistributionPoints',
        points: [
          { fullName: [{ type: 'uri', value: 'http://pki.example.com/ca.crl' }] },
          {
            fullName: [{ type: 'uri', value: 'http://pki.example.com/key.crl' }],
            reasons: ['keyCompromise', 'cACompromise'],
            crlIssuer: [{ type: 'dirName', value: [[{ type: 'commonName', value: 'CRL issuer' }]] }],
          },
        ],
      },
      {
        name: 'authorityInfoAccess',
        access: [
          { method: 'ocsp', location: { type: 'uri', value: 'http://ocsp.example.com' } },
          { method: 'caIssuers', location: { type: 'uri', value: 'http://pki.example.com/ca.crt' } },
          { method: '1.3.6.1.5.5.7.48.5', location: { type: 'uri', value: 'http://repo.example.com' } },
        ],
      },
    ],
  },
  {
    name: 'a CA with name and policy constraints',
    extensions: [
      { name: 'basicConstraints', ca: true, pathLength: 0 },
      { name: 'keyUsage', usages: ['keyCertSign', 'cRLSign'] },
      {
        name: 'nameConstraints',
        permitted: [
          { type: 'dns', value: 'example.com' },
          { type: 'email', value: '.example.com' },
          { type: 'uri', value: 'example.com' },
          { type: 'ip', value: '10.0.0.0/8' },
          { type: 'ip', value: '2001:db8::/32' },
          { type: 'dirName', value: [[{ type: 'organizationName', value: 'Example' }]] },
        ],
        excluded: [{ type: 'dns', value: 'bad.example.com' }],
      },
      { name: 'policyConstraints', requireExplicitPolicy: 0, inhibitPolicyMapping: 1 },
      { name: 'inhibitAnyPolicy', skipCerts: 2 },
    ],
  },
  {
    name: 'a custom extension',
    extensions: [{ oid: '1.3.6.1.4.1.67606.2.1', critical: true, der: '0c0568656c6c6f' }],
  },
];

let ca: { certificate: string; key: { pem: string } };
let csr: string;

before(async () => {
  const caKey = (await openssl.key.generate({ algorithm: 'ED25519' })).privateKey;
  const root = await openssl.certificate.selfSign({
    key: { pem: caKey },
    subject: [[{ type: 'commonName', value: 'Round trip CA' }]],
    validity: { notBefore: '2026-01-01T00:00:00Z', notAfter: '2036-01-01T00:00:00Z' },
    serialNumber: '01',
    extensions: [
      { name: 'subjectKeyIdentifier' },
      { name: 'basicConstraints', ca: true },
      { name: 'keyUsage', usages: ['keyCertSign', 'cRLSign'] },
    ],
  });
  ca = { certificate: root.certificate, key: { pem: caKey } };
  const leafKey = (await openssl.key.generate({ algorithm: 'ED25519' })).privateKey;
  ({ csr } = await openssl.csr.create({ key: { pem: leafKey }, subject: [[{ type: 'commonName', value: 'leaf' }]] }));
});

/** cert3 signs these options for the CSR with the CA and serial number 1234 */
async function sign(subject: Subject, extensions: Extension[]): Promise<string> {
  const { certificate } = await openssl.certificate.sign({
    csr,
    ca,
    serialNumber: '1234',
    subject,
    validity,
    extensions,
    ordering: 'asGiven',
  } as unknown as Parameters<typeof openssl.certificate.sign>[0]);
  return certificate;
}

describe('issued by cert3, parsed, signed again by cert3: the same certificate', () => {
  for (const each of CASES) {
    test(each.name, async () => {
      const subject = each.subject ?? [[{ type: 'commonName', value: 'leaf' }]];
      const issued = await sign(subject, each.extensions);
      const parsed: ParsedCertificate = await parseCertificate(issued);
      const options = signOptionsFrom(parsed);
      // every extension cert3 issued comes back typed, except one given raw
      assert.deepEqual(
        parsed.extensions.map((extension) => ('name' in extension ? extension.name : extension.oid)),
        each.extensions.map((extension) => ('name' in extension ? extension.name : extension.oid)),
      );
      assert.equal(await sign(options.subject, options.extensions), issued);
    });
  }
});

// The four raw forms of ADR 0003 decision 4, from certificates built byte by byte: the parse gives the raw part,
// cert3 signs signOptionsFrom's options for the CSR with the CA, and the certificate it issues parses to the same parts
// and signs back to itself.
describe('raw forms: parsed, signed by cert3, parsed again to the same parts and signed back to the same certificate', () => {
  const otherName = element(0xa0, oid('1.2.3.4'), element(0xa0, fromHex('020105')));
  const notice = sequence(sequence(element(0x1a, Buffer.from('Org')), sequence()));
  const cases: [string, CertificateParts, (parsed: ParsedCertificate) => boolean][] = [
    [
      'an otherName value as { der } (an INTEGER)',
      { extensions: [extension('2.5.29.17', sequence(otherName))] },
      ({ extensions: [san] }) =>
        san !== undefined &&
        'names' in san &&
        san.names[0]?.type === 'otherName' &&
        'der' in san.names[0].value &&
        san.names[0].value.der === '020105',
    ],
    [
      'a named extension as { oid, critical, der } (a policy notice reference in a VisibleString)',
      {
        extensions: [
          extension(
            '2.5.29.32',
            sequence(sequence(oid('1.2.3'), sequence(sequence(oid('1.3.6.1.5.5.7.2.2'), notice)))),
          ),
        ],
      },
      ({ extensions: [policies] }) => policies !== undefined && 'oid' in policies && policies.oid === '2.5.29.32',
    ],
  ];
  for (const [label, parts, isRaw] of cases) {
    test(label, async () => {
      const parsed = await parseCertificate(certificateDer(parts));
      assert.ok(isRaw(parsed), 'the part comes back raw');
      const options = signOptionsFrom(parsed);
      const issued = await sign(options.subject, options.extensions);
      const again = await parseCertificate(issued);
      assert.deepEqual(again.subject, parsed.subject);
      assert.deepEqual(again.extensions, parsed.extensions);
      const back = signOptionsFrom(again);
      assert.equal(await sign(back.subject, back.extensions), issued);
    });
  }

  // what cert3 refuses to sign, since OpenSSL has no way to write it: signOptionsFrom gives it, and cert3 says why
  const refused: [string, CertificateParts, RegExp][] = [
    [
      'an attribute as { type, der } (a subject value in a BIT STRING)',
      { subject: name([['2.5.4.3', fromHex('03020041')]]) },
      /subject\[0\]\[0\] is given as der, which OpenSSL can't write in a name/,
    ],
    [
      "a general name as { type: 'raw', der } that OpenSSL's config has no form for (an x400Address)",
      { extensions: [extension('2.5.29.17', sequence(element(0xa3, sequence())))] },
      /extensions\[0\]\.names\[0\] is an x400Address given as der/,
    ],
    [
      "a general name as { type: 'raw', der } (an IP address of 5 octets)",
      { extensions: [extension('2.5.29.17', sequence(fromHex('87050102030405')))] },
      /extensions\[0\]\.names\[0\] is a general name given as der, which OpenSSL's config can't write/,
    ],
  ];
  for (const [label, parts, message] of refused) {
    test(`cert3 refuses ${label}`, async () => {
      const options = signOptionsFrom(await parseCertificate(certificateDer(parts)));
      await assert.rejects(sign(options.subject, options.extensions), message);
    });
  }
});
