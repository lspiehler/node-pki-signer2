// node-pki-signer2's reader and node-openssl-cert3's (cert3 ADR 0008) read alike: both refuse an input with
// the same code, or both read it to deepEqual results, except for the differences cross.ts lists, each with its reason.
// Every input parse.test.ts, pem.test.ts and name-values.test.ts build is checked there (the name values in a
// certificate's subject and issuer, a CSR's subject, and a directory name in a subjectAltName, an authorityInfoAccess
// location, a crlDistributionPoints fullName and crlIssuer, in a certificate and a CSR's request, and a nameConstraints
// permitted and excluded subtree), and every input of one pem-fuzz.test.ts seed. Here: the fixtures both repositories
// hold (test/parse/corpus/ is the same files as cert3's test/fixtures/certificates and csrs) and the damaged inputs that
// once told the readers apart (fixtures/cross-reader-mutants.jsonl), each in PEM and, for a certificate, in DER.
import assert from 'node:assert/strict';
import { readFile, readdir } from 'node:fs/promises';
import { after, describe, test } from 'node:test';
import { assertReadAlike, crossDifference, crossSummary, type ReaderKind } from './cross.ts';
import { parseCertificate } from '../../src/parse/read.ts';
import { derToPem, encryptedPem, fromHex, hex, pemToDer } from './helpers.ts';

const LABELS: Record<ReaderKind, string> = { certificate: 'CERTIFICATE', csr: 'CERTIFICATE REQUEST' };

describe('cross-reader: node-pki-signer2 and node-openssl-cert3 read alike', () => {
  test('the fixtures of both repositories, as PEM and as DER', async () => {
    const corpus = new URL('corpus/', import.meta.url);
    const files = (await readdir(corpus)).filter((file) => /^(certificate|csr)-.*\.pem$/.test(file));
    assert.ok(files.length >= 8, 'the fixtures are there');
    for (const file of files) {
      const pem = await readFile(new URL(file, corpus), 'utf8');
      const kind: ReaderKind = file.startsWith('csr') ? 'csr' : 'certificate';
      await assertReadAlike(kind, pem, file);
      if (kind === 'certificate') await assertReadAlike(kind, pemToDer(pem), `${file} as DER`);
    }
  });

  test('the inputs that once told the readers apart', async () => {
    const text = await readFile(new URL('fixtures/cross-reader-mutants.jsonl', import.meta.url), 'utf8');
    const inputs = text
      .trim()
      .split('\n')
      .map((line) => JSON.parse(line) as { label: string; kind: ReaderKind; hex: string });
    assert.ok(inputs.length >= 20, 'the inputs are there');
    const wrong: string[] = [];
    for (const { label, kind, hex: sent } of inputs) {
      const der = fromHex(sent);
      for (const input of kind === 'csr' ? [derToPem(der, LABELS[kind])] : [derToPem(der, LABELS[kind]), der]) {
        const difference = await crossDifference(kind, input);
        if (difference !== undefined) wrong.push(`${label}: ${difference}`);
      }
    }
    assert.deepEqual(wrong, []);
  });

  test('Ed448 signatures, which both type since they pin the same node-pki-schema', async () => {
    const ed25519 = pemToDer(await readFile(new URL('corpus/certificate-ed25519.pem', import.meta.url), 'utf8'));
    // both signature algorithms become Ed448; the key's own, which its 32 octets follow, stays
    const der = fromHex(hex(ed25519).replace(/300506032b6570(?!0321)/g, '300506032b6571'));
    await assertReadAlike('certificate', der);
    const { signatureAlgorithm } = await parseCertificate(der);
    assert.deepEqual(signatureAlgorithm, { scheme: 'pure', algorithm: 'ED448' });
  });

  // openssl x509 -passin pass: decrypts a certificate block encrypted with the empty pass phrase, and cert3 runs it so
  test('certificate blocks encrypted with the empty pass phrase, alone and before another', async () => {
    const corpus = new URL('corpus/', import.meta.url);
    const [encrypted = '', plain = ''] = await Promise.all(
      ['certificate-ec.pem', 'certificate-rsa.pem'].map((file) => readFile(new URL(file, corpus), 'utf8')),
    );
    const der = pemToDer(encrypted);
    const IV = '00112233445566778899AABBCCDDEEFF';
    const inputs: [string, string, 'encrypted' | 'plain'][] = [
      ['alone', encryptedPem(der, 'CERTIFICATE', ''), 'encrypted'],
      ['then a plain certificate', encryptedPem(der, 'CERTIFICATE', '') + plain, 'encrypted'],
      ['with a pass phrase, then a plain certificate', encryptedPem(der, 'CERTIFICATE', 'x') + plain, 'plain'],
      [
        'as a TRUSTED CERTIFICATE, then a plain certificate',
        encryptedPem(der, 'TRUSTED CERTIFICATE', '') + plain,
        'encrypted',
      ],
      [
        'its cipher named in lower case, then a plain certificate',
        encryptedPem(der, 'CERTIFICATE', '', { dekInfo: `aes-128-cbc,${IV}` }) + plain,
        'encrypted',
      ],
    ];
    for (const [label, input, read] of inputs) {
      await assertReadAlike('certificate', input, label);
      const expected = await parseCertificate(read === 'encrypted' ? encrypted : plain);
      assert.deepEqual(await parseCertificate(input), expected, label);
    }
  });

  after(() => {
    process.stdout.write(`# ${crossSummary()}\n`);
  });
});
