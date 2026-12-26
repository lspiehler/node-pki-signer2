// cert3, the reference, installs from git and signs; the harness takes its certificate apart, signs the same
// TBSCertificate with signer2's key backends and compares the result with cert3's.
import assert from 'node:assert/strict';
import { X509Certificate, createPrivateKey, createPublicKey } from 'node:crypto';
import { describe, test } from 'node:test';
import { createOpenSSL } from 'node-openssl-cert3';
import { openSigningKey } from '../../src/index.ts';
import { assertMatchesReference, compareCertificates, isCanonicalPem } from './compare.ts';
import { assemble, signedParts, pemToDer } from './der.ts';
import { choiceFor } from './keys.ts';

const openssl = await createOpenSSL();

const flip = (bytes: Uint8Array, at: number) => {
  bytes[at] = (bytes[at] ?? 0) ^ 1;
};

const validity = { notBefore: '2026-12-24T00:00:00Z', notAfter: '2036-12-24T00:00:00Z' };

describe('cert3 reference', () => {
  for (const algorithm of [
    { algorithm: 'RSA', bits: 2048 },
    { algorithm: 'ED25519' },
    { algorithm: 'EC', curve: 'P-256' },
  ] as const) {
    test(`a self-signed ${algorithm.algorithm} certificate from cert3, signed again by signer2`, async () => {
      const { privateKey } = await openssl.key.generate(algorithm);
      const { certificate } = await openssl.certificate.selfSign({
        key: { pem: privateKey },
        subject: [[{ type: 'commonName', value: 'signer2 harness' }]],
        validity,
        serialNumber: '01',
        extensions: [{ name: 'basicConstraints', ca: true }],
      });
      assert.equal(new X509Certificate(certificate).subject, 'CN=signer2 harness');

      const issuer = createPublicKey(createPrivateKey(privateKey));
      for (const backend of process.platform === 'win32' ? ['software'] : ['software', 'openssl']) {
        const key = await openSigningKey('test', 'key', { pem: privateKey }, { backends: [backend as 'software'] });
        const choice = choiceFor(createPrivateKey(privateKey), {});
        const parts = signedParts(pemToDer(certificate));
        const candidate = assemble({ ...parts, signature: await key.sign(parts.tbs, choice) });
        assertMatchesReference(certificate, candidate, issuer, choice);
      }
    });
  }

  test('the comparison sees a changed TBSCertificate and a wrong signature', async () => {
    const { privateKey } = await openssl.key.generate({ algorithm: 'ED25519' });
    const { certificate } = await openssl.certificate.selfSign({
      key: { pem: privateKey },
      subject: [[{ type: 'commonName', value: 'signer2 harness' }]],
      validity,
    });
    const issuer = createPublicKey(createPrivateKey(privateKey));
    const parts = signedParts(pemToDer(certificate));
    const tbs = new Uint8Array(parts.tbs);
    flip(tbs, tbs.length - 1);
    const changed = compareCertificates(certificate, assemble({ ...parts, tbs }), issuer);
    assert.deepEqual(changed, { sameTbs: false, identical: false, verifies: false, sameAlgorithm: true, framed: true });
    const signature = new Uint8Array(parts.signature);
    flip(signature, 0);
    const wrong = compareCertificates(certificate, assemble({ ...parts, signature }), issuer);
    assert.deepEqual(wrong, { sameTbs: true, identical: false, verifies: false, sameAlgorithm: true, framed: true });
    assert.deepEqual(compareCertificates(certificate, certificate, issuer), {
      sameTbs: true,
      identical: true,
      verifies: true,
      sameAlgorithm: true,
      framed: true,
    });
    // an outer algorithm that isn't the TBSCertificate's (Ed448 for Ed25519)
    const algorithm = new Uint8Array(parts.algorithm);
    flip(algorithm, algorithm.length - 1);
    const swapped = compareCertificates(certificate, assemble({ ...parts, algorithm }), issuer);
    assert.equal(swapped.sameAlgorithm, false);
    // cert3's framing, and what differs from it
    assert.ok(isCanonicalPem(certificate));
    assert.equal(compareCertificates(certificate, certificate.replaceAll('\n', '\r\n'), issuer).framed, false);
    assert.equal(compareCertificates(certificate, `${certificate}${certificate}`, issuer).framed, false);
  });
});
