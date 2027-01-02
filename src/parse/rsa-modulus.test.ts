import assert from 'node:assert/strict';
import { createPublicKey } from 'node:crypto';
import { describe, test } from 'node:test';
import { certificateDer, csrDer, derToPem } from '../../test/parse/helpers.ts';
import { element } from './der.ts';
import { parseCertificate, parseCsr } from './read.ts';
import { rsaModulusBits } from './rsa-modulus.ts';

const fromHex = (hex: string) => Buffer.from(hex, 'hex');

const ALGORITHMS = {
  rsaEncryption: '300d06092a864886f70d0101010500',
  'X.500 rsa': '3008060455080101' + '0500',
  'RSASSA-PSS': '300b06092a864886f70d01010a',
  // restricted to SHA-256, MGF1 SHA-256, 32 octets of salt and trailer field 2, which OpenSSL loads and can't write
  'RSASSA-PSS with trailer field 2':
    '304606092a864886f70d01010a3039a00f300d06096086480165030402010500a11c301a06092a864886f70d010108300d06096086480165030402010500a203020120a303020102',
};
const MODULI = {
  '2048 bits': `00${'c5'.repeat(256)}`,
  '2047 bits': '7f'.repeat(256),
  '2049 bits': `01${'ff'.repeat(256)}`,
  'no sign octet': 'c5'.repeat(256),
  'leading zeros': `000000${'c5'.repeat(128)}`,
  one: '01',
  zero: '00',
  empty: '',
};

const keyInfo = (algorithm: string, modulus: string, exponent = '010001') => {
  const rsaKey = element(0x30, element(0x02, fromHex(modulus)), element(0x02, fromHex(exponent)));
  return element(0x30, fromHex(algorithm), element(0x03, Uint8Array.of(0), rsaKey));
};

const load = (spki: Uint8Array) => createPublicKey({ key: Buffer.from(spki), format: 'der', type: 'spki' });

describe('rsaModulusBits', () => {
  for (const [name, algorithm] of Object.entries(ALGORITHMS)) {
    test(`${name}: node:crypto's modulusLength`, () => {
      for (const [size, modulus] of Object.entries(MODULI)) {
        const spki = keyInfo(algorithm, modulus);
        const key = load(spki);
        assert.equal(rsaModulusBits(key, spki), key.asymmetricKeyDetails?.modulusLength, size);
      }
    });

    test(`${name}: never asks for asymmetricKeyDetails, whose time grows with the square of the exponent's length`, (t) => {
      const spki = keyInfo(algorithm, MODULI['2048 bits'], '7f'.repeat(1000));
      const key = load(spki);
      const details = t.mock.getter(Object.getPrototypeOf(key) as typeof key, 'asymmetricKeyDetails');
      assert.equal(rsaModulusBits(key, spki), 2048);
      assert.equal(details.mock.callCount(), 0);
    });

    test(`${name}: nor do parseCertificate and parseCsr`, async (t) => {
      const spki = keyInfo(algorithm, MODULI['2048 bits'], '7f'.repeat(1000));
      const key = load(spki);
      const details = t.mock.getter(Object.getPrototypeOf(key) as typeof key, 'asymmetricKeyDetails');
      for (const { publicKey } of [
        await parseCertificate(derToPem(certificateDer({ spki }), 'CERTIFICATE')),
        await parseCsr(derToPem(csrDer({ spki, attributes: [] }), 'CERTIFICATE REQUEST')),
      ]) {
        // a key by X.500's identifier is read as 'other', without a size
        assert.equal('bits' in publicKey && publicKey.bits, name !== 'X.500 rsa' && 2048);
      }
      assert.equal(details.mock.callCount(), 0);
    });
  }
});
