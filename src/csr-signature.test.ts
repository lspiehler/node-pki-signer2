// Each check of the RSASSA-PSS decision on its own. In certificate.sign node:crypto refuses some of these first (a key
// it can't load, a hash or salt length a restricted key won't verify with), so the differential tests can't tell
// whether signer2's own check is there; these do. The differential tests compare each with OpenSSL.
import assert from 'node:assert/strict';
import { createPublicKey, generateKeyPairSync, type KeyObject } from 'node:crypto';
import { describe, test } from 'node:test';
import { csrSignature, type CsrKey } from './csr-signature.ts';
import { element, oidContent } from './parse/der.ts';

const NIST = '2.16.840.1.101.3.4';
const SHA1 = '1.3.14.3.2.26';
const SHA256 = `${NIST}.2.1`;
const SHA384 = `${NIST}.2.2`;
const SHA3_256 = `${NIST}.2.8`;
const MD5 = '1.2.840.113549.2.5';
const PSS = '1.2.840.113549.1.1.10';

const oid = (dotted: string) => element(0x06, oidContent(dotted));
const integer = (hex: string) => element(0x02, Buffer.from(hex, 'hex'));
const salt = (value: number) => integer(value.toString(16).padStart(value > 0x7f ? 4 : 2, '0'));

interface Parts {
  hash?: string;
  mgf?: string;
  salt?: Uint8Array;
}

/** RSASSA-PSS-params from their parts */
function parameters({ hash, mgf, salt: saltLength }: Parts): Uint8Array {
  return element(
    0x30,
    ...(hash === undefined ? [] : [element(0xa0, element(0x30, oid(hash)))]),
    ...(mgf === undefined ? [] : [element(0xa1, element(0x30, oid('1.2.840.113549.1.1.8'), element(0x30, oid(mgf))))]),
    ...(saltLength === undefined ? [] : [element(0xa2, saltLength)]),
  );
}

const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey;
const rsaPss = generateKeyPairSync('rsa-pss', { modulusLength: 2048 }).publicKey;
// a modulus of 8n + 1 bits leaves one octet less salt (rsa_check_parameters). node:crypto makes none, so this is a
// public key by hand: a 2049-bit odd modulus, which loading doesn't check further
const rsaPss2049 = createPublicKey({
  key: Buffer.from(
    element(
      0x30,
      element(0x30, oid(PSS)),
      element(
        0x03,
        Uint8Array.of(0),
        element(0x30, element(0x02, Uint8Array.of(1), Buffer.alloc(256, 0xff)), integer('010001')),
      ),
    ),
  ),
  format: 'der',
  type: 'spki',
});

const spkiOf = (key: KeyObject) => key.export({ format: 'der', type: 'spki' });

/** An RSA-PSS key restricted as these parts say, or an RSA-PSS key with these raw parameters */
const restricted = (restriction: Parts | Uint8Array, publicKey: KeyObject = rsaPss): CsrKey => ({
  publicKey,
  spki: spkiOf(publicKey),
  algorithm: { oid: PSS, parameters: restriction instanceof Uint8Array ? restriction : parameters(restriction) },
});

/** What signer2 decides for a CSR signed with RSASSA-PSS with these parts, by this key */
const decide = (key: CsrKey, parts: Parts) =>
  csrSignature({ scheme: 'other', oid: PSS, parameters: Buffer.from(parameters(parts)).toString('hex') }, key).kind;

const sha256Pss = { hash: SHA256, mgf: SHA256, salt: salt(32) };

describe('RSASSA-PSS, decided as OpenSSL decides it', () => {
  test("a key restricted to a hash takes only that hash (node:crypto's verify refuses another first)", () => {
    const key = restricted(sha256Pss);
    assert.equal(decide(key, sha256Pss), 'check');
    assert.equal(decide(key, { ...sha256Pss, hash: SHA384 }), 'not verified');
  });

  test("a restricted key's size never comes from asymmetricKeyDetails, whose time grows with its exponent", (t) => {
    const key = restricted(sha256Pss);
    const prototype = Object.getPrototypeOf(key.publicKey) as KeyObject;
    const details = t.mock.getter(prototype, 'asymmetricKeyDetails');
    assert.equal(decide(key, sha256Pss), 'check');
    assert.equal(details.mock.callCount(), 0);
  });

  test('a key restricted to a salt length takes no shorter one (node:crypto refuses it first)', () => {
    const key = restricted(sha256Pss);
    assert.equal(decide(key, { ...sha256Pss, salt: salt(40) }), 'check');
    assert.equal(decide(key, { ...sha256Pss, salt: salt(20) }), 'not verified');
  });

  test("a key restricted to MGF1 with another hash is checked when the CSR names it: node:crypto uses the key's", () => {
    const key = restricted({ hash: SHA256, mgf: SHA1, salt: salt(20) });
    assert.equal(decide(key, { hash: SHA256, mgf: SHA1 }), 'check');
    assert.equal(decide(key, { hash: SHA256, mgf: SHA256 }), 'not verified');
  });

  test("a restriction OpenSSL can't decode refuses the key, not unrestricted (node:crypto can't load it first)", () => {
    for (const raw of ['0500', '3003020100', '3006a1043002060a']) {
      assert.equal(decide(restricted(Buffer.from(raw, 'hex')), sha256Pss), 'not verified', raw);
    }
  });

  test('a restriction to a hash outside SHA-1 and SHA-2 refuses the key, its MGF1 hash too (node:crypto refuses it first)', () => {
    for (const hash of [SHA3_256, MD5]) {
      const parts = { hash, mgf: SHA256, salt: salt(20) };
      assert.equal(decide(restricted(parts), parts), 'not verified', hash);
      const mgfOnly = { hash: SHA256, mgf: hash, salt: salt(20) };
      assert.equal(decide(restricted(mgfOnly), mgfOnly), 'not verified', `MGF1 ${hash}`);
    }
  });

  test('a restriction to a salt length up to what the key leaves beside the hash, and no more', () => {
    // 2048 bits: 256 octets, less 32 for SHA-256; no signature has so much salt, so this is OpenSSL's bound only
    const at = (saltLength: number, publicKey?: KeyObject) =>
      decide(restricted({ hash: SHA256, mgf: SHA256, salt: salt(saltLength) }, publicKey), {
        hash: SHA256,
        mgf: SHA256,
        salt: salt(saltLength),
      });
    assert.equal(at(224), 'check');
    assert.equal(at(225), 'not verified');
    // 2049 bits: 257 octets, less 32, less 1
    assert.equal(at(224, rsaPss2049), 'check');
    assert.equal(at(225, rsaPss2049), 'not verified');
  });

  test('a negative salt length refuses, in the CSR and in the restriction (node:crypto refuses the CSR one first)', () => {
    assert.equal(
      decide(
        { publicKey: rsa, spki: spkiOf(rsa), algorithm: { oid: '1.2.840.113549.1.1.1', parameters: undefined } },
        { ...sha256Pss, salt: integer('ff') },
      ),
      'not verified',
    );
    assert.equal(decide(restricted({ ...sha256Pss, salt: integer('ff') }), sha256Pss), 'not verified');
  });

  test("an RSA key by X.500's identifier (2.5.8.1.1) is an RSA key, as OpenSSL loads it", () => {
    const key = { publicKey: rsa, spki: spkiOf(rsa), algorithm: { oid: '2.5.8.1.1', parameters: undefined } };
    assert.equal(decide(key, sha256Pss), 'check');
    assert.equal(decide(key, { ...sha256Pss, mgf: SHA1 }), 'not checked');
  });
});
