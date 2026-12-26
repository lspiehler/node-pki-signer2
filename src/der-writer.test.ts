import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, verify } from 'node:crypto';
import { describe, test } from 'node:test';
import { ecdsaSignature, element, integer, oid, setOf, time } from './der-writer.ts';

const hexOf = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex');

describe('DER writer', () => {
  test('lengths: the short form below 128, then as few octets as needed', () => {
    for (const [size, header] of [
      [0, '0400'],
      [127, '047f'],
      [128, '048180'],
      [255, '0481ff'],
      [256, '04820100'],
      [65536, '0483010000'],
    ] as const) {
      assert.equal(hexOf(element(0x04, new Uint8Array(size))).slice(0, header.length), header);
    }
  });

  test('a SET OF sorts its elements as OpenSSL does, a shorter one first when it starts the longer one', () => {
    const items = ['0c0162', '0c0161', '0c026161', '130161'].map((item) => Buffer.from(item, 'hex'));
    assert.equal(hexOf(setOf(items)), '310d0c01610c0162' + '0c026161130161');
    const prefix = [Buffer.from('3003020100', 'hex'), Buffer.from('300302', 'hex')];
    assert.equal(hexOf(setOf(prefix)), '3108300302' + '3003020100');
  });

  test('integers: the fewest octets, a zero octet before a high bit', () => {
    for (const [value, der] of [
      [0, '020100'],
      [127, '02017f'],
      [128, '02020080'],
      [256, '02020100'],
      [2 ** 40 + 255, '0206010000000ff'.replace('0ff', '00ff')],
    ] as const) {
      assert.equal(hexOf(integer(value)), der);
    }
  });

  test('an ECDSA signature: r and s in the fewest octets, a zero octet before a high bit', () => {
    for (const [r, s, der] of [
      ['12345678', '01020304', '300c' + '020412345678' + '020401020304'],
      // zeros in front go, one or many, in r, in s and in both
      ['00345678', '01020304', '300b' + '0203345678' + '020401020304'],
      ['12345678', '00000004', '3009' + '020412345678' + '020104'],
      ['00000001', '00000002', '3006' + '020101' + '020102'],
      // a high bit gets a zero octet, also once the zeros in front of it are gone
      ['ff345678', '80000000', '300e' + '020500ff345678' + '02050080000000'],
      ['00ff5678', '00000080', '300a' + '020400ff5678' + '02020080'],
      ['00000000', '00000000', '3006' + '020100' + '020100'],
    ] as const) {
      assert.equal(hexOf(ecdsaSignature(Buffer.from(r + s, 'hex'))), der, `r ${r}, s ${s}`);
    }
    // P-521: the SEQUENCE's length takes two octets
    const wide = Buffer.alloc(132, 0x01);
    assert.equal(hexOf(ecdsaSignature(wide)), `308188${`0242${'01'.repeat(66)}`.repeat(2)}`);
  });

  test('an ECDSA signature as node:crypto gives r and s verifies once written as DER', () => {
    const data = Buffer.from('signed');
    for (const namedCurve of ['prime256v1', 'secp384r1', 'secp521r1']) {
      const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve });
      for (let i = 0; i < 20; i++) {
        const raw = sign('sha256', data, { key: privateKey, dsaEncoding: 'ieee-p1363' });
        assert.ok(verify('sha256', data, publicKey, ecdsaSignature(raw)), `${namedCurve}: ${hexOf(raw)}`);
      }
    }
  });

  test('times: UTCTime from 1950 to 2049, GeneralizedTime otherwise', () => {
    assert.equal(Buffer.from(time('19491231235959Z')).toString('latin1').slice(2), '19491231235959Z');
    assert.equal(time('19491231235959Z')[0], 0x18);
    assert.equal(Buffer.from(time('19500101000000Z')).toString('latin1').slice(2), '500101000000Z');
    assert.equal(time('20491231235959Z')[0], 0x17);
    assert.equal(time('20500101000000Z')[0], 0x18);
  });

  test('object identifiers, large arcs included', () => {
    assert.equal(hexOf(oid('2.5.4.3')), '0603550403');
    assert.equal(hexOf(oid('2.999.1')), '0603883701');
    assert.equal(hexOf(oid('1.2.99999999999999999999999.5')), '060d2ad4da82e3f8a9afb3ffff7f05');
  });
});
