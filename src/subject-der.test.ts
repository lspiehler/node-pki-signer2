import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import type { Attribute, StringEncoding } from 'node-pki-schema';
import { Signer2Error } from './errors.ts';
import { subjectDer } from './subject-der.ts';

/** The string tag and value of a one-attribute subject */
function written(attribute: Attribute, stringEncoding: StringEncoding = 'default'): [number, string] {
  const der = Buffer.from(subjectDer('test', [[attribute]], ['subject[0]'], stringEncoding));
  // SEQUENCE { SET { SEQUENCE { OID, value } } }: the value is the last element
  const oidLength = der[7] ?? 0;
  const value = der.subarray(8 + oidLength);
  return [value[0] ?? 0, value.subarray(2).toString('hex')];
}

const refusal = (pattern: RegExp) => (error: unknown) =>
  error instanceof Signer2Error && error.code === 'INVALID_OPTION' && pattern.test(error.message);

describe('subject DER', () => {
  test("OpenSSL's string table for the types node-pki-schema has no name for", () => {
    const tag = (type: string, value: string, encoding?: StringEncoding) => written({ type, value }, encoding)[0];
    assert.equal(tag('2.5.4.99', '840'), 0x12, 'NumericString');
    assert.equal(tag('1.2.643.3.131.1.1', '1234 5678'), 0x12);
    assert.equal(tag('2.5.4.98', 'USA'), 0x13, 'PrintableString, whatever the string mask');
    assert.equal(tag('1.2.840.113549.1.9.20', 'name'), 0x1e, 'BMPString');
    assert.equal(tag('2.5.4.100', 'a.example'), 0x0c);
    assert.equal(tag('2.5.4.100', 'a.example', 'printableWherePossible'), 0x0c, 'UTF8String, whatever the mask');
    assert.equal(tag('2.5.4.41', 'n'), 0x0c);
    assert.equal(tag('2.5.4.41', 'n', 'printableWherePossible'), 0x13, 'the mask applies');
    assert.equal(tag('1.2.840.113549.1.9.7', 'n_', 'printableWherePossible'), 0x0c, 'IA5String is outside the mask');
    assert.equal(tag('1.2.3.4', 'x'), 0x0c);
    assert.equal(tag('1.2.3.4', 'x', 'printableWherePossible'), 0x13);
    assert.deepEqual(written({ type: '1.2.840.113549.1.9.20', value: 'Ü' }), [0x1e, '00dc']);
  });

  test('an encoding of its own wins, within the table’s sizes', () => {
    assert.equal(written({ type: '2.5.4.99', value: '840', encoding: 'utf8' })[0], 0x0c);
    assert.equal(written({ type: '1.2.3.4', value: 'x', encoding: 'ia5' })[0], 0x16);
    assert.throws(
      () => written({ type: '2.5.4.99', value: '8400', encoding: 'utf8' }),
      refusal(/subject\[0\]\[0\]\.value is 4 characters, and OpenSSL's string table allows exactly 3 for 2\.5\.4\.99/),
    );
  });

  test("refuses what OpenSSL's string table refuses", () => {
    assert.throws(() => written({ type: '1.2.643.100.3', value: '123456789012' }), refusal(/allows 1 to 11/));
    assert.throws(() => written({ type: '2.5.4.99', value: '8a0' }), refusal(/NumericString \(digits and space\)/));
    assert.throws(() => written({ type: '1.3.6.1.4.1.311.17.1', value: '😀' }), refusal(/BMPString/));
  });

  test('named types follow node-pki-schema', () => {
    assert.equal(written({ type: 'countryName', value: 'US' })[0], 0x13);
    assert.equal(written({ type: 'emailAddress', value: 'a@b' })[0], 0x16);
    assert.equal(written({ type: 'title', value: 'ab' }, 'printableWherePossible')[0], 0x13);
    assert.equal(written({ type: 'title', value: 'a_b' }, 'printableWherePossible')[0], 0x0c);
    assert.equal(written({ type: 'commonName', value: 'ab', encoding: 'ia5' })[0], 0x16);
  });

  test('a value given as DER is written byte for byte, and an RDN is sorted by the encodings, shorter first', () => {
    const der = subjectDer(
      'test',
      [
        [
          { type: 'title', value: 'b' },
          { type: 'commonName', der: '1e020041' },
        ],
      ],
      ['subject[0]'],
      'default',
    );
    assert.equal(Buffer.from(der).toString('hex'), '3017' + '3115' + '3008060355040c0c0162' + '300906035504031e020041');
  });
});
