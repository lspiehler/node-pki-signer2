import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { Signer2Error } from './errors.ts';
import { checkPkcs11Uri } from './pkcs11-uri.ts';

const check = (uri: string) => checkPkcs11Uri('step', 'uri', uri);

describe('PKCS#11 URIs', () => {
  test('reads the path attribute values percent-decoded, and keeps the exact string', () => {
    const uri = 'pkcs11:token=My%20CA;id=%01%ff;object=ca;type=private;serial=12ab';
    const { uri: same, attributes } = check(uri);
    assert.equal(same, uri);
    assert.equal(attributes.get('token')?.toString(), 'My CA');
    assert.deepEqual([...(attributes.get('id') ?? [])], [1, 255]);
    assert.equal(attributes.get('object')?.toString(), 'ca');
    assert.equal(attributes.get('serial')?.toString(), '12ab');
  });

  test('reads what names a slot, and values as long as the token has room for', () => {
    const { attributes } = check('pkcs11:slot-id=1853187384;slot-description=Reader%200;slot-manufacturer=Yubico');
    assert.equal(attributes.get('slot-id')?.toString(), '1853187384');
    assert.equal(attributes.get('slot-description')?.toString(), 'Reader 0');
    assert.equal(attributes.get('slot-manufacturer')?.toString(), 'Yubico');
    for (const id of ['0', '4294967294'])
      assert.equal(check(`pkcs11:slot-id=${id}`).attributes.get('slot-id')?.toString(), id);
    check(`pkcs11:token=${'é'.repeat(16)};serial=${'0'.repeat(16)};slot-description=${'d'.repeat(64)}`);
    assert.equal(check('pkcs11:token=').attributes.get('token')?.length, 0);
  });

  test('takes UTF-8 text outside escapes whole, characters beyond the BMP included', () => {
    assert.equal(check('pkcs11:token=CA 🔑').attributes.get('token')?.toString('utf8'), 'CA 🔑');
  });

  test('refuses queries, fragments, unknown and repeated attributes, bad escapes and other object types', () => {
    const refusals: [string, RegExp][] = [
      ['token=ca', /doesn't start with pkcs11:/],
      ['pkcs11:token=ca?pin-value=1', /holds '\?', which starts a query or fragment/],
      ['pkcs11:token=ca&x=1', /holds '&'/],
      ['pkcs11:token=ca#x', /holds '#'/],
      ['pkcs11:token=ca;pin-value=1', /holds an attribute signer2 doesn't take/],
      ['pkcs11:token=ca;module-name=x', /holds an attribute signer2 doesn't take/],
      ['pkcs11:token=ca;x-custom=1', /holds an attribute signer2 doesn't take/],
      // names only as plain lower-case text, which pkcs11-provider reads the same way
      ['pkcs11:TOKEN=ca', /each name in lower case without % escapes/],
      ['pkcs11:token=ca;ID=%01', /each name in lower case without % escapes/],
      ['pkcs11:%74oken=ca', /each name in lower case without % escapes/],
      // the module is an option of its own
      ['pkcs11:library-manufacturer=x;token=ca', /holds an attribute signer2 doesn't take/],
      ['pkcs11:library-description=x;token=ca', /holds an attribute signer2 doesn't take/],
      ['pkcs11:library-version=3.0;token=ca', /holds an attribute signer2 doesn't take/],
      // pkcs11-provider takes 01, +1 and ' 1' for 1, nothing for 0, and -1 and 2^64-1 for every slot
      ...['01', '+1', ' 1', '1 ', '', '-1', '%31', '0x1', '1.0', '18446744073709551615', '9'.repeat(30)].map(
        (id): [string, RegExp] => [`pkcs11:slot-id=${id}`, /has a slot-id that isn't a slot's number/],
      ),
      // it compares only what fits the token's field, so these would match a token there
      [`pkcs11:serial=${'1'.repeat(17)}`, /gives serial more than the 16 bytes/],
      [`pkcs11:model=${'1'.repeat(17)}`, /gives model more than the 16 bytes/],
      [`pkcs11:token=${'é'.repeat(16)}x`, /gives token more than the 32 bytes/],
      [`pkcs11:manufacturer=${'1'.repeat(33)}`, /gives manufacturer more than the 32 bytes/],
      [`pkcs11:slot-manufacturer=${'1'.repeat(33)}`, /gives slot-manufacturer more than the 32 bytes/],
      [`pkcs11:slot-description=${'1'.repeat(65)}`, /gives slot-description more than the 64 bytes/],
      ['pkcs11:token=ca%00', /has text in token that isn't UTF-8, or holds a NUL character/],
      ['pkcs11:object=ca%ff', /has text in object that isn't UTF-8, or holds a NUL character/],
      ['pkcs11:token=ca;token=other', /names token twice/],
      ['pkcs11:token', /attribute without a value/],
      ['pkcs11:token=ca;id=', /has nothing in id; give the key's, or leave id out/],
      ['pkcs11:object=;id=%01', /has nothing in object/],
      ['pkcs11:=ca', /attribute without a value/],
      ['pkcs11:token=c%a', /% that isn't followed by two hex digits/],
      ['pkcs11:token=ca;type=public', /names a public object; a key signs with type=private/],
    ];
    for (const [uri, message] of refusals) {
      assert.throws(
        () => check(uri),
        (error) => error instanceof Signer2Error && error.code === 'INVALID_OPTION' && message.test(error.message),
        uri,
      );
    }
  });
});
