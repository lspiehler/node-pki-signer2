// RFC 7512 PKCS#11 URIs, read once and strictly. openssl gets the URI as an argument, where a secret must never go,
// and pkcs11-provider takes attributes after ';', '?' and '&' alike, so only the path attributes that name a token
// and a key are allowed: no query, no fragment, never a PIN or a module.
import { isUtf8 } from 'node:buffer';
import { Signer2Error } from './errors.ts';

/**
 * The path attributes a key's URI may hold: those that name the token, its slot and the key, which both token backends
 * match the same way. The library- attributes are left out: the module is an option of its own.
 */
export const PKCS11_URI_ATTRIBUTES: readonly string[] = [
  'token',
  'manufacturer',
  'serial',
  'model',
  'slot-id',
  'slot-description',
  'slot-manufacturer',
  'object',
  'id',
  'type',
];

/** A checked URI: the exact string to give openssl, and its attributes by lower-case name, percent-decoded */
export interface Pkcs11Uri {
  uri: string;
  attributes: ReadonlyMap<string, Buffer>;
}

const ATTRIBUTES_TEXT =
  'token, serial, manufacturer, model, slot-id, slot-description, slot-manufacturer, object, id and type';

/**
 * The octets PKCS#11 gives each text about a token or a slot. pkcs11-provider compares no more of a longer value, so
 * one would match a token that signer2 says it doesn't
 */
const FIELD_OCTETS: ReadonlyMap<string, number> = new Map([
  ['token', 32],
  ['manufacturer', 32],
  ['serial', 16],
  ['model', 16],
  ['slot-description', 64],
  ['slot-manufacturer', 32],
]);

// the largest CK_ULONG, by the size of a C long here; pkcs11-provider takes it for no slot-id at all, so for any slot
const NO_SLOT = 2n ** (process.platform === 'win32' || ['arm', 'ia32'].includes(process.arch) ? 32n : 64n) - 1n;

/** The refusal of a URI that matches several private keys: a label can be shared, such as by the versions of a key */
export const SEVERAL_KEYS =
  "more than one private key matches the PKCS#11 URI; name one with both object and id, where id is the key's CKA_ID with each byte as %XX or plain text, such as id=%01, and where several tokens match, its token with token or slot-id";

/** The refusal of a URI that matches several tokens, where the key comes with a PIN */
export const SEVERAL_TOKENS =
  "more than one token matches the PKCS#11 URI, and a PIN is never tried on a token that isn't named; tokens can share a serial number, so add token, the token's label, or slot-id where the labels are the same too";

/** Reads the URI as signer2 and pkcs11-provider both read it, refusing anything else */
export function checkPkcs11Uri(step: string, at: string, uri: string): Pkcs11Uri {
  if (!uri.startsWith('pkcs11:')) {
    throw new Signer2Error('INVALID_OPTION', step, `${at} doesn't start with pkcs11:; give an RFC 7512 URI`);
  }
  const rest = uri.slice('pkcs11:'.length);
  // pkcs11-provider reads a PIN or a module from the query, and splits it on '?' and '&' as well as ';'
  const separator = /[?&#]/.exec(rest)?.[0];
  if (separator !== undefined) {
    throw new Signer2Error(
      'INVALID_OPTION',
      step,
      `${at} holds '${separator}', which starts a query or fragment; give only the path attributes (${ATTRIBUTES_TEXT}), the PIN as its own option and the module as its own option`,
    );
  }
  const attributes = new Map<string, Buffer>();
  for (const part of rest.split(';')) {
    if (part === '') continue;
    const equals = part.indexOf('=');
    if (equals < 1) {
      throw new Signer2Error(
        'INVALID_OPTION',
        step,
        `${at} has an attribute without a value; write each as name=value`,
      );
    }
    // names as plain lower-case text: pkcs11-provider compares them as written and skips any it doesn't know, so
    // TOKEN= or %74oken= would name nothing to it and a token to a reader that decodes them
    const name = part.slice(0, equals);
    if (!PKCS11_URI_ATTRIBUTES.includes(name)) {
      // the name is never repeated: a misspelt attribute could be followed by the PIN
      throw new Signer2Error(
        'INVALID_OPTION',
        step,
        `${at} holds an attribute signer2 doesn't take; use only ${ATTRIBUTES_TEXT}, each name in lower case without % escapes, and give the PIN as its own option`,
      );
    }
    if (attributes.has(name)) {
      throw new Signer2Error('INVALID_OPTION', step, `${at} names ${name} twice; give it once`);
    }
    attributes.set(name, attributeValue(step, at, name, part.slice(equals + 1)));
  }
  const type = attributes.get('type')?.toString('latin1');
  if (type !== undefined && type !== 'private') {
    throw new Signer2Error(
      'INVALID_OPTION',
      step,
      `${at} names a ${type} object; a key signs with type=private, or leave type out`,
    );
  }
  return { uri, attributes };
}

/** One attribute's value, refused where pkcs11-provider would read or compare it otherwise */
function attributeValue(step: string, at: string, name: string, text: string): Buffer {
  const invalid = (message: string) => new Signer2Error('INVALID_OPTION', step, `${at} ${message}`);
  if (name === 'slot-id') {
    // pkcs11-provider reads it with strtoul: -1 is every slot there, nothing is slot 0, and %31 isn't 1
    if (!/^(0|[1-9]\d*)$/.test(text) || BigInt(text) >= NO_SLOT) {
      throw invalid("has a slot-id that isn't a slot's number; give it in decimal digits only, such as slot-id=1");
    }
    return Buffer.from(text);
  }
  const value = decode(step, at, text);
  // pkcs11-provider takes an empty one for an attribute that isn't there, so it would match any key
  if ((name === 'id' || name === 'object') && value.length === 0) {
    throw invalid(`has nothing in ${name}; give the key's, or leave ${name} out`);
  }
  // an id is any bytes; the others are text, which ends at a NUL there
  if (name !== 'id' && (value.includes(0) || !isUtf8(value))) {
    throw invalid(`has text in ${name} that isn't UTF-8, or holds a NUL character; give it as the token has it`);
  }
  const octets = FIELD_OCTETS.get(name);
  if (octets !== undefined && value.length > octets) {
    throw invalid(`gives ${name} more than the ${octets} bytes PKCS#11 has for it; give it as the token has it`);
  }
  return value;
}

/** Percent-decodes one part of the URI; text outside escapes is taken as UTF-8 */
function decode(step: string, at: string, text: string): Buffer {
  const bytes: Buffer[] = [];
  let i = 0;
  for (const match of text.matchAll(/%([0-9a-fA-F]{2})|%/g)) {
    if (match[1] === undefined) {
      throw new Signer2Error(
        'INVALID_OPTION',
        step,
        `${at} has a % that isn't followed by two hex digits; write it as %25`,
      );
    }
    bytes.push(Buffer.from(text.slice(i, match.index), 'utf8'), Buffer.from([parseInt(match[1], 16)]));
    i = match.index + 3;
  }
  bytes.push(Buffer.from(text.slice(i), 'utf8'));
  return Buffer.concat(bytes);
}
