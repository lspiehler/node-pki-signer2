// What certificate.test.ts, csr.test.ts and crl.test.ts make of a refusal: cert3's for its config, OpenSSL's by its
// string table, and signer2's by the same table (DIFFERENCES.generalNameConfig, commandLineOnly and stringTable)
import assert from 'node:assert/strict';
import type { Attribute, StringEncoding, Subject } from 'node-pki-schema';
import { Signer2Error } from '../../src/errors.ts';

export interface Refusal {
  code: string;
  message: string;
}

/** For assert.rejects: a Signer2Error with this code and message */
export const rejects = (code: string, message: RegExp) => (error: unknown) => {
  assert.ok(error instanceof Signer2Error, String(error));
  assert.equal(error.code, code, error.message);
  assert.match(error.message, message);
  return true;
};

/** The same, at this step */
export const rejectsWith =
  (code: string, step: string, message = /./) =>
  (error: unknown) => {
    rejects(code, message)(error);
    assert.equal((error as Signer2Error).step, step);
    return true;
  };

// what OpenSSL wrote when cert3 failed with OPENSSL_FAILED, kept beside the outcome so outcomes still compare by code
// and message
export const openSslErrors = new WeakMap<object, string>();

/** What the run gives, or its refusal's code and message */
export async function attempt<T>(run: () => Promise<T>): Promise<T | Refusal> {
  try {
    return await run();
  } catch (error) {
    const { code, message, stderr } = error as { code?: string; message?: string; stderr?: string };
    if (code === undefined) throw error;
    const refused = { code, message: message ?? '' };
    if (stderr !== undefined) openSslErrors.set(refused, stderr);
    return refused;
  }
}

// what OpenSSL writes when its string table refuses a subject value
export const STRING_TABLE_FAILURE = /:ASN1_mbstring_ncopy:(string too (short|long)|illegal characters):/;

const OPERATION = '^(?:(self-)?sign certificate|create CSR|create CRL): ';

// cert3's refusals of a general name OpenSSL's config can't write (DIFFERENCES.generalNameConfig), at the name's path in
// subjectAltName, nameConstraints, crlDistributionPoints or authorityInfoAccess.
// "As ASCII" is cert3's wording: OpenSSL reads a directory name one byte a character, so UTF-8 would come out as
// other characters
export const GENERAL_NAME_CONFIG = new RegExp(
  `${OPERATION}extensions\\[\\d+\\]\\.(?:(?:names|permitted|excluded)\\[\\d+\\]|points\\[\\d+\\]\\.(?:fullName|crlIssuer)\\[\\d+\\]|access\\[\\d+\\]\\.location)(?:${[
    " is a general name given as der, which OpenSSL's config can't write",
    " is an (x400Address|ediPartyName) given as der, which OpenSSL's config has no form for",
    "\\.value\\.der can't be written exactly by OpenSSL's config",
    '\\.value\\[\\d+\\]\\[\\d+\\]\\.value must be ASCII: OpenSSL reads directory names as ASCII',
    "\\.value\\[\\d+\\]\\[\\d+\\] is given as der, which OpenSSL can't write in a name",
  ].join('|')})`,
);

/** cert3's refusal of one attribute type in two string types, which its config can't write */
export const ONE_TYPE_TWO_WAYS = new RegExp(`${OPERATION}\\S+ would be written as .+, but another \\S+ asks for `);

// signer2's own refusal of a value by OpenSSL's string table (src/subject-der.ts), with the attribute's path; not
// node-pki-schema's refusals of a value its type can't hold, which cert3 gives too
export const TABLE_REFUSAL = new RegExp(
  `${OPERATION}(\\S+)\\.value (?:is \\d+ characters, and OpenSSL's string table allows |has characters \\S+ can't hold: OpenSSL writes it as )`,
);

/** The path of the attribute signer2 refuses by OpenSSL's string table, or undefined where that isn't its outcome */
export function tableRefusal(mine: object, self = false): string | undefined {
  if (!('code' in mine && 'message' in mine) || mine.code !== 'INVALID_OPTION') return undefined;
  const [, operation, path] = TABLE_REFUSAL.exec(String(mine.message)) ?? [];
  return (operation !== undefined) === self ? path : undefined;
}

/**
 * Fails unless OpenSSL's string table refuses the attribute signer2's refusal names, for the reason it gives: `issue`
 * has cert3 issue it as the whole subject, which OpenSSL writes by the same table as a directory name
 */
export async function assertTableRefuses(
  content: { stringEncoding?: StringEncoding },
  mine: object,
  self: boolean,
  issue: (changes: { subject: Subject; stringEncoding: StringEncoding }) => Promise<object>,
  label: string,
): Promise<void> {
  const path = tableRefusal(mine, self);
  assert.ok(path !== undefined && 'message' in mine, `${label}: ${JSON.stringify(mine)} is a string table refusal`);
  const attribute = path
    .split(/[.[\]]+/)
    .filter((key) => key !== '')
    .reduce<unknown>((value, key) => (value as Record<string, unknown> | undefined)?.[key], content);
  const { stringEncoding = 'default' } = content;
  const reference = await issue({ subject: [[attribute as Attribute]], stringEncoding });
  assert.equal('code' in reference ? reference.code : 'issued', 'OPENSSL_FAILED', `${label}: OpenSSL refuses ${path}`);
  assert.match(
    openSslErrors.get(reference) ?? '',
    String(mine.message).includes(' characters, and ') ? /:string too (short|long):/ : /:illegal characters:/,
    `${label}: OpenSSL refuses ${path} for signer2's reason`,
  );
}
