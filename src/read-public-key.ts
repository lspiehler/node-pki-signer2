// The public key a token or KMS gives for a key signer2 can't read, for csr.create and selfSign, which have no certificate
// to take it from (ADR 0007). Every signature is then verified with it, so a public key that isn't the private key's makes
// no CSR and no certificate.
import { createPublicKey, type KeyObject } from 'node:crypto';
import { SIGNING_CURVE_OIDS, errorCode } from 'node-pki-schema/internal';
import { Signer2Error } from './errors.ts';

/**
 * UNSUPPORTED for a key the backend read and signer2 can't sign with: another backend would read the same key, so none
 * is tried, where any other UNSUPPORTED gives way to the next (key-reference.ts)
 */
export class UnusableKey extends Signer2Error {
  constructor(step: string, message: string) {
    super('UNSUPPORTED', step, message);
  }
}

/**
 * The key `load` makes of what the backend gave, an EC key with its curve by name: pkcs11-provider writes the curve's
 * numbers, which OpenSSL would keep in the CSR. An EC key on a curve node-pki-schema doesn't take from a PEM key is
 * refused here too.
 */
export function readPublicKey(step: string, load: () => KeyObject): KeyObject {
  let publicKey: KeyObject;
  try {
    publicKey = load();
  } catch (error) {
    // the backend's own refusal of what the token gave
    if (error instanceof Signer2Error) throw error;
    throw new Signer2Error(
      'KEY_BACKEND_FAILED',
      step,
      `node:crypto couldn't read the public key it gave (${errorCode(error)}); check the key`,
    );
  }
  if (publicKey.asymmetricKeyType !== 'ec') return publicKey;
  const named = withNamedCurve(publicKey);
  if (named !== undefined) return named;
  throw new UnusableKey(
    step,
    `the key is an EC key on ${publicKey.asymmetricKeyDetails?.namedCurve ?? 'a curve without a name'}, which can't be used here; use a key on P-256, P-384 or P-521`,
  );
}

/** The EC key written with its curve's name, or undefined where the curve isn't one a PEM key may have */
function withNamedCurve(publicKey: KeyObject): KeyObject | undefined {
  try {
    // a JWK names the curve, whatever the key's own encoding does
    const jwk = publicKey.export({ format: 'jwk' });
    return Object.hasOwn(SIGNING_CURVE_OIDS, String(jwk.crv))
      ? createPublicKey({ key: jwk, format: 'jwk' })
      : undefined;
  } catch {
    // node:crypto writes no JWK for a curve it has no JWK name for, one without a name included
    return undefined;
  }
}
