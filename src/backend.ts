// What every backend's sign does around its own signature, in one place: refuse a choice that doesn't fit the key,
// stop on an aborted signal, and verify what any backend but software returns (ADR 0002).
import type { KeyObject } from 'node:crypto';
import { HASHES, type SignatureChoice } from 'node-pki-schema';
import { checkFields, checkSignal } from 'node-pki-schema/internal';
import { stopIfAborted } from './aborted.ts';
import { Signer2Error, withSigner2Errors } from './errors.ts';
import { checkedSignature, type NodeSignature } from './signature.ts';
import type { Backend, SignCallOptions, SigningKey } from './signing-key.ts';

export interface BackendKey {
  backend: Backend;
  publicKey: KeyObject;
  /** the backend's own signature, made after the checks below */
  sign(data: Uint8Array, choice: SignatureChoice, signal: AbortSignal | undefined): Promise<Uint8Array>;
  /** for every backend but software: the fix a SIGNATURE_MISMATCH message ends with */
  verify?: { fix: string };
}

/** The SigningKey around a backend's own signature */
export function signingKey(key: BackendKey): SigningKey {
  return {
    backend: key.backend,
    publicKey: key.publicKey,
    sign: withSigner2Errors(async (data: Uint8Array, given: SignatureChoice, options: SignCallOptions = {}) => {
      const step = `sign with ${key.backend}`;
      const { choice, signal } = checkSignArguments(step, data, given, options);
      checkChoiceFits(choice, key.publicKey);
      stopIfAborted(step, signal);
      const signature = await key.sign(data, choice, signal);
      const checked =
        key.verify === undefined
          ? signature
          : await checkedSignature(key.backend, data, signature, choice, key.publicKey, key.verify.fix);
      // a signal aborted while a backend that can't be stopped signed, or while the signature was verified
      stopIfAborted(step, signal);
      return checked;
    }),
  };
}

const SCHEMES = ['pkcs1', 'ecdsa', 'pss', 'pure'];
const PSS_KEYS = ['rsa', 'restricted', 'restrictedWithParameters'];

/**
 * sign()'s own arguments, checked and copied: a choice that doesn't come from chooseSignature, such as hash 'md5' or a
 * text that would become an openssl option, is refused before any backend sees it
 */
function checkSignArguments(
  step: string,
  data: unknown,
  choice: unknown,
  options: unknown,
): { choice: SignatureChoice; signal: AbortSignal | undefined } {
  const invalid = (message: string) => new Signer2Error('INVALID_OPTION', step, message);
  if (!(data instanceof Uint8Array)) throw invalid('data must be a Uint8Array or Buffer, the bytes to sign');
  const fix = 'make the choice with chooseSignature for this key';
  const { scheme } = checkFields(step, 'choice', choice, [
    'scheme',
    'hash',
    'hashGiven',
    'paddingGiven',
    'key',
    'type',
  ]);
  if (typeof scheme !== 'string' || !SCHEMES.includes(scheme)) {
    throw invalid(`choice.scheme must be one of ${SCHEMES.join(', ')}; ${fix}`);
  }
  const fields = choice as Record<string, unknown>;
  const allowed: Record<string, string[]> = {
    pkcs1: ['scheme', 'hash', 'hashGiven', 'paddingGiven'],
    ecdsa: ['scheme', 'hash', 'hashGiven'],
    pss: ['scheme', 'hash', 'key'],
    pure: ['scheme', 'type'],
  };
  checkFields(step, 'choice', choice, allowed[scheme] ?? []);
  let copy: SignatureChoice;
  if (scheme === 'pure') {
    if (typeof fields.type !== 'string' || !/^[a-z0-9-]+$/.test(fields.type)) {
      throw invalid(`choice.type must name the key type, such as 'ed25519'; ${fix}`);
    }
    copy = { scheme, type: fields.type };
  } else {
    const hash = fields.hash;
    if (typeof hash !== 'string' || !(HASHES as readonly string[]).includes(hash)) {
      throw invalid(`choice.hash must be one of ${HASHES.join(', ')}; ${fix}`);
    }
    const h = hash as (typeof HASHES)[number];
    if (scheme === 'pss') {
      if (typeof fields.key !== 'string' || !PSS_KEYS.includes(fields.key)) {
        throw invalid(`choice.key must be one of ${PSS_KEYS.join(', ')}; ${fix}`);
      }
      copy = { scheme, hash: h, key: fields.key as 'rsa' };
    } else if (scheme === 'ecdsa') {
      copy = { scheme, hash: h, hashGiven: fields.hashGiven === true };
    } else {
      copy = {
        scheme: 'pkcs1',
        hash: h,
        hashGiven: fields.hashGiven === true,
        paddingGiven: fields.paddingGiven === true,
      };
    }
  }
  const { signal } = checkFields(step, 'options', options, ['signal']);
  checkSignal(step, signal);
  return { choice: copy, signal: signal as AbortSignal | undefined };
}

// the key types each scheme signs with; pure is any other type, named by the choice itself
const SCHEME_KEYS: Readonly<Record<'pkcs1' | 'pss' | 'ecdsa' | 'dsa', readonly string[]>> = {
  pkcs1: ['rsa'],
  pss: ['rsa', 'rsa-pss'],
  ecdsa: ['ec'],
  dsa: ['dsa'],
};

/** Whether a signature is one the key makes: a pure one names the key's own type */
export function signatureFits(signature: NodeSignature, publicKey: KeyObject): boolean {
  const type = publicKey.asymmetricKeyType;
  if (type === undefined) return false;
  return signature.scheme === 'pure'
    ? type === signature.type && !['rsa', 'rsa-pss', 'ec', 'dsa'].includes(type)
    : SCHEME_KEYS[signature.scheme].includes(type);
}

/**
 * Refuses a choice made for another key: node:crypto and openssl would sign anyway, with a default digest, and the
 * algorithm in the TBS would then not describe the signature
 */
export function checkChoiceFits(choice: SignatureChoice, publicKey: KeyObject): void {
  if (!signatureFits(choice, publicKey)) {
    throw new Signer2Error(
      'UNSUPPORTED',
      'sign',
      `a ${choice.scheme} signature doesn't fit this ${publicKey.asymmetricKeyType ?? 'unknown'} key; choose the signature with chooseSignature for this key`,
    );
  }
}
