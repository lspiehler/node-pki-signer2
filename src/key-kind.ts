// What key-reference.ts asks of each kind of key, a PKCS#11 token's or a cloud service's: the checks of its reference
// and its setting, and the backends that reach such a key. Each kind is written in its own file and listed once, in
// KEY_KINDS (ADR 0003 decision 7).
import type { KeyObject } from 'node:crypto';
import type { SignatureChoice } from 'node-pki-schema';
import { Signer2Error } from './errors.ts';
import type { OpenSSLRun } from './openssl-key.ts';
import type { Backend, SigningKey } from './signing-key.ts';

/** The public key every signature must verify with, and the option it comes from, such as 'ca.certificate' */
export interface ExpectedKey {
  publicKey: KeyObject;
  from: string;
}

/** A backend that can reach the key: how it loads, and its refusal of a choice it can't sign */
export type Candidate = [
  backend: Backend,
  load: (signal: AbortSignal | undefined) => SigningKey | Promise<SigningKey>,
  refusal?: (choice: SignatureChoice) => Signer2Error | undefined,
];

/** How a backend that can reach a token or KMS key reads its public key */
export type PublicKeyReader = [backend: Backend, read: (signal: AbortSignal | undefined) => Promise<KeyObject>];

/** The public key where signer2 holds the private key (a PEM), or else the backends that can read it, at least one */
type PublicKeyAccess =
  | { publicKey: KeyObject; readers?: undefined }
  | { publicKey?: undefined; readers: readonly [PublicKeyReader, ...PublicKeyReader[]] };

/** The backends that can reach a key, in order of preference; nothing is logged in to or started yet */
export type KeyAccess = PublicKeyAccess & {
  /** the backends that sign, checking each signature against `expected` */
  candidates: (expected: ExpectedKey | undefined) => Candidate[];
};

/** The settings every kind of key can use */
export interface SharedSettings {
  /** milliseconds a call to a cloud service, or the start of its client, may take */
  timeout: number;
  /** how the openssl backends run openssl */
  run: OpenSSLRun;
}

/** A checked reference, waiting for the settings */
export type OpenKey<Settings> = (settings: Settings & SharedSettings) => KeyAccess;

/** One kind of key: `Reference` is the key reference it takes, `Settings` the setting it needs, under the same name */
export interface KeyKind<Reference, Settings> {
  readonly name: Extract<keyof Reference & keyof Settings, string>;
  /** The kind's setting, checked; undefined where the caller gave none */
  checkSetting(step: string, given: unknown): Settings;
  /** The reference, checked; `path` is the option it is in */
  checkReference(step: string, path: string, reference: unknown): OpenKey<Settings>;
}

type Parts<Kind> =
  Kind extends KeyKind<infer Reference, infer Settings>
    ? { reference: Reference; takesSettings: (settings: Settings) => void }
    : never;

/** The key references any of these kinds takes */
export type ReferenceOf<Kind> = Parts<Kind>['reference'];

/** The settings of all of these kinds together: what a function that takes any one kind's settings can be given */
export type SettingsOf<Kind> = Parts<Kind>['takesSettings'] extends (settings: infer All) => void ? All : never;

/** `true` where each type can be assigned to the other */
type Mutual<A, B> = [A, B] extends [B, A] ? true : false;

/** Whether two types are the same: a field that only one has shows once every field is required */
export type Same<A, B> = [Mutual<A, B>, Mutual<Required<A>, Required<B>>] extends [true, true] ? true : false;

/** Fails to compile unless its type is `true` */
export type Assert<T extends true> = T;

export function invalid(step: string, message: string): Signer2Error {
  return new Signer2Error('INVALID_OPTION', step, message);
}

/** The expected public key, which a key signer2 can't read must come with */
export function needExpected(step: string, path: string, expected: ExpectedKey | undefined): ExpectedKey {
  if (expected === undefined) {
    throw invalid(
      step,
      `${path} is a key signer2 can't read, so its public key must come with it; give expected: { publicKey, from } with the key's public key and the option it comes from, such as its certificate`,
    );
  }
  return expected;
}

/** The end of a SIGNATURE_MISMATCH message */
export function fixFor(path: string, expected: ExpectedKey | undefined): string {
  return expected ? `check that ${path} is the key of ${expected.from}` : `check that the backend signs with ${path}`;
}
