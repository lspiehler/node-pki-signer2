// What the live tests sign with a real key, which may be a production CA's: a certificate, a CSR and a CRL of a
// throwaway issuer certificate that carries the key's public key under a test name, all valid for an hour. They are
// compared with node-openssl-cert3's for the same options, checked by the openssl program, and dropped. No message
// holds one, and the temporary files openssl reads are removed after each check.
import assert from 'node:assert/strict';
import { createPublicKey, generateKeyPair, type KeyObject } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { createOpenSSL } from 'node-openssl-cert3';
import {
  certificate,
  crl,
  csr,
  type CrlExtension,
  type Extension,
  type KeySettings,
  type SignatureOptions,
  type SignerKeyReference,
  type Subject,
} from '../../src/index.ts';
import { assertCsrVerifies, isCanonicalPem, keyHash } from '../differential/compare.ts';
import { assemble, pemToDer, signedParts } from '../differential/der.ts';
import { pem } from '../differential/keys.ts';
import { openssl, opensslRun } from '../parse/helpers.ts';

const generate = promisify(generateKeyPair);
const HOUR = 60 * 60 * 1000;
const TEST_NAME = 'node-pki-signer2 live test (throwaway, do not trust)';
const SUBJECT: Subject = [[{ type: 'commonName', value: 'live-test.invalid' }]];

/** A number from an environment variable, a whole one from 1 */
export function countFrom(variable: string, otherwise: number): number {
  const text = process.env[variable];
  if (text === undefined || text === '') return otherwise;
  if (!/^[1-9]\d*$/.test(text)) throw new Error(`${variable} must be a whole number from 1`);
  return Number(text);
}

/** The most signatures a run may ask the key for: counted where they are made, and refused past the cap */
export class SignatureCap {
  made = 0;
  readonly max: number;

  constructor(max: number) {
    this.max = max;
  }

  /** Counts one signature, before it is asked for */
  spend(): void {
    if (this.made >= this.max) throw new Error(`the cap of ${this.max} signatures is reached`);
    this.made++;
  }

  /** Why a test that makes this many is skipped, or false where the cap leaves enough */
  short(signatures: number): string | false {
    const left = this.max - this.made;
    return signatures > left && `needs ${signatures} of the ${left} signatures the cap of ${this.max} leaves`;
  }
}

export const milliseconds = (times: number[]): string => times.map((ms) => ms.toFixed(0)).join(', ');

export async function timed(work: () => Promise<unknown>): Promise<number> {
  const start = performance.now();
  await work();
  return performance.now() - start;
}

/** Runs `use` with these files in a temporary directory that is removed after */
async function withFiles<T>(files: Record<string, string>, use: (path: (name: string) => string) => Promise<T>) {
  const dir = await mkdtemp(join(tmpdir(), 'signer2-live-'));
  try {
    for (const [name, text] of Object.entries(files)) await writeFile(join(dir, name), text, { mode: 0o600 });
    return await use((name) => join(dir, name));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

/** A software key of the same type and size, for cert3 to sign the same options with */
async function likeKey(publicKey: KeyObject): Promise<KeyObject> {
  const { modulusLength = 0, namedCurve = '' } = publicKey.asymmetricKeyDetails ?? {};
  if (publicKey.asymmetricKeyType === 'rsa') return (await generate('rsa', { modulusLength })).privateKey;
  if (publicKey.asymmetricKeyType === 'ec') return (await generate('ec', { namedCurve })).privateKey;
  throw new Error(`the live tests take an RSA or EC key, not ${String(publicKey.asymmetricKeyType)}`);
}

const utc = (time: number) => `${new Date(time).toISOString().slice(0, 19)}Z`;
const opensslTime = (time: number) => utc(time).replace(/[-:T]/g, '');

/** The CA certificate the tests issue from: this public key and key identifier, signed by a key nobody keeps */
async function throwawayIssuer(publicKey: KeyObject, keyIdentifier: Buffer, now: number): Promise<string> {
  const { privateKey } = await generate('ec', { namedCurve: 'P-256' });
  const extensions = [
    '[ ca ]',
    'basicConstraints = critical, CA:true',
    'keyUsage = critical, digitalSignature, keyCertSign, cRLSign',
    `subjectKeyIdentifier = ${keyIdentifier.toString('hex')}`,
  ].join('\n');
  const files = {
    'throwaway.key': pem(privateKey),
    'key.pub': publicKey.export({ type: 'spki', format: 'pem' }) as string,
    'ca.cnf': extensions,
  };
  return withFiles(files, (path) =>
    openssl([
      ...['x509', '-new', '-key', path('throwaway.key'), '-force_pubkey', path('key.pub')],
      ...['-subj', `/CN=${TEST_NAME}`, '-extfile', path('ca.cnf'), '-extensions', 'ca'],
      ...['-not_before', opensslTime(now - 5 * 60 * 1000), '-not_after', opensslTime(now + HOUR)],
    ]),
  );
}

const same = (a: Uint8Array, b: Uint8Array) => Buffer.from(a).equals(b);

/** Fails unless the signed part, the algorithm and the PEM's form are cert3's; never prints either structure */
function assertSameButSignature(
  reference: string,
  candidate: string,
  label: string,
  tbs = (bytes: Uint8Array) => bytes,
) {
  const [theirs, mine] = [signedParts(pemToDer(reference)), signedParts(pemToDer(candidate))];
  assert.ok(same(tbs(theirs.tbs), mine.tbs), `the ${label}'s signed part isn't cert3's for the same options`);
  assert.ok(same(theirs.algorithm, mine.algorithm), `the ${label}'s signature algorithm isn't cert3's`);
  assert.ok(isCanonicalPem(candidate, label), `the ${label}'s PEM isn't framed as cert3 frames it`);
}

/** Makes and checks what a live key signs; each of certificate, csr and crl is one signature */
export class LiveIssuer {
  /** the key's issuer certificate */
  readonly certificate: string;
  /** one with another key, of the same type and size, under the same names */
  readonly otherCertificate: string;
  readonly #publicKey: KeyObject;
  readonly #standIn: KeyObject;
  readonly #leaf: string;
  readonly #now: number;
  readonly #cert3 = createOpenSSL();

  private constructor(publicKey: KeyObject, standIn: KeyObject, issuers: [string, string], leaf: string, now: number) {
    this.#publicKey = publicKey;
    this.#standIn = standIn;
    [this.certificate, this.otherCertificate] = issuers;
    this.#leaf = leaf;
    this.#now = now;
  }

  static async create(publicKey: KeyObject): Promise<LiveIssuer> {
    // whole seconds, as certificates hold them
    const now = Math.floor(Date.now() / 1000) * 1000;
    const standIn = await likeKey(publicKey);
    // both have the key's identifier, so that what they issue names the same authority
    const identifier = keyHash(publicKey);
    const issuers = await Promise.all([
      throwawayIssuer(publicKey, identifier, now),
      throwawayIssuer(createPublicKey(standIn), identifier, now),
    ]);
    const { privateKey } = await generate('ec', { namedCurve: 'P-256' });
    const { csr: leaf } = await csr.create({ key: { pem: pem(privateKey) }, subject: SUBJECT });
    return new LiveIssuer(publicKey, standIn, issuers, leaf, now);
  }

  #certificateOptions(signature: SignatureOptions) {
    const extensions: Extension[] = [
      { name: 'basicConstraints', ca: false },
      { name: 'subjectKeyIdentifier' },
      { name: 'authorityKeyIdentifier' },
      { name: 'keyUsage', usages: ['digitalSignature'] },
      { name: 'extendedKeyUsage', usages: ['serverAuth'] },
      { name: 'subjectAltName', names: [{ type: 'dns', value: 'live-test.invalid' }] },
    ];
    return {
      csr: this.#leaf,
      subject: SUBJECT,
      serialNumber: '0a1b2c',
      validity: { notBefore: utc(this.#now - 5 * 60 * 1000), notAfter: utc(this.#now + HOUR) },
      extensions,
      signature,
    };
  }

  async #cert3Certificate(signature: SignatureOptions): Promise<string> {
    const ca = { certificate: this.otherCertificate, key: { pem: pem(this.#standIn) } };
    return (await (await this.#cert3).certificate.sign({ ...this.#certificateOptions(signature), ca })).certificate;
  }

  /** certificate.sign alone, from this issuer certificate */
  issue(
    key: SignerKeyReference,
    settings: KeySettings,
    signature: SignatureOptions,
    from = this.certificate,
  ): Promise<string> {
    const options = { ...this.#certificateOptions(signature), ca: { certificate: from, key } };
    return certificate.sign(options, settings).then((issued) => issued.certificate);
  }

  async assertCertificate(issued: string, signature: SignatureOptions): Promise<void> {
    assertSameButSignature(await this.#cert3Certificate(signature), issued, 'CERTIFICATE');
    await withFiles({ 'ca.pem': this.certificate, 'issued.pem': issued }, async (path) => {
      // the issuer certificate isn't self-signed, so it is trusted as it is
      const run = await opensslRun(['verify', '-partial_chain', '-CAfile', path('ca.pem'), path('issued.pem')], '');
      assert.ok(
        run.code === 0 && /: OK\s*$/.test(run.stdout.toString()),
        "openssl verify doesn't take the certificate",
      );
    });
  }

  /** certificate.sign, checked */
  async sign(key: SignerKeyReference, settings: KeySettings, signature: SignatureOptions): Promise<void> {
    await this.assertCertificate(await this.issue(key, settings, signature), signature);
  }

  /** A certificate whose TBSCertificate cert3 wrote and `sign` signs, for a key certificate.sign doesn't take yet */
  async signDirectly(signature: SignatureOptions, sign: (tbs: Uint8Array) => Promise<Uint8Array>): Promise<void> {
    const parts = signedParts(pemToDer(await this.#cert3Certificate(signature)));
    const der = Buffer.from(assemble({ ...parts, signature: await sign(parts.tbs) }));
    const lines = der.toString('base64').match(/.{1,64}/g) ?? [];
    await this.assertCertificate(
      ['-----BEGIN CERTIFICATE-----', ...lines, '-----END CERTIFICATE-----', ''].join('\n'),
      signature,
    );
  }

  /** csr.create, checked */
  async csr(key: SignerKeyReference, settings: KeySettings, signature: SignatureOptions): Promise<void> {
    const extensions: Extension[] = [{ name: 'subjectAltName', names: [{ type: 'dns', value: 'live-test.invalid' }] }];
    const options = { subject: SUBJECT, extensions, signature };
    const { csr: theirs } = await (await this.#cert3).csr.create({ ...options, key: { pem: pem(this.#standIn) } });
    const { csr: mine } = await csr.create({ ...options, key }, settings);
    // cert3's holds the stand-in's public key, so the live key's goes in its place: the same length, since the keys
    // have the same type and size (and RSA keys the exponent 65537)
    const spki = (publicKey: KeyObject) => publicKey.export({ type: 'spki', format: 'der' });
    const [from, to] = [spki(createPublicKey(this.#standIn)), spki(this.#publicKey)];
    assertSameButSignature(theirs, mine, 'CERTIFICATE REQUEST', (tbs) => {
      const at = Buffer.from(tbs).indexOf(from);
      assert.ok(at > 0 && from.length === to.length, 'the two public keys have the same length');
      return Buffer.concat([tbs.subarray(0, at), to, tbs.subarray(at + from.length)]);
    });
    await assertCsrVerifies(mine, 'the live CSR');
  }

  /** crl.create, checked */
  async crl(key: SignerKeyReference, settings: KeySettings, signature: SignatureOptions): Promise<void> {
    const extensions: CrlExtension[] = [{ name: 'authorityKeyIdentifier' }];
    const options = {
      thisUpdate: utc(this.#now - 5 * 60 * 1000),
      nextUpdate: utc(this.#now + HOUR),
      number: '2a',
      entries: [
        { serialNumber: '0a1b2c', revocationDate: utc(this.#now - 10 * 60 * 1000), reason: 'superseded' as const },
      ],
      extensions,
      signature,
    };
    const standIn = { certificate: this.otherCertificate, key: { pem: pem(this.#standIn) } };
    const { crl: theirs } = await (await this.#cert3).crl.create({ ...options, ca: standIn });
    const { crl: mine } = await crl.create({ ...options, ca: { certificate: this.certificate, key } }, settings);
    assertSameButSignature(theirs, mine, 'X509 CRL');
    await withFiles({ 'ca.pem': this.certificate }, async (path) => {
      const run = await opensslRun(['crl', '-noout', '-CAfile', path('ca.pem')], mine);
      assert.ok(
        run.code === 0 && (run.stdout.toString() + run.stderr).includes('verify OK'),
        "openssl doesn't verify the CRL",
      );
    });
  }
}
