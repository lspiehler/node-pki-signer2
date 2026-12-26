// The PKCS#11 backends against a real token, such as a YubiKey or a cloud service's PKCS#11 library, which SoftHSM
// can't stand in for. Skipped unless LIVE_PKCS11_URI is set. docs/live-tests.md says how to run it.
//
//   LIVE_PKCS11_URI          names one private key: pkcs11:serial=…;id=%01;type=private
//   LIVE_PKCS11_MODULE       the PKCS#11 module
//   LIVE_PKCS11_PIN          the user PIN; leave it out where the module needs no login
//   LIVE_PKCS11_MAX_SIGNS    the most signatures the run may make, both backends together (18 by default)
//   LIVE_PKCS11_HASHES       hashes to sign with, comma-separated, first the one most tests use (sha256,sha384,sha512).
//                            Give the key's own hash alone where the module signs no other
//   LIVE_PKCS11_ENVIRONMENT  names of variables openssl gets too, comma-separated, such as KMS_PKCS11_CONFIG
//
// Signatures, the same for an RSA and an EC key: 12 and 2 more for each hash, so 18 with three hashes and 14 with one.
//   6  each backend: certificate.sign, csr.create and crl.create with the first hash
//   1  after another process used the token
//   1  after the login was lost
//   3  one session, one login
//   3  at the same time
//   4  each backend: certificate.sign with each of the two other hashes
// They run in this order. With a lower cap, each test that needs more than is left is skipped.
//
// The PIN: a token locks after a few wrong ones, so no test gives one. The first login decides. If the token refuses
// it, nothing logs in again, and a token with one try left isn't asked at all.
//
// The key can be a production CA's: issuer.ts says what is signed. Only counts, times and results are printed.
import assert from 'node:assert/strict';
import type { KeyObject } from 'node:crypto';
import { after, before, describe, test, type TestContext } from 'node:test';
import type * as Pkcs11js from 'pkcs11js';
import { Pkcs11Sessions, Signer2Error, type Hash, type KeySettings } from '../../src/index.ts';
import { checkOpenSSLRun, opensslPublicKey } from '../../src/openssl-key.ts';
import { pkcs11PublicKey } from '../../src/pkcs11-key.ts';
import { opensslRun } from '../parse/helpers.ts';
import { LiveIssuer, SignatureCap, countFrom, milliseconds, timed } from './issuer.ts';

const uri = process.env.LIVE_PKCS11_URI ?? '';
const pin = process.env.LIVE_PKCS11_PIN;
// the openssl programs the tests start get the environment, but not this
delete process.env.LIVE_PKCS11_PIN;

const list = (variable: string, otherwise: string) =>
  (process.env[variable] ?? otherwise)
    .split(',')
    .map((name) => name.trim())
    .filter((name) => name !== '');

const [mainHash = 'sha256', ...otherHashes] = list('LIVE_PKCS11_HASHES', 'sha256,sha384,sha512') as Hash[];
const environment = Object.fromEntries(
  list('LIVE_PKCS11_ENVIRONMENT', '').flatMap((name) => {
    const value = process.env[name];
    return value === undefined ? [] : [[name, value]];
  }),
) as Record<string, string>;
const BACKENDS = ['pkcs11', 'openssl-pkcs11'] as const;

describe('live: a key on a PKCS#11 token', { skip: uri === '' && 'needs LIVE_PKCS11_URI' }, () => {
  const cap = new SignatureCap(countFrom('LIVE_PKCS11_MAX_SIGNS', 18));
  const sessions = new Pkcs11Sessions();
  let lib: typeof Pkcs11js;
  let logins = 0;
  let loginRefused = false;
  let slot: Buffer | undefined;
  let module = '';
  // set once the login and the key are known to be good: no test starts without them
  let ready: { issuer: LiveIssuer; publicKey: KeyObject } | undefined;
  // false where the token has no public key object the pkcs11 backend can read, only what openssl finds
  let pkcs11ReadsPublicKey = true;

  /** Counts pkcs11js's logins and signatures, and stops both where they must not go on */
  function watch(
    prototype: Record<'C_Login' | 'C_Sign' | 'C_SignCallback' | 'C_OpenSession', (...args: never[]) => unknown>,
  ) {
    const { C_Login: login, C_OpenSession: open } = prototype;
    prototype.C_OpenSession = function (this: Pkcs11js.PKCS11, ...args: never[]) {
      [slot] = args;
      return open.apply(this, args);
    };
    prototype.C_Login = function (this: Pkcs11js.PKCS11, ...args: never[]) {
      if (loginRefused) throw new Error('the token refused the login before');
      const { flags } = this.C_GetTokenInfo(slot!);
      if (flags & (lib.CKF_USER_PIN_FINAL_TRY | lib.CKF_USER_PIN_LOCKED)) {
        loginRefused = true;
        throw new Error('CKR_PIN_LOCKED: the token has one try left, or none; log in to it another way first');
      }
      logins++;
      try {
        return login.apply(this, args);
      } catch (error) {
        loginRefused = !(error as Error).message.includes('CKR_USER_ALREADY_LOGGED_IN');
        throw error;
      }
    };
    // pkcs11js has one method for a signature that is waited for and another for one that calls back
    for (const name of ['C_Sign', 'C_SignCallback'] as const) {
      const sign = prototype[name];
      prototype[name] = function (this: Pkcs11js.PKCS11, ...args: never[]) {
        cap.spend();
        return sign.apply(this, args);
      };
    }
  }

  const key = () => ({ pkcs11: { uri, module, ...(pin === undefined ? {} : { pin }) } });
  const settings = (backend: (typeof BACKENDS)[number]): KeySettings => ({
    backends: [backend],
    pkcs11: sessions,
    environment,
  });

  before(async () => {
    module = process.env.LIVE_PKCS11_MODULE ?? '';
    assert.ok(module !== '', 'needs LIVE_PKCS11_MODULE');
    ({ default: lib } = (await import('pkcs11js')) as unknown as { default: typeof Pkcs11js });
    // pkcs11js copies its methods to each object it makes, so this comes before the module is loaded
    watch(lib.PKCS11.prototype as unknown as Parameters<typeof watch>[0]);
    let publicKey: KeyObject;
    try {
      publicKey = await pkcs11PublicKey(sessions, key().pkcs11);
    } catch (error) {
      // it logged in and found the private key, and only the public key is missing
      if (!(
        error instanceof Signer2Error &&
        error.code === 'UNSUPPORTED' &&
        error.step === 'read PKCS#11 public key'
      )) {
        throw error;
      }
      pkcs11ReadsPublicKey = false;
      publicKey = await opensslPublicKey(key().pkcs11, checkOpenSSLRun('live test', { environment }), undefined);
    }
    ready = { publicKey, issuer: await LiveIssuer.create(publicKey) };
  });
  after(() => sessions.close());

  /** A test that makes this many signatures, skipped where the cap doesn't leave them */
  function signing(
    name: string,
    signatures: number,
    run: (issuer: LiveIssuer, t: TestContext) => Promise<void>,
    skip: () => string | false = () => false,
  ) {
    test(`${name} (${signatures})`, async (t) => {
      assert.ok(ready !== undefined && !loginRefused, 'the first login or the key failed, so nothing more is tried');
      const why = skip() || cap.short(signatures);
      if (why !== false) {
        t.skip(why);
        return;
      }
      const [made, loggedIn] = [cap.made, logins];
      await run(ready.issuer, t);
      // one the token refused because the login was lost counts too, and is asked for again after a login
      const count = cap.made - made;
      assert.ok(count >= signatures && count <= signatures + logins - loggedIn, `${count} signatures asked for`);
    });
  }

  /** One signature by either backend; openssl's are counted here, since they are made in its own process */
  const once = (backend: (typeof BACKENDS)[number], make: () => Promise<void>) => {
    if (backend === 'openssl-pkcs11') cap.spend();
    return make();
  };

  test('both backends read the same public key', async (t) => {
    assert.ok(ready !== undefined && !loginRefused, 'the first login or the key failed, so nothing more is tried');
    if (!pkcs11ReadsPublicKey) {
      t.skip('the token has no public key object the pkcs11 backend can read');
      return;
    }
    const run = checkOpenSSLRun('live test', { environment });
    assert.ok(ready.publicKey.equals(await opensslPublicKey(key().pkcs11, run, undefined)));
  });

  for (const backend of BACKENDS) {
    const operations = {
      'certificate.sign': (issuer: LiveIssuer) => issuer.sign(key(), settings(backend), { hash: mainHash }),
      'csr.create': (issuer: LiveIssuer) => issuer.csr(key(), settings(backend), { hash: mainHash }),
      'crl.create': (issuer: LiveIssuer) => issuer.crl(key(), settings(backend), { hash: mainHash }),
    };
    for (const [operation, make] of Object.entries(operations)) {
      signing(
        `${backend}: ${operation} with ${mainHash}`,
        1,
        (issuer) => once(backend, () => make(issuer)),
        () =>
          operation === 'csr.create' &&
          backend === 'pkcs11' &&
          !pkcs11ReadsPublicKey &&
          'the token has no public key object the pkcs11 backend can read',
      );
    }
  }

  // what a login lost in between costs: at most one more, and none where the module needs no login
  const oneMoreLogin = async (issuer: LiveIssuer, t: TestContext) => {
    const before = logins;
    await issuer.sign(key(), settings('pkcs11'), { hash: mainHash });
    t.diagnostic(`logins: ${logins - before}`);
    assert.ok(logins - before <= (pin === undefined ? 0 : 1), 'at most one more login');
  };

  signing('pkcs11: signs after another process used the token', 1, async (issuer, t) => {
    // the public key, which needs no PIN and gets none: openssl has no terminal to ask for one on
    const parts = uri.split(';').filter((part) => !part.startsWith('type='));
    const read = await opensslRun(
      ['pkey', '-provider', 'pkcs11', '-provider', 'default', '-pubin', '-in', [...parts, 'type=public'].join(';')],
      '',
      { PKCS11_PROVIDER_MODULE: module },
    );
    // an RSA key can come in its own format, as OpenSSL 3.5 with pkcs11-provider 1.0 writes it
    assert.match(read.stdout.toString(), /BEGIN (RSA )?PUBLIC KEY/, 'the other process read the public key');
    await oneMoreLogin(issuer, t);
  });

  signing('pkcs11: signs after the login was lost', 1, async (issuer, t) => {
    // a second handle on the module logs the token out for the whole process
    const other = new lib.PKCS11();
    other.load(module);
    const session = other.C_OpenSession(slot!, lib.CKF_SERIAL_SESSION);
    try {
      other.C_Logout(session);
    } catch (error) {
      assert.match((error as Error).message, /CKR_USER_NOT_LOGGED_IN/, 'only a token not logged in to refuses this');
    }
    other.C_CloseSession(session);
    await oneMoreLogin(issuer, t);
  });

  signing('pkcs11: several signatures with one login', 3, async (issuer, t) => {
    const issued: string[] = [];
    const issue = () =>
      timed(async () => issued.push(await issuer.issue(key(), settings('pkcs11'), { hash: mainHash })));
    const times = [await issue()];
    const before = logins;
    times.push(await issue(), await issue());
    t.diagnostic(`certificate.sign ms: ${milliseconds(times)}`);
    assert.equal(logins, before, 'no login after the first signature');
    for (const certificate of issued) await issuer.assertCertificate(certificate, { hash: mainHash });
  });

  signing('pkcs11: signatures at the same time', 3, async (issuer, t) => {
    const before = logins;
    const issue = () => issuer.issue(key(), settings('pkcs11'), { hash: mainHash });
    let issued: string[] = [];
    const time = await timed(async () => {
      issued = await Promise.all([issue(), issue(), issue()]);
    });
    for (const certificate of issued) await issuer.assertCertificate(certificate, { hash: mainHash });
    t.diagnostic(`three at once ms: ${milliseconds([time])}; logins: ${logins - before}`);
    assert.equal(logins, before, 'no login of their own');
  });

  for (const hash of otherHashes) {
    for (const backend of BACKENDS) {
      signing(`${backend}: certificate.sign with ${hash}`, 1, (issuer) =>
        once(backend, () => issuer.sign(key(), settings(backend), { hash })),
      );
    }
  }

  test('no more signatures than the cap', (t) => {
    t.diagnostic(`signatures: ${cap.made} of at most ${cap.max}; logins by pkcs11js: ${logins}`);
    assert.ok(cap.made <= cap.max);
  });
});
