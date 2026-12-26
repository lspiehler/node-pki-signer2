// Which token a PKCS#11 URI names, where tokens are alike: their serial numbers aren't unique, and their labels can be
// the same or empty. Two SoftHSM tokens, whose serial numbers and labels twin-tokens.c changes, on both token backends.
// The module writes down every C_Login, so a PIN that reached another token shows.
import assert from 'node:assert/strict';
import { execFile, type ChildProcess } from 'node:child_process';
import { X509Certificate, createPublicKey, generateKeyPairSync, type KeyObject } from 'node:crypto';
import { subscribe, unsubscribe } from 'node:diagnostics_channel';
import { chmod, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, beforeEach, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { Pkcs11Sessions, certificate, crl, csr, openSigningKey, parseCsr, type KeySettings } from '../../src/index.ts';
import { pem } from './keys.ts';
import { rejectsWith } from './refusals.ts';
import { createToken, findSoftHSM, type Token } from './softhsm.ts';

const softhsm = await findSoftHSM();
const skip =
  process.platform === 'win32'
    ? 'no SoftHSM on Windows'
    : 'missing' in softhsm && !process.env.CI
      ? `needs ${softhsm.missing}`
      : false;
const BACKENDS = ['pkcs11', 'openssl-pkcs11'] as const;
const subject = [[{ type: 'commonName', value: 'tokens.example' }]];
const ecKey = () => generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
const same = (publicKey: KeyObject, privateKey: KeyObject) => publicKey.equals(createPublicKey(privateKey));

describe('PKCS#11 URIs where tokens are alike', { skip }, () => {
  let dir: string;
  let module: string;
  let log: string;
  let first: Token;
  let second: Awaited<ReturnType<Token['another']>>;
  let slots: { first: number; second: number };
  let sessions: Pkcs11Sessions;
  // a key on each token with an id of its own, and two keys with the same id and label
  const keys = { first: ecKey(), second: ecKey(), twins: [ecKey(), ecKey()] as const };
  // another for each test, since a refused PIN is remembered for the whole process
  let tests = 0;
  let wrongPin: string;

  before(async () => {
    if ('missing' in softhsm) throw new Error(`needs ${softhsm.missing}`);
    dir = await mkdtemp(join(tmpdir(), 'signer2-twins-'));
    [module, log] = [join(dir, 'twins.so'), join(dir, 'logins')];
    const here = (path: string) => fileURLToPath(new URL(path, import.meta.url));
    await promisify(execFile)('cc', [
      ...['-shared', '-fPIC', '-o', module, `-DSOFTHSM="${softhsm.modulePath}"`],
      ...['-I', here('../../node_modules/pkcs11js/includes/pkcs11'), here('twin-tokens.c'), '-ldl', '-lpthread'],
    ]);
    first = await createToken(softhsm.modulePath);
    second = await first.another('second');
    await first.importAs(keys.first, 'one', Buffer.of(1));
    await second.importAs(keys.second, 'two', Buffer.of(2));
    await first.importAs(keys.twins[0], 'twin', Buffer.of(3));
    await second.importAs(keys.twins[1], 'twin', Buffer.of(3));
    slots = { first: await slotOf('signer-test'), second: await slotOf('second') };
  });
  after(async () => {
    await first.remove();
    await rm(dir, { recursive: true, force: true });
  });
  beforeEach(async () => {
    wrongPin = `wrong-pin-${tests++}`;
    await writeFile(log, '');
  });

  /** What the tokens say about themselves, for this process and the openssl it starts, while `use` runs */
  let twins: Record<string, string> = {};
  async function alike(says: Record<string, string>, use: () => Promise<void>) {
    twins = { TWIN_LOG: log, ...says };
    Object.assign(process.env, twins);
    sessions = new Pkcs11Sessions();
    try {
      await use();
    } finally {
      await sessions.close();
      for (const name of Object.keys(twins)) Reflect.deleteProperty(process.env, name);
    }
  }
  const SAME_SERIAL = { TWIN_SERIAL: '0000000000000000' };
  const SAME = { ...SAME_SERIAL, TWIN_LABEL: '' };

  async function slotOf(label: string): Promise<number> {
    const { stdout } = await promisify(execFile)('softhsm2-util', ['--show-slots']);
    const slot = stdout.split(/^Slot /m).find((text) => new RegExp(`Label: +${label} *$`, 'm').test(text));
    return Number.parseInt(slot ?? '', 10);
  }

  const settings = (backend: (typeof BACKENDS)[number]): KeySettings => ({
    backends: [backend],
    pkcs11: sessions,
    environment: { ...first.environment, ...twins },
  });
  const key = (uri: string, pin?: string) => ({ pkcs11: { uri, module, ...(pin === undefined ? {} : { pin }) } });

  /** The public key in a CSR made with this key */
  async function csrKey(backend: (typeof BACKENDS)[number], uri: string, pin?: string): Promise<KeyObject> {
    const made = await csr.create({ key: key(uri, pin), subject }, settings(backend));
    const { der } = (await parseCsr(made.csr)).publicKey;
    return createPublicKey({ key: Buffer.from(der, 'hex'), format: 'der', type: 'spki' });
  }

  /** The slots the module was logged in to, in order, since the last time it was asked */
  async function logins(): Promise<number[]> {
    const text = await readFile(log, 'utf8');
    await writeFile(log, '');
    return text.split('\n').filter(Boolean).map(Number);
  }

  /** A certificate from a CA whose key this is, signed with what the URI names */
  async function signsFor(backend: (typeof BACKENDS)[number], caKey: KeyObject, uri: string, pin?: string) {
    const extensions = [{ name: 'basicConstraints' as const, ca: true }];
    const validity = { notBefore: '2026-12-26T00:00:00Z', notAfter: '2027-12-26T00:00:00Z' };
    const root = await certificate.selfSign({ key: { pem: pem(caKey) }, subject, validity, extensions });
    const { csr: request } = await csr.create({ key: { pem: pem(ecKey()) }, subject });
    const ca = { certificate: root.certificate, key: key(uri, pin) };
    const issued = await certificate.sign({ csr: request, ca, subject, validity }, settings(backend));
    assert.ok(new X509Certificate(issued.certificate).verify(createPublicKey(caKey)));
  }

  for (const backend of BACKENDS) {
    const reading = backend === 'pkcs11' ? 'find PKCS#11 token' : 'read public key with openssl';
    const signing = backend === 'pkcs11' ? 'find PKCS#11 token' : 'sign with openssl';

    test(`${backend}: a PIN is tried on no token where the URI matches two`, () =>
      alike(SAME_SERIAL, async () => {
        const text = /more than one token matches.*tokens can share a serial number.*add token.*or slot-id/;
        for (const uri of [
          'pkcs11:id=%02',
          'pkcs11:serial=0000000000000000;id=%02;type=private',
          'pkcs11:object=two',
        ]) {
          for (const pin of [second.pin, wrongPin]) {
            await assert.rejects(csrKey(backend, uri, pin), rejectsWith('KEY_BACKEND_FAILED', reading, text));
            await assert.rejects(
              signsFor(backend, keys.second, uri, pin),
              rejectsWith('KEY_BACKEND_FAILED', signing, text),
            );
          }
        }
        assert.deepEqual(await logins(), []);
      }));

    test(`${backend}: the label or the slot names one of them, and only that one gets the PIN`, async () => {
      const onlySecond = async (uri: string) => {
        assert.ok(same(await csrKey(backend, uri, second.pin), keys.second), uri);
        await signsFor(backend, keys.second, uri, second.pin);
        assert.deepEqual([...new Set(await logins())], [slots.second], uri);
      };
      const hex = slots.second.toString(16);
      // new sessions for each, since a login lasts
      await alike(SAME_SERIAL, () => onlySecond('pkcs11:token=second;serial=0000000000000000;id=%02'));
      for (const uri of [
        `pkcs11:slot-id=${slots.second};id=%02`,
        `pkcs11:token=;serial=0000000000000000;slot-id=${slots.second};id=%02`,
        `pkcs11:slot-description=SoftHSM%20slot%20ID%200x${hex};slot-manufacturer=SoftHSM%20project;id=%02`,
      ]) {
        await alike(SAME, () => onlySecond(uri));
      }
      // the key is on the other token, which isn't asked
      await alike(SAME, async () => {
        await assert.rejects(
          csrKey(backend, `pkcs11:slot-id=${slots.first};id=%02`, first.pin),
          rejectsWith('KEY_BACKEND_FAILED', backend === 'pkcs11' ? 'find PKCS#11 key' : reading),
        );
        assert.deepEqual([...new Set(await logins())], [slots.first]);
      });
    });

    test(`${backend}: a slot or label no token has matches none`, () =>
      alike({}, async () => {
        for (const name of [
          'slot-id=4294967294',
          'token=signer',
          'slot-manufacturer=Other',
          'token=SECOND',
          'token=',
        ]) {
          await assert.rejects(
            csrKey(backend, `pkcs11:${name};id=%01`, first.pin),
            // a slot-id names one slot, so openssl isn't asked which match and fails itself
            rejectsWith(
              'KEY_BACKEND_FAILED',
              reading,
              backend !== 'pkcs11' && name.startsWith('slot-id=') ? /openssl pkey failed/ : /no token matches/,
            ),
            name,
          );
        }
        assert.deepEqual(await logins(), []);
      }));
  }

  describe('without a PIN', () => {
    // keys a token shows without a login, as softhsm2-util can't make them
    const open = { first: ecKey(), second: ecKey(), twins: [ecKey(), ecKey()] as const, copyable: ecKey() };
    const FREE = { ...SAME, TWIN_NO_LOGIN: '1' };

    before(async () => {
      const { default: lib } = await import('pkcs11js');
      const direct = new lib.PKCS11();
      assert.ok('modulePath' in softhsm);
      direct.load(softhsm.modulePath);
      direct.C_Initialize();
      const put = (slot: number, pin: string, privateKey: KeyObject, label: string, id: Buffer, copyable = false) => {
        const handle = direct.C_GetSlotList(true).find((each) => each.readUInt32LE(0) === slot);
        const session = direct.C_OpenSession(handle!, lib.CKF_SERIAL_SESSION | lib.CKF_RW_SESSION);
        direct.C_Login(session, lib.CKU_USER, pin);
        const { d, x, y } = privateKey.export({ format: 'jwk' });
        const bytes = (text: string | undefined) => Buffer.from(text!, 'base64url');
        const common = [
          { type: lib.CKA_KEY_TYPE, value: lib.CKK_EC },
          { type: lib.CKA_TOKEN, value: true },
          { type: lib.CKA_PRIVATE, value: false },
          // as Cloud KMS's; pkcs11-provider 1.2 logs in to keep a copy of a key that can be copied
          { type: lib.CKA_COPYABLE, value: copyable },
          { type: lib.CKA_LABEL, value: label },
          { type: lib.CKA_ID, value: id },
          { type: lib.CKA_EC_PARAMS, value: Buffer.from('06082a8648ce3d030107', 'hex') },
        ];
        direct.C_CreateObject(session, [
          { type: lib.CKA_CLASS, value: lib.CKO_PRIVATE_KEY },
          ...common,
          { type: lib.CKA_SIGN, value: true },
          { type: lib.CKA_VALUE, value: bytes(d) },
        ]);
        direct.C_CreateObject(session, [
          { type: lib.CKA_CLASS, value: lib.CKO_PUBLIC_KEY },
          ...common,
          { type: lib.CKA_VERIFY, value: true },
          { type: lib.CKA_EC_POINT, value: Buffer.concat([Buffer.of(4, 65, 4), bytes(x), bytes(y)]) },
        ]);
        direct.C_Logout(session);
        direct.C_CloseSession(session);
      };
      put(slots.first, first.pin, open.first, 'free', Buffer.from('a/long/name/versions/1'));
      put(slots.second, second.pin, open.second, 'free', Buffer.from('a/long/name/versions/2'));
      put(slots.first, first.pin, open.twins[0], 'both', Buffer.from('twin'));
      put(slots.second, second.pin, open.twins[1], 'both', Buffer.from('twin'));
      put(slots.second, second.pin, open.copyable, 'copyable', Buffer.from('copy'), true);
      direct.C_Finalize();
      direct.close();
    });

    for (const backend of BACKENDS) {
      test(`${backend}: the one key that matches is found on whichever token has it`, () =>
        alike(FREE, async () => {
          for (const [version, privateKey] of [
            [1, open.first],
            [2, open.second],
          ] as const) {
            const uri = `pkcs11:id=a/long/name/versions/${version}`;
            assert.ok(same(await csrKey(backend, uri), privateKey), uri);
            await signsFor(backend, privateKey, uri);
          }
          assert.deepEqual(await logins(), []);
        }));

      test(`${backend}: a PIN given anyway reaches none of them`, () =>
        alike(FREE, async () => {
          const uri = 'pkcs11:id=a/long/name/versions/2';
          if (backend === 'pkcs11') {
            await assert.rejects(
              csrKey(backend, uri, second.pin),
              rejectsWith('KEY_BACKEND_FAILED', 'find PKCS#11 token', /more than one token matches/),
            );
          } else {
            assert.ok(same(await csrKey(backend, uri, second.pin), open.second));
          }
          assert.deepEqual(await logins(), []);
        }));

      test(`${backend}: a key on each of them is refused, unless the slot is named`, () =>
        alike(FREE, async () => {
          const step = backend === 'pkcs11' ? 'find PKCS#11 key' : 'read public key with openssl';
          for (const uri of ['pkcs11:id=twin', 'pkcs11:object=free', 'pkcs11:id=twin;object=both']) {
            await assert.rejects(
              csrKey(backend, uri),
              rejectsWith(
                'KEY_BACKEND_FAILED',
                step,
                /more than one private key matches.*its token with token or slot-id/,
              ),
            );
          }
          assert.ok(same(await csrKey(backend, `pkcs11:slot-id=${slots.second};id=twin`), open.twins[1]));
          await signsFor(backend, open.twins[0], `pkcs11:slot-id=${slots.first};id=twin`);
          await assert.rejects(csrKey(backend, 'pkcs11:id=none'), rejectsWith('KEY_BACKEND_FAILED', step));
        }));
    }

    // openssl asks for a PIN it wasn't given on standard input: what is signed must never be there
    test('openssl-pkcs11: a token that asks for one is told nothing, and the refusal says to give it', async () => {
      const asks = /the token asks for a PIN, and the key has none; give its pin/;
      await alike({}, async () => {
        for (const uri of ['pkcs11:token=second;id=%02', `pkcs11:slot-id=${slots.second};id=%02`, 'pkcs11:id=%02']) {
          await assert.rejects(
            signsFor('openssl-pkcs11', keys.second, uri),
            rejectsWith('KEY_BACKEND_FAILED', 'sign with openssl', asks),
          );
          await assert.rejects(
            csrKey('openssl-pkcs11', uri),
            rejectsWith('KEY_BACKEND_FAILED', 'read public key with openssl', asks),
          );
        }
        assert.deepEqual(await logins(), []);
      });
      // the provider asks for a PIN to copy a key that can be copied, whatever the token says, and signs without one
      await alike(FREE, async () => {
        await signsFor('openssl-pkcs11', open.copyable, 'pkcs11:id=copy');
        assert.deepEqual(await logins(), []);
        await signsFor('openssl-pkcs11', open.copyable, 'pkcs11:id=copy', second.pin);
        assert.deepEqual(await logins(), []);
      });
    });
  });

  test("openssl-pkcs11: the PIN isn't used when openssl can't say which tokens match", () =>
    alike(SAME_SERIAL, async () => {
      // an openssl that fails only where it isn't given the PIN
      const failing = join(dir, 'openssl');
      await writeFile(
        failing,
        '#!/bin/sh\ncase "$*" in *-passin*) exec openssl "$@" ;; esac\necho broken >&2\nexit 1\n',
      );
      await chmod(failing, 0o755);
      const withFailing = { ...settings('openssl-pkcs11'), openssl: failing };
      await assert.rejects(
        csr.create({ key: key('pkcs11:serial=0000000000000000;id=%02', second.pin), subject }, withFailing),
        rejectsWith(
          'KEY_BACKEND_FAILED',
          'read public key with openssl',
          /openssl couldn't ask them \(broken\), so the PIN wasn't used/,
        ),
      );
      assert.deepEqual(await logins(), []);
    }));

  test('pkcs11: a key that stays open sends its PIN to no other token that takes its slot', () => {
    const serial = `TWIN_SERIAL_${slots.second}`;
    return alike({ [serial]: 'AAAA' }, async () => {
      const { default: lib } = await import('pkcs11js');
      const other = new lib.PKCS11();
      other.load(module);
      const ref = key('pkcs11:serial=AAAA;id=%02', second.pin);
      const expected = { publicKey: createPublicKey(keys.second), from: 'the test' };
      const open = await openSigningKey('test', 'key', ref, settings('pkcs11'), expected);
      const sign = () => open.sign(Buffer.from('data'), { scheme: 'ecdsa', hash: 'sha256', hashGiven: false });
      const loseLogin = () => {
        const slot = other.C_GetSlotList(true).find((each) => each.readUInt32LE(0) === slots.second);
        const session = other.C_OpenSession(slot!, lib.CKF_SERIAL_SESSION);
        other.C_Logout(session);
        other.C_CloseSession(session);
      };
      await sign();
      loseLogin();
      await sign();
      assert.deepEqual(await logins(), [slots.second, slots.second]);

      process.env[serial] = 'BBBB';
      loseLogin();
      const gone = rejectsWith('KEY_BACKEND_FAILED', 'find PKCS#11 token', /no token matches/);
      await assert.rejects(sign(), gone);
      await assert.rejects(sign(), gone);
      // the token is back, but in another slot
      Object.assign(process.env, { [`TWIN_SERIAL_${slots.first}`]: 'AAAA' });
      await assert.rejects(sign(), rejectsWith('KEY_BACKEND_FAILED', 'find PKCS#11 token', /in another slot/));
      assert.deepEqual(await logins(), []);

      Object.assign(process.env, { [serial]: 'AAAA', [`TWIN_SERIAL_${slots.first}`]: 'CCCC' });
      await sign();
      assert.deepEqual(await logins(), [slots.second]);
      Reflect.deleteProperty(process.env, `TWIN_SERIAL_${slots.first}`);
    });
  });

  test("pkcs11: a key without a PIN never starts from another key's login, though one already open signs with it", () =>
    alike(SAME_SERIAL, async () => {
      const uri = 'pkcs11:token=signer-test;id=%01';
      const expected = { publicKey: createPublicKey(keys.first), from: 'the test' };
      const open = async (pin?: string) => {
        const opened = await openSigningKey('test', 'key', key(uri, pin), settings('pkcs11'), expected);
        return () => opened.sign(Buffer.from('data'), { scheme: 'ecdsa', hash: 'sha256', hashGiven: false });
      };
      const hidden = rejectsWith('KEY_BACKEND_FAILED', 'find PKCS#11 key', /no private key matches.*give the PIN/);

      const withPin = await open(first.pin);
      await withPin();
      await assert.rejects(signsFor('pkcs11', keys.first, uri), hidden);
      assert.deepEqual(await logins(), [slots.first]);
      await withPin();
      assert.deepEqual(await logins(), [slots.first]);

      const withoutPin = await open();
      await withPin();
      await withoutPin();
    }));

  // each start loads the module, and most log in, which takes a slow token seconds
  test('openssl-pkcs11: asks which tokens match once per operation, and starts openssl no more than it needs', () =>
    alike({}, async () => {
      const validity = { notBefore: '2026-12-26T00:00:00Z', notAfter: '2027-12-26T00:00:00Z' };
      const extensions = [{ name: 'basicConstraints' as const, ca: true }];
      const caKey = { pem: pem(keys.second) };
      const { certificate: root } = await certificate.selfSign({ key: caKey, subject, validity, extensions });
      const { csr: request } = await csr.create({ key: { pem: pem(ecKey()) }, subject });
      const publicKey = createPublicKey(keys.second);
      const dates = { thisUpdate: validity.notBefore, nextUpdate: validity.notAfter };
      const withOpenssl = settings('openssl-pkcs11');

      const started: ChildProcess[] = [];
      const onStart = (message: unknown) => started.push((message as { process: ChildProcess }).process);
      /** The openssl commands `use` started, in order, with a + where it got the PIN */
      async function starts(use: () => Promise<unknown>): Promise<string> {
        started.length = 0;
        subscribe('child_process', onStart);
        try {
          await use();
        } finally {
          unsubscribe('child_process', onStart);
        }
        return (
          started
            // a signature is made through sh: sh -c <script> sh openssl dgst …
            .map(({ spawnargs }) => (spawnargs[0] === 'sh' ? spawnargs.slice(4) : spawnargs))
            .map(([, name = '', ...rest]) => name + (rest.includes('-passin') ? '+' : ''))
            .join(' ')
        );
      }

      for (const [uri, ask] of [
        ['pkcs11:token=second;id=%02', 'storeutl '],
        [`pkcs11:slot-id=${slots.second};id=%02`, ''],
      ] as const) {
        const ref = key(uri, second.pin);
        const ca = { certificate: root, key: ref };
        const newCertificate = () => certificate.sign({ csr: request, ca, subject, validity }, withOpenssl);
        const newCrl = () => crl.create({ ca, ...dates, number: '01', entries: [] }, withOpenssl);
        const newCsr = () => csr.create({ key: ref, subject }, withOpenssl);
        assert.equal(await starts(newCertificate), `${ask}dgst+`, `certificate.sign ${uri}`);
        assert.equal(await starts(newCrl), `${ask}dgst+`, `crl.create ${uri}`);
        // the next operation asks again: tokens can have changed
        for (let i = 0; i < 2; i++) {
          assert.equal(await starts(newCsr), `${ask}pkey+ storeutl+ dgst+`, `csr.create ${uri}`);
        }
        // each signature of a key that stays open is an operation of its own
        const open = await openSigningKey('test', 'key', ref, withOpenssl, { publicKey, from: 'the test' });
        const sign = () => open.sign(Buffer.from('data'), { scheme: 'ecdsa', hash: 'sha256', hashGiven: false });
        for (let i = 0; i < 2; i++) assert.equal(await starts(sign), `${ask}dgst+`, `sign ${uri}`);
      }
    }));

  describe('a module whose threads outlive C_Finalize', () => {
    /** Runs this in a Node of its own, which a crash would end. It gets `open`, which logs in and finds the key */
    async function inNode(
      body: string,
    ): Promise<{ code: number; signal?: string | null; stdout: string; stderr: string }> {
      const from = (path: string) => JSON.stringify(new URL(path, import.meta.url).href);
      const script = `
        import lib from ${JSON.stringify(import.meta.resolve('pkcs11js'))};
        import { Pkcs11Sessions } from ${from('../../src/index.ts')};
        import { pkcs11PublicKey } from ${from('../../src/pkcs11-key.ts')};
        const module = ${JSON.stringify(module)};
        const open = (sessions) =>
          pkcs11PublicKey(sessions, { uri: 'pkcs11:token=second;id=%02', module, pin: ${JSON.stringify(second.pin)} });
        const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
        ${body}
        console.log('done');`;
      const env = { ...process.env, ...first.environment, TWIN_THREAD_MS: '200' };
      try {
        const run = await promisify(execFile)(process.execPath, ['--input-type=module', '-e', script], { env });
        return { code: 0, ...run };
      } catch (error) {
        return error as Awaited<ReturnType<typeof inNode>>;
      }
    }
    const ends = async (body: string) => {
      const { code, signal, stdout, stderr } = await inNode(body);
      assert.deepEqual({ code, signal: signal ?? null, stdout }, { code: 0, signal: null, stdout: 'done\n' }, stderr);
    };

    test('is closed and opened again, and the process goes on', () =>
      ends(`
        for (let i = 0; i < 3; i++) {
          const sessions = new Pkcs11Sessions();
          await open(sessions);
          await sessions.close();
          await wait(i * 20);
        }
        await wait(300);`));

    test('is still loaded as the process exits, closed or not', async () => {
      await ends('const sessions = new Pkcs11Sessions(); await open(sessions); await sessions.close();');
      await ends('await open(new Pkcs11Sessions());');
    });

    test('stays usable for an application that has it open with pkcs11js itself', () =>
      ends(`
        const own = new lib.PKCS11();
        own.load(module);
        own.C_Initialize();
        const slots = own.C_GetSlotList(true).length;
        const session = own.C_OpenSession(own.C_GetSlotList(true)[0], lib.CKF_SERIAL_SESSION);
        const sessions = new Pkcs11Sessions();
        await open(sessions);
        await sessions.close();
        own.C_GetSessionInfo(session);
        if (own.C_GetSlotList(true).length !== slots) throw new Error('slots');
        own.C_Finalize();
        own.close();
        // and the application's own next start of it
        const next = new lib.PKCS11();
        next.load(module);
        next.C_Initialize();
        next.C_GetSlotList(true);
        next.C_Finalize();
        next.close();
        await wait(300);`));
  });

  test("a module that can't be loaded is refused as pkcs11js finds it", async () => {
    const [missing, text, other] = ['missing.so', 'text.so', 'other.so'].map((name) => join(dir, name)) as [
      string,
      string,
      string,
    ];
    await writeFile(text, 'not a library');
    await writeFile(join(dir, 'other.c'), 'int nothing_of_pkcs11;');
    await promisify(execFile)('cc', ['-shared', '-fPIC', '-o', other, join(dir, 'other.c')]);
    for (const path of [missing, text, other]) {
      const sessions = new Pkcs11Sessions();
      await assert.rejects(
        csr.create(
          { key: { pkcs11: { uri: 'pkcs11:id=%01', module: path } }, subject },
          { backends: ['pkcs11'], pkcs11: sessions },
        ),
        {
          code: 'UNSUPPORTED',
          message: `load PKCS#11 module: ${path}: error; check the module path, or allow the openssl-pkcs11 backend`,
        },
      );
      await sessions.close();
    }
  });

  describe('a PIN a token refused', () => {
    const attempt = (slot: number, pin: string, message: RegExp) =>
      assert.rejects(
        csrKey('pkcs11', `pkcs11:slot-id=${slot};id=%01`, pin),
        rejectsWith('KEY_BACKEND_FAILED', 'PKCS#11 login', message),
      );
    const [refusedNow, refusedBefore] = [/CKR_PIN_INCORRECT/, /refused this PIN before/];

    // labels that differ, and tokens alike in everything but the slot
    for (const says of [SAME_SERIAL, SAME]) {
      const named = Object.keys(says).join(', ');
      test(`is remembered while its twin logs in (${named})`, () =>
        alike(says, async () => {
          await attempt(slots.first, wrongPin, refusedNow);
          assert.ok(same(await csrKey('pkcs11', `pkcs11:slot-id=${slots.second};id=%02`, second.pin), keys.second));
          await attempt(slots.first, wrongPin, refusedBefore);
          assert.deepEqual(await logins(), [slots.first, slots.second]);
        }));

      // the flags are the same all along, so only which token it is decides
      test(`says nothing about its twin (${named})`, () =>
        alike({ ...says, TWIN_PIN_LOW: '1' }, async () => {
          await attempt(slots.first, wrongPin, refusedNow);
          await attempt(slots.second, wrongPin, refusedNow);
          await attempt(slots.second, `${wrongPin}-too`, refusedNow);
          assert.deepEqual(await logins(), [slots.first, slots.second, slots.second]);
          await attempt(slots.first, wrongPin, refusedBefore);
          await attempt(slots.second, `${wrongPin}-too`, refusedBefore);
          assert.deepEqual(await logins(), []);
        }));
    }

    test('is remembered after the sessions close', async () => {
      for (const message of [refusedNow, refusedBefore, refusedBefore]) {
        await alike(SAME, () => attempt(slots.first, wrongPin, message));
      }
      assert.deepEqual(await logins(), [slots.first]);
    });

    test('is asked again once the flags show a login or a reset', () =>
      alike(SAME, async () => {
        await attempt(slots.first, wrongPin, refusedNow);
        await attempt(slots.first, wrongPin, refusedBefore);
        assert.ok(same(await csrKey('pkcs11', `pkcs11:slot-id=${slots.first};id=%01`, first.pin), keys.first));
        await attempt(slots.first, wrongPin, refusedNow);
        assert.deepEqual(await logins(), [slots.first, slots.first, slots.first]);
      }));

    test('is remembered where the token moved to another slot, and not for the one now in its old slot', () => {
      const [a, b] = [`TWIN_SERIAL_${slots.first}`, `TWIN_SERIAL_${slots.second}`];
      // the flags are the same all along, so only which token it is decides
      return alike({ TWIN_LABEL: '', TWIN_PIN_LOW: '1', [a]: 'moving', [b]: 'staying' }, async () => {
        await attempt(slots.first, wrongPin, refusedNow);
        Object.assign(process.env, { [a]: 'staying', [b]: 'moving' });
        await attempt(slots.second, wrongPin, refusedBefore);
        assert.deepEqual(await logins(), [slots.first]);
        await attempt(slots.first, wrongPin, refusedNow);
        assert.deepEqual(await logins(), [slots.first]);
        await attempt(slots.second, wrongPin, refusedBefore);
        assert.deepEqual(await logins(), []);
      });
    });

    test('is asked again once the token has changed', () =>
      alike({ ...SAME, TWIN_PIN_LOW: '1' }, async () => {
        await attempt(slots.first, wrongPin, refusedNow);
        await attempt(slots.first, wrongPin, refusedBefore);
        process.env.TWIN_LABEL = 'renamed';
        await attempt(slots.first, wrongPin, refusedNow);
        assert.deepEqual(await logins(), [slots.first, slots.first]);
      }));
  });
});
