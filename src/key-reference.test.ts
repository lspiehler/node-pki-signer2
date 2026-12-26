import assert from 'node:assert/strict';
import { createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto';
import { chmod, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, test } from 'node:test';
import { craftedKeys } from '../test/differential/crafted-keys.ts';
import { CODES, encryptedWriteRefused, LEAK, publicKeyRefused } from '../test/differential/host-refusals.ts';
import { Signer2Error } from './errors.ts';
import { checkSigningKey, openSigningKey, prepareSigningKey, type SignerKeyReference } from './key-reference.ts';
import { Pkcs11Sessions } from './pkcs11-key.ts';

/**
 * An EC P-256 key encrypted with `right`, fixed so that `wrong` always fails the same way: a wrong passphrase leaves
 * valid CBC padding about one time in 300 with a key made fresh, and then fails with another code
 */
const FIXTURE = {
  pem: `-----BEGIN ENCRYPTED PRIVATE KEY-----
MIH0MF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBC6+O1p18RuqxpuXCf3
zXECAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQFpT8Tm7T+yHdIIZ+
A5n6mwSBkIUtwNEjj4SVhDzBUO3EAXVgUqO2ED+hNo5pTJeog1vlbZiDTUTRfZHl
c4Zz6UZ7GKsyCfL5yEvEATU7hw4UeFafKpA3fe5kpU2GG+xffYxrzwdjPfpd6LfB
kRy9Le19OerD6b4gjoQ0/71ATXMgbV0Q9KZFAwrmaARit/3yW1SJgAwUOEi8lZj0
vD0FVmU4yQ==
-----END ENCRYPTED PRIVATE KEY-----
`,
  right: 'the right passphrase',
  wrong: 'the wrong passphrase',
};

const { privateKey } = generateKeyPairSync('ed25519');
const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
const publicKey = createPublicKey(privateKey);
const other = createPublicKey(generateKeyPairSync('ed25519').privateKey);
const expected = { publicKey, from: 'ca.certificate' };
const module = '/usr/lib/softhsm/libsofthsm2.so';
const uri = 'pkcs11:token=ca;id=%01;type=private';
const keyVersion = 'projects/p/locations/global/keyRings/r/cryptoKeys/ca/cryptoKeyVersions/1';
const keyId = `https://v-1.vault.azure.net/keys/ca/${'0'.repeat(32)}`;

/** Rejects with INVALID_OPTION (or another code) at this step, with exactly this message after the step */
function refused(message: string | RegExp, code = 'INVALID_OPTION', step = 'sign certificate') {
  return (error: unknown) => {
    assert.ok(error instanceof Signer2Error, String(error));
    assert.equal(error.code, code);
    assert.equal(error.step, step);
    if (typeof message === 'string') assert.equal(error.message, `${step}: ${message}`);
    else assert.match(error.message, message);
    return true;
  };
}

const open = (reference: unknown, settings = {}, expectedKey?: typeof expected) =>
  openSigningKey('sign certificate', 'ca.key', reference as SignerKeyReference, settings, expectedKey);

describe('openSigningKey: PEM keys', () => {
  test("refuses with cert3's text and node:crypto's code only when the host's OpenSSL won't write the key again", async () => {
    const text = (code: string) =>
      `node:crypto opened ca.key.pem but couldn't write its key again for OpenSSL (${code}); give an RSA, EC, Ed25519, Ed448, ML-DSA or SLH-DSA key as OpenSSL writes it`;
    for (const [given, shown] of CODES) {
      // the write openssl gets, encrypted with a passphrase made for it: only the openssl backend needs it
      await encryptedWriteRefused(given, async () => {
        assert.equal((await open({ pem: keyPem })).backend, 'software');
        await assert.rejects(open({ pem: keyPem }, { backends: ['openssl'] }), (error: unknown) => {
          // on Windows the openssl backend takes no PEM key, which is said before the key would be written
          if (process.platform === 'win32')
            refused(/can't take a PEM key on Windows/, 'UNSUPPORTED', 'load key')(error);
          else refused(text(shown))(error);
          assert.equal((error as Error).cause, undefined);
          assert.ok(!(error as Error).message.includes(LEAK));
          return true;
        });
      });
      // the public key every backend needs
      await publicKeyRefused(given, async () => {
        await assert.rejects(open({ pem: keyPem }), (error: unknown) => {
          refused(text(shown))(error);
          assert.equal((error as Error).cause, undefined);
          return true;
        });
      });
    }
  });

  test("a signature node:crypto can't make is KEY_BACKEND_FAILED with its code only, and no cause", async () => {
    const rsa = generateKeyPairSync('rsa', { modulusLength: 1024 }).privateKey.export({ type: 'pkcs8', format: 'pem' });
    const key = await open({ pem: rsa });
    // PSS with SHA-512 doesn't fit in a 1024-bit key, which node:crypto finds only when it signs
    const error = await key.sign(new Uint8Array([1]), { scheme: 'pss', hash: 'sha512', key: 'rsa' }).then(
      () => assert.fail('expected a refusal'),
      (caught: unknown) => caught,
    );
    assert.ok(error instanceof Signer2Error);
    assert.equal(error.code, 'KEY_BACKEND_FAILED');
    assert.match(
      error.message,
      /^sign with node:crypto: node:crypto couldn't sign \(([A-Z0-9_]+|error)\); check that the key can sign this way$/,
    );
    assert.equal(error.cause, undefined);
  });

  test('signs with node:crypto unless told otherwise', async () => {
    const key = await open({ pem: keyPem });
    assert.equal(key.backend, 'software');
    assert.ok(key.publicKey.equals(publicKey));
  });

  test('signs with openssl when only that backend is allowed, except on Windows', async () => {
    if (process.platform === 'win32') {
      await assert.rejects(
        open({ pem: keyPem }, { backends: ['openssl'] }),
        refused(/can't take a PEM key on Windows/, 'UNSUPPORTED', 'load key'),
      );
      return;
    }
    const key = await open({ pem: keyPem }, { backends: ['openssl'] });
    assert.equal(key.backend, 'openssl');
  });

  test('takes a PEM key whose public key is the expected one, and refuses any other', async () => {
    await open({ pem: keyPem }, {}, expected);
    await assert.rejects(
      open({ pem: keyPem }, {}, { publicKey: other, from: 'ca.certificate' }),
      refused("ca.key isn't the private key of the public key in ca.certificate; give the key that belongs to it"),
    );
  });

  test('refuses a wrong passphrase without repeating it', async () => {
    assert.equal((await open({ pem: FIXTURE.pem, passphrase: FIXTURE.right })).backend, 'software');
    await assert.rejects(open({ pem: FIXTURE.pem, passphrase: FIXTURE.wrong }), (error) => {
      refused(
        "ca.key.pem couldn't be read with ca.key.passphrase (ERR_OSSL_BAD_DECRYPT); check the passphrase, and give an RSA, EC, Ed25519, Ed448, ML-DSA or SLH-DSA key",
      )(error);
      assert.equal((error as Error).cause, undefined);
      return true;
    });
  });

  test("refuses with node-pki-schema's texts, as cert3 does", async () => {
    const encrypted = privateKey.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'x' });
    await assert.rejects(
      open({ pem: encrypted }),
      refused('ca.key.pem is encrypted; give its passphrase as ca.key.passphrase'),
    );
    await assert.rejects(
      open({ pem: keyPem, passphrase: 'x' }),
      refused("ca.key.pem isn't encrypted; leave ca.key.passphrase out"),
    );
    await assert.rejects(
      open({ pem: keyPem, extra: 1 }),
      refused('ca.key has no option "extra"; the options are pem, passphrase'),
    );
    await assert.rejects(open('not a key'), refused('ca.key must be a plain object'));
  });

  test("opens a PEM key with node-pki-schema, refusing one node:crypto opens but can't write", async () => {
    for (const { name, key, refused: part } of craftedKeys('crafted pass')) {
      if (part === undefined) {
        assert.equal((await open(key)).backend, 'software', name);
        continue;
      }
      const error = await open(key).then(
        () => assert.fail(`${name}: expected a refusal`),
        (caught: unknown) => caught,
      );
      assert.ok(error instanceof Signer2Error && error.code === 'INVALID_OPTION', `${name}: ${String(error)}`);
      assert.ok(error.message.startsWith('sign certificate: ') && error.message.includes(part), error.message);
      assert.equal(error.cause, undefined, name);
    }
  });

  test("doesn't change the reference", async () => {
    const reference = { pem: keyPem };
    await open(reference);
    assert.deepEqual(reference, { pem: keyPem });
  });

  test(
    "gives openssl a key it wrote from the opened key under a passphrase of its own, never the caller's text",
    { skip: process.platform === 'win32' && 'no PEM keys for openssl on Windows' },
    async () => {
      const dir = await mkdtemp(join(tmpdir(), 'signer2-given-'));
      try {
        // stands in for openssl: keeps the key and passphrase it is given, then signs with the real one
        const bin = join(dir, 'openssl');
        await writeFile(
          bin,
          [
            '#!/bin/bash',
            'args=("$@")',
            'for ((i = 0; i < ${#args[@]}; i++)); do',
            '  if [ "${args[i]}" = -sign ]; then cat "${args[i + 1]}" > "$GIVEN/key.pem"; args[i + 1]="$GIVEN/key.pem"; fi',
            'done',
            'env | sed -n \'s/^SIGNER2_PASSIN_[0-9A-F]*=//p\' > "$GIVEN/passphrase"',
            'exec openssl "${args[@]}"',
            '',
          ].join('\n'),
        );
        await chmod(bin, 0o755);
        const passphrase = 'the caller passphrase';
        const encrypted = privateKey.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase });
        const settings = { backends: ['openssl'], openssl: bin, environment: { GIVEN: dir } };
        const given = [];
        for (const reference of [{ pem: encrypted, passphrase }, { pem: keyPem }]) {
          const key = await open(reference, settings);
          await key.sign(Buffer.from('x'), { scheme: 'pure', type: 'ed25519' });
          const pem = await readFile(join(dir, 'key.pem'), 'utf8');
          const secret = (await readFile(join(dir, 'passphrase'), 'utf8')).trim();
          assert.match(pem, /^-----BEGIN ENCRYPTED PRIVATE KEY-----\n/);
          assert.notEqual(pem, encrypted);
          assert.ok(secret.length >= 43 && secret !== passphrase);
          assert.ok(createPrivateKey({ key: pem, passphrase: secret }).equals(privateKey));
          given.push(secret);
        }
        assert.notEqual(given[0], given[1]);
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    },
  );
});

const NO_WINDOWS = { skip: process.platform === 'win32' && 'openssl-pkcs11 is refused on Windows' };

describe('openSigningKey: PKCS#11 keys', () => {
  const sessions = new Pkcs11Sessions();

  test('needs the public key to check its signatures against', async () => {
    await assert.rejects(
      open({ pkcs11: { uri, module } }),
      refused(
        "ca.key is a key signer2 can't read, so its public key must come with it; give expected: { publicKey, from } with the key's public key and the option it comes from, such as its certificate",
      ),
    );
  });

  test('refuses a PIN or anything else in the URI that would reach openssl, in any form, without repeating it', async () => {
    const pin = '123456';
    const bypasses = [
      // a query, a second '?', '&', a fragment, path attributes, case and escapes
      `${uri}?pin-value=${pin}`,
      `${uri}?module-name=softhsm2&pin-source=file:/pin`,
      `${uri};pin-value=${pin}`,
      `pkcs11:pin-value=${pin};token=ca;id=%01;type=private`,
      `${uri}&pin-value=${pin}`,
      `${uri}?module-name=x?pin-value=${pin}`,
      `${uri}?x=a?b&pin-value=${pin}`,
      `${uri}?PIN-VALUE=${pin}`,
      `${uri}?pin%2Dvalue=${pin}`,
      `${uri}?%70in-value=${pin}`,
      `${uri}? pin-value=${pin}`,
      `${uri}#pin-value=${pin}`,
      `${uri};PIN-VALUE=${pin}`,
      `${uri};pin%2dvalue=${pin}`,
      `${uri};%70in-value=${pin}`,
      `${uri};module-path=/tmp/evil.so`,
    ];
    for (const bad of bypasses) {
      await assert.rejects(
        open({ pkcs11: { uri: bad, module } }, {}, expected),
        (error) => {
          refused(/^sign certificate: ca\.key\.pkcs11\.uri (holds|has)/)(error);
          assert.ok(!(error as Error).message.includes(pin), bad);
          return true;
        },
        bad,
      );
    }
  });

  test('reads the URI once, so a getter that changes it is checked on what is used', NO_WINDOWS, async () => {
    let reads = 0;
    const pkcs11 = {
      module,
      get uri() {
        reads += 1;
        return reads < 2 ? uri : `${uri};pin-value=1234`;
      },
    };
    const key = await open({ pkcs11 }, {}, expected);
    assert.equal(reads, 1);
    assert.equal(key.backend, 'openssl-pkcs11');
  });

  test('refuses what is not a PKCS#11 key', async () => {
    await assert.rejects(
      open({ pkcs11: { uri: '-engine', module } }, {}, expected),
      refused("ca.key.pkcs11.uri doesn't start with pkcs11:; give an RFC 7512 URI"),
    );
    await assert.rejects(
      open({ pkcs11: { uri: 'pkcs11:token', module } }, {}, expected),
      refused('ca.key.pkcs11.uri has an attribute without a value; write each as name=value'),
    );
    await assert.rejects(
      open({ pkcs11: { uri } }, {}, expected),
      refused('ca.key.pkcs11.module must be a non-empty string'),
    );
    await assert.rejects(
      open({ pkcs11: { uri, module, pin: '12\n34' } }, {}, expected),
      refused('ca.key.pkcs11.pin contains a control character (such as a line break or tab); remove it'),
    );
    await assert.rejects(
      open({ pkcs11: { uri, module, slot: 1 } }, {}, expected),
      refused('ca.key.pkcs11 has no option "slot"; the options are uri, pin, module'),
    );
    await assert.rejects(
      open({ pkcs11: { uri, module }, pem: keyPem }, {}, expected),
      refused('ca.key has no option "pem"; the options are pkcs11'),
    );
  });

  test(
    'is refused by openssl-pkcs11 on Windows',
    { skip: process.platform !== 'win32' && 'only on Windows' },
    async () => {
      await assert.rejects(
        open({ pkcs11: { uri, module } }, { backends: ['openssl-pkcs11'] }, expected),
        refused(/can't sign on Windows.*use the pkcs11 backend/, 'UNSUPPORTED', 'load key'),
      );
    },
  );

  test('takes a module by any name, a cloud service’s PKCS#11 library too', NO_WINDOWS, async () => {
    for (const library of ['/opt/kms/libkmsp11.so', 'C:\\kms\\kmsp11.dll']) {
      const key = await open({ pkcs11: { uri, module: library } }, { backends: ['openssl-pkcs11'] }, expected);
      assert.equal(key.backend, 'openssl-pkcs11', library);
    }
  });

  test(
    'without PKCS#11 sessions, the pkcs11 backend gives way to openssl-pkcs11, unless only it is allowed',
    NO_WINDOWS,
    async () => {
      const key = await open({ pkcs11: { uri, module, pin: '1234' } }, {}, expected);
      assert.equal(key.backend, 'openssl-pkcs11');
      await assert.rejects(
        open({ pkcs11: { uri, module } }, { backends: ['pkcs11'] }, expected),
        refused(/settings\.pkcs11, the process-wide Pkcs11Sessions/, 'UNSUPPORTED', 'load PKCS#11 module'),
      );
      // a module pkcs11js can't load gives way too
      const fallback = await open(
        { pkcs11: { uri, module: '/nonexistent/module.so' } },
        { pkcs11: sessions },
        expected,
      );
      assert.equal(fallback.backend, 'openssl-pkcs11');
    },
  );

  test('says which backends could sign when settings allow none of them', async () => {
    await assert.rejects(
      open({ pkcs11: { uri, module } }, { backends: ['software', 'google-kms'] }, expected),
      refused(
        'ca.key can be signed only by the pkcs11 or openssl-pkcs11 backend, and settings.backends allows software, google-kms; allow one of them',
        'UNSUPPORTED',
      ),
    );
    await assert.rejects(
      open({ pem: keyPem }, { backends: [] }),
      refused(/allows none; allow one of them$/, 'UNSUPPORTED'),
    );
    await assert.rejects(
      open({ pem: keyPem }, { backends: ['hsm'] }),
      refused(
        'settings.backends must be a list of software, openssl, pkcs11, openssl-pkcs11, google-kms, azure-key-vault; leave it out to allow them all',
      ),
    );
  });
});

describe('openSigningKey: Google Cloud KMS keys', () => {
  test('needs a key version and a KMS client', async () => {
    await assert.rejects(
      open({ googleKms: { keyVersion: `${keyVersion}\n` } }, {}, expected),
      refused('ca.key.googleKms.keyVersion contains a control character (such as a line break or tab); remove it'),
    );
    await assert.rejects(
      open({ googleKms: { keyVersion: 'projects/p/cryptoKeys/ca' } }, {}, expected),
      refused(
        'ca.key.googleKms.keyVersion must name a key version, projects/…/locations/…/keyRings/…/cryptoKeys/…/cryptoKeyVersions/N',
      ),
    );
    await assert.rejects(
      open({ googleKms: { keyVersion } }, {}, expected),
      refused(
        /settings\.googleKms, which returns the Google Cloud KMS client/,
        'UNSUPPORTED',
        'load Google Cloud KMS client',
      ),
    );
    await assert.rejects(open({ googleKms: { keyVersion } }), refused(/its public key must come with it/));
  });
});

describe('openSigningKey: settings and expected', () => {
  test('refuses settings and expected keys that are wrong, before anything is opened', async () => {
    const sparse: string[] = [];
    sparse[1] = 'software';
    const cases: [unknown, unknown, string | RegExp][] = [
      [null, undefined, 'settings must be a plain object'],
      [
        { binpath: '/opt/openssl' },
        undefined,
        /settings has no option "binpath"; the options are backends, pkcs11, googleKms, azureKeyVault, openssl, timeout, environment/,
      ],
      [{ openssl: '' }, undefined, 'settings.openssl must be a non-empty string'],
      [{ openssl: 5 }, undefined, 'settings.openssl must be a non-empty string'],
      [{ backends: sparse }, undefined, /^sign certificate: settings\.backends must be a list of/],
      [{ pkcs11: {} }, undefined, /settings\.pkcs11 must be a Pkcs11Sessions/],
      [{ googleKms: 'client' }, undefined, /settings\.googleKms must be a function/],
      [{ timeout: 0 }, undefined, /settings\.timeout must be a whole number of milliseconds/],
      [{ timeout: 1.5 }, undefined, /settings\.timeout must be a whole number of milliseconds/],
      [{ environment: { OPENSSL_CONF: '/etc/x' } }, undefined, /settings\.environment can't set OPENSSL_CONF/],
      [{ environment: { 'A B': 'x' } }, undefined, /settings\.environment can't set a variable with that name/],
      [
        { environment: { SOFTHSM2_CONF: 1 } },
        undefined,
        'settings.environment.SOFTHSM2_CONF must be a string without NUL characters',
      ],
      [{}, { publicKey: 'x', from: 'ca.certificate' }, /expected\.publicKey must be a public KeyObject/],
      [{}, { publicKey: privateKey, from: 'ca.certificate' }, /expected\.publicKey must be a public KeyObject/],
      [{}, { publicKey }, 'expected.from must be a non-empty string'],
      [{}, { publicKey, from: 'x', extra: 1 }, /expected has no option "extra"/],
    ];
    for (const [settings, expectedKey, message] of cases) {
      await assert.rejects(
        openSigningKey('sign certificate', 'ca.key', { pem: keyPem }, settings as never, expectedKey as never),
        refused(message),
        JSON.stringify(settings),
      );
    }
  });

  test('a key field left undefined is refused by name, not taken for a token key', async () => {
    await assert.rejects(
      open({ pkcs11: undefined, pem: keyPem }),
      refused('ca.key has no option "pkcs11"; the options are pem, passphrase'),
    );
    await assert.rejects(open({ pkcs11: 123 }, {}, expected), refused('ca.key.pkcs11 must be a plain object'));
  });

  // one fault for each setting, in the order they are checked
  const faults: [string, unknown, RegExp][] = [
    ['backends', 'x', /settings\.backends must be a list of/],
    ['pkcs11', 5, /settings\.pkcs11 must be a Pkcs11Sessions/],
    ['googleKms', 5, /settings\.googleKms must be a function/],
    ['azureKeyVault', 5, /settings\.azureKeyVault must be a function/],
    ['openssl', 5, /settings\.openssl must be a non-empty string/],
    ['timeout', 0, /settings\.timeout must be a whole number/],
    ['environment', 5, /settings\.environment must be a plain object/],
  ];

  test('of two settings that are wrong, the first in order is refused', async () => {
    for (const [i, [name, value, message]] of faults.entries()) {
      for (const [later, other] of faults.slice(i + 1)) {
        for (const settings of [
          { [name]: value, [later]: other },
          { [later]: other, [name]: value },
        ]) {
          await assert.rejects(open({ pem: keyPem }, settings), refused(message), `${name} and ${later}`);
        }
      }
    }
  });

  /** An object whose fields are getters that note each read in `reads` */
  const counted = (fields: Record<string, unknown>, reads: string[]): object =>
    Object.defineProperties(
      {},
      Object.fromEntries(
        Object.entries(fields).map(([name, value]) => [
          name,
          {
            enumerable: true,
            get: () => {
              reads.push(name);
              return value;
            },
          },
        ]),
      ),
    );

  test('every setting is read once and in order, before the first is checked', async () => {
    const names = faults.map(([name]) => name);
    const right = {
      timeout: 1000,
      environment: {},
      openssl: 'openssl',
      googleKms: undefined,
      azureKeyVault: undefined,
      backends: ['software'],
    };
    const reads: string[] = [];
    await open({ pem: keyPem }, counted({ ...right, pkcs11: undefined }, reads));
    assert.deepEqual(reads, names);
    reads.length = 0;
    const wrong = Object.fromEntries(faults.map(([name, value]) => [name, value]));
    await assert.rejects(open({ pem: keyPem }, counted(wrong, reads)), refused(faults[0]![2]));
    assert.deepEqual(reads, names);
  });

  test('every field of a key reference is read once', async () => {
    for (const [kind, fields, settings] of [
      ...(process.platform === 'win32'
        ? []
        : ([['pkcs11', { uri, pin: '1234', module }, { backends: ['openssl-pkcs11'] }]] as const)),
      ['googleKms', { keyVersion }, { googleKms: () => Promise.resolve({}) }],
      ['azureKeyVault', { keyId }, { azureKeyVault: () => Promise.resolve({}) }],
    ] as const) {
      const reads: string[] = [];
      await open(counted({ [kind]: counted(fields, reads) }, reads), settings, expected);
      assert.deepEqual(reads, [kind, ...Object.keys(fields)]);
    }
  });

  test('a key reference of two kinds is refused by the name of the other, in either order and where one is undefined', async () => {
    const token = { uri, module };
    const pkcs11Only = refused('ca.key has no option "googleKms"; the options are pkcs11');
    const googleOnly = refused('ca.key has no option "pkcs11"; the options are googleKms');
    for (const [reference, refusal] of [
      [{ pkcs11: token, googleKms: { keyVersion } }, pkcs11Only],
      [{ googleKms: { keyVersion }, pkcs11: token }, pkcs11Only],
      [{ pkcs11: token, googleKms: undefined }, pkcs11Only],
      [{ googleKms: undefined, pkcs11: token }, pkcs11Only],
      [{ pkcs11: undefined, googleKms: { keyVersion } }, googleOnly],
      [{ googleKms: { keyVersion }, pkcs11: undefined }, googleOnly],
    ] as const) {
      await assert.rejects(open(reference, {}, expected), refusal, JSON.stringify(reference));
    }
  });

  test('an abort while Google Cloud KMS is asked for the public key stops the wait at once', async () => {
    const reason = new Error('the caller has enough');
    const controller = new AbortController();
    const client = {
      getPublicKey: () => {
        setImmediate(() => {
          controller.abort(reason);
        });
        return new Promise(() => undefined);
      },
    };
    const settings = { googleKms: () => Promise.resolve(client as never), timeout: 2000 };
    const checked = checkSigningKey('create CSR', 'key', { googleKms: { keyVersion } }, settings);
    await assert.rejects(
      prepareSigningKey('create CSR', 'key', checked).readPublicKey(controller.signal),
      (error: unknown) => {
        refused('stopped by the caller', 'ABORTED', 'Google Cloud KMS getPublicKey')(error);
        assert.equal((error as Error).cause, reason);
        return true;
      },
    );
  });
});
