// A key on a PKCS#11 token as a kind of key reference: its checks, and the two backends that reach it, pkcs11js
// (src/pkcs11-key.ts) and openssl with pkcs11-provider (src/openssl-key.ts).
import { checkFields, checkText } from 'node-pki-schema/internal';
import { Signer2Error } from './errors.ts';
import { fixFor, invalid, needExpected, type KeyKind } from './key-kind.ts';
import { opensslKey, opensslPublicKey, opensslRefusal } from './openssl-key.ts';
import { pkcs11Key, pkcs11PublicKey, pkcs11Refusal, Pkcs11Sessions, type TokenKey } from './pkcs11-key.ts';
import { checkPkcs11Uri } from './pkcs11-uri.ts';

/** A private key on a PKCS#11 token */
export interface Pkcs11Key {
  /**
   * RFC 7512 URI naming the token and the key by path attributes only, such as
   * `pkcs11:serial=0123;id=%01;type=private`: no query, never the PIN or the module
   */
  uri: string;
  /** the user PIN */
  pin?: string;
  /** the PKCS#11 module, such as /usr/lib/x86_64-linux-gnu/libykcs11.so */
  module: string;
}

/** What a key on a token needs of KeySettings, which documents it */
export interface Pkcs11Settings {
  pkcs11?: Pkcs11Sessions;
}

export const pkcs11Keys: KeyKind<{ pkcs11: Pkcs11Key }, Pkcs11Settings> = {
  name: 'pkcs11',

  checkSetting(step, given) {
    if (given === undefined) return {};
    if (given instanceof Pkcs11Sessions) return { pkcs11: given };
    throw invalid(step, 'settings.pkcs11 must be a Pkcs11Sessions; make one per process with new Pkcs11Sessions()');
  },

  checkReference(step, path, reference) {
    const ref = checkTokenKey(step, path, reference);
    return ({ pkcs11, run }) => {
      // the settings are given once per operation, so this ends with it
      let oneTokenMatches = false;
      return {
        readers: [
          ['pkcs11', async () => pkcs11PublicKey(needSessions(pkcs11), ref)],
          [
            'openssl-pkcs11',
            async (signal) => {
              const publicKey = await opensslPublicKey(ref, run, signal);
              oneTokenMatches = true;
              return publicKey;
            },
          ],
        ],
        candidates(expectedKey) {
          const expected = needExpected(step, path, expectedKey);
          const fix = fixFor(path, expected);
          return [
            ['pkcs11', () => pkcs11Key(needSessions(pkcs11), ref, expected.publicKey, fix), pkcs11Refusal],
            [
              'openssl-pkcs11',
              // openssl signs with the first key the URI matches, and counting them would be another login each time
              () =>
                opensslKey(
                  { pkcs11: ref },
                  expected.publicKey,
                  `${fix}, and the only one its URI matches`,
                  run,
                  oneTokenMatches,
                ),
              (choice) => opensslRefusal(choice, true),
            ],
          ];
        },
      };
    };
  },
};

function checkTokenKey(step: string, path: string, reference: unknown): TokenKey {
  const fields = checkFields(step, path, reference, ['pkcs11']);
  const at = `${path}.pkcs11`;
  const { uri, pin, module } = checkFields(step, at, fields.pkcs11, ['uri', 'pin', 'module']);
  checkText(step, `${at}.uri`, uri);
  checkText(step, `${at}.module`, module);
  if (pin !== undefined) checkText(step, `${at}.pin`, pin);
  // the exact string checked here is the one openssl gets
  checkPkcs11Uri(step, `${at}.uri`, uri);
  return { uri, module, ...(pin === undefined ? {} : { pin }) };
}

function needSessions(sessions: Pkcs11Sessions | undefined): Pkcs11Sessions {
  if (sessions !== undefined) return sessions;
  throw new Signer2Error(
    'UNSUPPORTED',
    'load PKCS#11 module',
    'the pkcs11 backend needs settings.pkcs11, the process-wide Pkcs11Sessions; give it, or allow the openssl-pkcs11 backend',
  );
}
