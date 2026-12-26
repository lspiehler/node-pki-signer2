# ADR 0002: Key backends

Status: accepted, 2026-12-24

## Context

node-pki-signer 0.5 proved four places a key can live against OpenSSL (its ADR 0003): software keys with
node:crypto, PKCS#11 tokens through pkcs11js and through `openssl dgst` with pkcs11-provider, Google Cloud KMS through
the KMS API, and PEM keys through `openssl dgst`. It named each signature by OpenSSL's algorithm name, chose among
backends by an allowlist, and sent anything not allowlisted to node-openssl-cert2. signer2 has no such fallback, and
node-pki-schema's `chooseSignature` now decides how a signature is made: `pkcs1`, `ecdsa`, `pss` or `pure`, with the
hash.

## Decision

1. The backends are node-pki-signer's code, copied with their tests, and changed only where the new types need it.
   A `SigningKey` has a `backend`, the `publicKey` every signature must verify with, and
   `sign(data, choice, { signal })`, which takes the schema's `SignatureChoice`. Building a structure never depends on
   where the key lives. One wrapper (`src/backend.ts`) does what every backend's sign shares: it refuses a choice made
   for another key type with `UNSUPPORTED`, stops on an aborted signal, and verifies the signature (point 3).
2. What each backend signs:

   | Backend                    | Signs                                                                                                        |
   | -------------------------- | ------------------------------------------------------------------------------------------------------------ |
   | `software`                 | everything node:crypto signs: RSA PKCS #1 v1.5 and PSS, RSA-PSS keys, ECDSA, Ed25519, Ed448, ML-DSA, SLH-DSA |
   | `openssl`                  | the same, with `openssl dgst -sign`; PSS arguments as cert3 gives them for the key (below)                   |
   | `pkcs11`, `openssl-pkcs11` | RSA PKCS #1 v1.5 and ECDSA with sha256, sha384 and sha512, what SoftHSM proved                               |
   | `google-kms`               | sha256 with PKCS #1 v1.5 RSA, the one kind tested against Google's service                                   |
   | `azure-key-vault`          | RSA PKCS #1 v1.5 and PSS, and ECDSA with each curve's own hash (ADR 0010)                                    |

   A backend asked for anything else rejects with `UNSUPPORTED` before it signs, and says what to use instead. It
   never falls back silently. The google-kms backend's code still handles ECDSA digests and ML-DSA messages, tested against
   the stand-in client, so a kind joins once a live test passes for it. PSS through openssl follows the schema's
   `choice.key` as cert3 does: an RSA key gets the padding, `rsa_pss_saltlen:digest` and MGF1 on the same hash, a key
   restricted to PSS without parameters only the salt and MGF1, and a key with its own parameters only the hash.

3. Every signature from a backend other than `software` is verified against the expected public key before it is
   returned, and one that doesn't verify is `SIGNATURE_MISMATCH`. A token, KMS or openssl signs with a key signer2
   never sees, so this is the only proof that it is the caller's key. Each backend verifies inside its own sign, so no
   path into a backend returns an unverified signature. The pkcs11 backend opens keys only through `openSigningKey`:
   `Pkcs11Sessions` exposes nothing but its constructor and `close()`.
4. pkcs11js keeps node-pki-signer's session handling, now shared by the whole process: PKCS#11 allows one
   `C_Initialize` per process, so each module is loaded once for every `Pkcs11Sessions`, and a module something else
   already initialized (`CKR_CRYPTOKI_ALREADY_INITIALIZED`) is used as it is and never finalized by signer2. Each token
   has one logged-in session, each signature a session of its own, and the PIN is kept only as a SHA-256 hash.
   - **Wrong PIN** - The token's answer is final. The hash of the last PIN a token refused is kept, by the token's slot,
     manufacturer, model, serial and label (ADR 0003 decision 2), and that PIN is refused again without calling
     `C_Login`, since a YubiKey counts every try against its retries. A working login is never logged out for it. It is
     forgotten after 10 minutes, or as soon as the token's label or flags differ from what it was right after the
     refusal, such as after a PIN reset. Closing the last `Pkcs11Sessions` doesn't forget it. A different PIN is tried, which first ends the old login, as PKCS#11 requires.
   - **Kept in memory** - A module can have threads that still run after `C_Finalize`, as libkmsp11's do, and the process
     crashes when the module is unloaded under them. pkcs11js unloads it in `close()` and as the process exits, so on
     Linux each module is first loaded with `RTLD_NODELETE`, through `process.dlopen`. It is finalized and started again
     as before, but a new version of its file is used only after a restart. musl never unloads a library anyway. With
     libkmsp11 1.8 and 1.9 under load, 0 of 2201 processes crashed, and 49 of 2131 without it.
   - **Re-login** - A signature that finds no key, or gets `CKR_USER_NOT_LOGGED_IN`, logs in again and is retried
     once, because another process using a YubiKey resets the login. Each login has an epoch, so a signature that
     failed under an older login neither logs out nor repeats a newer one that another signature made meanwhile.
     pkcs11js calls are synchronous, so two logins never run at once.
   - **C_SignInit** - A mechanism or key the token can't use this way is `UNSUPPORTED`, a lost login takes the
     re-login path, and anything else is `KEY_BACKEND_FAILED` and ends the login, so the next signature starts
     afresh. Native errors never escape unwrapped: each is reduced to its `CKR_` name.
   - **close()** - Keys of a closed `Pkcs11Sessions` refuse to sign with a message that says so. The last
     `Pkcs11Sessions` using a module waits for the signatures running, then logs out, finalizes the module if it
     initialized it, and closes it. The module keeps its entry until then, so an open meanwhile waits and starts it
     afresh. Modules are known by their real path, so a symlink and its target are one module. A hard link or a second
     mount isn't recognised: use one path for a module.
5. Keys and secrets never touch the disk or the command line (secrets never in arguments,
   passphrases in the environment). The openssl backend gets a PEM key on a pipe bash opens (`-sign <(cat <&3)`).
   openssl asks for a PIN it wasn't given on standard input, so openssl-pkcs11 gives it the data to sign as a file, in a
   pipe sh opens (`/dev/fd/4`), and its standard input is empty. With the data there, its first line reached the token
   as a PIN, and each signature cost the token a try.
   The passphrase or PIN goes in a variable with a one-time name, `-passin env:SIGNER2_PASSIN_<random>`, so it may
   hold any character the schema takes, line breaks included, at any length. openssl gets a minimal environment:
   PATH (with Path and SystemRoot on Windows), `OPENSSL_CONF` set to an empty config, `PKCS11_PROVIDER_MODULE` for a
   token, that variable, and only the variables `settings.environment` names, such as `SOFTHSM2_CONF`. The empty
   config is `/dev/null`, or `NUL` on Windows, so signer2 writes no file of its own and the system's openssl.cnf
   never changes a signature. A PKCS#11 URI is an argument, so it is checked against an allow-list of path
   attributes (ADR 0003), passed on exactly as checked, and replaced by "the PKCS#11 URI" in any openssl message.
   openssl-pkcs11 runs one openssl per signature, so it logs in each time: a wrong PIN costs a retry on every
   signature. Prefer the pkcs11 backend where a wrong PIN is likely.
   - **Timeouts** - `settings.timeout`, 30 seconds by default as in cert3, stops an openssl that hangs (its whole
     process group) with `TIMEOUT` and passes the same deadline to KMS. It ends the wait for `settings.googleKms` to
     return the client too. The caller's `signal` stops each of them with `ABORTED`. A pkcs11js signature can't be
     stopped once it starts, since PKCS#11 has no cancel: the signal is checked before it starts.
   - **Exit codes** - An openssl that can't be started (missing, not a program, a folder), or that bash can't run
     (exit 126 or 127), is `OPENSSL_NOT_FOUND`.
   - **Ending the call** - A timeout or abort ends the call at once and closes the pipes, so a process that left
     openssl's group can't hold it. openssl may write at most 64 KiB to stdout and to stderr.
6. On Windows the openssl backend can't take a PEM key: openssl there can't read one from a pipe, and signer2 never
   writes a key to a file, even encrypted. It rejects with `UNSUPPORTED`, and the software backend signs those keys.
   A Windows named pipe could carry the key later if a caller needs it. openssl-pkcs11 rejects the same way there, since
   the data it signs needs such a pipe too, and pkcs11 signs with those keys.
7. pkcs11js and @google-cloud/kms stay optional peer dependencies, loaded only when a key needs them.

## Consequences

- Deterministic signatures are byte for byte the same from every backend that holds the key (RSA PKCS #1 v1.5 and
  Ed25519 from software and openssl, RSA PKCS #1 v1.5 from both token backends and the stand-in KMS).
  `test/differential/backends.test.ts` checks this for every key kind and hash cert3 takes.
- PKCS#11 PSS, Ed25519 and ML-DSA, and Google Cloud KMS beyond RSA sha256, need a test on a token or against Google's service
  before they are allowed.
- The PKCS#11 tests run where SoftHSM and pkcs11-provider are installed, and in CI. Elsewhere they are skipped. A
  second pkcs11js handle logs the token out to test the re-login on SoftHSM, and a count of `C_Login` calls proves a
  wrong PIN reaches the token once. The YubiKey case itself is covered by node-pki-signer's live test.
- A pkcs11js token that never answers still holds its signature, as it did in node-pki-signer. Only openssl and KMS
  can be stopped.
- `OPENSSL_CONF=/dev/null` and `NUL` are proven by a unit test: a config that asks for FIPS digests breaks
  `openssl dgst`, and signer2's environment signs anyway with that config in the caller's environment.
- node-pki-signer gave openssl the whole `process.env` and the system's openssl.cnf. signer2 gives it neither, so a
  setup that relies on either (a provider or engine configured in openssl.cnf, a variable a module reads) must name it
  in `settings.environment` when it moves to signer2.
