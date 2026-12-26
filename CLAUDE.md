# CLAUDE.md

A native X.509 signer for Node.js, the successor to node-pki-signer. It takes the options of node-openssl-cert3
(`lspiehler/node-openssl-cert3`) and returns the same results, built in-process instead of by the openssl command line.
Decisions and their reasons are in `docs/adr/`; read them before changing the design. How it fits with node-pki-schema
and node-openssl-cert3 is in `docs/maintainer-notes.md`.

## Changes

- Make every change on a branch and open a pull request against `master`. Don't push to `master`.
- If you notice anything urgent while working (security, crashes, data loss), report it, even if it's outside the task.
- Prepare version bumps with their CHANGELOG.md entry and check the tarball (`npm run build`, then
  `node scripts/check-pack.mjs`). The maintainer publishes.

## Code

- TypeScript, erasable syntax only (tests run with Node's type stripping); `async`/`await`, promises only. The package is published as compiled ES modules plus types (`npm run build` → `dist/`).
- Output must match node-openssl-cert3's: the same options, the same bytes (or a signature that verifies where it isn't deterministic), the same refusals with the same code and text. Any intended difference needs an ADR and an entry in the harness's list of differences.
- Option types, option checks with their refusal texts, the extension order, the limits and the shared error codes live in node-pki-schema, shared with cert3. Change them there, never copy them here. Every operation is wrapped in `withSigner2Errors`, which turns the schema's `Refusal` into a `Signer2Error`.
- Every key custody is a `SigningKey` backend (`src/signing-key.ts`); building a structure never depends on where the key lives. Every signature from a backend other than `software` is verified against the expected public key before it is returned (ADR 0002).
- No OpenSSL fallback for whole operations: what signer2 can't do is refused with `UNSUPPORTED`, and the caller uses cert3.
- Prefer what Node and the libraries already in use provide (`node:crypto`, `pkcs11js`, `@google-cloud/kms`, `@azure/keyvault-keys`) over custom code. No new runtime dependencies; the only one is
  node-pki-schema, pinned to one exact version.
- Stateless: no files, no caches of keys. The only state allowed is long-lived clients and sessions (the Google Cloud KMS client, an Azure Key Vault client for each credential, PKCS#11 sessions).
- Never mutate the caller's input.

## Secrets

- Never log or put in errors: private keys, passphrases, PINs, KMS credentials, challenge passwords, CSRs (they can contain the SCEP challenge).
- Keys stay in memory (`KeyObject`). node-pki-signer2 never writes a key to disk, not even encrypted. Where openssl needs a key, it gets it on a pipe, and the passphrase or PIN in a one-time environment variable (`-passin env:`); never a file or an argument. openssl gets a minimal environment and an empty config. A PKCS#11 URI is an argument, so it is checked by the allow-list in `src/pkcs11-uri.ts`.

## Errors

- Every failure is a `Signer2Error` with a code from `ErrorCode` and the step that failed. Messages say what is wrong, name the option's path, and end with the fix.

## Tests

- `node:test`. The differential harness in `test/differential/` is the proof: cert3 signs the same input, and the result is compared byte for byte (ADR 0001). Add a corpus case for every input shape a caller can send.
- The PKCS#11 tests need SoftHSM and pkcs11-provider, and pkcs11js built (`(cd node_modules/pkcs11js && npx node-gyp rebuild)`, since `allowScripts` denies its install script); without SoftHSM they are skipped unless `CI` is set.
- Before committing, run `npm run typecheck`, `npm run lint`, `npm run format:check`, `npm test` and `npm run build`.
- A pull request from a fork must never run on a self-hosted runner: in a public repository CI uses GitHub-hosted ones.

## Dependencies

- Exact versions published at least 14 days earlier (`npm install --before=<date>`). node-pki-schema and node-openssl-cert3 are exempt.
  TypeScript stays on 5.9.x, as in both.
- node-pki-schema and node-openssl-cert3 are pinned to one exact version each. cert3 pins the same node-pki-schema.
