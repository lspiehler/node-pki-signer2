# Contributing

Bug reports and pull requests are welcome. Report a vulnerability privately instead, as [SECURITY.md](SECURITY.md) says.

## Before you start

The option types, their checks and refusal texts live in
[node-pki-schema](https://github.com/lspiehler/node-pki-schema), shared with node-openssl-cert3, so a change to one of
those starts there. For anything larger than a fix, open an issue first. The reasons behind the design are in
[docs/adr/](docs/adr/), and notes on how the libraries fit together in
[docs/maintainer-notes.md](docs/maintainer-notes.md).

## Set up

Node.js 24.11 or later, and OpenSSL 3.5 or later on the PATH: the tests compare with it, though signing doesn't need it.

```sh
npm ci
npm run typecheck
npm run lint
npm run format:check
npm test
npm run build && node scripts/check-pack.mjs
```

`npm run format` formats the source.

The PKCS#11 tests need SoftHSM, pkcs11-provider and a C compiler (`softhsm2`, `pkcs11-provider` and `g++` on Ubuntu),
and pkcs11js built, since `allowScripts` in `package.json` denies its install script:

```sh
(cd node_modules/pkcs11js && npx node-gyp rebuild)
```

Without them those tests are skipped, unless `CI` is set. `SIGNER2_FUZZ_COUNT=3000` runs the generated tests at the size
CI does. The tests with real tokens and Google Cloud KMS run only when you ask for them, and
[docs/live-tests.md](docs/live-tests.md) says how.

## What a change needs

- **One purpose** - Leave unrelated refactoring to a pull request of its own
- **The same as node-openssl-cert3** - The same options give the same bytes and the same refusals, and
  `test/differential/` proves it. Add a case for every input shape a caller can send. A difference on purpose needs an
  ADR and an entry in `test/differential/differences.ts`
- **A backend that is proven** - A key type or hash is taken only after a test with it passed on a real token or service.
  Every signature from a backend other than `software` is verified before it is returned
- **No secret outside memory** - No key in a file, and no key, passphrase, PIN, challenge password or CSR in an error, a
  log or an argument
- **No new runtime dependencies** - node-pki-schema is the only one. pkcs11js and @google-cloud/kms stay optional.
  TypeScript in erasable syntax, since the tests run on Node's type stripping
- **Refusals that help** - A message says what is wrong, names the option's path and ends with the fix
- **A changelog entry** - Under the version not released yet in [CHANGELOG.md](CHANGELOG.md), for anything a user of the
  package notices

Contributions are under the [MIT licence](LICENSE), like the rest of the package.
