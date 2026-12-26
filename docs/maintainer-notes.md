# Notes for maintainers

For whoever works on this package (signer2 below), [node-pki-schema](https://github.com/lspiehler/node-pki-schema) or
[node-openssl-cert3](https://github.com/lspiehler/node-openssl-cert3) (cert3 below). Applications need none of it. The
reasons are in [the ADRs](adr/).

## How the three packages fit

- **node-pki-schema** - The option types, their checks and refusal texts, the order of subjects and extensions, the
  limits, and the shape of a parse result. It signs and reads nothing
- **cert3** - Turns options into openssl commands and reads certificates and CSRs through openssl. It is the reference:
  what OpenSSL writes is right by definition
- **signer2** - Does the same natively. Its differential tests sign and read the same input with both and compare the
  bytes, the results and the refusals. It pins one version of cert3 for that, as a development dependency

## Where a rule lives

- **A rule both libraries need** is in node-pki-schema. Change it there, then pin the new version here and in cert3
- **What only signer2 does or refuses** is here, with its reason in an ADR and an entry in
  `test/differential/differences.ts` or `test/parse/cross.ts`. The tests fail when a difference listed in the first is
  gone. For the second they print how often each one applied, and some apply only with an older OpenSSL
- **A name both packages have** - `CreateCsrOptions`, `CreateCrlOptions` and `ErrorCode` are signer2's own here.
  `src/public-types.test.ts` lists them, and no public name gives or takes the schema's

## Versions of node-pki-schema and cert3

signer2 pins one exact version of node-pki-schema, since it imports `node-pki-schema/internal`, which has no stability
promise. cert3 has to pin the same one, or npm installs two copies and the tests compare two sets of rules.

## The two readers stay apart

signer2's reader and cert3's are compared to find mistakes, so neither uses the other's code. Both take values and
formats from node-pki-schema's helpers.

## Tests

- **OpenSSL versions** - OpenSSL 3.5.9 reads some input that 3.5.0 to 3.5.8 refuse or crash on. The tests ask which one
  runs and expect its answer, so run them with one of each before a release. Alpine 3.23 has a later one, Ubuntu 26.04 an
  earlier one
- **Generated input** - It comes from fixed seeds, `SIGNER2_FUZZ_COUNT` sets how much, and `SIGNER2_FUZZ_REPORT=1` shows
  what it reached
- **Independent parts** - The whole suite takes several minutes. `src` with `csr`, `backends` and `pkcs11-tokens`,
  `test/parse`, and the rest of `test/differential` can run at the same time
- **Real tokens and services** - [live-tests.md](live-tests.md). Run them before a release that changes a backend, and add
  what passed to its tables. A key's kind is added to a backend only after that

## CI

CI runs on GitHub-hosted runners only: a self-hosted runner must never run a pull request from a fork. The generated
tests run at ten times their usual size there (`SIGNER2_FUZZ_COUNT: 3000`).

## A release

Publish node-pki-schema first, then cert3, then signer2, each only when it changed.

1. For a new node-pki-schema or cert3, set its exact version in `package.json` and run `npm install`. Set the version in `package.json` and the lock file, and the date in [CHANGELOG.md](../CHANGELOG.md), in a pull request
2. After it is merged, tag that commit `v` and the version, such as `v0.4.0`, and push the tag
3. Approve the run of `.github/workflows/publish.yml`. It publishes to npm as a trusted publisher, without a token

`npm publish` tests the public types, builds and runs `scripts/check-pack.mjs` first, which refuses a dependency that
isn't an exact version. Publishing a packed `.tgz` file runs no script, so don't publish one.
