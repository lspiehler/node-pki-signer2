# ADR 0001: A native signer whose output matches node-openssl-cert3

Status: accepted, 2026-12-24

## Context

node-pki-signer 0.5 signs in-process as a drop-in for node-openssl-cert2: its options are cert2's, and its output is
proven against cert2's OpenSSL output. node-openssl-cert3 replaces cert2 with options that mirror X.509, and runs
OpenSSL. This package is the native signer that matches it. It is a package of its own, so an application can install
both lines side by side while it moves.

## Decision

1. node-pki-signer2 takes the same options as node-openssl-cert3 and returns the same results: key.generate,
   csr.create, certificate.sign and certificate.selfSign with every extension and signature option of cert3 0.2, then
   CRLs in all three libraries. It builds them with node:crypto and a DER writer of its own
   (`src/der-writer.ts`), with no ASN.1 library: node-pki-schema is the only runtime dependency.
2. The option types, the option checks with their refusal texts, the extension order, the limits and the shared error
   codes come from node-pki-schema, as in cert3 (cert3 ADR 0005). Every operation is wrapped in `withSigner2Errors`,
   which turns the schema's `Refusal` into a `Signer2Error` with the same code, step and message. A rule both
   libraries need is changed in node-pki-schema, never copied here.
3. Every failure is a `Signer2Error` with a code and the step that failed. The schema's codes are shared with cert3.
   signer2 adds `KEY_BACKEND_FAILED` (a backend failed to sign), `SIGNATURE_MISMATCH` (a signature didn't verify with
   the public key it should belong to) and `UNSUPPORTED` (a backend can't sign this way, or a package it needs is
   missing). There is no OpenSSL fallback for a whole operation: a caller who needs what signer2 can't do uses cert3.
4. The differential harness (`test/differential/`) is the proof. cert3, a devDependency, signs the same input. The
   TBS must always be byte for byte the same. So must the whole structure where the signature is deterministic (RSA
   PKCS #1 v1.5, Ed25519), and otherwise the signature must verify with the issuer's key (ECDSA, PSS, ML-DSA). Each
   extension group gets a fixed corpus and generated inputs from a seeded generator, and the same refusals with the
   same code and text. The refusals only OpenSSL makes are an explicit, asserted list.
5. node-pki-schema (a dependency) and node-openssl-cert3 (a devDependency) are pinned to one exact version each.
6. CI runs on Linux in an Ubuntu 26.04 container with SoftHSM and pkcs11-provider, and on Windows with a pinned OpenSSL.
   pkcs11js's install script is denied in `allowScripts`, so `npm ci` never needs a C++ compiler. The Linux job builds
   it on purpose for the PKCS#11 tests, with npm's own node-gyp, so no other install script runs. CI installs the packed
   package in an empty folder and uses it by its name (`scripts/check-pack.mjs`).
7. The entry exports every type its own API uses from node-pki-schema, and the way from a parse result back to options
   (`signOptionsFrom`, `csrOptionsFrom`, `findExtension`), so an application never installs a second copy. A test holds
   it to that. What only the two libraries need comes from `node-pki-schema/internal`, which has no stability promise, so
   signer2 pins one exact version (node-pki-schema ADR 0005). Where both packages have a type of one name
   (`CreateCsrOptions`, `CreateCrlOptions`, `ErrorCode`), signer2's own keeps it.

## Consequences

- A change to a shared rule reaches signer2 when it pins the new version of node-pki-schema, as cert3 does. The harness
  then shows whether both libraries still agree.
- cert3 has to pin the same version of node-pki-schema. While they differ, npm installs a second copy for cert3, and the
  tests compare two sets of rules.
- signer2 signs with SHA-256, SHA-384 and SHA-512 only, as node-pki-schema allows. node-pki-signer 0.5 also signed
  with SHA-1 and SHA-224, so an application that offers those has to choose another hash or refuse them before it moves
  to signer2.
- npm audit reports moderate advisories in eslint and typescript-eslint's minimatch. They are development tools at
  the versions cert3 and node-pki-schema use, and move together with them.
- A pull request from a fork must never run on a self-hosted runner, so a public repository's CI uses GitHub-hosted
  ones.
