# ADR 0007: csr.create, built in-process

Status: accepted, 2026-12-25

## Context

node-openssl-cert3 makes a CSR with `openssl req -new`: the subject, the attributes and the requested extensions go in
the config, the challenge password in an environment variable, and `-subj /` stands for an empty subject. signer2 must
take the same options and make the same bytes in-process, signing with any of its key backends (ADR 0002). A CSR also
holds its key's public key, which signer2 has for a PEM key only (ADR 0003 decision 4).

## Decision

1. `csr.create(options, settings?)` takes cert3's options, with `key` any key signer2 opens, and the key settings as a
   second argument, as `certificate.sign` does. It returns `{ csr }`, the PEM as cert3 frames it, with no recipe.
2. The checks are node-pki-schema's, called in cert3's order: the options, the key reference (and the settings), the
   content, the signature options, the attributes, and an aborted signal. Then a PEM key is decrypted, and the
   signature chosen for it. Then the content is written, so a value OpenSSL's string table refuses comes after a wrong
   passphrase, as in cert3.
3. A key on a token or in KMS has its public key read from there. Nothing in the options could give it: a CSR is made
   before there is a certificate, and an option of signer2's own would be one cert3 refuses.
   - **How** - `pkcs11` reads the public key object with the private key's CKA_ID, which is how PKCS#11 pairs them.
     `openssl-pkcs11` runs `openssl pkey -pubout` with pkcs11-provider, then `openssl storeutl` to refuse a URI that
     matches more than one key, since openssl reads the first. `google-kms` calls the Google
     Cloud KMS API's getPublicKey, which needs the permission `cloudkms.cryptoKeyVersions.viewPublicKey` beside the
     one to sign. The allowed backends are tried in the order they sign in. One that can't read it gives way to the next: the pkcs11 backend where the
     token has no such object or more than one, an object that is neither RSA nor EC, or an EC point in a form it
     can't read. A wrong PIN or a missing key is the caller's to fix and never tried another way, and neither is a
     key that was read and can't be used.
   - **EC points** - PKCS#11 has CKA_EC_POINT in an OCTET STRING. Some tokens give the point itself, which the pkcs11
     backend reads where it is 04 || X || Y of its named curve's length: no point of that curve in an OCTET STRING has
     that length.
   - **Not trusted by itself** - The backend verifies its signature with the public key that was read before it returns
     it (ADR 0002 decision 3). So a token that pairs the wrong objects gives `SIGNATURE_MISMATCH`, never a CSR for a
     key its holder can't use.
   - **EC keys** - pkcs11-provider writes the curve's numbers and not its name, and OpenSSL would keep them in the CSR.
     Both token backends and KMS have the key written again with the curve's name, as every PEM key node-pki-schema
     takes has it. A curve node-pki-schema doesn't take from a PEM (any but P-256, P-384 and P-521, one without a name
     included) is `UNSUPPORTED`.
   - **When** - The whole content is written once before the key is opened, so a request signer2 can't write never logs
     in or starts a KMS client. A signature the backend can't make (PSS on a token, any but sha256 with PKCS #1 v1.5
     in Google Cloud KMS) is refused after the public key is read, since the choice depends on it, and before anything is signed.
   - **selfSign** - It does the same since 0.4.0 (ADR 0006 decision 10).
4. signer2 makes what only OpenSSL's config keeps cert3 from making. The harness asserts each, and has OpenSSL make the
   same CSR asked another way:
   - **Attributes with an empty subject** - cert3 refuses them, since `req` with `-subj` reads no attributes from its
     config. signer2 writes both, the bytes OpenSSL writes when `-subj /` empties the subject of a CSR it is given.
   - **One type written two ways** - As in certificates (ADR 0006 decision 6), and so for challengePassword and
     unstructuredName beside a name of the same type (1.2.840.113549.1.9.7 for a challenge password), in the subject or
     in an extension. signer2 writes the attribute in the string type `stringEncoding` gives it. OpenSSL's config sets
     one type for both, so cert3 refuses a name that asks for another one.
   - **A subject attribute given as der** - As in certificates, for a value OpenSSL reads in a name. One it can't read
     there, such as a NULL, would make a CSR OpenSSL refuses, so node-pki-schema's check refuses it for both libraries.
   - **A general name OpenSSL's config can't write** - As in certificates.

   A request that has another fault too follows the rule for certificates (ADR 0006 decision 6): signer2 has no config
   to refuse for, so it refuses the request for its other fault, as both refuse it without the first one. The harness
   checks it that way, each fault it has beside each of these. A bad challengePassword or unstructuredName isn't such a
   fault: cert3 checks both before anything its config refuses, so both libraries refuse it alike.

5. What OpenSSL writes, and signer2 does the same:
   - **Version** - 0.
   - **Attributes** - The field is always there, `a000` when it is empty. Each attribute has one value. They are a SET
     OF, sorted by their encodings, so a short unstructuredName is before a long challenge password.
   - **String types** - challengePassword and unstructuredName are written by OpenSSL's string table with
     `stringEncoding`, as a subject attribute of the same type is: UTF8String by default, and PrintableString where it
     holds the value with `printableWherePossible`. A challenge password with `challengePasswordEncoding` is written in
     that one (ADR 0011).
   - **Extensions** - In the PKCS #9 extensionRequest attribute, left out when there are none. The extensions, their
     order and their critical flags are certificate.sign's, from the same function. subjectKeyIdentifier is the hash of
     the CSR's own key. authorityKeyIdentifier is refused by node-pki-schema, by name and by identifier, since a CSR has
     no authority. A key identifier given as der of 2 bytes or less is written, which cert3 refuses only in a
     certificate.
   - **Subject** - certificate.sign's, from the same function. An empty one is an empty SEQUENCE. No length limit: the
     subject is in cert3's config, not on its command line.
   - **Signature** - What node-pki-schema chooses, for every key cert3 takes.
6. A value OpenSSL's string table refuses is `INVALID_OPTION` with its path, where cert3 has `OPENSSL_FAILED`, as in
   certificates (ADR 0006 decision 7).
7. A CSR can hold a challenge password, so no error holds a CSR, the password or a refused value of it, and the
   openssl backends get the CSR's bytes on a pipe, never as an argument.
   - **Core dumps** - openssl can crash as it exits when pkcs11-provider unloads a module that uses OpenSSL itself, as
     SoftHSM does. The public key or signature is out by then, and is taken. On a host that keeps core dumps, the one of
     that crash holds the process's environment, and so the PIN (seen with Ubuntu's apport). `openssl-pkcs11` makes three
     such runs for a CSR. The pkcs11 backend makes none.
8. What certificates and CSRs share is one function each, in `src/signed-structure.ts`: the subject, the public key,
   the signature algorithm, the signature and the PEM, and the refusals of a stopped call.

## Consequences

- `test/differential/csr.test.ts` makes every case with cert3 and signer2 with the same key: every signing key kind and
  form of PEM key, the subjects certificate.test.ts uses, the extensions, the attributes, cert3's refusals and their
  order, generated CSRs from a fixed seed (`SIGNER2_FUZZ_COUNT`), and keys on every backend. Every generated CSR is read
  back, made again from what was read to the same bytes, and has a certificate signed for it.
- An `openssl req -verify` run checks each CSR whose signature is random, or that cert3 has no whole CSR for.
- `npm test` reads a public key from a stand-in KMS client only. The live test reads one from Google's own service
  (`docs/live-tests.md`).
- `GoogleKmsClient` has a second method, `getPublicKey`. `KeyManagementServiceClient` has it. A stand-in without it still
  signs with a CA certificate, and csr.create and selfSign give `KEY_BACKEND_FAILED`.
