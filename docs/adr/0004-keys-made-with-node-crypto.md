# ADR 0004: Keys made with node:crypto

Status: accepted, 2026-12-24

## Context

cert3's `key.generate` runs `openssl genpkey` and returns the private key on stdout, encrypted with
`-aes-256-cbc` when a passphrase is given. Its `key.publicKey` runs `openssl pkey -pubout` with the key on stdin. Both
return a recipe of the commands they ran. signer2 makes the same keys in-process, never writes one to disk,
and has no OpenSSL fallback for a whole operation (ADR 0001).

## Decision

1. `key.generate(options)` and `key.publicKey({ key })` take cert3's options, checked by node-pki-schema's
   `checkKeyAlgorithm`, `checkPassphrase` and `checkKeyReference`, so they refuse what cert3 refuses with the same
   code and text. They are the `generate` and `publicKey` of an exported `key` object, as cert3 has `openssl.key`.
2. Keys are made by `generateKeyPair` in node:crypto, which runs in the thread pool. RSA keys get the public exponent
   65537, EC keys a named curve, as openssl genpkey makes them. The PEM comes straight from node:crypto's encoder, so
   the unencrypted key never exists as a string when a passphrase is given.
3. A passphrase encrypts the key as `openssl genpkey -aes-256-cbc` does. node:crypto's PKCS#8 encryption uses the
   same OpenSSL defaults: PBES2, PBKDF2 with HMAC-SHA256, 2048 iterations, a 16-byte salt, and AES-256-CBC with a
   16-byte IV. Nothing had to be set to match. The differential test checks every one of these values, so a Node
   release whose bundled OpenSSL changes a default fails the test instead of changing keys quietly.
4. The result is `{ privateKey, publicKey }` for generate and `{ publicKey }` for publicKey, both PEM with LF endings
   and 64-character lines. There is no recipe and nothing in its place: no command ran, so there is nothing to replay.
5. ML-DSA private keys are written in the seed form, the 32-byte seed as `[0] IMPLICIT OCTET STRING`. openssl genpkey
   writes OpenSSL 3.5's default seed-priv form, a SEQUENCE of the seed and the expanded private key of 2560, 4032 or
   4896 bytes. node:crypto writes the seed form whenever it has the seed, which it always has for a key it made, and
   has no way to give the expanded key, so signer2 can't match. The seed form is the one the IETF's profile for ML-DSA
   in X.509 recommends. Both forms hold the same key, and OpenSSL 3.5, cert3 and node:crypto read both.
6. A signal that is already aborted stops either call with `ABORTED`, after the options are checked, with cert3's
   message ("stopped by the caller") and the signal's reason as the cause. node:crypto can't stop a key it is making,
   so an abort while it works returns `ABORTED` at once and the key is dropped when it is done. There is no timeout
   setting: a caller who wants one passes `AbortSignal.timeout(ms)`, whose reason then says it timed out.
7. RSA keys are made two at a time. Each takes a thread of libuv's pool (four by default) until it is done, which for
   16384 bits can be minutes, so without a limit a few large keys would hold every thread and stall the process's
   file, DNS and crypto work. A call waiting for its turn that is aborted leaves the queue and never starts a key. A
   key already being made keeps its thread and its place until it is done, aborted or not: nothing can stop it. The
   other key types take milliseconds and don't wait.
8. A key node:crypto fails to make is `KEY_BACKEND_FAILED`, the code for node:crypto failing, and the message holds
   only node:crypto's error code, since its message could quote the options. It can only happen on a Node.js build
   without the algorithm. An abort is never reported as this code.
9. `key.publicKey` decrypts an encrypted key in-process with `createPrivateKey`, which blocks the event loop for as
   long as the key's KDF asks and can't be stopped by the signal. node-pki-schema's `checkKeyReference` reads the key
   strictly and refuses one whose derivation asks for too much work (more than 2,000,000 iterations, 4,000,000
   HMAC-SHA256 iterations' worth of work, or scrypt work over 262,144) before anything decrypts it (node-pki-schema ADR
   0004), so the time is bounded. node-pki-schema's `openCheckedKey` decrypts exactly what the schema checked, never
   the caller's text: a PKCS#8 key from the checked DER, and a traditionally encrypted key from the PEM the schema
   wrote from its checked bytes. That cap is the only one: `openCheckedKey` doesn't repeat it. Measured on a 3.1 GHz
   server CPU, a key at the cap blocks the event loop for about 0.3 s with 2,000,000 iterations of
   HMAC-SHA256, 0.6 s with 2,000,000 of HMAC-SHA1 and 0.45 to 1 s with 1,000,000 of HMAC-SHA512, depending on load.
   A wrong passphrase costs the same, since the key is derived before it can fail. A caller that takes PEM from
   others should expect that much per call. cert3 decrypts the same way, with node:crypto, since it pins the same
   node-pki-schema.
10. Passphrases are not copied into buffers that are zeroed after use. node:crypto encodes the string it is given
    into a buffer it allocates itself, and the caller's string stays in the V8 heap, which no library can wipe.
    Zeroing a copy of our own would add code without giving a guarantee anyone could rely on.
11. `withSigner2Errors` no longer copies a refusal's cause onto the Signer2Error. A cause comes from reading the
    caller's input, such as the clone error that quotes a function passphrase's source, and logging the error would
    print it. The code, step and message stay the schema's.
12. Every PEM key, in `key.publicKey` and in `openSigningKey`, is opened by node-pki-schema's `openCheckedKey`, as
    cert3 opens it, and signer2 has no key checks or decrypt of its own. `openCheckedKey` writes the opened key as
    PKCS#8, checks what it wrote as it checks an unencrypted key, and opens it again from those bytes, so a key
    node:crypto opens but can't write (an EC key whose public key is the point at infinity, an encrypted EC key
    whose private key is longer than its curve's, an RSA-PSS key restricted to MD5) and an EC private key outside
    1..n-1 are refused with the schema's text, the same in both libraries. `openCheckedKey` has two texts, for a
    key that can't be decrypted and for one it can't write. The text for a key node:crypto can't read at all is
    `checkKeyReference`'s.
13. After `openCheckedKey`, node:crypto still gives the public key (`createPublicKey`) and, for the openssl backend,
    writes the key again encrypted with a passphrase made for it. The host's OpenSSL configuration can refuse either
    though the schema's plain write passed. Either failure is cert3's refusal for the same step, `INVALID_OPTION`
    with "couldn't write its key again for OpenSSL" and node:crypto's code, from `cantWriteAgain` in
    `src/software-key.ts`. signer2 keeps texts of its own only where cert3 has no such step: writing the public key
    as SPKI in `key.publicKey` (cert3 has openssl pkey write it) and making a key (decision 8), both
    `KEY_BACKEND_FAILED`. Every refusal around node:crypto, signing and checking a signature included, shows its
    error code with the schema's `errorCode` and never its message or the error as a cause, which can quote the key
    or what was signed.

## Consequences

- The harness's list of differences starts here, in `test/differential/differences.ts`: the missing recipes and the
  ML-DSA key form. The tests compare what each library gives with what the list records. A wrong passphrase, an
  encrypted key whose body isn't an EncryptedPrivateKeyInfo, a PEM not written as OpenSSL writes it, and the crafted
  keys of `test/differential/crafted-keys.ts` are refused the same way by both, since both open keys with
  node-pki-schema's `openCheckedKey`.
- cert3's `generate` stops after its 30 second default timeout. A 16384-bit RSA key can take longer than that, so
  signer2 can make keys that cert3's default settings time out on.
- An ML-DSA private key from signer2 is 54 bytes of PKCS#8, where cert3's is about 2.6 to 5 KB. A database column or
  check sized for one form must allow the other. A pipeline that imports keys into an HSM or a PKCS#11 token that
  needs the expanded key (CKA_VALUE), or a tool older than the seed form, must expand the key first:
  `openssl pkey -provparam ml-dsa.output_formats=seed-priv` writes it in the seed-priv form.
- An aborted RSA key still holds a libuv thread until it is done. With two RSA keys at most, two threads of four stay
  free for the rest of the process.
- cert3 encrypts with a passphrase's UTF-8 bytes on Windows too, so keys open in
  either library. There cert3 refuses a non-ASCII passphrase with a control character, or of exactly 1024 bytes as
  UTF-8 (both refuse more), which signer2 accepts. The harness lists it (`windowsNonAsciiPassphrase`) and asserts it
  on Windows.
- A host OpenSSL configuration that refuses an encrypted write makes cert3's `key.publicKey` refuse a key signer2
  reads, since only cert3 writes the key again. One that refuses an SPKI write makes signer2's refuse a key cert3
  reads, since only signer2 writes the public key with node:crypto. The harness lists both
  (`publicKeyNotWrittenAgain`, `publicKeyWrite`) and feeds each with a stand-in for that configuration.
