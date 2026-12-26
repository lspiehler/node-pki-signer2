# ADR 0003: Key references and the choice of backend

Status: accepted, 2026-12-24

## Context

node-pki-schema's `KeyReference` is `{ pem, passphrase? }`, the only key cert3 takes so far. signer2 also signs with
keys on PKCS#11 tokens and in Google Cloud KMS, which node-pki-signer took as `pkcs11: { uri, pin, modulePath }` and
`kms: { keyVersion }` beside the PEM, with a `backends` setting to limit which backends may sign.

## Decision

1. A key is one of `{ pem, passphrase? }`, `{ pkcs11: { uri, pin?, module } }` or `{ googleKms: { keyVersion } }`
   (`SignerKeyReference`). The PEM form stays node-pki-schema's type and is checked by its `checkKeyReference`, so
   both libraries refuse the same PEM mistakes with the same text. The PKCS#11 and Google Cloud KMS forms
   live in signer2 until cert3 takes PKCS#11 keys. Then they move to node-pki-schema and cert3 and signer2 share them.
2. `module` replaces `modulePath`, to match the other names in the new shapes. Any PKCS#11 module is taken, a cloud
   service's own library too, and none has a rule of its own. Google's libkmsp11 was refused at first. For keys in
   Google Cloud KMS `googleKms.keyVersion` is recommended: it needs no native module, and nothing set up beside it.
   - **What the live tests showed** - A YubiKey (firmware 5.2.4, libykcs11 2.7.1) signs with RSA-2048 and P-256 on both
     token backends, with SHA-256, 384 and 512. libkmsp11 1.8 signs certificates, CSRs and CRLs on both with an RSA
     sha256 key and no PIN. Parallel signatures and a lost login weren't tried on it. Its fork handlers hang Node for
     good once the process starts a child, so its configuration must have `skip_fork_handlers: true`.
   - **Several keys for one URI** - A label can be shared, as by the versions of one KMS key, which libkmsp11 lists
     under one CKA_LABEL. A URI that matches more than one private key is refused, with a message that says to add
     `id`, and never settled by taking the first. openssl does take the first, so `openssl-pkcs11` counts them with
     `openssl storeutl` where the token gives the public key too (csr.create). Where the caller gives the public key,
     each signature is verified against it, so another key's is `SIGNATURE_MISMATCH`.
   - **PIN** - It is optional: some modules need no login. Without one, no backend logs in. A token that hides
     its private keys until a login then matches none, and the message says so. PKCS#11 has one login per token for the
     whole process, though. `pkcs11` logs out before it opens a reference without a PIN, so that one never starts from
     another's login, and a key with the PIN logs in again when it is used next. A key already open without a PIN does
     sign once another key's PIN has logged the token in. Callers with different rights need processes of their own.
   - **PKCS#11 URIs** - pkcs11-provider reads attributes after `;`, `?` and `&` alike, and takes `pin-value` from any of
     them, so a URI is checked by an allow-list, not by looking for the PIN. It holds path attributes only: no `?`, `&`
     or `#` anywhere. Each name must be written as plain lower-case text, one of `token`, `manufacturer`, `serial`,
     `model`, `slot-id`, `slot-description`, `slot-manufacturer`, `object`, `id` or `type`: pkcs11-provider compares
     names as written and skips any it doesn't know, so `TOKEN=` or `%74oken=` would make the two token backends pick
     different tokens. Values are percent-decoded as RFC 7512 says. The library- attributes are refused: the module is
     an option of its own. `type` may only be `private`, and each attribute appears once. A refusal never repeats the
     attribute it refused, which could be followed by the PIN. The PIN and the module are options of their own.
   - **Which token a URI names** - Serial numbers aren't unique: every token of Google's libkmsp11 has the same one, and
     the same manufacturer, model and, unless its configuration sets one, an empty label. So a token can be named by
     its slot too. These rules are the same for every PKCS#11 backend, in signer2 and in cert3 once it takes these keys:
     1. A token matches when every attribute given equals the token's or slot's text without the spaces that pad it.
        Case counts, and an empty value matches only an empty text. A text the module ends with a NUL after its spaces
        keeps the spaces, as in pkcs11-provider, so both backends pick the same token. An empty `id` or `object` is refused, since
        pkcs11-provider takes it for one that isn't there. Slots without an initialized token never match.
     2. `slot-id` is the slot's number in plain decimal. pkcs11-provider reads it with strtoul, which takes `01`, `+1`
        and a leading space for 1, nothing for 0, and `-1` and the largest number for every slot, and it doesn't decode
        `%31`. All of those are refused. It compares only as many bytes as PKCS#11 has for a text and stops at a NUL,
        so a longer value, one with a NUL and one that isn't UTF-8 are refused too.
     3. Several tokens match and there is no PIN: the key is looked for on each, and used when exactly one private key
        matches in all of them. Google's CKA_ID is the full name of the key version, so `id` alone is enough there.
     4. Several tokens match and there is a PIN: refused before any login. A PIN is never tried on a token the caller
        didn't name, since a token can lock after a few wrong ones. The message says to add `token`, or `slot-id` where the
        labels are the same too.
     5. A refused PIN is remembered by slot, manufacturer, model, serial number and label, so tokens that are alike
        don't share or clear each other's. It follows a token to another slot once the old slot no longer has it.
   - **Rule 4 with openssl-pkcs11** - pkcs11-provider logs in to every token the URI matches, one after the other,
     whatever each says. So before a run with the PIN, `openssl storeutl` runs without it: the provider then asks for a
     PIN for each token it would log in to, naming the slot, and logs in to none. Two slots or more are refused. So is a look that
     neither asks for a PIN nor counts keys: it failed, or no token matches, and the PIN isn't used. This
     reads the provider's prompt, the only place it says which tokens match, and a test on two tokens fails if that
     changes. It costs one more openssl start for each operation with a PIN, none where the URI has `slot-id`, which
     names one slot. csr.create asks for the public key and doesn't ask again for its signature. The answer is kept no
     longer than that, since tokens can change, so each signature of a key that stays open asks again. Tokens that need
     no login aren't counted: the provider sends them no PIN.
   - **Rule 4 with a key that stays open** - pkcs11 matches the URI again before each new login. When no token matches, or
     the token is in another slot, the PIN isn't sent.
3. `openSigningKey(step, path, reference, settings, expected)` picks the backend. The backends that can reach a key,
   preferred first, are `software` then `openssl` for a PEM, `pkcs11` then `openssl-pkcs11` for a token, and
   `google-kms` (ADR 0009 has the names).
   `settings.backends` limits them, for example `['openssl-pkcs11']` to keep pkcs11js's long-lived login off a
   YubiKey. A backend that can't load because a package or module it needs is missing gives way to the next. Any
   other failure is the caller's to fix. `settings` also holds the process-wide `Pkcs11Sessions`, the Google Cloud
   KMS client, the openssl binary, `timeout` (milliseconds each openssl run, KMS call and start of the KMS client may
   take, 30000 by default) and `environment` (the variables openssl may get besides PATH, never one signer2 sets itself). Every field
   is checked: unknown fields, a sparse `backends`, and values of the wrong kind are refused before anything is opened.
   - **Read once** - The reference is copied once with `structuredClone`, so a getter runs once and the string that
     is checked is the one used. Data that can't be copied is refused. `settings` and `expected` are read once
     into checked values too. A key field left `undefined` is not taken for a token or KMS key.
4. A key on a token or in KMS can't be read, so `expected: { publicKey, from }` must give the public KeyObject its
   signatures are checked against, and the option it comes from, such as the CA certificate. A PEM key's public key is compared with
   `expected` once, when it is opened. csr.create has no such option to take it from, so it reads the public key from
   the token or KMS (ADR 0007 decision 3). selfSign doesn't yet (ADR 0006 decision 10).
5. `sign(data, choice, options)` checks its own arguments too, since a caller may build a choice without
   `chooseSignature`: `data` must be bytes, the scheme and hash must be the schema's (`md5` is refused, and no hash
   can become an openssl option), and the signal is checked with the schema's `checkSignal`.
6. A wrong passphrase for an encrypted PEM is `INVALID_OPTION`, the caller's to fix, and names only the error code
   node:crypto gave, never the key or the passphrase. Errors never hold a PIN, a passphrase or key material.
7. Each kind of key but a PEM is one `KeyKind` (`src/key-kind.ts`) in a file of its own: the check of its reference, the
   check of its setting, and the backends that reach it, in order of preference. `src/key-reference.ts` lists the kinds
   once. `SignerKeyReference` and `KeySettings` are written out there too, for their readers, and don't compile unless
   they match that list. A new provider is a file with its kind, an entry in that list and in each of those two types,
   its name in the list of backends (`src/signing-key.ts`) and its exports. There is no plug-in interface: signer2
   checks only the backends it knows. `src/cloud-client.ts` starts the client of a provider that has one for the whole
   process. `settings.googleKms` is called each time a key is loaded and must return the same client each time, as
   `createGoogleKmsClient` does. It forgets a client that failed to start, so the next call tries again.

## Consequences

- A caller moving from node-pki-signer renames `pkcs11.modulePath` to `pkcs11.module` and `kms` to `googleKms`, and passes
  the token or KMS key alone, not beside a PEM.
- A wrong passphrase is the same `INVALID_OPTION` in cert3 and signer2, since both open a PEM key with
  node-pki-schema's `openCheckedKey` (ADR 0004 decision 12).
- Keys node:crypto can't read are refused by node-pki-schema's check before any backend is tried, so the openssl
  backend doesn't yet reach key types only OpenSSL knows.
