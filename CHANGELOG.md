# Changelog

Before 1.0 a minor release can hold breaking changes, and they are marked here. The README says which unions grow
without that being a breaking change.

## 0.3.2, unreleased

- Parsing a certificate or CSR, and checking a CSR's RSA-PSS signature, take time in proportion to its size, whatever RSA key it holds. Before, a very
  long public exponent kept the process busy, as the key's size came from node:crypto's `asymmetricKeyDetails`, whose
  time grows with the square of the exponent's length

## 0.3.1, 2026-12-30

- The client of `createAzureKeyVaultClient` checks the key identifier itself, and refuses one that isn't a key version in
  a vault with `INVALID_OPTION`. Used without a key reference, it sent a request to any host the identifier named, without
  a token
- A request Azure Key Vault refused is no longer ended afterwards. With a token about to expire and a credential that
  takes the signal, the SDK then asked for a new token every 3 seconds until the old one expired. After a timeout or an
  abort it can still do so, for the 2 minutes the old token has left at most
- `sign` of a key from `openSigningKey` rejects with `ABORTED`, on every backend, when the signal aborts while the
  signature is made or verified. It returned the signature before. `certificate`, `csr` and `crl` did this already
- An ECDSA signature from Azure Key Vault with another length than its curve's is refused with `KEY_BACKEND_FAILED`
- The Azure Key Vault client keeps its login only for keys that signed, and one login for a key identifier written in
  different case. Until a key has signed once, each attempt with it logs in again
- The message of a credential's own error is never passed on. It was when the error had the name of the vault's own,
  `RestError`

## 0.3.0, 2026-12-28

- With node-pki-schema 0.4.0, whose changelog has the whole list. Its two new types, `SignedCertificateTimestamp` and
  `TemplateNameEncoding`, are exported here too
- New named extensions, issued and read: `microsoftTemplateInformation`, `microsoftTemplateName`,
  `microsoftApplicationPolicies`, `microsoftSid`, `ocspNoCheck` and `signedCertificateTimestamps` ([ADR 0011](docs/adr/0011-more-parts-typed.md)). A parse result gave
  them as `{ oid, critical, der }` before, so look them up with `findExtension`
- **Breaking**: with `ordering: 'recommended'`, the default, those six come after subjectAltName and before other custom
  extensions, also when they are given as `{ oid, critical, der }`. They kept the order given among the custom ones before
- **Breaking**: a parse result types a path length without `ca: true`, and a usage, policy or TLS feature listed twice.
  Signing refuses them as options, so a result's extensions given to signing as they are can be refused where they were
  der before. `signOptionsFrom` and `csrOptionsFrom` still give them as der
- A policy notice in a BMPString, `encoding: 'bmp'`, in options and in parse results
- A challenge password of up to 16,384 bytes, 255 characters before, and `challengePasswordEncoding`, its string type, in
  options and in what a CSR reads as. A CSR made again keeps the password's string type, unless that type doesn't allow
  the characters it holds

## 0.2.0, 2026-12-26

- Keys in Azure Key Vault: `{ azureKeyVault: { keyId } }`, the backend `azure-key-vault` and
  `createAzureKeyVaultClient`, for RSA keys and EC keys on P-256, P-384 and P-521
  ([ADR 0010](docs/adr/0010-azure-key-vault.md))
- `settings.azureKeyVault` gives the client. It needs `@azure/keyvault-keys` 4.11.0 or a later 4.x, a new optional peer
  dependency
- Tried with software keys of every size and curve, and with an RSA-2048 and a P-256 key in the HSM of a Premium vault

## 0.1.0, 2026-12-26

The first version on npm, under the MIT licence. It needs Node.js 24.11 or later, and OpenSSL 3.5 or later for the two
backends that run openssl.

- Keys: `key.generate` and `key.publicKey`, made with node:crypto
  ([ADR 0004](docs/adr/0004-keys-made-with-node-crypto.md))
- Keys to sign with: a PEM, a key on a PKCS#11 token, or a key in Google Cloud KMS, through five backends
  ([ADR 0002](docs/adr/0002-key-backends.md), [ADR 0003](docs/adr/0003-key-references.md),
  [ADR 0009](docs/adr/0009-provider-names.md))
- Certificates: `certificate.sign` for a CSR and `certificate.selfSign`
  ([ADR 0006](docs/adr/0006-certificates-built-natively.md))
- CSRs: `csr.create`, for keys on tokens and in KMS too ([ADR 0007](docs/adr/0007-csrs-built-natively.md))
- CRLs: `crl.create`, with partitioned, delta and indirect CRLs ([ADR 0008](docs/adr/0008-crls-built-natively.md))
- Reading: `parseCertificate` and `parseCsr` ([ADR 0005](docs/adr/0005-reading-certificates-and-csrs.md))
- The option types and checks come from [node-pki-schema](https://github.com/lspiehler/node-pki-schema), which
  node-openssl-cert3 shares, and what an application needs of it is exported here too
  ([ADR 0001](docs/adr/0001-native-signer-matching-cert3.md))
