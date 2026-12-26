# ADR 0009: Names of cloud key providers

Status: accepted, 2026-12-26

## Context

signer2 signs with keys in Google Cloud KMS, and called the backend, the key reference, the setting and the exports
`kms`. Azure Key Vault and AWS KMS keys are to come. AWS calls its service KMS too, so a bare `kms` that means Google's
would mislead beside them, and callers store key references as data, so renaming one after a release means migrating
that data. Nothing is released yet.

## Decision

1. A name for one provider's keys names the provider and its service, everywhere: the backend, the key reference, the
   setting, the exports, the files and the texts of errors. There is no alias for the old names.

   |                                | Google Cloud KMS                  | Azure Key Vault (later)      | AWS KMS (later)      |
   | ------------------------------ | --------------------------------- | ---------------------------- | -------------------- |
   | key reference and setting      | `googleKms`                       | `azureKeyVault`              | `awsKms`             |
   | backend (`settings.backends`)  | `google-kms`                      | `azure-key-vault`            | `aws-kms`            |
   | types                          | `GoogleKmsKey`, `GoogleKmsClient` | `AzureKeyVaultKey`, …        | `AwsKmsKey`, …       |
   | function that makes the client | `createGoogleKmsClient`           | `createAzureKeyVaultClient`  | `createAwsKmsClient` |
   | file                           | `src/google-kms-key.ts`           | `src/azure-key-vault-key.ts` | `src/aws-kms-key.ts` |

2. The key reference and the setting have the same name: `{ googleKms: { keyVersion } }` is signed with the client
   `settings.googleKms` returns. What is inside the reference keeps the provider's own words, such as Google's
   `keyVersion`.
3. A step or message about one provider's service gives its full name, such as `Google Cloud KMS asymmetricSign`. "KMS"
   alone, in comments, documentation and messages, means any cloud key service, as in "a key on a token or in KMS".
4. `pkcs11` and `openssl-pkcs11` keep their names: they name a standard every token shares, not a provider.

## Consequences

- A later provider adds names and changes none.
- A caller moving from node-pki-signer renames `kms` to `googleKms` (ADR 0003).
