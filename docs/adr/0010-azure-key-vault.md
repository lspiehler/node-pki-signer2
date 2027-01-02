# ADR 0010: Azure Key Vault keys

Status: accepted, 2026-12-26

## Context

ADR 0009 fixed the names for keys in Azure Key Vault. Azure differs from Google Cloud KMS in ways that decide how the
backend is built. An application can sign with keys of several customers, each with a credential of its own. Azure ties
each EC curve to one hash, and gives ECDSA signatures as r and s instead of DER. Its SDK, `@azure/keyvault-keys`, can stop
a request, and needs a credential that is usually made with `@azure/identity`.

## Decision

1. **The key reference is the key identifier with its version,**
   `{ azureKeyVault: { keyId: 'https://VAULT.vault.azure.net/keys/NAME/VERSION' } }`. Without a version Azure takes the
   newest, so a rotated key would stop fitting its CA certificate.
2. **The host has to be a vault's,** in Azure's public cloud, in China or in Azure Government. The client sends requests
   to it, so a key reference that comes from a user can't make it call another server. A port, a user name, a query and
   a fragment are refused too. Managed HSM has hosts of its own and is refused until it is tested. The client is exported,
   so it checks the identifier itself too, for a caller that uses it without a key reference.
3. **The caller gives the credential,** `createAzureKeyVaultClient(credential)`, and gets one client for each credential.
   Nothing looks for a credential by itself. `DefaultAzureCredential` would also find an `az login` of the machine, which
   can be another customer's or production. So `@azure/identity` isn't a dependency, not even an optional one: any object
   with its `getToken` works. `@azure/keyvault-keys` is an optional peer dependency.
4. **What it signs:** RSA with PKCS #1 v1.5 and PSS, each with sha256, sha384 and sha512, and ECDSA on P-256 with sha256,
   P-384 with sha384 and P-521 with sha512. All passed the live test. Another hash for a curve is refused with
   `UNSUPPORTED` and the hash to set, before the client is asked for. Only `csr.create` and `selfSign` ask the vault first,
   for the public key, since they learn the curve from it. The default hash stays sha256 for every key, as in
   node-openssl-cert3, so a key on P-384 or P-521 needs `signature.hash`.
5. **The digest is made here,** and one sign request goes out for each signature. Each signature is
   verified, as ADR 0002 says. Given a key identifier, the SDK would read the key before the first signature and from then
   on refuse by the dates and operations it had then, also after its owner extended it. So it is given a key without
   any, and only the vault decides. A credential that may only sign is enough. The client keeps the SDK's objects for the
   100 key versions it signed with last, which hold the login to the vault and nothing of the key. A key that never
   signed isn't kept, so identifiers that don't work push out none that do.
6. **Stopping:** `settings.timeout` and the caller's `signal` end the request itself and the SDK's own repeats, not only
   the wait for them. A credential's own request for a token is the exception:
   those of `@azure/identity` with a certificate or a secret don't take the signal. Such a request may run on for a moment, and
   its answer is not used to sign. A request the vault answered, a refusal too, is not ended: the SDK may still renew a
   token that is about to expire with the request's signal, and an ended one makes it try again every 3 seconds.
   After a timeout or an abort that can still happen, for the 2 minutes such a token has left at most.
7. **Errors:** Azure's own message is kept, since it names the key, the caller and the missing permission, and the fix
   follows it. The names can include the caller's application, address and resource
   group. An error from the credential can hold paths and settings, so only Microsoft's error number (`AADSTS…`) is
   kept, also when the credential sends requests as the SDK does and its errors have the same name as the vault's.

## Consequences

- A CA whose key only its owner's credential may use needs `Microsoft.KeyVault/vaults/keys/sign/action`, and for
  `csr.create` and `selfSign` also `Microsoft.KeyVault/vaults/keys/read`.
- `CloudService.factory` is the whole call now, as Google's takes no argument and Azure's does.
- The stand-in client in the tests answers as Azure does. `test/live/azure-key-vault.test.ts` checks the real service.
- Keys in an HSM (Premium vaults, `RSA-HSM` and `EC-HSM`) have the same API and are taken. The live test passed with
  an RSA-2048 and a P-256 key in one.

## Rejected

- **Calling the REST API with fetch.** The SDK does the vault's authentication challenge, which checks that the token is
  for the host that asked for it, and repeats a throttled request.
- **One client for each key,** which the SDK's `CryptographyClient` is. The setting would need the key as an argument, and
  every caller a cache.
