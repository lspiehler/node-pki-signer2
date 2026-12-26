# Live tests

`test/live/` signs with real keys: a key on a PKCS#11 token (a YubiKey, an HSM, a cloud service's PKCS#11 library) and
a key in Google Cloud KMS or Azure Key Vault. SoftHSM and the stand-in clients in the other tests can't prove those. The live tests are
skipped unless their variables are set, so `npm test` and CI never use hardware or a cloud service.

- **What is signed** - Certificates, CSRs and CRLs of a throwaway issuer certificate that carries the key's public key
  under a test name. All are valid for one hour. Each is compared with node-openssl-cert3's for the same options, and
  its signature is checked by the openssl program. So the key can be one a CA uses.
- **What is left** - Nothing. The signed objects stay in memory, except for temporary files openssl reads, which are
  removed after each check. Only counts, times and results are printed.
- **How many signatures** - The comment at the top of each file has the exact number. Each run has a cap, and a test
  that needs more signatures than the cap leaves is skipped.

## What the machine needs

- Node.js 24.11 or later, and OpenSSL 3.5 or later as `openssl` in PATH
- A checkout with its development dependencies (`npm ci`)
- For PKCS#11, pkcs11-provider for OpenSSL, the token's module, and pkcs11js built. Its install script is denied, so
  build it with python3, make and a C++ compiler: `(cd node_modules/pkcs11js && npx node-gyp rebuild)`
- For Google Cloud KMS, @google-cloud/kms (a development dependency) and Application Default Credentials that may use
  `cloudkms.cryptoKeyVersions.useToSign` and `cloudkms.cryptoKeyVersions.viewPublicKey` on the key
- For Azure Key Vault, @azure/keyvault-keys and @azure/identity (development dependencies) and a login that may read the
  key and sign with it

## A key on a PKCS#11 token

```sh
read -rs LIVE_PKCS11_PIN && export LIVE_PKCS11_PIN
ulimit -c 0
LIVE_PKCS11_URI='pkcs11:serial=0123;id=%01;type=private' \
LIVE_PKCS11_MODULE=/usr/lib/x86_64-linux-gnu/libykcs11.so \
  node --test --test-reporter=spec test/live/pkcs11.test.ts
unset LIVE_PKCS11_PIN
```

| Variable                  | Meaning                                                                                               |
| ------------------------- | ----------------------------------------------------------------------------------------------------- |
| `LIVE_PKCS11_URI`         | names one private key by path attributes, never the PIN                                               |
| `LIVE_PKCS11_MODULE`      | the PKCS#11 module                                                                                    |
| `LIVE_PKCS11_PIN`         | the user PIN. Leave it out where the module needs no login                                            |
| `LIVE_PKCS11_MAX_SIGNS`   | the most signatures of both backends together, 18 by default                                          |
| `LIVE_PKCS11_HASHES`      | the hashes, `sha256,sha384,sha512` by default. The first is the one most tests use                    |
| `LIVE_PKCS11_ENVIRONMENT` | names of variables openssl gets too, comma-separated. It gets no others beside PATH and signer2's own |

- **The PIN** - Check it before the run, since a token locks after a few wrong ones. No test gives a wrong PIN. The
  first login decides: if the token refuses it, the run ends there, after one try. A token with one try left is not
  asked.
- **Core dumps** - `ulimit -c 0` keeps openssl from leaving one. It can crash as it unloads some modules, after its
  work is done, and a core dump holds the PIN (ADR 0007).
- **Touch** - A key that wants a touch for each signature wants one for each signature here.
- **Other programs** - Stop what else uses the token first. The tests log it out once on purpose, and a second program
  can make a YubiKey forget the login.

### Google's PKCS#11 library

libkmsp11 is a module like any other here. For Google Cloud KMS keys signer2 recommends `googleKms`.

```sh
KMS_PKCS11_CONFIG=/path/to/kms.yml \
LIVE_PKCS11_URI='pkcs11:object=KEY;id=projects/PROJECT/locations/LOCATION/keyRings/RING/cryptoKeys/KEY/cryptoKeyVersions/1;type=private' \
LIVE_PKCS11_MODULE=/path/to/libkmsp11.so \
LIVE_PKCS11_HASHES=sha256 \
LIVE_PKCS11_MAX_SIGNS=8 \
LIVE_PKCS11_ENVIRONMENT=KMS_PKCS11_CONFIG,HOME \
  node --test --test-reporter=spec test/live/pkcs11.test.ts
```

- **Configuration** - The library reads the file `KMS_PKCS11_CONFIG` names, which only its owner may write. It needs
  `tokens:` with one `- key_ring: projects/PROJECT/locations/LOCATION/keyRings/RING`. It
  must have `skip_fork_handlers: true` too. Without it the library's fork handlers hang Node for good as soon as the
  process that loaded it starts another program, and the tests start openssl.
- **Credentials** - openssl runs with few variables. `HOME` lets the library find gcloud's Application Default
  Credentials. Add `GOOGLE_APPLICATION_CREDENTIALS` where that names a key file. On a Google Cloud machine it needs
  neither.
- **The URI** - The versions of a key share its label, so give `id`, the version's full name. It is enough alone, with
  several tokens too, since no PIN is given.
- **Hashes** - A key version signs with the hash of its algorithm only: `sha256` for `EC_SIGN_P256_SHA256`, `sha384` for
  `EC_SIGN_P384_SHA384`, `sha512` for `RSA_SIGN_PKCS1_4096_SHA512`.
- **Cost** - Google bills each signature. The cap counts both backends. 8 runs the first three operations with each
  backend and the two login tests. 14 runs every test with one hash.

- **Crashes as it is unloaded** - The library's threads can still run after `C_Finalize`, and a process that unloads
  it then crashes in them. On Linux signer2 keeps every module in memory until the process ends, so Node doesn't (ADR 0002).
  Before that, a run could pass every test and still end with exit code 139, with nothing in the kernel log.
  The openssl program does unload it, and under load about 3 in 1000 runs crashed, each after its result was
  written. signer2 takes such a result, so none of 3114 public key reads failed. A crash before the result fails with
  `KEY_BACKEND_FAILED`. There is a
  [similar report](https://github.com/GoogleCloudPlatform/kms-integrations/issues/62) for another program. For keys in
  Google Cloud KMS `googleKms` is recommended.

## What passed so far

About how long one certificate.sign took, with OpenSSL 3.5.3 and pkcs11-provider 1.0:

| Key                                                      | Backend           | Time          |
| -------------------------------------------------------- | ----------------- | ------------- |
| YubiKey, firmware 5.2.4, libykcs11 2.7.1, RSA-2048       | `pkcs11`          | 155 ms        |
| the same, P-256                                          | `pkcs11`          | 90 ms         |
| the same, both keys                                      | `openssl-pkcs11`  | 6.7 s         |
| Google Cloud KMS, `RSA_SIGN_PKCS1_2048_SHA256` in an HSM | `google-kms`      | 230 to 420 ms |
| the same key with libkmsp11 1.8                          | `pkcs11`          | 140 ms        |
| the same key with libkmsp11 1.8                          | `openssl-pkcs11`  | 2 to 3 s      |
| Azure Key Vault, software keys, RSA and EC               | `azure-key-vault` | 70 to 290 ms  |
| Azure Key Vault, RSA-2048 and P-256 in an HSM            | `azure-key-vault` | 130 to 290 ms |

- **YubiKey** - Every test, with SHA-256, 384 and 512. The P-256 key signs SHA-384 and SHA-512 digests too.
- **Google Cloud KMS** - A certificate, a CSR and a CRL with each backend. The cap left out the wrong issuer and latency
  tests of `google-kms`, and the login and parallel tests with libkmsp11.
- **Azure Key Vault** - Every test, with RSA keys of 2048, 3072 and 4096 bits and EC keys on P-256, P-384 and P-521 in a
  Standard vault, and with an RSA-2048 and a P-256 key in the HSM of a Premium vault, on 2026-12-26 with
  @azure/keyvault-keys 4.11.0.
- **openssl-pkcs11 on the YubiKey** - Each start of openssl takes about 3.3 seconds there, and one start for each
  operation with a PIN checks that the URI matches one token, unless it has `slot-id`. A certificate or CRL takes two
  starts (6.7 seconds), a CSR four (12.9 seconds), and one fewer each with `slot-id`. Prefer `pkcs11`.
- **Nitrokey NetHSM** - Every test with an RSA-2048 and a P-256 key, on Nitrokey's test container
  (`nitrokey/nethsm:testing`) with nethsm-pkcs11 3.0.1. Give the password in the module's configuration
  (`password: 'env:NAME'`) and no `pin`: the module keeps a login for one session only, so with a `pin` both backends
  fail with `CKR_USER_NOT_LOGGED_IN`. Its token has the serial number `unknown` and its keys have no label, so name them
  with `token` and `id`. For `openssl-pkcs11`, put `P11NETHSM_CONFIG_FILE` and the password's variable in
  `settings.environment`.

## A key in Google Cloud KMS

```sh
LIVE_KMS_KEY_VERSION=projects/PROJECT/locations/LOCATION/keyRings/RING/cryptoKeys/KEY/cryptoKeyVersions/1 \
  node --test --test-reporter=spec test/live/google-kms.test.ts
```

- **Signatures** - 7 with an `RSA_SIGN_PKCS1_*_SHA256` key. `LIVE_KMS_MAX_SIGNS` is the cap, 8 by default. It counts calls
  to Google's client, which can send a call again after a timeout.
- **Keys the backend doesn't take yet** - With an `RSA_SIGN_PKCS1_4096_SHA512`, `EC_SIGN_P256_SHA256` or
  `EC_SIGN_P384_SHA384` key the run makes one signature, past the backend's refusal. When it passes, the kind can be
  added to `GOOGLE_KMS_PROVEN` in `src/google-kms-key.ts`.

## A key in Azure Key Vault

```sh
AZURE_TENANT_ID=… AZURE_CLIENT_ID=… AZURE_CLIENT_CERTIFICATE_PATH=/path/to/login.pem \
LIVE_AZURE_KEY_ID=https://VAULT.vault.azure.net/keys/NAME/VERSION \
  node --test --test-reporter=spec test/live/azure-key-vault.test.ts
```

- **The login** - An app's certificate, or its secret in `AZURE_CLIENT_SECRET`. The test takes it from these variables
  only, never from an `az login` of the machine.
- **Signatures** - 9 with an EC key and 19 with an RSA key, which is tried with every hash and padding.
  `LIVE_AZURE_MAX_SIGNS` is the cap, 20 by default. It counts calls to the client, which can send a call again when Azure
  is busy.
- **Several keys** - Runs for different keys can go at the same time.
