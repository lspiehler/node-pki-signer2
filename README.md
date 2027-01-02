# node-pki-signer2

Create keys and CSRs, sign certificates and CRLs, and read certificates and CSRs in Node.js, natively: no openssl
command runs, unless you choose a backend that uses one. The signing key can be a PEM, a key on a PKCS#11 token such as
a YubiKey or an HSM, or a key in Google Cloud KMS or Azure Key Vault. Options mirror X.509 and errors have codes.

It is the native counterpart of [node-openssl-cert3](https://github.com/lspiehler/node-openssl-cert3), which does the
same with the openssl command line and is the reference. Both take the same options, and the tests sign the same input
with both and compare every byte. It is the successor to
[node-pki-signer](https://github.com/lspiehler/node-pki-signer), with a new API.

Use node-openssl-cert3 when you want to see the commands behind each result, and this package for keys on tokens and in
KMS, or when starting openssl for each signature is too slow.

## Install

```sh
npm install node-pki-signer2
```

- **Node.js** 24.11 or later. The package is an ES module with its own TypeScript types
- **Keys on PKCS#11 tokens** need the token's module (a `.so` or `.dll`) and `npm install pkcs11js`, 2.1.7 or a later
  2.x. pkcs11js is compiled when it is installed, so that needs Python and a C++ compiler
- **Keys in Google Cloud KMS** need `npm install @google-cloud/kms`, 6.2.1 or a later 6.x
- **Keys in Azure Key Vault** need `npm install @azure/keyvault-keys @azure/identity`. The first has to be 4.11.0 or a
  later 4.x
- **OpenSSL** 3.5 or later is needed only for the backends `openssl` and `openssl-pkcs11`. The first needs bash too, and
  the second [pkcs11-provider](https://github.com/latchset/pkcs11-provider)
- **Linux and Windows** are tested. macOS isn't. On Windows only PEM keys are tested, and both openssl backends are
  refused there: keys on tokens sign with `pkcs11`

## First call

A root CA, and a server certificate it signs:

```js
import { certificate, csr, key } from 'node-pki-signer2';

const caKey = await key.generate({ algorithm: 'EC', curve: 'P-256' });
const root = await certificate.selfSign({
  key: { pem: caKey.privateKey },
  subject: [[{ type: 'commonName', value: 'Example Root CA' }]],
  validity: { notBefore: '2027-01-01T00:00:00Z', notAfter: '2037-01-01T00:00:00Z' },
  extensions: [
    { name: 'subjectKeyIdentifier' },
    { name: 'basicConstraints', ca: true },
    { name: 'keyUsage', usages: ['keyCertSign', 'cRLSign'] },
  ],
});

const serverKey = await key.generate({ algorithm: 'EC', curve: 'P-256' });
const request = await csr.create({
  key: { pem: serverKey.privateKey },
  subject: [[{ type: 'commonName', value: 'www.example.com' }]],
});
const issued = await certificate.sign({
  csr: request.csr, // only its public key is used
  ca: { certificate: root.certificate, key: { pem: caKey.privateKey } },
  subject: [[{ type: 'commonName', value: 'www.example.com' }]],
  validity: { notBefore: '2027-01-01T00:00:00Z', notAfter: '2027-04-01T00:00:00Z' },
  extensions: [
    { name: 'subjectKeyIdentifier' },
    { name: 'authorityKeyIdentifier' },
    { name: 'extendedKeyUsage', usages: ['serverAuth'] },
    { name: 'subjectAltName', names: [{ type: 'dns', value: 'www.example.com' }] },
  ],
});

console.log(issued.certificate); // -----BEGIN CERTIFICATE----- ...
```

Every function that signs takes a `signal` (an `AbortSignal`) among its options, and [key settings](#key-settings) as a
second argument.

## Where the key lives

Wherever a private key is taken, it is one of these:

```js
const pem = { pem: privateKey, passphrase }; // passphrase only for an encrypted key
const token = {
  pkcs11: { uri: 'pkcs11:token=My%20CA;id=%01;type=private', pin, module: '/usr/lib/x86_64-linux-gnu/libykcs11.so' },
};
const google = {
  googleKms: { keyVersion: 'projects/PROJECT/locations/LOCATION/keyRings/RING/cryptoKeys/KEY/cryptoKeyVersions/1' },
};
const azure = {
  azureKeyVault: { keyId: 'https://VAULT.vault.azure.net/keys/NAME/0123456789abcdef0123456789abcdef' },
};
```

A backend signs with it. The first in this table that can load the key does, and `settings.backends` limits which may:

| Key              | Backend           | Signs through                       | With                                                                                                                                      | Tested on                                                                                              |
| ---------------- | ----------------- | ----------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| PEM              | `software`        | node:crypto                         | RSA (PKCS #1 v1.5 and PSS), ECDSA, Ed25519, Ed448, ML-DSA, SLH-DSA                                                                        | Linux and Windows                                                                                      |
| PEM              | `openssl`         | `openssl dgst`                      | the same                                                                                                                                  | Linux. Refused on Windows                                                                              |
| PKCS#11 token    | `pkcs11`          | pkcs11js                            | RSA with PKCS #1 v1.5, and ECDSA, each with sha256, sha384 or sha512                                                                      | SoftHSM, YubiKey, Nitrokey NetHSM's test container, and Google's libkmsp11 with an RSA sha256 key only |
| PKCS#11 token    | `openssl-pkcs11`  | `openssl dgst` with pkcs11-provider | the same                                                                                                                                  | the same. Refused on Windows                                                                           |
| Google Cloud KMS | `google-kms`      | its API                             | RSA with PKCS #1 v1.5 and sha256                                                                                                          | an `RSA_SIGN_PKCS1_2048_SHA256` key                                                                    |
| Azure Key Vault  | `azure-key-vault` | its API                             | RSA with PKCS #1 v1.5 or PSS, each with sha256, sha384 or sha512, and ECDSA on P-256 with sha256, P-384 with sha384 and P-521 with sha512 | software keys of all three RSA sizes and curves, and HSM keys, RSA-2048 and P-256                      |

Anything else is refused with `UNSUPPORTED` before anything is signed. More kinds are added as they pass a test on a
real token or service. [docs/live-tests.md](docs/live-tests.md) says how to test yours, and what passed with which
versions.

A token or KMS never gives its key away, so **every signature it makes is verified** before you get the result: with the
CA certificate's public key, or for a CSR or a self-signed certificate with the public key read from the token or KMS.
One that doesn't verify is `SIGNATURE_MISMATCH`.

### PKCS#11 tokens

```js
import { certificate, Pkcs11Sessions } from 'node-pki-signer2';

const sessions = new Pkcs11Sessions(); // one for the whole process
const issued = await certificate.sign(
  { csr, ca: { certificate: caCertificate, key: token }, subject, validity, extensions },
  { pkcs11: sessions },
);
await sessions.close(); // before the process ends
```

- **The URI** - An RFC 7512 URI that matches one private key, by the attributes of the token, the slot and the key. It
  never holds the PIN or the module, which have options of their own. Where keys share a label (`object`), give `id`
  too, the key's CKA_ID with each byte as `%XX` or plain text
- **Which token** - Name it by its label with `token`. Serial numbers aren't always unique. Where labels are the same
  too, use `slot-id`, the slot's number in decimal, or `slot-description`. Prefer the label: a slot's number can change
  when tokens are added or the module restarts
- **The PIN** - Leave it out where the module needs no login. A PIN is only tried on a token the URI names alone: when
  the URI matches several tokens, it is refused before any login. With `pkcs11`, a PIN the token refused isn't tried
  again for 10 minutes, also after `sessions.close()`, unless you give another or the token changes, so trying the same wrong PIN again can't lock the
  token. A key that asks for its PIN at every signature, as in a YubiKey's slot 9c, can't be used yet
- **One login for the whole process** - PKCS#11 has one login per token, so callers with different rights need processes
  of their own. With `pkcs11`, opening a key without a PIN ends the login a PIN made on that token. A key with the PIN
  then logs in again by itself, but one that was open without a PIN can sign with that login too
- **Which backend** - Prefer `pkcs11`. It logs in once, and a certificate takes about 155 ms with an RSA-2048 key on a
  YubiKey and 90 ms with P-256. `openssl-pkcs11` starts openssl for each step and logs in each time: 6.7 seconds for a
  certificate or CRL on the same YubiKey, and a wrong PIN costs a try each time. It needs no pkcs11js. A URI with
  `slot-id` saves it one start
- **Google's libkmsp11** works as a module, but use `googleKms` for keys in Google Cloud KMS, which needs no module.
  If you do use it, its configuration must have `skip_fork_handlers: true`. Without it Node hangs for good as soon as the
  process starts another program ([docs/live-tests.md](docs/live-tests.md#googles-pkcs11-library))

### Google Cloud KMS

```js
import { certificate, createGoogleKmsClient } from 'node-pki-signer2';

const issued = await certificate.sign(
  { csr, ca: { certificate: caCertificate, key: google }, subject, validity, extensions },
  { googleKms: () => createGoogleKmsClient() },
);
```

- **Credentials** - `createGoogleKmsClient` makes one client for the process with Google's Application Default
  Credentials. With a function of your own, return the same client each time: it is called each time a key is loaded
- **Permissions** - `cloudkms.cryptoKeyVersions.useToSign`, and for `csr.create`
  and `certificate.selfSign` `cloudkms.cryptoKeyVersions.viewPublicKey`
- **Cost** - Google bills each signature. A certificate, CSR or CRL is one signature

### Azure Key Vault

```js
import { ClientCertificateCredential } from '@azure/identity';
import { certificate, createAzureKeyVaultClient } from 'node-pki-signer2';

const credential = new ClientCertificateCredential(tenantId, clientId, '/path/to/login.pem'); // one, kept
const issued = await certificate.sign(
  { csr, ca: { certificate: caCertificate, key: azure }, subject, validity, extensions },
  { azureKeyVault: () => createAzureKeyVaultClient(credential) },
);
```

- **The key** - The key identifier with its version, as the Azure portal and `az keyvault key show` give it. Keys in
  Managed HSM are refused so far
- **Credentials** - Any credential of `@azure/identity`. There is one client for each credential object, so keep yours
  and don't make a new one for each call. `DefaultAzureCredential` also takes an `az login` of the machine, so name the
  one you mean
- **Permissions** - `Microsoft.KeyVault/vaults/keys/sign/action`, and for `csr.create` and
  `certificate.selfSign` `Microsoft.KeyVault/vaults/keys/read`. The role Key Vault Crypto User has both. In a vault with access policies they
  are the key permissions Sign and Get
- **EC keys** - Each curve signs with one hash. The default is sha256, so set `signature: { hash: 'sha384' }` for a key on
  P-384, and `sha512` for P-521
- **Cost** - Azure bills each request. A certificate or CRL is one, and a CSR or self-signed certificate two. Each of
  those two, and each signature with a key until one succeeds, also asks the vault how to log in, which is one more

### Key settings

The second argument of every function that signs, all optional:

- **backends** - The backends that may sign, such as `['pkcs11']`. Default all
- **pkcs11** - The `Pkcs11Sessions` of the process, for the `pkcs11` backend
- **googleKms** - A function that returns the Google Cloud KMS client, for the `google-kms` backend
- **azureKeyVault** - A function that returns the Azure Key Vault client, for the `azure-key-vault` backend
- **openssl** - The openssl binary, for the two openssl backends. Default `openssl` from the PATH
- **timeout** - Milliseconds each run of openssl, call to a cloud service and start of its client may take. Default 30000. A
  signature through pkcs11js can't be stopped once it starts
- **environment** - Variables openssl gets besides `PATH`, such as `SOFTHSM2_CONF` for a module that reads one. It gets
  no others

## What is refused

Options are checked before anything is signed. What can't be issued exactly as asked is refused with `INVALID_OPTION`,
never dropped or changed, and the message names the option and the fix:

```js
import { csr, Signer2Error } from 'node-pki-signer2';

try {
  await csr.create({ key: { pem: serverKey.privateKey }, subject: [[{ type: 'countryName', value: 'USA' }]] });
} catch (error) {
  if (!(error instanceof Signer2Error)) throw error;
  console.log(error.code); // INVALID_OPTION
  console.log(error.message); // create CSR: subject[0][0].value must be exactly 2 characters for countryName
}
```

The checks shared with node-openssl-cert3 are in
[node-pki-schema's README](https://github.com/lspiehler/node-pki-schema#what-is-refused): unknown fields, subject values
beyond their type's limits, extensions that contradict each other, keys that can't sign. **The syntax of a DNS name,
email or URI in a subjectAltName isn't checked.** A request with a mistake is refused before a token is logged in to or
KMS is called.

A CSR whose signature doesn't match its public key is refused with `CSR_SIGNATURE_INVALID`. Limits of your own, such as
a certificate that must not outlive its CA, are up to you.

## How secrets are handled

- **Private keys** - A PEM key stays in memory and is never written to a file, not even encrypted. For the `openssl`
  backend node:crypto opens your key, and openssl gets it on a pipe, encrypted with a one-time passphrase
- **PINs and passphrases** - openssl gets them in an environment variable, never in an argument. `Pkcs11Sessions` keeps
  only a hash of the PIN. The PKCS#11 URI is an argument that every user of the machine can see while openssl runs, so
  one that holds a PIN is refused
- **openssl's environment** - `PATH` (and `SystemRoot` on Windows), what it needs for the key and what
  `settings.environment` names. No configuration of the system is read
- **Errors** - None holds a key, a PIN, a passphrase, a challenge password or a CSR

**Yours to protect**: the private key `key.generate` returns, which is encrypted only when you give a `passphrase`, a
CSR with a challenge password, and what `parseCsr` returns, which can hold one. Never log any of them.

## Keys

```js
import { key } from 'node-pki-signer2';

const { privateKey, publicKey } = await key.generate({ algorithm: 'RSA', bits: 3072 });
// or { algorithm: 'EC', curve: 'P-256' | 'P-384' | 'P-521' }, { algorithm: 'ED25519' },
// { algorithm: 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87' }; passphrase encrypts the key (PKCS#8, AES-256-CBC)
const { publicKey: again } = await key.publicKey({ key: { pem: privateKey } });
```

Keys are PEM in and out: PKCS#8 for a private key, SubjectPublicKeyInfo for a public one. These sign, and any other is
refused with `INVALID_OPTION`:

- RSA with two primes and at most 16,384 bits
- EC on P-256, P-384 or P-521, with a private key from 1 to one less than the curve's order
- Ed25519, Ed448, ML-DSA and SLH-DSA

The PEM holds the key alone, in at most 64 KiB. An encrypted key that would take too long to decrypt is refused before
it is decrypted, with the limits in node-pki-schema's
[ADR 0004](https://github.com/lspiehler/node-pki-schema/blob/master/docs/adr/0004-encrypted-key-cost-and-caller-values.md).

- **ML-DSA** - The private key holds only its seed, where node-openssl-cert3's holds the expanded key too. Both are the
  same key and OpenSSL reads both. For an HSM that needs the expanded key, write it with
  `openssl pkey -provparam ml-dsa.output_formats=seed-priv` first
- **RSA keys are made two at a time**, so large ones can't take every thread of Node's pool. `signal` ends the call at
  once, but a key being made keeps its thread until it is done

## CSRs

```js
const request = await csr.create({
  key: { pem: privateKey }, // or a key on a token or in KMS
  subject: [
    [{ type: 'countryName', value: 'US' }],
    [{ type: 'organizationName', value: 'Example' }],
    [{ type: 'commonName', value: 'host01.example.com' }],
  ],
  extensions: [
    { name: 'subjectAltName', names: [{ type: 'dns', value: 'host01.example.com' }] },
    { name: 'keyUsage', usages: ['digitalSignature'] },
    { name: 'extendedKeyUsage', usages: ['serverAuth'] },
    { oid: '1.2.3.4', critical: false, der: '0500' },
  ],
  attributes: { challengePassword: 'a secret' },
});
```

- **Subject** - An ordered list of RDNs, each a list of `{ type, value }`. A type is one of `SUBJECT_TYPES` or an object
  identifier, and any may repeat. Several attributes in one RDN make a multi-valued RDN. An empty list is an empty
  subject. A value can be given as `{ type, der }` too
- **Ordering** - `'recommended'` (the default) issues the subject in the CA/Browser Forum order of `SUBJECT_TYPES` and
  the extensions in `EXTENSION_ORDER`. `'asGiven'` issues both as listed, except that the attributes within one
  multi-valued RDN are always sorted, as DER requires. Names in subjectAltName always keep their order
- **String encoding** - `'default'` writes PrintableString for countryName, jurisdictionCountryName, serialNumber and
  dnQualifier, IA5String for domainComponent and emailAddress, and UTF8String for the other named types.
  `'printableWherePossible'` writes PrintableString wherever the value allows it, as AD CS does. One attribute can ask
  for another with `encoding: 'utf8' | 'printable' | 'ia5'`
- **Extensions** - `subjectAltName`, `keyUsage`, `extendedKeyUsage`, `basicConstraints`, `subjectKeyIdentifier`,
  `certificatePolicies`, `crlDistributionPoints`, `authorityInfoAccess`, `tlsFeature`, for a CA `nameConstraints`,
  `policyConstraints` and `inhibitAnyPolicy`, in certificates `authorityKeyIdentifier`, Microsoft's
  `microsoftTemplateInformation`, `microsoftTemplateName`, `microsoftApplicationPolicies` and `microsoftSid`,
  `ocspNoCheck`, `signedCertificateTimestamps`, and any other as `{ oid, critical, der }` with `der` the extnValue's content in hex. Leaving `critical` out keeps the default
- **Attributes** - `challengePassword`, at most 16,384 bytes as UTF-8, with its string type in
  `challengePasswordEncoding` when `stringEncoding` wouldn't choose it, and `unstructuredName`
- **Signature** - `signature: { hash, padding }`, both optional. `hash` is `sha256`, `sha384` or `sha512`, for RSA and EC
  keys only, and `padding` is `'pkcs1'` (the default) or `'pss'`, for RSA keys only. **The default hash is sha256 for
  every RSA and EC key**, whatever its size or curve, except an RSA-PSS key whose own parameters name another. A key on
  P-384 or P-521 in Azure Key Vault signs only with the hash of its curve, so it needs `sha384` or `sha512` here

[node-openssl-cert3's README](https://github.com/lspiehler/node-openssl-cert3#csrs) describes these options in more
detail.

## Certificates

`certificate.sign` and `certificate.selfSign`, as in the [first call](#first-call):

- **The CSR gives only its public key.** The subject and extensions are the ones you pass, and what the CSR asks for is
  ignored
- **Only the extensions you list are issued**, key identifiers included: most certificates should list
  `subjectKeyIdentifier` and `authorityKeyIdentifier`
- **Validity** is two UTC times to the second. A certificate may outlive its CA, and limiting that is up to you
- **Serial number** - `serialNumber` in hex, above zero and at most 20 bytes. Left out, 20 random bytes
- `subject`, `ordering`, `stringEncoding` and `signature` work as they do for CSRs
- **selfSign takes any key `csr.create` takes**, so a root CA's key can be on a token or in KMS. The public key is
  read from there

## CRLs

```js
import { crl } from 'node-pki-signer2';

const list = await crl.create({
  ca: { certificate: root.certificate, key: { pem: caKey.privateKey } },
  thisUpdate: '2027-02-01T18:00:00Z',
  nextUpdate: '2027-02-08T18:00:00Z',
  number: '2a', // hex; give each CRL of the CA a higher number
  entries: [{ serialNumber: '0a1b2c', revocationDate: '2027-01-20T12:00:00Z', reason: 'keyCompromise' }],
  extensions: [{ name: 'authorityKeyIdentifier' }],
});
console.log(list.crl); // -----BEGIN X509 CRL----- ...
```

- **Every CRL has a CRL number**, so it is always version 2. An empty `entries` list makes a CRL that revokes nothing
- **Entries** take a `reason` with RFC 5280's names, an `invalidityDate` and, in an indirect CRL, a `certificateIssuer`.
  Give that a directory name, since OpenSSL finds no certificate by one that has none. A certificate listed twice is
  refused
- **Extensions** - `authorityKeyIdentifier`, `issuingDistributionPoint` for partitioned and indirect CRLs,
  `deltaCRLIndicator`, `freshestCRL`, and any other as `{ oid, critical, der }`

## Reading

```js
import { findExtension, parseCertificate, parseCsr, signOptionsFrom } from 'node-pki-signer2';

const parsed = await parseCertificate(issued.certificate); // PEM text, or PEM or DER bytes
console.log(parsed.subject); // [ [ { type: 'commonName', value: 'www.example.com', encoding: 'utf8' } ] ]
const usage = findExtension(parsed.extensions, 'extendedKeyUsage')?.extension;
if (usage && 'usages' in usage) console.log(usage.usages); // [ 'serverAuth' ]; a raw one has oid and der instead

// the same content again, for the public key of a CSR
const ca = { certificate: root.certificate, key: { pem: caKey.privateKey } };
const renewed = await certificate.sign({ ...signOptionsFrom(parsed), csr: request.csr, ca });

const asked = await parseCsr(request.csr); // a secret: it can hold the challenge password
```

- **What is read** - What `openssl x509` and `openssl req` 3.5 read from standard input: the first certificate, PEM or
  DER, and the first CERTIFICATE REQUEST block. A CSR in DER alone is refused, so give a CSR as PEM. What OpenSSL
  refuses is `UNREADABLE_INPUT`, and empty input is `INVALID_OPTION`. An encrypted certificate or key block with no
  certificate after it is `UNSUPPORTED`. The exact rules are in
  [ADR 0005](docs/adr/0005-reading-certificates-and-csrs.md)
- **Check what was read** - A PEM certificate that starts a line anywhere in the bytes is read, so DER bytes that hold
  one inside can parse as that one. Check that the bytes start with the certificate you mean when that matters
- **The result** - A `ParsedCertificate` or `ParsedCsr`. `findExtension` finds an extension in it, typed or raw. Each
  part is typed only when it passes its check and writing it back gives the bytes that were sent. Text in a subject, an issuer or a CSR attribute is typed too when its length or tag is written longer than DER allows, and is signed again in DER. An `unstructuredName`, and a challenge password with characters its string type doesn't allow, are signed again in the string type `csr.create` chooses. Otherwise the smallest
  part that holds it comes back raw, as sent: an otherName value as `{ der }`, a general name as `{ type: 'raw', der }`,
  a name value as `{ type, der }`, or the whole extension as `{ oid, critical, der }`. A path length without `ca: true` and a usage, policy or TLS feature listed twice are typed, but signing refuses them as options, so sign a result again as the next point says
- **Signing it again** - `signOptionsFrom` and `csrOptionsFrom` turn a result into options, raw parts included. A
  certificate gets a new random serial number unless you add `serialNumber: parsed.serialNumber`, and a negative or zero
  one can't be kept. An authorityKeyIdentifier with only a key identifier gets that of the CA that signs. One that came
  back raw is copied as it is, such as one that also names the old CA and its serial number, so replace it when another
  CA signs. What can't be signed again is refused, by one of two errors that both have a `code`, `step` and `message`:
  these two functions throw a `Refusal`, which isn't a `Signer2Error`, and signing rejects with a `Signer2Error`
- **No CRLs** - There is no reader for CRLs

## Limits

- **Size of what you parse** - A parse takes up to about 2 seconds per MB of input in the worst case, and there is no
  cap, since a parse fails only where OpenSSL fails. **Cap the size of input you take from others** before you parse it
- **Encrypted keys** - Decrypting one blocks the event loop, for up to about a second at the limit above
- **Long CRLs** - 100,000 entries take about 400 MB of memory and 400,000 about 1 GB. Other work gets a turn meanwhile,
  except for two steps of 0.5 to 1 second each per 100,000 entries. Many names in `certificateIssuer` take longer
- **Signature algorithms of a CSR** - Three that OpenSSL verifies aren't checked yet and are refused with
  `UNSUPPORTED`: SM2 with SM3, ecdsa-with-Recommended or -Specified, and PSS with another hash for MGF1

## Differences from node-openssl-cert3

The signed part is the same byte for byte, and so is the whole result where the signature is deterministic (RSA with
PKCS #1 v1.5, Ed25519, Ed448). These differ, and the tests hold each to its description in the ADRs:

- **No recipe**, since no command runs
- **It issues what only OpenSSL's command line or config keeps cert3 from issuing**, such as attributes on a CSR with an
  empty subject, one attribute type in two string types, a name's value or a general name given as der, and in a CRL
  indirect entries, the reasons privilegeWithdrawn and aACompromise, and revocation dates outside 1950 to 2049
- **What OpenSSL fails on** has a code of its own kind here, such as `INVALID_OPTION` or `UNREADABLE_INPUT`, where cert3
  has `OPENSSL_FAILED`
- **A CSR whose version isn't 0** is taken, since clients that send one exist

The lists are in [ADR 0004](docs/adr/0004-keys-made-with-node-crypto.md) for keys,
[0005](docs/adr/0005-reading-certificates-and-csrs.md) for reading,
[0006](docs/adr/0006-certificates-built-natively.md) for certificates, [0007](docs/adr/0007-csrs-built-natively.md) for
CSRs and [0008](docs/adr/0008-crls-built-natively.md) for CRLs.

## Errors

Every operation that fails rejects with a `Signer2Error` with a `code` and the `step` that failed. Branch on the code,
never on the message: texts can change in any release. The shared codes and checks come from
[node-pki-schema](https://github.com/lspiehler/node-pki-schema), so node-openssl-cert3 refuses the same options with the
same code and message.

| Code                    | Meaning                                                                                                          |
| ----------------------- | ---------------------------------------------------------------------------------------------------------------- |
| `INVALID_OPTION`        | an option was refused before anything was made                                                                   |
| `UNSUPPORTED`           | the backend can't sign this way, a package it needs isn't installed, or this package doesn't do it yet           |
| `CSR_SIGNATURE_INVALID` | the CSR's signature doesn't match its public key                                                                 |
| `UNREADABLE_INPUT`      | the certificate or CSR can't be read, as OpenSSL can't read it either                                            |
| `KEY_BACKEND_FAILED`    | the backend failed to sign or to give the public key: a wrong PIN, a token that can't be found, a refusal by KMS |
| `SIGNATURE_MISMATCH`    | a signature doesn't verify with the public key it should belong to, such as another CA's certificate             |
| `OPENSSL_NOT_FOUND`     | the openssl binary couldn't be started                                                                           |
| `TIMEOUT`               | openssl or KMS didn't answer within `settings.timeout`                                                           |
| `ABORTED`               | the caller's `AbortSignal` stopped it. Its reason is the error's `cause`                                         |

Three functions from node-pki-schema aren't operations and throw its `Refusal` instead: `signOptionsFrom`,
`csrOptionsFrom` and `chooseSignature`.

## Signing something else

`openSigningKey` opens a key on any backend, and `chooseSignature` decides how it signs from what Node says about its
public key (`PublicKeyDetails`). Certificates, CSRs and CRLs
need neither:

```js
import { chooseSignature, openSigningKey } from 'node-pki-signer2';

const signer = await openSigningKey('sign data', 'key', { pem: privateKey });
const { asymmetricKeyType: type, asymmetricKeyDetails: details = {} } = signer.publicKey;
const signature = await signer.sign(data, chooseSignature('sign data', { hash: 'sha384' }, { type, details }));
```

The first two arguments are the step and the option path its errors name. A key on a token or in KMS also needs the key
settings, and as the last argument the public key to verify with: `{ publicKey, from: 'ca.certificate' }`, where `from`
is what a mismatch names.

## What grows in minor releases

New algorithms, extensions, backends and error codes come in minor releases, so these unions get new members there, and
the lists beside them (`BACKENDS`, `ALL_ERROR_CODES`, `EXTENDED_KEY_USAGES`, `EXTENSION_ORDER`, `SUBJECT_TYPES`) new
entries:

- `ErrorCode` and `Backend`
- `SignerKeyReference`, with a new kind of key
- `Hash`, `Padding` and `KeyAlgorithm`, the schemes of `SignatureChoice`, and the algorithms of a parse result's
  `publicKey` and `signatureAlgorithm`
- `Extension`, `ParsedExtension`, `ExtensionName` and `CrlExtension`
- `GeneralName`, `ParsedGeneralName` and `OtherNameValue`
- `SubjectType`, `ExtendedKeyUsage` and `TlsFeature`
- The string types an `encoding` names, such as that of a policy's `userNotice`

A new member is not a breaking change here. Give a `switch` over one of them a `default` case. What a parse result gives
as `other` or raw today can get a name the same way, and what is refused with `UNSUPPORTED` today can be taken later. An
option type can also get a new optional field.

Removing a public name or a member, or refusing what was taken, is a breaking change. Before 1.0 that comes in a minor
release too, and the changelog marks it as breaking. The exceptions are refusing what OpenSSL refuses or writes
differently than asked, and closing a security problem: those are fixes and can come in any release.

## Licence

[MIT](LICENSE). Changes are in [CHANGELOG.md](CHANGELOG.md), how to contribute in [CONTRIBUTING.md](CONTRIBUTING.md),
and how to report a vulnerability in [SECURITY.md](SECURITY.md). The reasons behind the design are in
[docs/adr/](docs/adr/).
