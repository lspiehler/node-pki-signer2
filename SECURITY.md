# Security policy

## Reporting a vulnerability

Report it privately through GitHub: on this repository's **Security** tab, choose **Report a vulnerability**
([direct link](https://github.com/lspiehler/node-pki-signer2/security/advisories/new)). Please don't open a public issue
or pull request for it.

Say which version you use, which Node.js and system it runs on, which backend and module sign, what you pass in and what
happens. Use keys, PINs, names and CSRs made for the report, never real ones.

## What counts

This package holds private keys and PINs, or reaches keys on tokens and in cloud services, and signs what it is asked
to. Examples of what to report:

- a certificate, CSR or CRL that says something else than the options asked for
- a signature from a token, KMS or openssl that is returned without being verified, or that another key made
- a private key, passphrase, PIN, challenge password or CSR that shows up in an error, a file or an argument
- a PIN that is tried on a token the PKCS#11 URI doesn't name alone, or that
  the `pkcs11` backend tries again after the token refused it
- a PKCS#11 URI or an option that gives openssl something beyond what the option means
- a parse result that differs from what OpenSSL reads, or leaves out something the certificate or CSR holds
- a certificate signed for a CSR whose signature doesn't match its public key

A problem in how an option is checked can be in [node-pki-schema](https://github.com/lspiehler/node-pki-schema), which
holds the shared checks. Report it to either. Report a flaw in OpenSSL itself to
[the OpenSSL project](https://openssl-library.org/policies/general/security-policy/), and one in a PKCS#11 module or a
cloud service to whoever makes it.

## Supported versions

Fixes go into the latest release. Keep Node.js on the latest patch of its release too, since its OpenSSL signs with the
`software` backend, and so your PKCS#11 module and the `openssl` command where you use them.
