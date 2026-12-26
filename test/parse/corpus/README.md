# Corpus

Test inputs only, made for the tests except where it says otherwise. The certificates and CSRs are the same files as
node-openssl-cert3's.

- **certificate-\*.pem, csr-\*.pem and public-key-ec.pem** - Self-made, with an RSA, an EC or an Ed25519 key
- **Two CSRs whose version is 2 where RFC 2986 says 0** - Clients that send such CSRs exist, and `openssl req` reads them
  - `csr-version-2-meraki.pem` is as posted in
    [OpenSSL issue 28761](https://github.com/openssl/openssl/issues/28761)
  - `csr-version-2-scep-ca.pem` is made for the tests in the form a SCEP client asks for a CA certificate, with
    basicConstraints and keyUsage and signed with SHA-1. The subject is a placeholder, the key a throwaway one that
    isn't kept, and its own signature is valid
