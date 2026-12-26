// Every known difference between signer2's output and cert3's, each with the ADR that decides it or the issue that
// tracks it. A differential test that meets a difference compares what it saw with `observed` here, so a new one
// can't slip in unrecorded and a recorded one can't change unnoticed.

export interface Difference {
  /** the operation, as cert3 names it */
  operation: string;
  /** what differs, in a few words */
  what: string;
  cert3: string;
  signer2: string;
  /** the ADR that decides it, for an intended difference */
  adr?: string;
  /** the issue that tracks it, for a bug in one of the libraries */
  issue?: string;
  /** what each library gives, as the tests compare it */
  observed?: { cert3: unknown; signer2: unknown };
}

export const DIFFERENCES = {
  generateResult: {
    operation: 'key.generate',
    what: "the result's fields",
    cert3: '{ privateKey, publicKey, recipe }',
    signer2: '{ privateKey, publicKey }, with no recipe: no command ran',
    adr: '0004',
    observed: { cert3: ['privateKey', 'publicKey', 'recipe'], signer2: ['privateKey', 'publicKey'] },
  },
  publicKeyResult: {
    operation: 'key.publicKey',
    what: "the result's fields",
    cert3: '{ publicKey, recipe }',
    signer2: '{ publicKey }, with no recipe: no command ran',
    adr: '0004',
    observed: { cert3: ['publicKey', 'recipe'], signer2: ['publicKey'] },
  },
  csrVersion: {
    operation: 'certificate.sign',
    what: 'a CSR whose version is not 0 (1, 2 or -1), signed for that version',
    cert3: "CSR_SIGNATURE_INVALID: OpenSSL's -verify refuses it",
    signer2: "the certificate, as node-pki-signer's native signing issued such CSRs on purpose (its ADR 0005)",
    adr: '0006',
    observed: { cert3: 'CSR_SIGNATURE_INVALID', signer2: 'issued' },
  },
  csrNotChecked: {
    operation: 'certificate.sign',
    what: 'a CSR signed with SM2, ecdsa-with-Recommended or -Specified, or RSASSA-PSS with another MGF1 hash on a key not restricted to it, on a key OpenSSL verifies it with',
    cert3: 'the certificate when OpenSSL verifies the signature, CSR_SIGNATURE_INVALID when it does not',
    signer2: "UNSUPPORTED whether or not the signature verifies: node:crypto can't check them",
    adr: '0006',
    observed: { cert3: 'issued', signer2: 'UNSUPPORTED' },
  },
  pssIntegerCut: {
    operation: 'certificate.sign',
    what: "a CSR whose RSASSA-PSS salt length or trailer field, or its RSA-PSS key's salt length, is below 0 or above 0x7fffffff and valid once cut to its low 32 bits",
    cert3:
      "the certificate where C's long has 64 bits (Linux, macOS): OpenSSL keeps the value in an int; CSR_SIGNATURE_INVALID on Windows, where it refuses it",
    signer2: 'CSR_SIGNATURE_INVALID on every platform',
    adr: '0006',
    observed: { cert3: 'issued', signer2: 'CSR_SIGNATURE_INVALID' },
  },
  pssKeyTrailer: {
    operation: 'certificate.sign',
    what: "a CSR whose RSA-PSS key's restriction has a trailer field other than 1",
    cert3: "OPENSSL_FAILED: OpenSSL verifies the CSR, then can't write the key into the certificate",
    signer2: "KEY_BACKEND_FAILED: node:crypto can't write the key either",
    adr: '0006',
    observed: { cert3: 'OPENSSL_FAILED', signer2: 'KEY_BACKEND_FAILED' },
  },
  caKeyMismatch: {
    operation: 'certificate.sign, crl.create',
    what: "a CA key that isn't the CA certificate's",
    cert3: 'OPENSSL_FAILED: OpenSSL refuses the pair',
    signer2: 'INVALID_OPTION: the key is checked against the certificate before anything is built',
    adr: '0006',
    observed: { cert3: 'OPENSSL_FAILED', signer2: 'INVALID_OPTION' },
  },
  caWithoutKeyIdentifier: {
    operation: 'certificate.sign, crl.create',
    what: 'authorityKeyIdentifier from a CA certificate without a subjectKeyIdentifier (or an empty one)',
    cert3:
      "OPENSSL_FAILED, with the message both give; with a value the string table refuses in the same request, in the subject or in any extension's directory name and whichever is listed first, OpenSSL fails on that value and cert3 gives its general message",
    signer2: 'INVALID_OPTION, with the message both give, also when the string table would refuse a value',
    adr: '0006',
    observed: { cert3: 'OPENSSL_FAILED', signer2: 'INVALID_OPTION' },
  },
  createResult: {
    operation: 'csr.create',
    what: "the result's fields",
    cert3: '{ csr, recipe }',
    signer2: '{ csr }, with no recipe: no command ran',
    adr: '0007',
    observed: { cert3: ['csr', 'recipe'], signer2: ['csr'] },
  },
  csrConfigOnly: {
    operation: 'csr.create',
    what: "what only OpenSSL's config keeps cert3 from making (ADR 0007 decision 4): one attribute type in two string types, the CSR's own challengePassword and unstructuredName included, a subject value given as der that OpenSSL reads in a name, and attributes with an empty subject. General names its config can't write are generalNameConfig",
    cert3: 'INVALID_OPTION',
    signer2: 'the CSR',
    adr: '0007',
    observed: { cert3: 'INVALID_OPTION', signer2: 'issued' },
  },
  stringTableFirst: {
    operation: 'certificate.sign',
    what: "a subject or directory name value OpenSSL's string table refuses, together with a CSR whose signature doesn't verify",
    cert3:
      "OPENSSL_FAILED for the value: OpenSSL makes its config's extensions and writes the subject before it verifies the CSR",
    signer2: 'CSR_SIGNATURE_INVALID: the CSR is checked before the certificate is written',
    adr: '0006',
    observed: { cert3: 'OPENSSL_FAILED', signer2: 'CSR_SIGNATURE_INVALID' },
  },
  stringTable: {
    operation: 'certificate.sign and selfSign, csr.create, crl.create',
    what: "a value OpenSSL's string table refuses, in the subject or in a directory name",
    cert3: 'OPENSSL_FAILED',
    signer2: "INVALID_OPTION, naming the value's path and the table's bound",
    adr: '0006',
    observed: { cert3: 'OPENSSL_FAILED', signer2: 'INVALID_OPTION' },
  },
  unreadableInput: {
    operation: 'certificate.sign, crl.create',
    what: "a CSR whose PEM block reads and whose bytes OpenSSL can't read as a CSR (a PEM block that doesn't read is the same early refusal in both), a CA public key it can't load, or a CA certificate it can't read whose damage cert3's walk before OpenSSL doesn't meet (a field cut short or of the wrong type, a primitive TBSCertificate, a bad name or signature, an extra field)",
    cert3:
      'OPENSSL_FAILED, after the CA key is opened and the signature chosen, so a later fault such as a bad validity or a wrong passphrase comes first',
    signer2: "UNREADABLE_INPUT with the reader's text after the option's path, at the same step",
    adr: '0006',
    observed: { cert3: 'OPENSSL_FAILED', signer2: 'UNREADABLE_INPUT' },
  },
  unreadableCaCertificate: {
    operation: 'certificate.sign, crl.create',
    what: "a CA certificate OpenSSL can't read whose damage cert3 finds before it runs OpenSSL: a PEM block OpenSSL can't read from a file or takes for encrypted (a header of more than 10 bytes, a line that starts with a NUL, base64 that isn't), no TBSCertificate in it (an empty or primitive certificate), an Extensions field that isn't a list of extensions (an empty [3], a300; an extension identifier OpenSSL refuses, two critical flags, an extension without its value), or an extnValue with a long-form zero length at its limit in a certificate damaged elsewhere too, refused by both before the details and the CA key",
    cert3:
      "INVALID_OPTION: ca.certificate isn't a certificate OpenSSL reads without a passphrase (cert3 ADR 0007 decision 7)",
    signer2: "UNREADABLE_INPUT with the reader's text after the option's path, at the same step",
    adr: '0006',
    observed: { cert3: 'INVALID_OPTION', signer2: 'UNREADABLE_INPUT' },
  },
  caCutZeroLength: {
    operation: 'certificate.sign, crl.create',
    what: 'a CA certificate with an extnValue that has a long-form zero length ending a piece or the extension (048100, 04820000, 1f048100, 248100, 3f048100, 2403048100), in either Extensions form, and a subjectKeyIdentifier OpenSSL can copy or none (caCutZeroKeyIdentifier otherwise). In crl.create also with one it can’t copy, where no authorityKeyIdentifier copies it',
    cert3:
      "INVALID_OPTION, its text for a CA certificate OpenSSL can't read: OpenSSL 3.5.0 to 3.5.8 refuse to load it, 3.5.9 signs with it, and cert3 refuses it on every patch (its ADR 0007 decisions 7 and 8, an OpenSSL-only refusal)",
    signer2:
      'the certificate or CRL, as OpenSSL 3.5.9 and later issue it: the reader reads the length as they do (ADR 0005); with any other fault, the refusal for that fault, as both refuse it under a CA certificate OpenSSL reads (the rule of commandLineFirst)',
    adr: '0006',
    observed: { cert3: 'INVALID_OPTION', signer2: 'issued' },
  },
  caCutZeroKeyIdentifier: {
    operation: 'certificate.sign, and crl.create where an authorityKeyIdentifier copies the key identifier',
    what: 'a CA certificate with such an extnValue (caCutZeroLength) whose subjectKeyIdentifier OpenSSL can’t copy either: the extnValue is the subjectKeyIdentifier’s own, or another extension’s, before or after a subjectKeyIdentifier that isn’t an OCTET STRING (0101ff)',
    cert3: "INVALID_OPTION with its text for a CA certificate OpenSSL can't read (caCutZeroLength)",
    signer2:
      "INVALID_OPTION with cert3's text for a subjectKeyIdentifier OpenSSL can't copy: OpenSSL 3.5.9 and later read the certificate but give no key identifier to copy (ADR 0006 decision 9)",
    adr: '0006',
    observed: { cert3: 'INVALID_OPTION', signer2: 'INVALID_OPTION' },
  },
  caCutZeroLengthElsewhere: {
    operation: 'certificate.sign, crl.create',
    what: 'a CA certificate with a long-form zero length at its limit outside an extnValue (a subject value 0c8100, an Extensions list 308100)',
    cert3:
      "OPENSSL_FAILED where its OpenSSL is 3.5.0 to 3.5.8, which can't load it; the certificate or CRL where it is 3.5.9 or later",
    signer2: 'the certificate or CRL, as OpenSSL 3.5.9 and later issue it (ADR 0005)',
    adr: '0006',
    observed: { cert3: 'OPENSSL_FAILED', signer2: 'issued' },
  },
  commandLineOnly: {
    operation: 'certificate.sign and selfSign',
    what: "what only OpenSSL's command line or config keeps cert3 from issuing (ADR 0006 decision 6)",
    cert3: 'INVALID_OPTION',
    signer2: 'the certificate',
    adr: '0006',
    observed: { cert3: 'INVALID_OPTION', signer2: 'issued' },
  },
  generalNameConfig: {
    operation: 'certificate.sign and selfSign, csr.create',
    what: "a general name OpenSSL's config can't write (ADR 0006 decision 6): a raw name (x400Address and ediPartyName included), an otherName value as der ASN1_generate_nconf wouldn't write exactly, a directory name value given as der that OpenSSL reads in a name, or one that isn't ASCII (OpenSSL's config reads it one byte a character); in subjectAltName, crlDistributionPoints or authorityInfoAccess, or a directory name in nameConstraints",
    cert3: 'INVALID_OPTION, naming the name and the form OpenSSL lacks',
    signer2:
      "the certificate: what is given as der as given, a directory name value that isn't ASCII by the subject's rules, unless the string table refuses it (commandLineFirst)",
    adr: '0006',
    observed: { cert3: 'INVALID_OPTION', signer2: 'issued' },
  },
  commandLineFirst: {
    operation: 'certificate.sign and selfSign, csr.create, crl.create',
    what: "a request only OpenSSL's command line or config refuses (commandLineOnly, csrConfigOnly, generalNameConfig) with any other fault, which cert3 finds after that. Examples: an aborted signal, a wrong passphrase, an encrypted key of a kind that can't be used, a signature the key can't make, and a value the string table refuses (stringTable), which can be the directory name value that isn't ASCII itself. In certificate.sign also a CSR that can't be read or doesn't verify, a CA key that isn't the CA certificate's, and a CA certificate without a key identifier to copy. In selfSign, for an authorityKeyIdentifier alone, also a bad validity, serial number or signature option. In crl.create, a request only the database or config of `openssl ca` refuses (crlDatabaseOnly, crlConfigOnly)",
    cert3: 'INVALID_OPTION for the command line, config or database',
    signer2:
      'the later fault, as both refuse it without the first one: signer2 has no command line, config or database to refuse for',
    adr: '0006',
    observed: { cert3: 'INVALID_OPTION', signer2: 'the later fault' },
  },
  mlDsaPrivateKey: {
    operation: 'key.generate',
    what: 'the ML-DSA private key inside the PKCS#8',
    cert3: "OpenSSL's seed-priv form: SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }",
    signer2: 'the seed form: [0] IMPLICIT OCTET STRING of the 32-byte seed, the only one node:crypto writes',
    adr: '0004',
    observed: {
      cert3: {
        'ML-DSA-44': ['30', '04 (32)', '04 (2560)'],
        'ML-DSA-65': ['30', '04 (32)', '04 (4032)'],
        'ML-DSA-87': ['30', '04 (32)', '04 (4896)'],
      },
      signer2: '80 (32)',
    },
  },
  windowsNonAsciiPassphrase: {
    operation: 'key.generate',
    what: "a passphrase that isn't ASCII, on Windows, with a control character or of exactly 1024 bytes as UTF-8",
    cert3:
      'INVALID_OPTION: OpenSSL on Windows reads such a passphrase from stdin, as one line of at most 1023 bytes (both refuse over 1024)',
    signer2: 'the key, encrypted with the UTF-8 bytes, as on every other platform',
    adr: '0004',
    // on Windows; elsewhere both make the key
    observed: { cert3: 'INVALID_OPTION', signer2: 'made' },
  },
  publicKeyNotWrittenAgain: {
    operation: 'key.publicKey',
    what: "a host OpenSSL configuration that refuses the key's encrypted write",
    cert3: "INVALID_OPTION: it writes the key again, encrypted, for openssl pkey, and can't",
    signer2: 'the public key: it gives it with node:crypto and never writes the key again',
    adr: '0004',
    observed: { cert3: 'INVALID_OPTION', signer2: 'made' },
  },
  publicKeyWrite: {
    operation: 'key.publicKey, certificate.sign and selfSign, csr.create',
    what: 'a host OpenSSL configuration that refuses to write a public key (SPKI)',
    cert3: 'the public key, certificate or CSR: openssl writes it',
    signer2: "KEY_BACKEND_FAILED: node:crypto writes it, and can't",
    adr: '0004',
    observed: { cert3: 'made', signer2: 'KEY_BACKEND_FAILED' },
  },
  // CRLs
  crlResult: {
    operation: 'crl.create',
    what: "the result's fields",
    cert3: '{ crl, recipe }',
    signer2: '{ crl }: no command ran, so there is no recipe',
    adr: '0008',
    observed: { cert3: ['crl', 'recipe'], signer2: ['crl'] },
  },
  crlDatabaseOnly: {
    operation: 'crl.create',
    what: "an entry `openssl ca`'s database has no form for: the reasons privilegeWithdrawn and aACompromise, an invalidityDate with any reason but keyCompromise or cACompromise or with none, a revocationDate outside 1950 to 2049, and a certificateIssuer",
    cert3: 'INVALID_OPTION, its text for each',
    signer2: "the CRL, the entry written as RFC 5280 and node-pki-schema's encoding notes say, which OpenSSL reads",
    adr: '0008',
    observed: { cert3: 'INVALID_OPTION', signer2: 'issued' },
  },
  crlConfigOnly: {
    operation: 'crl.create',
    what: "a name OpenSSL's config can't write in an issuingDistributionPoint or freshestCRL, as generalNameConfig and commandLineOnly say for certificates: a raw name, an otherName value given as der that the config wouldn't write exactly, a directory or relative name value given as der that OpenSSL reads in a name, one beyond ASCII, and one attribute type in two string types",
    cert3: 'INVALID_OPTION',
    signer2: 'the CRL, each written as in a certificate',
    adr: '0008',
    observed: { cert3: 'INVALID_OPTION', signer2: 'issued' },
  },
  crlAbortedFirst: {
    operation: 'crl.create',
    what: "a signal already aborted, with a fault in the CRL's content, the signature options, or a CA certificate that can't be read or whose subjectKeyIdentifier can't be copied",
    cert3: 'INVALID_OPTION for the fault: it looks at the signal after every option',
    signer2: 'ABORTED: it looks at the signal before the content, whose check takes long for a long list (ADR 0008)',
    adr: '0008',
    observed: { cert3: 'INVALID_OPTION', signer2: 'ABORTED' },
  },
  smallRsaKey: {
    operation: 'certificate.sign and selfSign, csr.create, crl.create',
    what: "a signing key of 512-bit RSA with sha384 or sha512 and PKCS #1 v1.5: the padded hash doesn't fit in the key",
    cert3: 'OPENSSL_FAILED at its own step: openssl exits',
    signer2: "KEY_BACKEND_FAILED from the backend that signs, such as step 'sign with node:crypto'",
    adr: '0008',
    observed: { cert3: 'OPENSSL_FAILED', signer2: 'KEY_BACKEND_FAILED' },
  },
} as const satisfies Record<string, Difference>;
