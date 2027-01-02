# ADR 0006: certificate.sign and selfSign, built in-process

Status: accepted, 2026-12-25; amended 2026-12-26 for the raw signing forms, for
general names, for the CA constraints, for policies and locations, and for how the CA certificate's
PEM is read (decision 11)

## Context

node-openssl-cert3 signs certificates with `openssl req -x509` (its ADR 0003): the subject goes in `-subj` or the
config, the extensions in the config, and OpenSSL builds the TBSCertificate. signer2 must take the same options and
issue the same bytes without OpenSSL, signing with any of its key backends (ADR 0002): the subject, validity, serial
number and signature, every extension node-pki-schema names, and any other given as `{ oid, critical, der }`.

## Decision

1. `certificate.sign(options, settings?)` and `certificate.selfSign(options, settings?)` take cert3's options, with
   `ca.key` and `key` any key signer2 opens (ADR 0003), and the key settings as a second argument, as node-pki-signer
   0.5's `caSignCSR(params, settings)` did. They return `{ certificate }`, the PEM as cert3 frames it. There is no
   recipe: nothing runs that a person could replay.
2. The checks are node-pki-schema's, called in cert3's order: the options, the CSR's PEM block (found and decoded as
   OpenSSL's PEM read does, decision 7), the CA's PEM block, the key reference, the content, the CA certificate (read,
   and its subjectKeyIdentifier, decision 9), then validity, signature options and serial number. So the first thing
   wrong is the one refused, as in cert3. A key on a token or in KMS and the key settings are checked where cert3 checks
   its PEM key reference, so a reference or setting that isn't right is `INVALID_OPTION` before the content. Then an aborted signal is `ABORTED` with cert3's message
   ("stopped by the caller") and the signal's reason as its cause. Then, as cert3 does after every other option, a PEM
   key is decrypted in memory and the signature chosen for its own public key; only then is the CA certificate's public
   key loaded, the PEM key checked against it, the authority's key identifier found, the CSR's signature checked and the
   whole TBSCertificate built. A key on a token or in KMS has its signature chosen for the CA certificate's public key,
   and a choice no allowed backend makes (PSS on a token, anything but PKCS #1 v1.5 with SHA-256 in Google Cloud KMS)
   is refused there with the backend's own `UNSUPPORTED`. Such a key is opened last, after the signal is checked again: a request
   refused by anything signer2 checks never logs in to a token or starts a KMS client. A signal aborted while the key
   opens or signs is `ABORTED` too, whatever the backend said; node:crypto can't be stopped once it signs, so its
   signature is dropped then, as cert3's stopped openssl leaves none. A token's login and signature can't be interrupted
   once started (ADR 0003), so the signal ends the call only after them.
3. The TBSCertificate is written by a small DER writer (`src/der-writer.ts`) on the reader's element writing
   (`src/parse/der.ts`), which never spreads a list into a call. The CSR and CA certificate are read by signer2's
   reader (ADR 0005). @peculiar/asn1-x509 isn't used: a raw attribute value or extnValue has to
   go in exactly as given, a multi-valued RDN has to be sorted by its encodings, a string type is chosen per value,
   and a year before 1950 is a GeneralizedTime, and none of these is what its classes write by themselves.
4. What OpenSSL does, and signer2 does the same:
   - **Version** - Always 3, with or without extensions. With none, the extensions field is left out.
   - **Issuer** - The CA certificate's subject as it holds it, byte for byte, as OpenSSL copies its X509_NAME: one in
     BER, or with an RDN that isn't sorted, isn't written again as DER.
   - **Public key** - The CSR's key as node:crypto encodes it after loading it, not as the CSR sent it, as OpenSSL's
     X509_set_pubkey does. Only the key is taken from the CSR, after its signature verifies (decision 9). One that
     doesn't is `CSR_SIGNATURE_INVALID` with cert3's message, a signature with unused bits included, and so is one
     whose algorithm belongs to another type of key (an ECDSA algorithm on an RSA CSR, ML-DSA on an Ed25519 one), one
     whose algorithm OpenSSL doesn't verify, and one whose public key OpenSSL can't load (an unknown algorithm or
     curve, a point not on its curve), since OpenSSL's `-verify` fails on all of these alike.
   - **Subject** - Each RDN is a SET OF sorted by the encodings, a shorter one first where it starts a longer one,
     as OpenSSL compares them. A named type takes node-pki-schema's `naturalEncoding`. Any other type follows OpenSSL
     3.5's string table (crypto/asn1/tbl_standard.h): NumericString for INN, OGRN, SNILS and countryCode3n,
     PrintableString for countryCode3c, BMPString for friendlyName and the Microsoft CSP name, UTF8String for dnsName
     and SmtpUTF8Mailbox, and the string mask for the rest, with the table's sizes. A value the table can't hold is
     refused before anything is signed. An attribute's own `encoding` wins, and `{ type, der }` is written as given.
   - **Key identifiers** - subjectKeyIdentifier is SHA-1 of the public key's bits. authorityKeyIdentifier holds only
     the keyIdentifier: the CA certificate's first subjectKeyIdentifier (an empty one counts as none), or in a
     self-signed certificate the subjectKeyIdentifier it lists, or its key's hash when it lists none or lists an empty
     OCTET STRING as der, as OpenSSL 3.5 computes it. A subjectKeyIdentifier is copied as X509V3_EXT_d2i decodes it
     (`copiedOctetString` in `src/parse/ber.ts`, cert3's `decodesAsOctetString` rule, its ADR 0007 decision 7): a
     value of universal tag 4 in any tag form (04, 1f04, 1f8004), primitive or constructed with its pieces of any tag
     joined as asn1_collect joins them, bytes after it left out. A self-signed authorityKeyIdentifier that would copy
     a subjectKeyIdentifier given as der that OpenSSL can't decode so is refused with `INVALID_OPTION` and cert3's
     text: OpenSSL can't copy it, and 3.5.5 crashes on some.
   - **Extensions** - In the order node-pki-schema's `orderExtensions` gives, critical as asked or by
     `defaultCritical` (subjectAltName is critical when the subject is empty). keyUsage is a BIT STRING without
     trailing zero octets, basicConstraints leaves out a false cA.
   - **General names** - subjectAltName's names in the order given, duplicates kept, each in its context tag
     (`src/general-names.ts`): dns, email and uri as given, as IA5String, case and spaces kept; ip as its 4 or 16
     octets, from any spelling node:net takes (upper case, leading zeros in a group, a dotted IPv4 tail), by
     node-pki-schema's `ipOctets`; registeredId as the identifier, long arcs included; otherName as the identifier and
     the value in its own [0], UTF8String and BMPString from the text as UTF-8 (cert3's `FORMAT:UTF8`), IA5String,
     PrintableString, OCTET STRING, UTCTime, GeneralizedTime and the permanent identifier's SEQUENCE (RFC 4043, either
     field left out, an empty SEQUENCE when both are) as cert3's config writes them, and a value given as der as
     given; dirName around a Name written by the subject's rules, as OpenSSL makes it with the same string table and
     string_mask: the RDNs in the order given, never reordered by `ordering`, each one a SET OF sorted by its
     encodings. The reader uses the same writer to tell whether a typed name gives the bytes it read (ADR 0005).
     nameConstraints, crlDistributionPoints and authorityInfoAccess take their names from it too. node-pki-schema
     refuses the rest with the text both give (an internationalized domain name not in its xn-- form, an IP address
     with a zone, an empty value, and in a subjectAltName the emails `copy` and `move`, which are OpenSSL's
     instructions there alone and are written as given in every other place).
   - **CA constraints** - Critical by default, and only beside a basicConstraints with `ca: true`, by
     node-pki-schema's rules. nameConstraints is [0] permitted, then [1] excluded, whichever the caller lists first,
     a list left out isn't written, and each keeps its order and duplicates. A subtree is its base alone, since OpenSSL
     writes neither a minimum nor a maximum. The base is a general name from the writer above: dns, email and uri as
     given (case kept, and the leading dot of an email or uri), ip as the range's address and then its mask, 8 or 32 octets, by `ipOctets`, and
     a directory name by the subject's rules. policyConstraints is [0] requireExplicitPolicy, then [1]
     inhibitPolicyMapping, each an INTEGER's content in its implicit tag, one left out isn't written. inhibitAnyPolicy
     is the INTEGER skipCerts. An INTEGER takes the fewest octets, with a zero octet before a high bit (128 is 0080).
     One writer each (`src/ca-constraints.ts`), which the reader uses too. What node-pki-schema refuses though OpenSSL
     writes it (a number above 255, an excluded DNS name that is empty, a DNS name with a leading dot, a range with
     bits past its prefix, a mask that is no prefix) both refuse with its text, and both issue it given as der.
   - **Policies and locations** - Everything in the order given, twice the same kept where node-pki-schema allows it,
     and not critical unless asked (`src/policies-and-locations.ts`, one writer for each extension). The reader uses
     the same writers to tell whether a typed value gives the bytes it read (ADR 0005), so what signing writes is read
     back typed.
     - **certificatePolicies** - A policy without qualifiers is its identifier alone. A CPS is an IA5String. A user
       notice holds the notice reference first and then the text, whatever the order of the options: the organization
       in an IA5String (cert3's `ia5org`; OpenSSL's own default is VisibleString), the notice numbers as a SEQUENCE OF
       INTEGER, an empty one when none are given, since the reference can't leave the list out, and explicitText in a
       UTF8String, or a VisibleString with `encoding: 'visible'`. `stringEncoding` doesn't reach these texts.
     - **crlDistributionPoints** - Each point's fullName, its reasons as a BIT STRING without trailing zero bits
       (keyCompromise is bit 1, so the list's order doesn't show), and its cRLIssuer. The names are general names as
       above, with directory names by the subject's rules. A relative name isn't an option node-pki-schema has.
     - **authorityInfoAccess** - Each method's identifier and its one location, any general name. A method given by
       name or by its identifier is the same bytes.
     - **tlsFeature** - The TLS extension numbers as INTEGERs, in the order given, not sorted.
5. Every extension node-pki-schema names is written, and value()'s switch over their names has no default, so the
   compiler refuses a build that leaves out a name the schema adds. Any extension given as `{ oid, critical, der }` is
   written byte for byte, and a named one given so takes its name's place in the order.
6. signer2 issues what only OpenSSL's command line keeps cert3 from issuing. The harness asserts each of these:
   - **One type written two ways** - cert3 refuses two attributes of one type with different string types, since
     OpenSSL sets them per type. signer2 writes each as it asks.
   - **authorityKeyIdentifier before subjectKeyIdentifier** - With `ordering: 'asGiven'` cert3 refuses it, since
     OpenSSL swaps the two. signer2 issues them as given.
   - **A long subject** - cert3 refuses a subject over 24,000 characters, which wouldn't fit on Windows's command
     line. signer2 has no command line.
   - **A self-signed authorityKeyIdentifier alone** - cert3 refuses it, since OpenSSL versions differ. signer2
     writes the key's hash, as OpenSSL 3.5 does for `keyid:always`, which cert3 writes (the harness compares it with
     `openssl req -x509` itself; with `keyid` alone OpenSSL 3.5 leaves it out of a self-signed certificate).
   - **A subject attribute given as der** - cert3 refuses it, since OpenSSL makes a name's values from text. signer2
     writes it as given. One in a directory name is the next entry's. Both are about a value every OpenSSL 3.5 reads
     in a name: node-pki-schema refuses any other for both libraries with the same text (a type no name holds, such
     as a NULL, content its type can't have, and a piece with a long-form zero length, its ADR 0003 decision 25).
   - **A general name OpenSSL's config can't write** - In subjectAltName, a distribution point's fullName or
     crlIssuer, or an access description's location, cert3 refuses a raw general name (an x400Address and an
     ediPartyName included), an otherName value given as der that OpenSSL's ASN1_generate_nconf wouldn't write byte
     for byte (an INTEGER with a needless leading octet, a constructed string, content that isn't DER) or that is
     nested more than 32 deep, a directory name value given as der that OpenSSL reads in a name, and a directory name
     value that isn't ASCII.
     OpenSSL's config reads a directory name one byte a character (Latin-1) whatever its `utf8` option says, so the
     UTF-8 cert3 writes would come out as other characters. signer2 writes all but the last as given, and the last by
     the subject's rules: the string type OpenSSL's string table gives the attribute (BMPString for a friendlyName or
     the Microsoft CSP name, UTF8String for most), and a value the table can't hold is refused (decision 7). The
     harness holds these values to OpenSSL itself: U+0080 to U+00FF with a config written in Latin-1, and any other to
     what OpenSSL writes for the same attribute in a subject. In nameConstraints this applies to directory names only,
     the one type there with values OpenSSL's config can't write. A directory name asking for another string type than
     an attribute of its type elsewhere is "one type written two ways".
   - **A key identifier given as der of 2 bytes or less** - cert3 refuses it, since OpenSSL's config reads it as
     none. signer2 writes it as given, and an authorityKeyIdentifier copying an empty one takes the key's hash.
   - **A CA certificate with a long-form zero length ending an extnValue** - cert3 refuses, as one OpenSSL can't
     read, a CA certificate with an extnValue whose long-form zero length ends a piece or the extension (048100,
     04820000, 1f048100, 248100, 3f048100, 2403048100), primitive or constructed, in an Extensions list sent either
     way: OpenSSL 3.5.0 to 3.5.8 refuse to load it and 3.5.9 signs with it, and cert3 refuses it on every patch (its
     ADR 0007 decisions 7 and 8, an OpenSSL-only refusal this harness asserts). signer2's reader reads such a length
     as 3.5.9 and later do (ADR 0005), so it signs with the CA certificate, issuing what cert3 issues under the same
     CA certificate with the length in the short form, and with a later fault (a CSR whose signature fails) it
     refuses for that fault. In the subjectKeyIdentifier both refuse it with `INVALID_OPTION`: where the extnValue's
     own header has the length (048100 for the whole extnValue), cert3 with its text for a CA certificate OpenSSL
     can't read and signer2 with cert3's text for a key identifier OpenSSL can't copy (decision 9); where the OCTET
     STRING inside the extnValue has it (0403048100), both with that second text. A subjectKeyIdentifier OpenSSL can't
     copy (0101ff) beside another extension with such an extnValue is refused as the first of these is: both refuse at
     the same step, cert3 for the certificate and signer2 for the key identifier, which stays wrong on every patch. The
     same length outside an extnValue (a subject value 0c8100, an Extensions list 308100) isn't one cert3 looks for:
     its OpenSSL fails on 3.5.0 to 3.5.8 and issues on 3.5.9, and signer2 issues as 3.5.9 does.
   - **A CSR whose version isn't 0** - OpenSSL 3.5's `-verify` refuses version 1, 2 or -1 ("unsupported version"),
     so cert3 gives `CSR_SIGNATURE_INVALID`. signer2 checks the signature over the CSR as sent, version included,
     and signs it, as node-pki-signer's native signing does on purpose (its ADR 0005): some
     clients write version 2. The version never reaches the
     certificate.

   One rule covers a request that has another fault too. cert3 refuses early what only OpenSSL's command line or config
   can't take, and a CA certificate only an older OpenSSL can't read. signer2 has none of these refusals, so it refuses
   the request for its other fault, as both refuse it without the first one, each with its own code where decision 7
   gives them two. The rule is for any fault, not for a list of them. Those found today are examples:
   - **In both** - An aborted signal, a wrong passphrase, an encrypted key of a kind that can't be used (an EC key on
     another curve, X25519, DSA), a signature the key can't make, and a value the string table refuses, which can be
     the same directory name value that isn't ASCII.
   - **In certificate.sign** - A CSR that can't be read or doesn't verify, a CA key that isn't the CA certificate's, and
     a CA certificate without a key identifier to copy.
   - **Where cert3 refuses before the details** - For a self-signed authorityKeyIdentifier alone, and for the CA
     certificate with the long-form zero length, also a bad validity, serial number or signature option.

   The harness checks it that way (`commandLineFirst`): signer2's refusal must be the one it gives for the same request
   with the first fault taken out. A value the string table refuses is confirmed by OpenSSL instead.

7. Where OpenSSL fails, signer2 refuses with a code of its own kind, and the harness asserts each:
   - **A value OpenSSL's string table refuses** - `INVALID_OPTION` with the value's path, where cert3 fails with
     `OPENSSL_FAILED`.
     With a CSR whose signature doesn't verify in the same request, signer2 gives `CSR_SIGNATURE_INVALID`, since it
     checks the CSR before it writes anything, where cert3 still has `OPENSSL_FAILED`: `openssl req` first makes the
     config's extensions in a test context and then writes the subject, both before it verifies the CSR.
   - **A CA without a subjectKeyIdentifier** - `INVALID_OPTION` with cert3's message, where cert3 has
     `OPENSSL_FAILED`. signer2 refuses it before it writes the subject or any extension. When the same request has a
     value the string table refuses, OpenSSL fails on that value instead, so cert3 gives `OPENSSL_FAILED` without the
     key identifier's message. That is so in every place such a value can be (the subject, and a directory name in
     subjectAltName, nameConstraints, a distribution point's fullName or crlIssuer, or an access description's
     location), whether the authorityKeyIdentifier is listed before or after: `openssl req` first makes every extension
     of its config in a test context (`X509V3_set_ctx_test` in 3.5.5's `apps/req.c`), where an authorityKeyIdentifier
     isn't looked up in the CA certificate (`v2i_AUTHORITY_KEYID` in `crypto/x509/v3_akid.c`). It makes them for the
     certificate only after that and after the subject.
   - **A CA key that isn't the certificate's** - `INVALID_OPTION` with signer2's text (ADR 0003), where cert3 has
     `OPENSSL_FAILED`.
   - **A CSR or CA certificate that can't be read** - `UNREADABLE_INPUT` with the reader's text after the option's
     path (`csr: the CSR can't be read (...)`). For a CSR that is one whose PEM block reads and whose bytes aren't a CSR
     OpenSSL can read: both refuse it last, after the CA key is opened, cert3 with `OPENSSL_FAILED`. A CSR whose PEM
     block OpenSSL's PEM read doesn't read (its lines or base64 damaged) or that has a header, encrypted or not, is no
     difference: cert3 refuses it before OpenSSL runs, right after the option's own check and before every other option
     (its ADR 0008 decision 8), and signer2 refuses it there with the same code and text. As in cert3, only the block's
     bytes are looked at after that, never a DER CSR after it.

     A CA certificate the reader can't read is refused at the step cert3 refuses it. cert3 walks the CA
     certificate before OpenSSL runs (its `caKeyIdentifier`, ADR 0007 decision 7), and signer2 walks one its reader
     can't read by the same rules to the same three answers (`src/ca-key-identifier.ts`):
     - **`unreadable`** - No TBSCertificate, an Extensions list X509_EXTENSIONS can't read, or an extnValue with a
       long-form zero length at its limit (decision 6). Both refuse it before the details and the CA key, cert3 with
       `INVALID_OPTION` ("ca.certificate isn't a certificate OpenSSL reads without a passphrase"), signer2 with
       `UNREADABLE_INPUT`.
     - **`uncopyable`** - The first subjectKeyIdentifier isn't one OpenSSL can decode (decision 9). Both refuse it at
       that same step with the same code and text, whatever else is wrong with the certificate.
     - **`copyable`** - Any other damage: a field cut short or of the wrong type, a primitive TBSCertificate, a bad name
       or signature, an extra field. cert3 leaves it to OpenSSL, which fails with `OPENSSL_FAILED` after the CA key is
       opened and the signature chosen, so a wrong passphrase comes first. signer2 refuses it there too, as it does a
       CSR or a CA public key OpenSSL can't load.

     A PEM block OpenSSL can't read, or takes for encrypted, is `unreadable` too, at the early step with the same codes
     (decision 11).

   - **A CSR signed with an algorithm OpenSSL verifies and node:crypto can't check** - `UNSUPPORTED`, where cert3
     issues: SM2 with SM3 (it needs the signer's distinguishing identifier), ecdsa-with-Recommended and
     -Specified (OpenSSL picks their hash itself), and RSASSA-PSS whose MGF1 hash isn't the signature's hash, on an
     RSA key or an RSA-PSS key without a restriction (node:crypto's MGF1 uses the signature's hash there, and a
     restricted key's own MGF1 hash, which OpenSSL then requires the CSR to name, so that one is checked). Such a CSR is `UNSUPPORTED` whether or not its signature
     verifies, since signer2 can't tell, where cert3 refuses one that doesn't with `CSR_SIGNATURE_INVALID`. One that
     OpenSSL fails before it verifies is `CSR_SIGNATURE_INVALID`, as in cert3: unused bits in the signature, or a
     key OpenSSL doesn't verify it with. OpenSSL loads a key on the SM2 curve, by name or by its parameters, as an
     SM2 key, and any other EC key as EC, so SM2 with SM3 needs the first and the two ECDSA algorithms the second.
     PSS is decided once, as OpenSSL decides it, before anything is verified (decision 9).
   - **A PSS salt length or trailer field below 0 or above 0x7fffffff** - `CSR_SIGNATURE_INVALID` on every platform,
     for the salt length and trailer field in the CSR's parameters and the salt length in an RSA-PSS key's
     restriction (a restriction's trailer field isn't read when verifying, as the next entry says). OpenSSL reads them as a C long and keeps them
     in an int (`crypto/rsa/rsa_backend.c` `ossl_rsa_pss_get_param_unverified`), so where long has 64 bits (Linux,
     macOS) it cuts a larger value to its low 32 bits and cert3 issues for a salt length of 2^32 + 20 as for 20,
     while on Windows, where long has 32 bits, it refuses it. 3.5.5 and 3.5.9 do the same.
   - **A CSR whose RSA-PSS key's restriction has a trailer field other than 1** - `KEY_BACKEND_FAILED`, where cert3
     has `OPENSSL_FAILED`. OpenSSL doesn't check that trailer field when it verifies, then fails to write the key
     into the certificate, and node:crypto fails to write it too.
8. Every CA key type cert3 signs with is signed: node-pki-schema types Ed448 and the twelve SLH-DSA
   parameter sets (`PureAlgorithm`), so their signature identifiers come from its table, as Ed25519's and ML-DSA's
   do, and the harness compares them with cert3 (Ed448 byte for byte, SLH-DSA by verifying, as OpenSSL randomizes
   it). A pure key type the schema doesn't name is refused with `UNSUPPORTED` before the key is used. A DSA or X25519
   key is refused by node-pki-schema's `openCheckedKey` with the same text in both libraries.
9. The CSR and CA certificate are read by signer2's reader (ADR 0005), each once. The CSR is read in two steps, as
   cert3 reads it: its PEM block is found and decoded as `openssl req` does on standard input, before the other
   options are checked (`requestBytes` in `src/parse/pem.ts`, decision 7), and those bytes are decoded once the CA key
   is open. Unlike parseCsr, sign never reads DER after the block. The CA certificate is found as
   `openssl req -x509 -CA` finds it in the file cert3 writes (decision 11). `src/certificate-inputs.ts` takes from the
   CSR its public key, its signature algorithm, its signed part as sent and its signature (its attributes, which can
   hold a challenge password, are never decoded), and from the CA certificate its subject as sent, public key and
   first subjectKeyIdentifier. A CA certificate
   whose first subjectKeyIdentifier OpenSSL can't decode as an OCTET STRING (`copiedOctetString`: another type, one
   cut short, the indefinite form for a primitive one, a long-form zero length at its limit) is refused with
   cert3's text and code, after the content and before the validity, as cert3 refuses it. OpenSSL before 3.5.9 dies
   on a signal signing with any of them. 3.5.9 and later refuse to copy the other types and the ones cut short, but
   read a long-form zero length at its limit: they sign with such a CA certificate when no authorityKeyIdentifier is
   asked for and refuse with "unable to get issuer keyid" when one is. Both libraries refuse those on every patch,
   deliberately, for parity with cert3 and so the answer is the same whichever patch runs, not because OpenSSL
   refuses them. The pieces are joined, at most six constructed levels deep, before the long-form zero is looked for,
   so no nesting can exhaust the stack. A CA certificate the reader can't read is refused for its first
   subjectKeyIdentifier too, where it can be found (decision 7).
   A CSR's signature is checked
   with node:crypto, which runs the same OpenSSL, for every algorithm OpenSSL 3.5's `-verify` verifies with its
   default provider (`src/csr-signature.ts`, each one tried against OpenSSL in the harness): PKCS #1 v1.5 with MD5
   (both identifiers), SHA-1 (both identifiers), SHA-224 to SHA-512, SHA3-224 to SHA3-512 and RIPEMD-160; ECDSA
   with SHA-1 to SHA-512 and SHA3-224 to SHA3-512; DSA with SHA-1 (both identifiers), SHA-224 and SHA-256;
   Ed25519, Ed448, ML-DSA and all twelve SLH-DSA parameter sets; and RSASSA-PSS with any hash OpenSSL signs with
   (RIPEMD-160 and SM3 included, BLAKE2 and SHAKE not), named by its own identifier or by its RSA signature
   algorithm's, as `EVP_get_digestbyobj` finds digests, MGF1 with the same hash, a salt length from 0 to 0x7fffffff
   and trailer field 1, the defaults included. OpenSSL ignores the parameters of every algorithm but PSS, so NULL, none or any other element
   is the same here. PSS's parameters are read from BER as OpenSSL's templates read them (`src/parse/ber.ts`), so
   each hash AlgorithmIdentifier must be a SEQUENCE of an identifier and at most one value OpenSSL can read, whose
   content it then ignores.
   PSS is one decision, made in OpenSSL's order before choosing whether node:crypto checks it. The parameters must
   decode (`ossl_rsa_pss_decode`, MGF1 with its hash's AlgorithmIdentifier, no default hash for an MGF1 without one)
   and name a hash OpenSSL signs with, a salt length of 0 or more and trailer field 1 (`crypto/rsa/rsa_ameth.c`
   `rsa_pss_verify_param`). The key must be RSA or RSA-PSS (`ASN1_item_verify_ctx`). An RSA-PSS key's restriction
   is read from its own SubjectPublicKeyInfo parameters by the same decoder, absent fields taking OpenSSL's defaults
   (SHA-1, MGF1 with SHA-1, 20), not node:crypto's view of the key. OpenSSL refuses a key whose restriction names a
   hash outside SHA-1 and SHA-2 or a salt length below 0 or above what the key's size leaves beside that hash
   (`providers/implementations/signature/rsa_sig.c` `rsa_signverify_init` and `rsa_check_parameters`), and a CSR
   whose hash or MGF1 hash isn't the restriction's (`rsa_check_padding`) or whose salt length is shorter
   (`rsa_set_ctx_params`). Only then is the signature verified, where node:crypto uses the CSR's MGF1 hash.
   An algorithm OpenSSL doesn't verify (sha512-224WithRSA, sha512-256WithRSA, sm3WithRSA and DSA with SHA-384 fail
   its own CSRs) is `CSR_SIGNATURE_INVALID`, as in cert3. The few OpenSSL verifies and node:crypto can't check are
   `UNSUPPORTED` (decision 7).
10. selfSign with a key on a token or in KMS reads the public key from there, as csr.create does and by the same
    function (ADR 0007 decision 3). The certificate is written once with an empty public key before the key is
    opened, so a certificate that signer2 can't write never logs in or starts a KMS client. It is written again with the
    key that was read, and the signature is verified with the public key that was read. Until 0.4.0
    such a key was refused with `UNSUPPORTED`.
11. The CA certificate's PEM is found as `openssl req -x509 -CA` finds it in the file cert3 gives it, not as
    parseCertificate finds one on standard input (`readCaCertificateFile` in `src/parse/pem.ts`, on the same block
    reader). OSSL_STORE opens the file itself, so OpenSSL reads its lines with fgets: a NUL ends its line's text, and
    a line that starts with one ends the file. Standard input can't seek, so there it reads through a buffer that
    counts NULs. What OpenSSL then takes from the file, a TRUSTED CERTIFICATE or X509 CERTIFICATE label, DER, a
    certificate after a block it can't use, or a block the CA key's own pass phrase decrypts, never reaches it from
    cert3: node-pki-schema's `onePem` passes on one CERTIFICATE block alone, and cert3's `readPemFile` refuses a block
    OpenSSL can't read, or one with a header of more than 10 bytes, line feeds counted, which OpenSSL takes for
    encryption whatever it says. signer2 refuses the same input at the same step, with `UNREADABLE_INPUT` for cert3's
    `INVALID_OPTION`, and decrypts nothing. Bytes from 0x80 at a line's end are left out, as OpenSSL does on x86-64,
    where `char` is signed; on Linux for arm64 it keeps them and refuses the file. parseCertificate still reads as
    `openssl x509` reads standard input (ADR 0005).

## Consequences

- `test/differential/certificate.test.ts` signs every case with cert3 and signer2 with the same key, serial and dates:
  every signing key kind, a corpus per subject form, validity and extension, generated subjects, extension lists and
  general name lists from fixed seeds (`SIGNER2_FUZZ_COUNT`, 300 by default and 3,000 in the Linux CI job), cert3's
  refusals for these options, and CA keys on every backend (openssl, PKCS#11 on SoftHSM, Google Cloud KMS through the stand-in client).
- subjectAltName is compared with cert3 by a corpus per name form and its edge cases (odd and long DNS names, IPv6
  spellings, duplicates, every otherName kind, directory names by the subject's rules, cert3's refusals) and by
  generated name lists from a fixed seed, alone and among the other extensions. Where cert3 refuses for OpenSSL's
  command line or config and signer2 issues, the certificate is compared with the one OpenSSL issues for the same
  request in a form its config takes (`test/differential/expected-names.ts`): the extension whole as der, its value
  the one OpenSSL writes with a numbered URI in the place of each name its config can't write, each URI then exchanged
  for the name's own bytes, put together from what OpenSSL writes for each part. One function does so for the four
  extensions that hold general names. A subject with one type written two ways has no such form: its Name is put
  together the same way, in a certificate OpenSSL issues for another subject.
- The CA constraints are compared with cert3 by a corpus per form (each constraint type in both lists, mask lengths
  and IPv6 spellings, directory names, each number at its INTEGER's bounds), node-pki-schema's refusals, and
  generated lists from a fixed seed, alone and among the other extensions. Every certificate the generated
  lists give, and one per corpus entry, is read back too, and its constraints signed again must give the same bytes.
- certificatePolicies, crlDistributionPoints, authorityInfoAccess and tlsFeature are compared with cert3 the same way: a
  corpus per form, node-pki-schema's refusals, and generated lists from a fixed seed, alone and among the other
  extensions, each certificate read back typed and signed again to the same bytes.
- node-pki-schema 0.2's raw signing forms (an attribute as `{ type, der }`, a general name as `{ type: 'raw', der }`,
  an otherName value as `{ der }`, a named extension as `{ oid, critical, der }`) are compared with cert3, refusals
  included. cert3 writes an extension given as der, and an otherName value where OpenSSL's config writes
  it exactly. It refuses the other otherName values, an attribute or a general name given as der, and a key identifier
  given as der of 2 bytes or less, which signer2 writes (decision 6).
- `test/differential/differences.ts` records each difference decisions 6, 7 and 11 list, and the tests compare what they
  see with it.
- CA certificates whose PEM is damaged at random from a fixed seed are held to cert3's `readPemFile` byte for byte
  (`test/differential/ca-key-identifier.test.ts`), and signed with in both libraries, alone and with a later fault, so
  the step of each refusal is compared too.
- node-openssl-cert3 refuses the subjectKeyIdentifiers OpenSSL can't decode too, by the rule signer2
  copies them by. The rule is written twice (cert3's `decodesAsOctetString`, signer2's `copiedOctetString`), both
  held to the same table (`test/differential/key-identifiers.ts`), and so is the walk of a CA certificate around it
  (`caKeyIdentifier` in both), which `test/differential/ca-key-identifier.test.ts` compares with cert3's on a table
  and on damaged certificates. They are to move into node-pki-schema so both take them from there, as `hasCutZeroLength`,
  which they use, already has.
- OpenSSL's string table for the types node-pki-schema has no name for is a rule both libraries need. It lives here
  until node-pki-schema holds it, and then signer2 takes it from there. So do cert3's texts signer2 repeats (the CSR
  that doesn't verify, the CA without a key identifier).
