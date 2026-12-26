# ADR 0008: crl.create, built in-process

Status: accepted, 2026-12-25, amended 2026-12-26 (decision 4: name values given as der)

## Context

node-openssl-cert3 issues CRLs with `openssl ca -gencrl` (its ADR 0006): the revoked certificates go in the text
database that command reads, and the CRL's extensions in its config. signer2 must take the same options and issue the
same bytes without OpenSSL, signing with any of its key backends (ADR 0002). CAs split large CRLs into partitions, so
issuingDistributionPoint needs every field, and a CRL can list hundreds of thousands of certificates.

## Decision

1. `crl.create(options, settings?)` has the name and the options of cert3's, with `ca.key` any key signer2 opens (ADR
   0003), and the key settings as a second argument, as `certificate.sign` does. It returns `{ crl }`, the PEM as cert3
   frames it, without a recipe. The step in its errors is cert3's, `create CRL`. The options and the settings are copied
   before the call first waits, so a change made after the call isn't seen.
2. The checks are node-pki-schema's, called in cert3's order: the options, the CA certificate's PEM block, the key
   reference, the CRL's content, the CA certificate, the signature options. A CA certificate cert3 finds unreadable is
   refused this early for every CRL. One whose key identifier OpenSSL can't copy is refused only when an
   authorityKeyIdentifier copies it, since cert3 looks for it only then. Then the PEM key is decrypted and its signature
   chosen, the CA certificate read, the key checked against it, and the TBSCertList built: the CRL's extensions, a CA
   certificate with no key identifier to copy, the entries. A key on a token or in KMS is opened last. All of it goes
   through the functions certificate.sign uses.
3. What OpenSSL does, and signer2 does the same:
   - **Version** - Always 2, since every CRL has a CRL number.
   - **Issuer** - The CA certificate's subject as it holds it, byte for byte.
   - **Times** - UTCTime from 1950 to 2049, GeneralizedTime before and after.
   - **Entries** - Sorted by serial number, as node-pki-schema sorts them. With none, revokedCertificates is left out.
     An entry's extensions are reasonCode, invalidityDate (always a GeneralizedTime) and certificateIssuer, in that
     order, and are left out when there are none. `unspecified` is written when it is given.
   - **Extensions** - In the order given, then cRLNumber. issuingDistributionPoint and deltaCRLIndicator are critical,
     the other named ones aren't, and one given as `{ oid, critical, der }` is written byte for byte.
   - **issuingDistributionPoint** - fullName in [0][0] or nameRelativeToCRLIssuer in [0][1], a SET OF sorted by its
     encodings, then onlyContainsUserCerts [1], onlyContainsCACerts [2], onlySomeReasons [3], indirectCRL [4] and
     onlyContainsAttributeCerts [5]. A false flag is its default, so it is left out.
   - **Names** - General names and relative names come from the writers certificates use (ADR 0006), and freshestCRL
     from the writer of crlDistributionPoints. A CRL has no `stringEncoding`, so they take the string types of
     `'default'`, which is what cert3's config asks for.
4. signer2 issues what only `openssl ca` keeps cert3 from issuing, as ADR 0006 decision 6 does for certificates. The
   harness asserts cert3's refusal and signer2's bytes for each:
   - **Entries its database has no form for** - The reasons privilegeWithdrawn and aACompromise, an invalidityDate with
     no reason or with one other than keyCompromise and cACompromise, a revocationDate outside 1950 to 2049, and a
     certificateIssuer.
   - **Names its config can't write** - A raw general name, an otherName value given as der that OpenSSL's config
     wouldn't write exactly, a name value given as der that OpenSSL reads in a name, a name value beyond ASCII, and one
     attribute type in two string types.

   A name value given as der that not every OpenSSL 3.5 reads is refused by both, a relative name's included. The emails
   `copy` and `move` are written as they are, since a CRL has no subjectAltName. Both come from node-pki-schema's checks,
   as in certificates (ADR 0006 decision 6).

   One rule covers a request that has another fault too. cert3 refuses early what only OpenSSL's database or config
   can't take. signer2 has neither, so it refuses the request for its other fault, as both refuse it without the first
   one. This is ADR 0006's rule for the command line and config (`commandLineFirst` in the harness), and the harness
   checks it that way: signer2's refusal must be the one it gives for the same request with those values taken out or
   made ones cert3 takes. The other fault can be such a value itself, one the string table refuses.

5. An entry's certificateIssuer is written, critical, where its issuer isn't the issuer of the entry before it. The
   entry before the first counts as the CRL's own issuer, and an entry without a certificateIssuer is that issuer's (RFC
   5280 5.3.3, node-pki-schema ADR 0002 decision 9). For this, two issuers are the same when they are encoded the same.
   Two spellings of one name have the extension written once more than needed, which says the same to a reader.
6. A certificate is listed once. node-pki-schema compares issuers as the options spell them, so signer2 refuses the
   rest, with node-pki-schema's text for a repeated serial number:
   - **Why** - A verifier that finds a certificate in two entries answers by the first it meets. With `keyCompromise` in
     one and `removeFromCRL` in the other, OpenSSL says revoked or good depending on the order they were given in.
   - **The same certificate** - Two entries with one serial number whose issuers a verifier would both match to it.
     OpenSSL matches any one of the directory names in certificateIssuer, by X509_NAME_cmp. It makes string types UTF-8,
     and ignores ASCII case, spaces at the ends and repeated spaces (`src/name-match.ts`). An entry without a
     certificateIssuer has the CRL's own issuer. Issuers without a directory name are compared by their encoding. A raw
     name or the CA certificate's subject can be BER: it is compared as OpenSSL decodes it, without empty RDNs. One
     that isn't a Name to OpenSSL, such as one with a value type it refuses, is compared byte for byte.
   - **A name that can't be written** - Given twice the same way, it is refused as listed twice: node-pki-schema
     compares the options before anything is encoded. Otherwise it is refused where it is written, after the CA key.
   - **When** - After the CRL's content and the CA certificate are checked, before the CA key is decrypted or opened.
     Only entries that share a serial number are compared, so it costs one pass over any other list.
   - **Held to OpenSSL** - The harness compares generated spellings with node:crypto's checkIssued, which uses
     X509_NAME_cmp, and has `openssl verify` find a certificate by each spelling that is refused as a second one.
7. Where OpenSSL fails, signer2 refuses with the codes ADR 0006 decision 7 gives: a CA key that isn't the certificate's,
   a CA certificate with no key identifier to copy and a value OpenSSL's string table can't hold are `INVALID_OPTION`,
   and a CA certificate that can't be read is `UNREADABLE_INPUT`. The CA certificate is read by the same reader, so one
   with a long-form zero length at its limit (ADR 0006 decision 6) signs CRLs as it signs certificates, where cert3
   refuses it. Both refuse a CA certificate they can't read at the place certificate.sign does, after the CRL's content
   and before the signature options and the CA key, an encrypted one included (ADR 0006 decision 11). A
   subjectKeyIdentifier OpenSSL can't copy is refused at the same place, but only where an authorityKeyIdentifier copies
   it: `openssl ca` doesn't read it otherwise. A 512-bit RSA key with sha384 or sha512, whose padded hash doesn't fit in
   it, is `KEY_BACKEND_FAILED` from the backend, in certificates and CSRs too (`smallRsaKey`).
8. A long list doesn't block the event loop for longer than its checks take. Timers, I/O and other calls get a turn
   between copying the options and checking them, and after every 2,000 entries compared or written, where an entry
   counts once for each name in its certificateIssuer. Every step is linear but the sort, and nothing recurses over the
   entries. An entry is compared or written in one go, however many names it has. Copying and checking the options are
   one synchronous call each in node-pki-schema, so those two are the longest blocks.
9. The signal is looked at before the content is checked, and after each of those turns, so an aborted call doesn't
   check a long list first. cert3 looks at it after every option, so with a fault in the content it gives that fault
   where signer2 gives `ABORTED` (`crlAbortedFirst`).
10. The harness compares every CRL cert3 can issue with cert3's. For the rest there is no CRL of cert3's, so the
    expected TBSCertList is put together from what OpenSSL writes for the parts (`test/differential/expected-crl.ts`),
    with entries written there from RFC 5280 and held to cert3's in every case it can issue. `openssl crl -verify` and
    `openssl verify -crl_check` read the CRLs: partitions, CA and user certificates apart, partitions by reason, deltas
    and an indirect CRL.

## Consequences

- A CA can use partitions, deltas, every reason and indirect CRLs with a PEM, token or KMS key.
- A caller moving from cert3 keeps its options and loses the recipe.
- signer2 has no reader for CRLs, so a CRL can't be parsed back into options yet.
