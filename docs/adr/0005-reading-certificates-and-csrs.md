# ADR 0005: Reading certificates and CSRs

Status: accepted, 2026-12-24

## Context

node-pki-schema 0.2 defines what reading a certificate or a CSR returns (`ParsedCertificate`, `ParsedCsr`) and its
ADR 0003 sets the rules. A parse fails only where OpenSSL 3.5 fails. A part that has no typed form comes back raw,
with the smallest raw part and the bytes as sent. `signOptionsFrom(parsed)` must sign back into the same
certificate. node-pki-signer 0.5 has a parser that finds and decodes input exactly as `openssl x509` and
`openssl req` read it from standard input, tested against the binary and by a seeded fuzz. Its output is the old
node-openssl-cert2 shape. cert3 builds the same reader on the openssl binary, so the two must agree.

## Decision

1. `parseCertificate(input)` and `parseCsr(input)` take a string (read as UTF-8) or a Uint8Array, and resolve to the
   schema's shapes. They are async like the rest of signer2's API, though nothing in them waits. Anything else, and
   empty input, is refused with `INVALID_OPTION`, as cert3 refuses them. A CSR may come as a Uint8Array holding its
   PEM, where cert3 takes a string only.
2. Finding and decoding come unchanged from node-pki-signer 0.5 (`src/parse/pem.ts`, `src/parse/ber.ts`): the same
   PEM search, base64 rules, BER to DER and refusals. Six changes, each found or kept by the differential tests:
   - A PEM block that decodes to no bytes (its data starts with `-`, where OpenSSL's base64 decoding stops) ends the
     search with a refusal, as `PEM_read_bio_ex` does. node-pki-signer 0.5 reads on and finds the next block.
   - A long-form length of zero at the end of its container (`05 81 00` as the last value of an AlgorithmIdentifier)
     is read. OpenSSL 3.5.5 refuses it, since it wants one more byte after the length octets. 3.5.9 and 3.5.10 read
     it, which Alpine 3.23 (3.5.9) and Node 24 carry. node-pki-signer 0.5 was tuned against 3.5.5. The
     tests list it as a difference where the openssl binary is older than 3.5.9. A certificate in DER whose outer
     header is 8 octets is read too, as 3.5.10 reads it, and so is such a CSR in DER, read after a PEM read that
     failed. 3.5.5 takes the header for one longer than it read. The version doesn't tell which builds do: Alpine's
     3.5.9-r1 reads it, and the 3.5.9 the Windows job runs refuses it. So the tests ask the binary, and list it where
     that refuses it.
   - A DER certificate that can't be decoded says why, where 0.5 said no certificate was found.
   - A CSR in DER alone is refused, as `openssl req` does: its PEM read takes all of standard input. The message asks
     for PEM. This is 0.5's behaviour, now said in the message.
   - A SEQUENCE, a SET or a non-universal value at an ANY (a name's value, an algorithm's parameters, a CSR
     attribute's value) is never walked, as OpenSSL keeps it as sent without looking inside. 0.5 walked it and asked
     asn1js whether it could read it, which took time and memory in proportion to everything inside. The reader
     reads such values from the bytes as sent, so the DER holds a stand-in for them, and asn1js is gone from the
     reader.
   - An encrypted certificate block is tried with the empty pass phrase, as `openssl x509 -passin pass:` tries it.
     That is how cert3 runs it, and what a user at a terminal gets by pressing Enter at the prompt. The header is read
     as `PEM_get_EVP_CIPHER_INFO` reads it, and the key is made as `PEM_do_header` makes it (`EVP_BytesToKey` with
     MD5, one round, the IV's first 8 bytes as salt), then Node's decipher of the same name runs. A block it decrypts
     is read. One it doesn't decrypt, or whose header OpenSSL refuses, is skipped, and the search goes on right after
     it. A header OpenSSL refuses ends the load whatever the block's name, as it fails `pem2der`. A key or another
     object OpenSSL knows is skipped without being decrypted, since it is no certificate either way. A decrypted
     block that isn't a certificate counts as one encrypted with a pass phrase: a stream cipher, or padding that
     happens to check, gives bytes from a wrong key without failing. The ciphers are the names `openssl list -cipher-algorithms`
     gives and their object identifiers from `openssl list -objects`, each tried for real against `openssl x509` and
     Node by `scripts/openssl-ciphers.ts`, which writes `src/parse/openssl-ciphers.ts`. The table is OpenSSL 3.5.5's
     as Ubuntu builds it, on an x86-64 CPU with AES instructions. It has no IDEA or RC5, which a build that has them
     would take. It has SEED, which Alpine builds OpenSSL without, and the four
     AES-CBC-HMAC ciphers, which OpenSSL has only on such a CPU and so lacks on arm64. Where the binary lacks one,
     `openssl` and cert3 take a header that names it for one with an unknown cipher, and the reader still reads it as
     encryption. Then parseCsr refuses a CSR block with such a header where `openssl req` reads the CSR in DER after
     it. A certificate block with one is `UNSUPPORTED` when no certificate follows it, as any encrypted one is
     (decision 3), except that an AES-CBC-HMAC block the empty pass phrase decrypts is read. SEED is never decrypted,
     since Node doesn't have it. certificate.sign refuses a block with such a header on every platform, so what it
     issues is the same. Tests that ask the host's `openssl` leave out the names it doesn't list.
     Node doesn't have the AES-CBC-HMAC ciphers. For a PEM block OpenSSL decrypts with them as with AES-CBC, but
     neither checks nor takes off the padding, so the reader decrypts with Node's AES-CBC and leaves the padding on
     (`UNPADDED_CIPHERS`). 0.5 followed `openssl x509` without a terminal, which reads the next line of the input as
     the pass phrase, and so refused any input with an encrypted block.
3. A failure to read is `UNREADABLE_INPUT` at the schema's steps (`parse certificate`, `parse CSR`), with OpenSSL's
   reason and the fix. Two inputs are refused with `UNSUPPORTED`, where cert3 gives `UNREADABLE_INPUT` or reads on: an
   encrypted certificate or key block (one whose header OpenSSL takes) with no certificate after it, which the caller
   meant to send encrypted, unless it is a certificate the empty pass phrase decrypts, and a Microsoft key blob or PVK header, whose length OpenSSL skips. Both come from
   node-pki-signer's ADR 0007. An encrypted CSR block is refused with `UNREADABLE_INPUT`, as cert3 refuses it before
   running `openssl req`, which would ask for a pass phrase. The DER after it isn't read. Encrypted is a header
   `PEM_get_EVP_CIPHER_INFO` takes, as for a certificate: with `Proc-Type: 4,ENCRYPTED` and no DEK-Info, or one with an
   unknown cipher or an IV that isn't the cipher's, OpenSSL refuses the block without asking, and the DER after it is
   read, as after a block with any other header.
4. Typed or raw, read literally. A part is typed only if its typed form passes the schema's checks, as
   `signOptionsFrom` makes it signable (`signingExtension`, then `checkExtension`), and written back by ADR 0003's
   table gives exactly the bytes held. This runs from the inside out: an otherName value becomes `{ der }`, then a
   general name `{ type: 'raw', der }`, then the extension `{ oid, critical, der }`. A raw part is never checked
   here: a name's and an extension's checks run with a small stand-in for each raw name, otherName value and directory
   name attribute held as der, by the schema's `withRawStandIns`, as cert3's do. A general name is checked by the
   place it is in (schema ADR 0003 decisions 5 and 24): the emails `copy` and `move`, which OpenSSL's config takes as
   instructions in a subjectAltName, are raw there, and typed in a distribution point, an access description and a
   name constraint. So a name sent in BER (a long-form or indefinite length, the high-tag
   form, a broken inside) stays raw inside its typed subjectAltName, authorityInfoAccess or crlDistributionPoints, an
   otherName value signing would refuse stays its `{ der }`, and a directory name attribute value sent with a header
   DER doesn't write stays its `{ type, der }` inside a typed directory name, nameConstraints included. That is
   schema ADR 0003 decision 5, the smallest raw part, and `signOptionsFrom` refuses the raw part later. An extension is raw only when its own structure can't be
   read or written back. An authorityKeyIdentifier is checked as it is, since `signingExtension` drops the key
   identifier that signing computes. A policy listed twice, a duplicate extended key usage, a `pathLength`
   without `ca` or a user notice in a BMPString came back raw until ADR 0011, which types them. They sign back as sent. Object identifiers are
   written back from the content read, so a long arc never goes from text to a number and back, and every writer
   takes time in proportion to what it writes. Lists of any length are written without spreading them into a call,
   so a list of 200,000 names stays typed. A BIT STRING with more than 2 octets of bits (a keyUsage, a distribution
   point's reasons) has no typed form, as cert3 caps it, so it is raw without being walked bit by bit.
   Lengths are read as OpenSSL reads them: leading zero length octets are skipped, and an indefinite length is ended
   from the headers inside alone, at any depth, as `asn1_find_end` does. A value no reader looks into (an otherName
   value, a raw name) is never walked, so its depth makes no difference. End-of-contents octets (00 00) inside a definite length
   in an extension's value are an element, as cert3 reads them, since OpenSSL decodes an extension only when asked:
   in a list of names they are a raw name.
5. Names: every value goes through the schema's `nameValueForm` on its TLV as OpenSSL holds it. Where it refuses, the
   parse fails in a subject or issuer, and a directory name inside an extension comes back raw (in a
   nameConstraints, which holds no raw name, the whole extension). A directory name is
   written back with its RDN sets in DER order, as OpenSSL holds them.
6. Bytes in results are the bytes as sent: the SubjectPublicKeyInfo, unique IDs, CSR attribute values, times and
   algorithm parameters. The outer signature algorithm of a CSR is as sent too, its parameters and the scheme they
   name, as a certificate's is and as cert3 gives it, though OpenSSL writes it back re-encoded outside the signed
   part. A validity time keeps its TLV as sent (`notBeforeDer`, `notAfterDer`)
   whenever signing wouldn't write those bytes: text signing writes otherwise, or a header that isn't the short
   primitive one (a long-form or indefinite length, a constructed or high-tag form).
7. CSR extension requests follow OpenSSL 3.5.5's `X509_REQ_get_extensions`. The PKCS #9 request is used. When it is
   absent or holds no extension, Microsoft's is used. When the one used has no value, isn't a SEQUENCE or can't be
   read, there are no extensions. The attribute used leaves `attributes.other` unless it has more than one value.
   `challengePassword` and `unstructuredName` are typed only when the attribute appears once with one value, sent
   primitive, of a string type `readStringValue` reads, and its check passes. Otherwise they stay in
   `attributes.other` with the bytes as sent, a string sent in pieces included.
8. An RSA key's `bits` are the loaded key's modulus bits when Node's OpenSSL loads it, as `openssl x509` would print
   them, whatever encoding the RSAPublicKey inside has, and left out otherwise. They come from the key's
   `modulusLength`, since Node gives an RSA-PSS key no JWK. A zero modulus has no bits, so the key is `other`. An EC
   key's curve is read from its named-curve OID as OpenSSL decoded it, so the high-tag form or a long-form length
   still names the curve.
9. The reader writes its own DER (`src/parse/der.ts`) and extension values (`src/parse/extensions.ts`) to compare
   bytes. The sign core needs the same writers. When it lands, one copy serves both, as its own change.
10. Tests: the openssl binary reads every built input alike and writes the same DER (`parse.test.ts`, `pem.test.ts`),
    node-pki-signer 0.5's seeded fuzz runs against it with the parse added (`pem-fuzz.test.ts`), every row of the
    schema's name value oracle is read in a certificate's subject and issuer, a CSR's subject, and a directory name
    in every place one sits inside an extension, of a certificate and of a CSR (`name-values.test.ts`). cert3
    issues certificates that parse, go through `signOptionsFrom` and sign back to the same bytes, raw forms included
    where cert3 can sign them, and its refusal of the others is pinned (`round-trip.test.ts`). The rows come
    from the schema package, `node-pki-schema/fixtures/name-values.json`.
11. cert3's reader, at the version `package.json` pins, reads every input those tests build, every input of
    the fuzz seed, both repositories' fixtures, damaged certificates and CSRs that once told the two readers apart
    (`cross-reader-mutants.jsonl`) and encrypted blocks to deepEqual results, or refuses them
    with the same code. The differences are listed in `test/parse/cross.ts`, each with its reason. Each applies only
    where the input holds what its reason names and cert3 gives what its reason says: an encrypted block with no
    certificate after it and a Microsoft key blob header (decision 3), and, where the openssl binary is older than
    3.5.9, a long-form zero length at the end of what OpenSSL reads (decision 2) in three forms. OpenSSL refuses the
    input, cert3 leaves the extension that holds one raw, or cert3 can't read the CSR's extension request and gives no
    extensions. Where the binary refuses it, a certificate in DER with an outer header of 8 octets (decision 2), or
    a CSR in DER with one, read after a PEM read that failed.

## Consequences

- A corpus of certificates and CSRs from real use is read as node-pki-signer 0.5 reads it. Each named part that comes
  back raw there has one of the reasons in decision 4. The corpus isn't in this repository.
- A caller moving from node-pki-signer 0.5 gets the schema's shapes in place of node-openssl-cert2's, `UNREADABLE_INPUT`
  in place of `SignerError`, and CSRs that 0.5 refused for an attribute with no value.
- Input past asn1js's limits is no longer refused, since the reader walks the DER itself and doesn't use @peculiar
  or asn1js. A value at an ANY costs no more than its header, however large or deep it is.
- The library caps neither the input's size nor an object identifier's length, so a parse still fails only where
  OpenSSL fails. Time grows with the input, apart from the decimal text of an object identifier arc too long for a
  safe number, which V8 writes in a little more than linear time: a parse takes up to about 2 seconds a megabyte,
  in this reader and in cert3's alike. Callers cap the size of what they parse. There is no `maxBytes` option.
- Where cert3 writes a part otherwise than ADR 0003's table says, the part is raw and cert3 must sign the raw form.
  cert3 0.1 writes every part it issues as the table says.
