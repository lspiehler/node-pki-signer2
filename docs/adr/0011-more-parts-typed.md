# ADR 0011: The parts node-pki-schema 0.4 types, natively

Status: accepted, 2026-12-28

## Context

node-pki-schema 0.4 ([its ADR 0006](https://github.com/lspiehler/node-pki-schema/blob/master/docs/adr/0006-more-parts-typed.md))
names six more extensions, takes a policy notice in a BMPString and a challenge password in any of seven string types
of up to 16,384 bytes, and types forms signing refuses. node-openssl-cert3 0.3 does the same through OpenSSL.

## Decision

1. **One writer for signing and for the reader's check**, as for the other extensions (ADR 0006 decision 4):
   `src/microsoft-and-ocsp.ts` and `src/signed-certificate-timestamps.ts`. The timestamp list is TLS, not DER, so it has
   a reader and a writer of its own.
2. **The reader decides typed or raw as before** (ADR 0005 decision 4). What signing refuses typed passes the same check,
   because node-pki-schema's `signingExtension` gives it as der. So the reader has no list of these forms.
3. **The challenge password with a string type of its own is written by node-pki-schema's `stringValueDer`**, without
   OpenSSL's string table, which has no limit for it. Beside a name of the password's type in another string type cert3
   refuses the CSR and signer2 makes it, the difference ADR 0007 decision 4 has.
4. **The two readers are compared on damaged values too** (`test/parse/more-parts.test.ts`): every octet of every new
   form changed, removed and doubled, and every form cut short at each place.

## Consequences

- A certificate for a key in an HSM or a cloud key service can have a SID or a certificate template without the caller
  writing DER.
