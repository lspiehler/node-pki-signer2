// A certificate is listed once in a CRL. node-pki-schema refuses a serial number given twice for one issuer, comparing
// the issuers as the options spell them; this finds the rest: two spellings of one name, or the CRL's own issuer named in
// one entry and left out in another. A verifier takes both entries for the certificate's, and answers by whichever it
// finds first (ADR 0008 decision 6).
import type { CheckedCrlEntry } from 'node-pki-schema/internal';
import { certificateIssuerDer, type EncodedIssuers } from './crl-extensions.ts';
import { Signer2Error } from './errors.ts';
import { matchedName } from './name-match.ts';
import { children, hex, onlyTlv } from './parse/der.ts';

const DIRECTORY_NAME = 0xa4;

/** What `read` gives, or undefined where it is refused: signing refuses it at its own place in the order */
function unlessRefused<T>(read: () => T): T | undefined {
  try {
    return read();
  } catch (error) {
    if (error instanceof Signer2Error) return undefined;
    throw error;
  }
}

/**
 * What a verifier finds an entry's certificates by. OpenSSL matches a certificate's issuer to any one of the directory
 * names (crl_revoked_issuer_match in crypto/x509/x_crl.c); names without one match no certificate there, and are one
 * issuer when they are encoded the same
 */
function issuerKeys(generalNames: Uint8Array): string[] {
  const directoryNames = children(generalNames, onlyTlv(generalNames)).filter(
    ({ identifier }) => identifier === DIRECTORY_NAME,
  );
  if (directoryNames.length === 0) return [`names ${hex(generalNames)}`];
  // the Name is under the explicit [4]
  return directoryNames.map(({ contentStart, contentEnd }) =>
    matchedName(generalNames.subarray(contentStart, contentEnd)),
  );
}

/** The runs of entries with one serial number, of two or more: sorted entries have them side by side */
function* sameSerialNumbers(entries: readonly CheckedCrlEntry[]): Generator<CheckedCrlEntry[]> {
  let start = 0;
  for (let end = 1; end <= entries.length; end++) {
    if (entries[end]?.serialNumber === entries[start]?.serialNumber) continue;
    if (end - start > 1) yield entries.slice(start, end);
    start = end;
  }
}

/**
 * Refuses a certificate listed twice, with node-pki-schema's text and at the entry it would name: the first one, in the
 * order given, whose certificate an earlier one has. `ownName` reads the CRL's own issuer, and `turn` is awaited after
 * each entry looked at. Only entries that share a serial number are, so a CRL without any costs one pass. Gives the
 * issuers it encoded, so they aren't encoded again when the entries are written.
 */
export async function refuseRepeatedCertificates(
  step: string,
  entries: readonly CheckedCrlEntry[],
  ownName: () => Uint8Array,
  turn: (entry: CheckedCrlEntry) => Promise<void>,
): Promise<EncodedIssuers> {
  const encoded = new Map<CheckedCrlEntry, Uint8Array>();
  let own: string[] | undefined;
  const keysOf = (entry: CheckedCrlEntry): string[] => {
    const { index, certificateIssuer } = entry;
    if (certificateIssuer === undefined) return (own ??= unlessRefused(() => [matchedName(ownName())]) ?? []);
    const issuer = unlessRefused(() => certificateIssuerDer(step, index, certificateIssuer));
    if (issuer === undefined) return [];
    encoded.set(entry, issuer);
    return issuerKeys(issuer);
  };
  let repeated: { index: number; first: number } | undefined;
  for (const run of sameSerialNumbers(entries)) {
    const listed = new Map<string, number>();
    for (const entry of run) {
      const { index } = entry;
      const keys = keysOf(entry);
      const firsts = keys.map((key) => listed.get(key)).filter((first) => first !== undefined);
      await turn(entry);
      if (firsts.length > 0) {
        if (repeated === undefined || index < repeated.index) {
          repeated = { index, first: firsts.reduce((a, b) => Math.min(a, b)) };
        }
        // the rest of the run has higher places
        break;
      }
      for (const key of keys) listed.set(key, index);
    }
  }
  if (repeated !== undefined) {
    throw new Signer2Error(
      'INVALID_OPTION',
      step,
      `entries[${repeated.index}].serialNumber is the serial number of entries[${repeated.first}] again, from the same issuer; list each certificate once`,
    );
  }
  return encoded;
}
