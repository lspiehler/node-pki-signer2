// The list of signed certificate timestamps a certificate holds (RFC 6962 3.3): TLS, not DER, so every length is 2
// octets, the list's, each timestamp's, its extensions' and its signature's. One reader and one writer, for signing and
// for the reader's check that a typed value gives the bytes it read.
import type { SignedCertificateTimestamp } from 'node-pki-schema';
import { MAX_TLS_VECTOR, TIMESTAMP_ALGORITHMS, timestampOctets, timestampText } from 'node-pki-schema/internal';
import { DerError, hex } from './parse/der.ts';

const VERSION_1 = 0;
const SHA256 = 4;
const LOG_ID = 32;
const TIME = 8;

/** The octets of a field whose length stands in the 2 octets at `at`, and where the next one starts */
function vectorAt(bytes: Uint8Array, at: number): { content: Uint8Array; end: number } {
  if (at + 2 > bytes.length) throw new DerError('a timestamp list cut short');
  const start = at + 2;
  const end = start + (bytes[at] ?? 0) * 256 + (bytes[at + 1] ?? 0);
  if (end > bytes.length) throw new DerError('a timestamp list cut short');
  return { content: bytes.subarray(start, end), end };
}

function readTimestamp(bytes: Uint8Array): SignedCertificateTimestamp {
  const time = 1 + LOG_ID;
  // a version 2 timestamp has another form altogether
  if (bytes[0] !== VERSION_1 || bytes.length < time + TIME) throw new DerError('not a version 1 timestamp');
  const extensions = vectorAt(bytes, time + TIME);
  const number = bytes[extensions.end + 1];
  const algorithm = (Object.keys(TIMESTAMP_ALGORITHMS) as SignedCertificateTimestamp['algorithm'][]).find(
    (each) => TIMESTAMP_ALGORITHMS[each] === number,
  );
  if (bytes[extensions.end] !== SHA256 || algorithm === undefined) throw new DerError('signed in another way');
  const signature = vectorAt(bytes, extensions.end + 2);
  if (signature.end !== bytes.length) throw new DerError('more after the signature');
  return {
    logId: hex(bytes.subarray(1, time)),
    timestamp: timestampText(hex(bytes.subarray(time, time + TIME))),
    ...(extensions.content.length === 0 ? {} : { extensions: hex(extensions.content) }),
    algorithm,
    signature: hex(signature.content),
  };
}

/** The timestamps of a list; throws where one of them has no typed form */
export function readTimestamps(bytes: Uint8Array): SignedCertificateTimestamp[] {
  const list = vectorAt(bytes, 0);
  if (list.end !== bytes.length) throw new DerError('more after the timestamp list');
  const timestamps: SignedCertificateTimestamp[] = [];
  for (let at = 0; at < list.content.length;) {
    const { content, end } = vectorAt(list.content, at);
    timestamps.push(readTimestamp(content));
    at = end;
  }
  return timestamps;
}

function vector(...parts: Uint8Array[]): Uint8Array {
  const content = Buffer.concat(parts);
  if (content.length > MAX_TLS_VECTOR) throw new RangeError('a timestamp list over 65535 bytes');
  return Buffer.concat([Uint8Array.of(content.length >> 8, content.length & 0xff), content]);
}

const bytesOf = (text: string): Uint8Array => Buffer.from(text, 'hex');

/** The list as an OCTET STRING's content */
export const timestampList = (timestamps: readonly SignedCertificateTimestamp[]): Uint8Array =>
  vector(
    ...timestamps.map(({ logId, timestamp, extensions = '', algorithm, signature }) =>
      vector(
        Uint8Array.of(VERSION_1),
        bytesOf(logId),
        bytesOf(timestampOctets(timestamp)),
        vector(bytesOf(extensions)),
        Uint8Array.of(SHA256, TIMESTAMP_ALGORITHMS[algorithm]),
        vector(bytesOf(signature)),
      ),
    ),
  );
