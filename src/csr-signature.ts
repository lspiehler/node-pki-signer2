// How certificate.sign checks a CSR's signature: every algorithm `openssl req -verify` (OpenSSL 3.5, default
// provider) verifies that node:crypto, on the same OpenSSL, can check too, each tried against OpenSSL in the
// differential tests (ADR 0006 decisions 7 and 9). OpenSSL ignores the parameters of every algorithm but RSASSA-PSS,
// so they are ignored here too; PSS is decided by its parameters and the key's restriction, as OpenSSL decides it.
import type { KeyObject } from 'node:crypto';
import { PUBLIC_KEY_OIDS, signatureAlgorithmIdentifier, type ParsedSignatureAlgorithm } from 'node-pki-schema';
import { SIGNATURE_ALGORITHM_OIDS } from 'node-pki-schema/internal';
import { ANY, BerError, berToDER, sequence, value, type Field, type Shape } from './parse/ber.ts';
import { DerError, children, content, oidText, readTlv, smallInteger, take, type Tlv } from './parse/der.ts';
import { rsaModulusBits } from './parse/rsa-modulus.ts';
import type { NodeSignature } from './signature.ts';

/**
 * What signer2 does with a CSR's signature algorithm and key: check it as `signature`, refuse the CSR as OpenSSL
 * refuses it (one OpenSSL doesn't verify with this key either), or refuse it as one OpenSSL would verify with this
 * key and signer2 doesn't check
 */
export type CsrSignature =
  { kind: 'check'; signature: NodeSignature } | { kind: 'not verified' } | { kind: 'not checked' };

const NIST = '2.16.840.1.101.3.4';

const PKCS1: [string, string][] = [
  [SIGNATURE_ALGORITHM_OIDS.md5WithRSAEncryption, 'md5'],
  // OIW's md5WithRSA, which OpenSSL still maps to MD5 with RSA
  ['1.3.14.3.2.3', 'md5'],
  [SIGNATURE_ALGORITHM_OIDS.sha1WithRSAEncryption, 'sha1'],
  // OIW's sha1WithRSASignature, which OpenSSL still maps to SHA-1 with RSA
  ['1.3.14.3.2.29', 'sha1'],
  [SIGNATURE_ALGORITHM_OIDS.sha224WithRSAEncryption, 'sha224'],
  [SIGNATURE_ALGORITHM_OIDS.sha256WithRSAEncryption, 'sha256'],
  [SIGNATURE_ALGORITHM_OIDS.sha384WithRSAEncryption, 'sha384'],
  [SIGNATURE_ALGORITHM_OIDS.sha512WithRSAEncryption, 'sha512'],
  [`${NIST}.3.13`, 'sha3-224'],
  [`${NIST}.3.14`, 'sha3-256'],
  [`${NIST}.3.15`, 'sha3-384'],
  [`${NIST}.3.16`, 'sha3-512'],
  ['1.3.36.3.3.1.2', 'ripemd160'],
];

const ECDSA: [string, string][] = [
  [SIGNATURE_ALGORITHM_OIDS['ecdsa-with-SHA1'], 'sha1'],
  [SIGNATURE_ALGORITHM_OIDS['ecdsa-with-SHA224'], 'sha224'],
  [SIGNATURE_ALGORITHM_OIDS['ecdsa-with-SHA256'], 'sha256'],
  [SIGNATURE_ALGORITHM_OIDS['ecdsa-with-SHA384'], 'sha384'],
  [SIGNATURE_ALGORITHM_OIDS['ecdsa-with-SHA512'], 'sha512'],
  [`${NIST}.3.9`, 'sha3-224'],
  [`${NIST}.3.10`, 'sha3-256'],
  [`${NIST}.3.11`, 'sha3-384'],
  [`${NIST}.3.12`, 'sha3-512'],
];

// OpenSSL 3.5 verifies DSA only with these: dsa_with_SHA384 and later fail its own CSRs
const DSA: [string, string][] = [
  ['1.2.840.10040.4.3', 'sha1'],
  ['1.3.14.3.2.27', 'sha1'],
  [`${NIST}.3.1`, 'sha224'],
  [`${NIST}.3.2`, 'sha256'],
];

const SLH_DSA = ['sha2-128s', 'sha2-128f', 'sha2-192s', 'sha2-192f', 'sha2-256s', 'sha2-256f']
  .concat(['shake-128s', 'shake-128f', 'shake-192s', 'shake-192f', 'shake-256s', 'shake-256f'])
  .map((name, i): [string, string] => [`${NIST}.3.${20 + i}`, `slh-dsa-${name}`]);

const PURE: [string, string][] = [
  [SIGNATURE_ALGORITHM_OIDS.ED25519, 'ed25519'],
  [SIGNATURE_ALGORITHM_OIDS.ED448, 'ed448'],
  [SIGNATURE_ALGORITHM_OIDS['ML-DSA-44'], 'ml-dsa-44'],
  [SIGNATURE_ALGORITHM_OIDS['ML-DSA-65'], 'ml-dsa-65'],
  [SIGNATURE_ALGORITHM_OIDS['ML-DSA-87'], 'ml-dsa-87'],
  ...SLH_DSA,
];

const SIGNATURES = new Map<string, NodeSignature>([
  ...PKCS1.map(([oid, hash]): [string, NodeSignature] => [oid, { scheme: 'pkcs1', hash }]),
  ...ECDSA.map(([oid, hash]): [string, NodeSignature] => [oid, { scheme: 'ecdsa', hash }]),
  ...DSA.map(([oid, hash]): [string, NodeSignature] => [oid, { scheme: 'dsa', hash }]),
  ...PURE.map(([oid, type]): [string, NodeSignature] => [oid, { scheme: 'pure', type }]),
]);

/** The CSR's public key: as node:crypto loaded it, and its SubjectPublicKeyInfo algorithm as the CSR holds it */
export interface CsrKey {
  publicKey: KeyObject;
  /** the SubjectPublicKeyInfo it was loaded from */
  spki: Uint8Array;
  /** the algorithm's object identifier, and its parameters as sent */
  algorithm: { oid: string; parameters: Uint8Array | undefined };
}

const SM2_KEY = '1.2.156.10197.1.301';

// the CSR's key as OpenSSL loaded it: OpenSSL loads a key on the SM2 curve, named or given by its parameters, as an
// SM2 key, which node:crypto names no type for (as it names none for DHX, say), and an EC key on any other curve as an
// EC key
const isEc = (key: CsrKey) => key.publicKey.asymmetricKeyType === 'ec';
const isSm2 = (key: CsrKey) =>
  key.publicKey.asymmetricKeyType === undefined && [PUBLIC_KEY_OIDS.EC, SM2_KEY].includes(key.algorithm.oid);

/**
 * Algorithms OpenSSL verifies and signer2 doesn't check, with the keys OpenSSL tries them with: SM2 with SM3, which
 * needs the signer's distinguishing identifier, and ecdsa-with-Recommended and ecdsa-with-Specified, whose hash
 * OpenSSL picks itself
 */
const NOT_CHECKED = new Map<string, (key: CsrKey) => boolean>([
  ['1.2.156.10197.1.501', isSm2],
  ['1.2.840.10045.4.2', isEc],
  ['1.2.840.10045.4.3', isEc],
]);

/**
 * The hashes OpenSSL takes in RSASSA-PSS-params, by the object identifiers it finds them by: EVP_get_digestbyobj
 * (crypto/x509/x_algor.c ossl_x509_algor_get_md) knows each digest by its own identifier and by its RSA signature
 * algorithm's (EVP_add_digest registers the digest's pkey_type as an alias, and crypto/evp/c_alld.c adds OIW's
 * sha1WithRSA), and the provider signs only with these (providers/common/securitycheck_default.c
 * ossl_digest_rsa_sign_get_md_nid): BLAKE2, SHAKE, MD4 and the like it finds and then refuses
 */
const HASHES = new Map<string, string>(
  (
    [
      ['md5', '1.2.840.113549.2.5', '1.2.840.113549.1.1.4'],
      ['sha1', '1.3.14.3.2.26', '1.2.840.113549.1.1.5', '1.3.14.3.2.29'],
      ['sha256', `${NIST}.2.1`, '1.2.840.113549.1.1.11'],
      ['sha384', `${NIST}.2.2`, '1.2.840.113549.1.1.12'],
      ['sha512', `${NIST}.2.3`, '1.2.840.113549.1.1.13'],
      ['sha224', `${NIST}.2.4`, '1.2.840.113549.1.1.14'],
      ['sha512-224', `${NIST}.2.5`, '1.2.840.113549.1.1.15'],
      ['sha512-256', `${NIST}.2.6`, '1.2.840.113549.1.1.16'],
      ['sha3-224', `${NIST}.2.7`, `${NIST}.3.13`],
      ['sha3-256', `${NIST}.2.8`, `${NIST}.3.14`],
      ['sha3-384', `${NIST}.2.9`, `${NIST}.3.15`],
      ['sha3-512', `${NIST}.2.10`, `${NIST}.3.16`],
      ['ripemd160', '1.3.36.3.2.1', '1.3.36.3.3.1.2'],
      ['sm3', '1.2.156.10197.1.401', '1.2.156.10197.1.504'],
    ] as const
  ).flatMap(([hash, ...oids]) => oids.map((oid): [string, string] => [oid, hash])),
);

/**
 * The hashes, with their sizes, an RSA-PSS key's restriction may name: OpenSSL names the restriction's hashes for
 * the provider only from this list (crypto/rsa/rsa_schemes.c oaeppss_name_nid_map), and refuses a key restricted to
 * any other ("PSS restrictions lack hash algorithm", providers/implementations/signature/rsa_sig.c
 * rsa_signverify_init)
 */
const RESTRICTION_HASHES = new Map<string, number>([
  ['sha1', 20],
  ['sha224', 28],
  ['sha256', 32],
  ['sha384', 48],
  ['sha512', 64],
  ['sha512-224', 28],
  ['sha512-256', 32],
]);

const MGF1 = '1.2.840.113549.1.1.8';

// X509_ALGOR as OpenSSL's template reads it: an object identifier and any one value, which it keeps as sent
const ALGORITHM = sequence(value(0x06), { shape: ANY, optional: true });
const explicit = (number: number, shape: Shape): Field => ({ shape, tag: { number, explicit: true }, optional: true });
// RSA_PSS_PARAMS, with the mask generation function's parameters read as the X509_ALGOR OpenSSL reads MGF1's as
const PSS_PARAMETERS = sequence(
  explicit(0, ALGORITHM),
  explicit(1, sequence(value(0x06), { shape: ALGORITHM, optional: true })),
  explicit(2, value(0x02)),
  explicit(3, value(0x02)),
);

/**
 * An INTEGER's value as the int OpenSSL keeps it in, or undefined for one below 0 or above 0x7fffffff. OpenSSL reads
 * the salt length and trailer field as a C long and keeps them in an int (crypto/rsa/rsa_backend.c
 * ossl_rsa_pss_get_param_unverified): where long has 64 bits it cuts a larger value to its low 32 bits, so a salt
 * length of 2^32 + 20 is 20, and where long has 32 bits (Windows) it refuses it. signer2 refuses it everywhere
 * (ADR 0006 decision 9).
 */
function intValue(integer: Uint8Array): number | undefined {
  // INTEGER content is minimal here, as BER reading checked: a non-negative int takes at most 4 octets
  return integer.length > 4 || (integer[0] ?? 0) & 0x80 ? undefined : smallInteger(integer);
}

/** RSASSA-PSS-params as OpenSSL takes them: each hash, the salt length and the trailer field, as an int each */
interface Pss {
  /** the hash, or undefined for one OpenSSL doesn't sign with */
  hash: string | undefined;
  mgfHash: string | undefined;
  saltLength: number | undefined;
  trailer: number | undefined;
}

/**
 * RSASSA-PSS-params (RFC 4055) as OpenSSL decodes them, in a signature algorithm and in an RSA-PSS key alike
 * (crypto/rsa/rsa_backend.c ossl_rsa_pss_decode and ossl_rsa_pss_get_param_unverified), or undefined where OpenSSL
 * can't decode them: BER as ASN1_item_d2i takes it, each field optional with its default (SHA-1, MGF1 with SHA-1, a
 * salt length of 20, trailer field 1), a mask generation function other than MGF1 or without its hash failing.
 * Parameters inside a hash's AlgorithmIdentifier are read as BER and otherwise ignored, as OpenSSL ignores them.
 */
function readPss(sent: Uint8Array): Pss | undefined {
  try {
    const { der } = berToDER(sent, 0, sent.length, PSS_PARAMETERS);
    const fields = children(der, readTlv(der, 0, der.length));
    // each field is one value inside its explicit tag, as the shape read it
    const field = (tag: number): Tlv | undefined => {
      const found = take(fields, tag);
      return found === undefined ? undefined : children(der, found)[0];
    };
    const algorithmOf = (identifier: Tlv): [string, Tlv | undefined] => {
      const [algorithm, inner] = children(der, identifier) as [Tlv, Tlv | undefined];
      return [oidText(content(der, algorithm, 0x06)), inner];
    };
    const hashOf = (identifier: Tlv | undefined) =>
      identifier === undefined ? 'sha1' : HASHES.get(algorithmOf(identifier)[0]);
    const intOf = (integer: Tlv | undefined, absent: number) =>
      integer === undefined ? absent : intValue(content(der, integer, 0x02));
    // the fields in order, as take() reads them
    const hash = hashOf(field(0xa0));
    const mgfField = field(0xa1);
    let mgfHash: string | undefined = 'sha1';
    if (mgfField !== undefined) {
      // crypto/x509/x_algor.c ossl_x509_algor_mgf1_decode: MGF1, and its hash's AlgorithmIdentifier
      const [mgf, mgfParameters] = algorithmOf(mgfField);
      if (mgf !== MGF1 || mgfParameters === undefined) return undefined;
      mgfHash = hashOf(mgfParameters);
    }
    const saltLength = intOf(field(0xa2), 20);
    return { hash, mgfHash, saltLength, trailer: intOf(field(0xa3), 1) };
  } catch (error) {
    if (error instanceof BerError || error instanceof DerError) return undefined;
    throw error;
  }
}

/** An RSA-PSS key's restriction, as OpenSSL holds it once it loads the key, or 'unrestricted' */
type Restriction = { hash: string; mgfHash: string; saltLength: number } | 'unrestricted';

/**
 * What OpenSSL makes of the CSR's key for a PSS signature: an RSA key (by either identifier), or an RSA-PSS key
 * without parameters, is unrestricted; an RSA-PSS key with them is restricted to their hash, MGF1 hash and at least their salt length, with
 * the defaults for absent fields (crypto/rsa/rsa_backend.c ossl_rsa_param_decode). undefined where OpenSSL refuses
 * the key: another type (ASN1_item_verify_ctx: "wrong public key type"), parameters it can't decode, or a
 * restriction its provider refuses (rsa_sig.c rsa_signverify_init and rsa_check_parameters: a hash outside
 * RESTRICTION_HASHES, a salt length below 0 or above what the key's size leaves). The restriction's trailer field
 * isn't checked when verifying (OpenSSL fails to write such a key into a certificate afterwards).
 */
function restrictionOf(key: CsrKey): Restriction | undefined {
  // by the key's type: OpenSSL loads rsaEncryption and X.500's rsa (2.5.8.1.1) alike as an RSA key, as node:crypto
  // does, and only id-RSASSA-PSS as an RSA-PSS key
  const type = key.publicKey.asymmetricKeyType;
  if (type === 'rsa') return 'unrestricted';
  if (type !== 'rsa-pss') return undefined;
  const { parameters } = key.algorithm;
  if (parameters === undefined) return 'unrestricted';
  const restriction = readPss(parameters);
  if (restriction === undefined) return undefined;
  const { hash, mgfHash, saltLength } = restriction;
  if (hash === undefined || mgfHash === undefined || saltLength === undefined) return undefined;
  const size = RESTRICTION_HASHES.get(hash);
  if (size === undefined || !RESTRICTION_HASHES.has(mgfHash)) return undefined;
  const bits = rsaModulusBits(key.publicKey, key.spki);
  const maxSaltLength = ((bits + 7) >> 3) - size - ((bits & 7) === 1 ? 1 : 0);
  return saltLength > maxSaltLength ? undefined : { hash, mgfHash, saltLength };
}

/**
 * A PSS signature, decided as OpenSSL decides it (crypto/rsa/rsa_ameth.c ossl_rsa_pss_to_ctx, then the provider's
 * checks in providers/implementations/signature/rsa_sig.c), before anything is verified: the parameters must decode,
 * name hashes OpenSSL signs with, a salt length of 0 or more and trailer field 1 (rsa_pss_verify_param); the key
 * must be one OpenSSL takes; a restricted key takes only its own hash and MGF1 hash (rsa_check_padding: "digest not
 * allowed") and a salt length at least its own ("pss saltlen too small"). Then node:crypto verifies it where it uses
 * the CSR's MGF1 hash: the signature's hash for an unrestricted key, the key's own for a restricted one, which the
 * CSR's then is. An unrestricted key with another MGF1 hash isn't checked.
 */
function pss(parameters: string | undefined, key: CsrKey): CsrSignature {
  const notVerified: CsrSignature = { kind: 'not verified' };
  if (parameters === undefined) return notVerified;
  const sent = readPss(new Uint8Array(Buffer.from(parameters, 'hex')));
  if (sent === undefined) return notVerified;
  const { hash, mgfHash, saltLength, trailer } = sent;
  if (hash === undefined || mgfHash === undefined || saltLength === undefined || trailer !== 1) return notVerified;
  const restriction = restrictionOf(key);
  if (restriction === undefined) return notVerified;
  const signature: CsrSignature = { kind: 'check', signature: { scheme: 'pss', hash, saltLength } };
  if (restriction === 'unrestricted') return mgfHash === hash ? signature : { kind: 'not checked' };
  const allowed = hash === restriction.hash && mgfHash === restriction.mgfHash && saltLength >= restriction.saltLength;
  return allowed ? signature : notVerified;
}

/** What signer2 does with a CSR signed with this algorithm, by this key */
export function csrSignature(algorithm: ParsedSignatureAlgorithm, key: CsrKey): CsrSignature {
  const { oid, parameters } = algorithm.scheme === 'other' ? algorithm : signatureAlgorithmIdentifier(algorithm);
  if (oid === SIGNATURE_ALGORITHM_OIDS.rsassaPss) return pss(parameters, key);
  const signature = SIGNATURES.get(oid);
  if (signature !== undefined) return { kind: 'check', signature };
  return NOT_CHECKED.get(oid)?.(key) ? { kind: 'not checked' } : { kind: 'not verified' };
}
