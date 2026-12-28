export { ALL_ERROR_CODES, SIGNER2_ERROR_CODES, Signer2Error, type ErrorCode } from './errors.ts';
export { BACKENDS, type Backend, type SignCallOptions, type SigningKey } from './signing-key.ts';
export { openSigningKey, type KeySettings, type SignerKeyReference } from './key-reference.ts';
export type { ExpectedKey } from './key-kind.ts';
export { Pkcs11Sessions } from './pkcs11-key.ts';
export type { Pkcs11Key } from './pkcs11-reference.ts';
export {
  createGoogleKmsClient,
  type GoogleKmsClient,
  type GoogleKmsKey,
  type GoogleKmsPublicKeyFormat,
} from './google-kms-key.ts';
export {
  createAzureKeyVaultClient,
  type AzureCredential,
  type AzureKeyVaultAlgorithm,
  type AzureKeyVaultClient,
  type AzureKeyVaultKey,
  type AzureKeyVaultPublicKey,
} from './azure-key-vault-key.ts';
export {
  certificate,
  type Certificates,
  type SelfSignOptions,
  type SignOptions,
  type SignedCertificate,
} from './certificate.ts';
export { csr, type CreateCsrOptions, type CreatedCsr, type Csrs } from './csr.ts';
export { crl, type CreateCrlOptions, type CreatedCrl, type Crls } from './crl.ts';
export { key, type KeyPair, type Keys } from './key.ts';
// reading certificates and CSRs into node-pki-schema's parse results (ADR 0005)
export { parseCertificate, parseCsr } from './parse/read.ts';
// from node-pki-schema, which node-openssl-cert3 shares: the option and parse-result types, so nothing given or taken
// here needs a second package to name it, the lists beside them, and the way from a parse result back to options
export {
  EXTENDED_KEY_USAGES,
  EXTENSION_ORDER,
  KEY_USAGES,
  REVOCATION_REASONS,
  SUBJECT_TYPES,
  Refusal,
  chooseSignature,
  csrOptionsFrom,
  findExtension,
  signOptionsFrom,
  type AccessDescription,
  type Attribute,
  type AttributeEncoding,
  type CertificateContent,
  type CertificatePolicy,
  type CrlEntry,
  type CrlExtension,
  type CrlReason,
  type CsrContent,
  type DerAttribute,
  type DistributionPoint,
  type ExtendedKeyUsage,
  type Extension,
  type ExtensionName,
  type GeneralName,
  type GenerateKeyOptions,
  type Hash,
  type KeyAlgorithm,
  type KeyReference,
  type KeyUsage,
  type NameConstraint,
  type NameConstraints,
  type Ordering,
  type OtherNameValue,
  type Padding,
  type ParsedAccessDescription,
  type ParsedAttribute,
  type ParsedCertificate,
  type ParsedCsr,
  type ParsedCsrAttributes,
  type ParsedDistributionPoint,
  type ParsedEncoding,
  type ParsedExtension,
  type ParsedGeneralName,
  type ParsedNameConstraint,
  type ParsedPublicKey,
  type ParsedRdn,
  type ParsedSignatureAlgorithm,
  type ParsedSubject,
  type ParsedValidity,
  type PolicyQualifier,
  type PublicKeyAlgorithm,
  type PublicKeyDetails,
  type PublicKeyOptions,
  type PureAlgorithm,
  type RawExtension,
  type Rdn,
  type ResignContent,
  type RevocationReason,
  type SignatureChoice,
  type SignatureOptions,
  type SignedCertificateTimestamp,
  type SlhDsaAlgorithm,
  type StringEncoding,
  type Subject,
  type SubjectType,
  type TemplateNameEncoding,
  type TextAttribute,
  type TlsFeature,
  type UserNotice,
  type Validity,
} from 'node-pki-schema';
