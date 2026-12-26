//! Detached purpose-specific proof statements and the MJKLIC proof bundle.

use serde::{Deserialize, Serialize};

use crate::core::types::common::{IsoDateTime, JsonObject, KeyFingerprint};

/// Algorithm and encoded digest value binding protocol statements to exact bytes or structures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LicenseDigest {
    /// Value for `algorithm` as defined by this MJKLIC V1 type.
    pub algorithm: String,
    /// Value for `value` as defined by this MJKLIC V1 type.
    pub value: String,
}

/// Purpose-specific statement a subject signs to accept the exact issuer-signed grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecipientAcceptanceStatementV1 {
    /// Value for `protocol_version` as defined by this MJKLIC V1 type.
    pub protocol_version: u8,
    /// Value for `payload_schema_version` as defined by this MJKLIC V1 type.
    pub payload_schema_version: u8,
    /// Value for `container_version` as defined by this MJKLIC V1 type.
    pub container_version: u8,
    /// Value for `purpose` as defined by this MJKLIC V1 type.
    pub purpose: String,
    /// Unique license identifier.
    pub license_id: String,
    /// Publisher identity resolved against independent trust.
    pub issuer_id: String,
    /// Publisher signing-key identifier.
    pub issuer_key_id: String,
    /// Value for `payload_digest` as defined by this MJKLIC V1 type.
    pub payload_digest: LicenseDigest,
    /// Exact application audience selected by trusted host configuration.
    pub audience: Vec<String>,
    /// Subject identifier resolved from authenticated account context.
    pub subject_id: String,
    /// Value for `subject_key_fingerprint` as defined by this MJKLIC V1 type.
    pub subject_key_fingerprint: KeyFingerprint,
    /// Exact signature algorithm set required by policy.
    pub required_algorithms: Vec<String>,
    /// Value for `accepted_at` as defined by this MJKLIC V1 type.
    pub accepted_at: IsoDateTime,
}

/// JSON-normalized Majik Signature V2 envelope; the CBOR wire mapper handles byte-string conversion.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MajikSignatureEnvelopeV2Data {
    /// Value for `version` as defined by this MJKLIC V1 type.
    pub version: u8,
    #[serde(flatten)]
    /// Value for `additional_fields` as defined by this MJKLIC V1 type.
    pub additional_fields: JsonObject,
}

/// Issuer-signed statement binding finalization to the exact payload and sealed signature envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MajikLicenseFinalizationStatementV1 {
    /// Value for `protocol_version` as defined by this MJKLIC V1 type.
    pub protocol_version: u8,
    /// Value for `payload_schema_version` as defined by this MJKLIC V1 type.
    pub payload_schema_version: u8,
    /// Value for `container_version` as defined by this MJKLIC V1 type.
    pub container_version: u8,
    /// Unique license identifier.
    pub license_id: String,
    /// Publisher identity resolved against independent trust.
    pub issuer_id: String,
    /// Value for `payload_digest` as defined by this MJKLIC V1 type.
    pub payload_digest: LicenseDigest,
    /// Value for `sealed_envelope_digest` as defined by this MJKLIC V1 type.
    pub sealed_envelope_digest: LicenseDigest,
    /// Value for `seal_hash` as defined by this MJKLIC V1 type.
    pub seal_hash: LicenseDigest,
    /// Value for `seal_timestamp` as defined by this MJKLIC V1 type.
    pub seal_timestamp: IsoDateTime,
    /// Value for `sealed_by` as defined by this MJKLIC V1 type.
    pub sealed_by: String,
    /// Exact signature algorithm set required by policy.
    pub required_algorithms: Vec<String>,
    /// Value for `finalized_at` as defined by this MJKLIC V1 type.
    pub finalized_at: IsoDateTime,
}

/// Detached issuer signature proving that the exact license envelope was finalized.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FinalizationAttestationV1 {
    /// Value for `statement` as defined by this MJKLIC V1 type.
    pub statement: MajikLicenseFinalizationStatementV1,
    /// Value for `issuer_signature` as defined by this MJKLIC V1 type.
    pub issuer_signature: JsonObject,
}

/// Cryptographic envelope and optional finalization attestation carried alongside the signed payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LicenseProofBundleV1 {
    /// Value for `signature_envelope` as defined by this MJKLIC V1 type.
    pub signature_envelope: MajikSignatureEnvelopeV2Data,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `finalization_attestation` as defined by this MJKLIC V1 type.
    pub finalization_attestation: Option<FinalizationAttestationV1>,
}
