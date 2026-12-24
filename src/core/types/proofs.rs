//! Detached purpose-specific proof statements and the MJKLIC proof bundle.

use serde::{Deserialize, Serialize};

use crate::core::types::common::{IsoDateTime, JsonObject, KeyFingerprint};

/// Algorithm and encoded digest value binding protocol statements to exact bytes or structures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LicenseDigest {
    pub algorithm: String,
    pub value: String,
}

/// Purpose-specific statement a subject signs to accept the exact issuer-signed grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecipientAcceptanceStatementV1 {
    pub protocol_version: u8,
    pub payload_schema_version: u8,
    pub container_version: u8,
    pub purpose: String,
    pub license_id: String,
    pub issuer_id: String,
    pub issuer_key_id: String,
    pub payload_digest: LicenseDigest,
    pub audience: Vec<String>,
    pub subject_id: String,
    pub subject_key_fingerprint: KeyFingerprint,
    pub required_algorithms: Vec<String>,
    pub accepted_at: IsoDateTime,
}

/// JSON-normalized Majik Signature V2 envelope; the CBOR wire mapper handles byte-string conversion.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MajikSignatureEnvelopeV2Data {
    pub version: u8,
    #[serde(flatten)]
    pub additional_fields: JsonObject,
}

/// Issuer-signed statement binding finalization to the exact payload and sealed signature envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MajikLicenseFinalizationStatementV1 {
    pub protocol_version: u8,
    pub payload_schema_version: u8,
    pub container_version: u8,
    pub license_id: String,
    pub issuer_id: String,
    pub payload_digest: LicenseDigest,
    pub sealed_envelope_digest: LicenseDigest,
    pub seal_hash: LicenseDigest,
    pub seal_timestamp: IsoDateTime,
    pub sealed_by: String,
    pub required_algorithms: Vec<String>,
    pub finalized_at: IsoDateTime,
}

/// Detached issuer signature proving that the exact license envelope was finalized.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FinalizationAttestationV1 {
    pub statement: MajikLicenseFinalizationStatementV1,
    pub issuer_signature: JsonObject,
}

/// Cryptographic envelope and optional finalization attestation carried alongside the signed payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LicenseProofBundleV1 {
    pub signature_envelope: MajikSignatureEnvelopeV2Data,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finalization_attestation: Option<FinalizationAttestationV1>,
}
