//! Activation state, signed activation policy, and detached activation records.

use serde::{Deserialize, Serialize};

use crate::core::types::algorithm::AlgorithmId;
use crate::core::types::common::{
    IsoDateTime, IssuerId, JsonObject, KeyFingerprint, LicenseId, SubjectId,
};
use crate::core::types::key::SubjectKeyBinding;
use crate::core::types::proofs::LicenseDigest;

/// Activation is independent from document validity/finalization and acceptance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ActivationStatus {
    NotRequired,
    Required,
    Activated,
    Invalid,
}

impl ActivationStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotRequired => "not-required",
            Self::Required => "required",
            Self::Activated => "activated",
            Self::Invalid => "invalid",
        }
    }
}

/// Issuer-signed activation requirement. Receipt handling is a separate service boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum LicenseActivationPolicyV1 {
    None,
    Required,
}

/// Activation authority resolved through independent trust or issuer delegation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationAuthorityDescriptor {
    pub authority_id: String,
    pub key_id: String,
}

/// V1 upper bound for activation-time recipient-key enrollment challenges.
pub const MAX_ACTIVATION_ENROLLMENT_CHALLENGE_AGE_SECONDS: u64 = 300;

/// Canonical transient statement signed during activation-time first-key enrollment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationRecipientKeyProofStatementV1 {
    pub protocol_version: u8,
    pub payload_schema_version: u8,
    pub container_version: u8,
    pub purpose: String,
    pub license_id: LicenseId,
    pub finalized_license_digest: LicenseDigest,
    pub issuer_id: IssuerId,
    pub activation_authority: ActivationAuthorityDescriptor,
    pub subject_id: SubjectId,
    pub recipient_key_fingerprint: KeyFingerprint,
    pub recipient_key_binding_digest: LicenseDigest,
    pub required_algorithms: Vec<AlgorithmId>,
    pub challenge_id: String,
    /// Exactly 32 cryptographically random bytes issued by the activation state provider.
    pub nonce: Vec<u8>,
    pub challenge_issued_at: IsoDateTime,
    pub challenge_expires_at: IsoDateTime,
    pub proved_at: IsoDateTime,
}

/// Statement authenticated by a detached activation-authority receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationReceiptStatementV1 {
    pub protocol_version: u8,
    pub payload_schema_version: u8,
    pub container_version: u8,
    pub purpose: String,
    pub license_id: LicenseId,
    /// Digest of the exact finalized .mjklic bytes, not only the payload.
    pub finalized_license_digest: LicenseDigest,
    pub issuer_id: IssuerId,
    pub activation_authority: ActivationAuthorityDescriptor,
    pub subject_id: SubjectId,
    /// Full public binding attested for this subject at activation; never private material.
    pub recipient_key_binding: SubjectKeyBinding,
    pub recipient_key_fingerprint: KeyFingerprint,
    /// Exact activation-authority algorithm set used for this receipt signature.
    pub required_algorithms: Vec<AlgorithmId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_key_fingerprint: Option<KeyFingerprint>,
    pub activation_id: String,
    pub challenge_id: String,
    pub activated_at: IsoDateTime,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<IsoDateTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seat_reference: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub activation_scope: Option<String>,
}

/// Detached authority-signed activation receipt, stored separately from the license document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationReceiptV1 {
    pub format: String,
    pub version: u8,
    pub statement: ActivationReceiptStatementV1,
    pub authority_signature: JsonObject,
}
