//! Issuance-time subject key enrollment proof records and state requests.

use serde::{Deserialize, Serialize};

use crate::core::types::algorithm::AlgorithmId;
use crate::core::types::common::{
    AudienceId, IsoDateTime, IssuerId, JsonObject, KeyFingerprint, KeyId, LicenseId, SubjectId,
};
use crate::core::types::proofs::LicenseDigest;

/// V1 protocol ceiling. Hosts may use shorter enrollment challenges.
pub const MAX_SUBJECT_ENROLLMENT_CHALLENGE_AGE_SECONDS: u64 = 300;

/// Short-lived challenge issued for subject public-key enrollment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubjectEnrollmentChallengeV1 {
    pub challenge_id: String,
    /// Exactly 32 cryptographically random bytes.
    pub nonce: Vec<u8>,
    pub issued_at: IsoDateTime,
    pub expires_at: IsoDateTime,
}

/// Detached proof of possession for a proposed subject key binding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubjectEnrollmentProofV1 {
    pub challenge: SubjectEnrollmentChallengeV1,
    pub proved_at: IsoDateTime,
    /// One detached Majik Signature V2 record, never a license envelope.
    pub signature: JsonObject,
}

/// One subject/key proof supplied to an issuer operation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubjectEnrollmentProofInputV1 {
    pub subject_id: SubjectId,
    pub key_fingerprint: KeyFingerprint,
    pub proof: SubjectEnrollmentProofV1,
}

/// Canonical statement signed to enroll a subject public-key set for one license.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubjectEnrollmentStatementV1 {
    pub protocol_version: u8,
    pub payload_schema_version: u8,
    pub container_version: u8,
    pub purpose: String,
    pub license_id: LicenseId,
    pub issuer_id: IssuerId,
    pub issuer_key_id: KeyId,
    /// Exact audience set from the draft, sorted in ordinal order.
    pub audiences: Vec<AudienceId>,
    pub subject_id: SubjectId,
    pub subject_key_fingerprint: KeyFingerprint,
    /// Digest of the complete canonical sorted public-key descriptor set.
    pub subject_key_set_digest: LicenseDigest,
    pub required_algorithms: Vec<AlgorithmId>,
    pub challenge_id: String,
    pub nonce: Vec<u8>,
    pub challenge_issued_at: IsoDateTime,
    pub challenge_expires_at: IsoDateTime,
    pub proved_at: IsoDateTime,
}

/// Context bound when issuing a subject enrollment challenge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubjectEnrollmentChallengeIssueRequest {
    pub issuer_id: IssuerId,
    pub issuer_key_id: KeyId,
    pub license_id: LicenseId,
    pub audiences: Vec<AudienceId>,
    pub subject_id: SubjectId,
    pub subject_key_fingerprint: KeyFingerprint,
    pub subject_key_set_digest: LicenseDigest,
    pub required_algorithms: Vec<AlgorithmId>,
    /// Trusted issuer-service time used as the challenge issuedAt.
    pub now: IsoDateTime,
}

/// Request to atomically consume a verified subject-enrollment challenge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubjectEnrollmentChallengeConsumptionRequest {
    pub issuer_id: IssuerId,
    pub issuer_key_id: KeyId,
    pub license_id: LicenseId,
    pub audiences: Vec<AudienceId>,
    pub subject_id: SubjectId,
    pub subject_key_fingerprint: KeyFingerprint,
    pub subject_key_set_digest: LicenseDigest,
    pub required_algorithms: Vec<AlgorithmId>,
    pub challenge: SubjectEnrollmentChallengeV1,
    pub proved_at: IsoDateTime,
    /// Trusted issuer-service time when the detached proof was verified and consumed.
    pub consumed_at: IsoDateTime,
    /// Digest of the complete detached signature record that was verified.
    pub proof_digest: LicenseDigest,
}

/// Outcome of durable subject-enrollment challenge consumption.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "status",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub enum SubjectEnrollmentChallengeConsumptionResult {
    Consumed {
        consumed_at: IsoDateTime,
    },
    /// The exact same proof digest/context was already consumed; retain original timestamp.
    AlreadyConsumed {
        consumed_at: IsoDateTime,
    },
    ChallengeNotFound,
    ChallengeExpired,
    ChallengeBindingMismatch,
    ReplayDetected,
}
