//! Activation policy, independent authority trust, detached receipts, and durable seat-state contracts.

use serde::{Deserialize, Serialize};
use std::error::Error;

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

/// Activation authority is resolved through independent trust or issuer delegation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationAuthorityDescriptor {
    pub authority_id: String,
    pub key_id: String,
}

/// V1 upper bound for activation-time recipient-key enrollment challenges.
pub const MAX_ACTIVATION_ENROLLMENT_CHALLENGE_AGE_SECONDS: u64 = 300;

/// Enrollment mode is selected by trusted server context, not by receipt data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ActivationRecipientKeyEnrollment {
    PreEnrolled,
    FirstTime,
}

/// Independently trusted activation-authority key; never sourced from a receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedActivationAuthority {
    pub authority_id: String,
    pub key_id: String,
    pub signer_id: String,
    pub keys: Vec<crate::core::types::key::PublicKeyDescriptor>,
    pub status: TrustedActivationAuthorityStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_before: Option<IsoDateTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<IsoDateTime>,
    /// Required for a retired key; receipts must predate this instant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retired_at: Option<IsoDateTime>,
    /// Omit for a globally trusted authority; otherwise restrict to these issuers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_issuer_ids: Option<Vec<IssuerId>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrustedActivationAuthorityStatus {
    Active,
    Retired,
    Revoked,
}

/// Resolves activation signing keys from an independent trust source.
pub trait ActivationAuthorityTrustProvider: Send + Sync {
    fn resolve(
        &self,
        authority_id: &str,
        key_id: &str,
    ) -> Result<Option<TrustedActivationAuthority>, Box<dyn Error + Send + Sync>>;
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

/// Detached authority-signed activation receipt stored separately from the license.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationReceiptV1 {
    pub format: String,
    pub version: u8,
    pub statement: ActivationReceiptStatementV1,
    pub authority_signature: JsonObject,
}

/// Transient statement signed during activation-time first-key enrollment.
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

/// Context bound when requesting a one-time activation challenge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationChallengeRequest {
    pub activation_authority: ActivationAuthorityDescriptor,
    pub license_id: LicenseId,
    pub finalized_license_digest: LicenseDigest,
    pub issuer_id: IssuerId,
    pub license_issued_at: IsoDateTime,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub license_not_before: Option<IsoDateTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub license_expires_at: Option<IsoDateTime>,
    pub subject_id: SubjectId,
    pub recipient_key_fingerprint: KeyFingerprint,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_key_fingerprint: Option<KeyFingerprint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub activation_scope: Option<String>,
    pub recipient_key_enrollment: ActivationRecipientKeyEnrollment,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_key_binding_digest: Option<LicenseDigest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_key_algorithms: Option<Vec<AlgorithmId>>,
    pub now: IsoDateTime,
}

/// Provider-issued challenge; first-time enrollment fields are present only in first-time mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationChallengeV1 {
    pub challenge_id: String,
    pub issued_at: IsoDateTime,
    pub expires_at: IsoDateTime,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seat_reference: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub activation_scope: Option<String>,
    pub recipient_key_enrollment: ActivationRecipientKeyEnrollment,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<Vec<u8>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_key_fingerprint: Option<KeyFingerprint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_key_binding_digest: Option<LicenseDigest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_key_algorithms: Option<Vec<AlgorithmId>>,
}

/// Outcome of issuing an activation challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActivationChallengeIssueResult {
    Issued(Box<ActivationChallengeV1>),
    SeatLimitExceeded,
}

/// Transient proof response; it is never serialized in ActivationReceiptV1 or the license.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationRecipientKeyProofV1 {
    pub challenge: ActivationChallengeV1,
    pub proved_at: IsoDateTime,
    pub signature: JsonObject,
}

/// Fixed-purpose signing request for activation-time recipient-key possession.
pub struct ActivationEnrollmentSigningRequest {
    pub payload: Vec<u8>,
    pub domain: &'static str,
    pub required_algorithms: Vec<AlgorithmId>,
    pub timestamp: IsoDateTime,
    pub valid_until: IsoDateTime,
    pub allow_experimental: bool,
}

/// A local/non-exporting key provider used to produce the transient recipient proof.
pub trait ActivationEnrollmentSigningProvider: Send + Sync {
    fn sign_detached(
        &self,
        request: &ActivationEnrollmentSigningRequest,
    ) -> Result<JsonObject, Box<dyn Error + Send + Sync>>;
}

/// Context atomically consumed when a receipt is verified and its seat reservation committed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationStateConsumptionRequest {
    pub activation_authority: ActivationAuthorityDescriptor,
    pub challenge_id: String,
    pub activation_id: String,
    pub license_id: LicenseId,
    pub finalized_license_digest: LicenseDigest,
    pub issuer_id: IssuerId,
    pub subject_id: SubjectId,
    pub recipient_key_fingerprint: KeyFingerprint,
    pub required_algorithms: Vec<AlgorithmId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_key_fingerprint: Option<KeyFingerprint>,
    pub activated_at: IsoDateTime,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<IsoDateTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seat_reference: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub activation_scope: Option<String>,
    pub recipient_key_enrollment: ActivationRecipientKeyEnrollment,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_key_binding_digest: Option<LicenseDigest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_key_algorithms: Option<Vec<AlgorithmId>>,
}

/// Outcome of atomically consuming an activation challenge and updating seat/activation state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum ActivationStateConsumptionResult {
    Consumed,
    AlreadyActive,
    ChallengeNotFound,
    ChallengeExpired,
    ChallengeBindingMismatch,
    ReplayDetected,
    ActivationIdConflict,
    SeatLimitExceeded,
    SeatReservationInvalid,
}

/// Durable, transactional activation challenge and seat-state boundary.
/// Implementations must use shared durable storage and atomic transactions/unique constraints.
pub trait ActivationStateProvider: Send + Sync {
    /// Persist a high-entropy challenge and reserve one configured seat atomically.
    fn issue_challenge(
        &self,
        request: &ActivationChallengeRequest,
    ) -> Result<ActivationChallengeIssueResult, Box<dyn Error + Send + Sync>>;

    /// Compare every persisted binding, consume the challenge and commit its seat reservation.
    fn consume_challenge(
        &self,
        request: &ActivationStateConsumptionRequest,
    ) -> Result<ActivationStateConsumptionResult, Box<dyn Error + Send + Sync>>;
}

/// Host context for checking a detached receipt. First-time mode is derived from signed policy and server-side enrollment state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivationReceiptVerificationContext {
    pub license_id: LicenseId,
    pub finalized_license_digest: LicenseDigest,
    pub issuer_id: IssuerId,
    pub license_issued_at: IsoDateTime,
    pub license_not_before: Option<IsoDateTime>,
    pub license_expires_at: Option<IsoDateTime>,
    pub subject_id: SubjectId,
    pub recipient_key_fingerprint: KeyFingerprint,
    pub expected_subject_key_binding: Option<SubjectKeyBinding>,
    pub recipient_key_enrollment: ActivationRecipientKeyEnrollment,
    /// Must come from the local device-key resolver, never from the receipt itself.
    pub device_key_fingerprint: Option<KeyFingerprint>,
    /// Trusted activation-host time, never a client-supplied timestamp.
    pub now: IsoDateTime,
}

/// Minimal result of checking a detached activation receipt and its durable state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivationReceiptVerificationResult {
    pub valid: bool,
    pub reason_code: Option<String>,
}

pub trait ActivationReceiptVerifier: Send + Sync {
    fn verify(
        &self,
        receipt: &ActivationReceiptV1,
        context: &ActivationReceiptVerificationContext,
    ) -> ActivationReceiptVerificationResult;
}
