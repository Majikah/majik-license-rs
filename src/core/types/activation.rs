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
    /// The `NotRequired` case of this policy or result type.
    NotRequired,
    /// A separate valid receipt or proof is required before use.
    Required,
    /// The `Activated` case of this policy or result type.
    Activated,
    /// The `Invalid` case of this policy or result type.
    Invalid,
}

impl ActivationStatus {
    /// Perform this operation and return a typed result or error.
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
    /// No separate proof or activation step is required.
    None,
    /// A separate valid receipt or proof is required before use.
    Required,
}

/// Activation authority is resolved through independent trust or issuer delegation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationAuthorityDescriptor {
    /// Value for `authority_id` as defined by this MJKLIC V1 type.
    pub authority_id: String,
    /// Identifier resolved by the host cryptographic provider.
    pub key_id: String,
}

/// V1 upper bound for activation-time recipient-key enrollment challenges.
pub const MAX_ACTIVATION_ENROLLMENT_CHALLENGE_AGE_SECONDS: u64 = 300;

/// Enrollment mode is selected by trusted server context, not by receipt data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ActivationRecipientKeyEnrollment {
    /// The recipient key was enrolled and trusted before activation.
    PreEnrolled,
    /// The recipient proves and enrolls a new key during activation.
    FirstTime,
}

/// Independently trusted activation-authority key; never sourced from a receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedActivationAuthority {
    /// Value for `authority_id` as defined by this MJKLIC V1 type.
    pub authority_id: String,
    /// Identifier resolved by the host cryptographic provider.
    pub key_id: String,
    /// Stable signer identity bound to the signing keys.
    pub signer_id: String,
    /// Complete public-key descriptor set resolved from independent trust.
    pub keys: Vec<crate::core::types::key::PublicKeyDescriptor>,
    /// Current status returned by an independent trust or state provider.
    pub status: TrustedActivationAuthorityStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Earliest time the trust record may be used.
    pub not_before: Option<IsoDateTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional time after which this record must no longer be accepted.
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
/// Available cases in this MJKLIC protocol type.
pub enum TrustedActivationAuthorityStatus {
    /// This key or authority is currently trusted.
    Active,
    /// This key is retired and may only validate eligible historical records.
    Retired,
    /// This key is revoked and must not be accepted.
    Revoked,
}

/// Resolves activation signing keys from an independent trust source.
pub trait ActivationAuthorityTrustProvider: Send + Sync {
    /// Implement this operation with authenticated host identity and the provider's established trust boundary.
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
    /// Value for `protocol_version` as defined by this MJKLIC V1 type.
    pub protocol_version: u8,
    /// Value for `payload_schema_version` as defined by this MJKLIC V1 type.
    pub payload_schema_version: u8,
    /// Value for `container_version` as defined by this MJKLIC V1 type.
    pub container_version: u8,
    /// Value for `purpose` as defined by this MJKLIC V1 type.
    pub purpose: String,
    /// Unique license identifier.
    pub license_id: LicenseId,
    /// Digest of the exact finalized .mjklic bytes, not only the payload.
    pub finalized_license_digest: LicenseDigest,
    /// Publisher identity resolved against independent trust.
    pub issuer_id: IssuerId,
    /// Value for `activation_authority` as defined by this MJKLIC V1 type.
    pub activation_authority: ActivationAuthorityDescriptor,
    /// Subject identifier resolved from authenticated account context.
    pub subject_id: SubjectId,
    /// Full public binding attested for this subject at activation; never private material.
    pub recipient_key_binding: SubjectKeyBinding,
    /// Fingerprint of the recipient public-key binding.
    pub recipient_key_fingerprint: KeyFingerprint,
    /// Exact activation-authority algorithm set used for this receipt signature.
    pub required_algorithms: Vec<AlgorithmId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Fingerprint of the registered device public-key binding.
    pub device_key_fingerprint: Option<KeyFingerprint>,
    /// Unique activation operation ID used for idempotency and seat tracking.
    pub activation_id: String,
    /// Identifier of the one-time challenge in trusted state.
    pub challenge_id: String,
    /// Canonical timestamp when activation completed.
    pub activated_at: IsoDateTime,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional time after which this record must no longer be accepted.
    pub expires_at: Option<IsoDateTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional publisher-side reference for an occupied or reserved seat.
    pub seat_reference: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `activation_scope` as defined by this MJKLIC V1 type.
    pub activation_scope: Option<String>,
}

/// Detached authority-signed activation receipt stored separately from the license.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationReceiptV1 {
    /// Value for `format` as defined by this MJKLIC V1 type.
    pub format: String,
    /// Value for `version` as defined by this MJKLIC V1 type.
    pub version: u8,
    /// Value for `statement` as defined by this MJKLIC V1 type.
    pub statement: ActivationReceiptStatementV1,
    /// Value for `authority_signature` as defined by this MJKLIC V1 type.
    pub authority_signature: JsonObject,
}

/// Transient statement signed during activation-time first-key enrollment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationRecipientKeyProofStatementV1 {
    /// Value for `protocol_version` as defined by this MJKLIC V1 type.
    pub protocol_version: u8,
    /// Value for `payload_schema_version` as defined by this MJKLIC V1 type.
    pub payload_schema_version: u8,
    /// Value for `container_version` as defined by this MJKLIC V1 type.
    pub container_version: u8,
    /// Value for `purpose` as defined by this MJKLIC V1 type.
    pub purpose: String,
    /// Unique license identifier.
    pub license_id: LicenseId,
    /// Value for `finalized_license_digest` as defined by this MJKLIC V1 type.
    pub finalized_license_digest: LicenseDigest,
    /// Publisher identity resolved against independent trust.
    pub issuer_id: IssuerId,
    /// Value for `activation_authority` as defined by this MJKLIC V1 type.
    pub activation_authority: ActivationAuthorityDescriptor,
    /// Subject identifier resolved from authenticated account context.
    pub subject_id: SubjectId,
    /// Fingerprint of the recipient public-key binding.
    pub recipient_key_fingerprint: KeyFingerprint,
    /// Value for `recipient_key_binding_digest` as defined by this MJKLIC V1 type.
    pub recipient_key_binding_digest: LicenseDigest,
    /// Exact signature algorithm set required by policy.
    pub required_algorithms: Vec<AlgorithmId>,
    /// Identifier of the one-time challenge in trusted state.
    pub challenge_id: String,
    /// Exactly 32 cryptographically random bytes issued by the activation state provider.
    pub nonce: Vec<u8>,
    /// Value for `challenge_issued_at` as defined by this MJKLIC V1 type.
    pub challenge_issued_at: IsoDateTime,
    /// Value for `challenge_expires_at` as defined by this MJKLIC V1 type.
    pub challenge_expires_at: IsoDateTime,
    /// Value for `proved_at` as defined by this MJKLIC V1 type.
    pub proved_at: IsoDateTime,
}

/// Context bound when requesting a one-time activation challenge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationChallengeRequest {
    /// Value for `activation_authority` as defined by this MJKLIC V1 type.
    pub activation_authority: ActivationAuthorityDescriptor,
    /// Unique license identifier.
    pub license_id: LicenseId,
    /// Value for `finalized_license_digest` as defined by this MJKLIC V1 type.
    pub finalized_license_digest: LicenseDigest,
    /// Publisher identity resolved against independent trust.
    pub issuer_id: IssuerId,
    /// Value for `license_issued_at` as defined by this MJKLIC V1 type.
    pub license_issued_at: IsoDateTime,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `license_not_before` as defined by this MJKLIC V1 type.
    pub license_not_before: Option<IsoDateTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `license_expires_at` as defined by this MJKLIC V1 type.
    pub license_expires_at: Option<IsoDateTime>,
    /// Subject identifier resolved from authenticated account context.
    pub subject_id: SubjectId,
    /// Fingerprint of the recipient public-key binding.
    pub recipient_key_fingerprint: KeyFingerprint,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Fingerprint of the registered device public-key binding.
    pub device_key_fingerprint: Option<KeyFingerprint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `activation_scope` as defined by this MJKLIC V1 type.
    pub activation_scope: Option<String>,
    /// Value for `recipient_key_enrollment` as defined by this MJKLIC V1 type.
    pub recipient_key_enrollment: ActivationRecipientKeyEnrollment,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `recipient_key_binding_digest` as defined by this MJKLIC V1 type.
    pub recipient_key_binding_digest: Option<LicenseDigest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `recipient_key_algorithms` as defined by this MJKLIC V1 type.
    pub recipient_key_algorithms: Option<Vec<AlgorithmId>>,
    /// Trusted current UTC time supplied by the host.
    pub now: IsoDateTime,
}

/// Provider-issued challenge; first-time enrollment fields are present only in first-time mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationChallengeV1 {
    /// Identifier of the one-time challenge in trusted state.
    pub challenge_id: String,
    /// Canonical timestamp at which the issuer created this record.
    pub issued_at: IsoDateTime,
    /// Optional time after which this record must no longer be accepted.
    pub expires_at: IsoDateTime,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional publisher-side reference for an occupied or reserved seat.
    pub seat_reference: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `activation_scope` as defined by this MJKLIC V1 type.
    pub activation_scope: Option<String>,
    /// Value for `recipient_key_enrollment` as defined by this MJKLIC V1 type.
    pub recipient_key_enrollment: ActivationRecipientKeyEnrollment,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// One-time random value generated by the trusted challenge provider.
    pub nonce: Option<Vec<u8>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Fingerprint of the recipient public-key binding.
    pub recipient_key_fingerprint: Option<KeyFingerprint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `recipient_key_binding_digest` as defined by this MJKLIC V1 type.
    pub recipient_key_binding_digest: Option<LicenseDigest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `recipient_key_algorithms` as defined by this MJKLIC V1 type.
    pub recipient_key_algorithms: Option<Vec<AlgorithmId>>,
}

/// Outcome of issuing an activation challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActivationChallengeIssueResult {
    Issued(Box<ActivationChallengeV1>),
    /// No seat remains available under the configured policy.
    SeatLimitExceeded,
}

/// Transient proof response; it is never serialized in ActivationReceiptV1 or the license.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationRecipientKeyProofV1 {
    /// Context-bound challenge that the recipient must answer.
    pub challenge: ActivationChallengeV1,
    /// Value for `proved_at` as defined by this MJKLIC V1 type.
    pub proved_at: IsoDateTime,
    /// Detached signature record over the canonical statement.
    pub signature: JsonObject,
}

/// Fixed-purpose signing request for activation-time recipient-key possession.
pub struct ActivationEnrollmentSigningRequest {
    /// Exact claims or statement bytes authenticated by the signature.
    pub payload: Vec<u8>,
    /// Purpose-separation domain preventing signature reuse for another operation.
    pub domain: &'static str,
    /// Exact signature algorithm set required by policy.
    pub required_algorithms: Vec<AlgorithmId>,
    /// Value for `timestamp` as defined by this MJKLIC V1 type.
    pub timestamp: IsoDateTime,
    /// Value for `valid_until` as defined by this MJKLIC V1 type.
    pub valid_until: IsoDateTime,
    /// Whether experimental signature algorithms are permitted.
    pub allow_experimental: bool,
}

/// A local/non-exporting key provider used to produce the transient recipient proof.
pub trait ActivationEnrollmentSigningProvider: Send + Sync {
    /// Implement this operation with authenticated host identity and the provider's established trust boundary.
    fn sign_detached(
        &self,
        request: &ActivationEnrollmentSigningRequest,
    ) -> Result<JsonObject, Box<dyn Error + Send + Sync>>;
}

/// Context atomically consumed when a receipt is verified and its seat reservation committed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationStateConsumptionRequest {
    /// Value for `activation_authority` as defined by this MJKLIC V1 type.
    pub activation_authority: ActivationAuthorityDescriptor,
    /// Identifier of the one-time challenge in trusted state.
    pub challenge_id: String,
    /// Unique activation operation ID used for idempotency and seat tracking.
    pub activation_id: String,
    /// Unique license identifier.
    pub license_id: LicenseId,
    /// Value for `finalized_license_digest` as defined by this MJKLIC V1 type.
    pub finalized_license_digest: LicenseDigest,
    /// Publisher identity resolved against independent trust.
    pub issuer_id: IssuerId,
    /// Subject identifier resolved from authenticated account context.
    pub subject_id: SubjectId,
    /// Fingerprint of the recipient public-key binding.
    pub recipient_key_fingerprint: KeyFingerprint,
    /// Exact signature algorithm set required by policy.
    pub required_algorithms: Vec<AlgorithmId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Fingerprint of the registered device public-key binding.
    pub device_key_fingerprint: Option<KeyFingerprint>,
    /// Canonical timestamp when activation completed.
    pub activated_at: IsoDateTime,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional time after which this record must no longer be accepted.
    pub expires_at: Option<IsoDateTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional publisher-side reference for an occupied or reserved seat.
    pub seat_reference: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `activation_scope` as defined by this MJKLIC V1 type.
    pub activation_scope: Option<String>,
    /// Value for `recipient_key_enrollment` as defined by this MJKLIC V1 type.
    pub recipient_key_enrollment: ActivationRecipientKeyEnrollment,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `recipient_key_binding_digest` as defined by this MJKLIC V1 type.
    pub recipient_key_binding_digest: Option<LicenseDigest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Value for `recipient_key_algorithms` as defined by this MJKLIC V1 type.
    pub recipient_key_algorithms: Option<Vec<AlgorithmId>>,
}

/// Outcome of atomically consuming an activation challenge and updating seat/activation state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum ActivationStateConsumptionResult {
    /// The one-time challenge was consumed successfully.
    Consumed,
    /// The same activation is already active and is an idempotent retry.
    AlreadyActive,
    /// The challenge does not exist in trusted state.
    ChallengeNotFound,
    /// The challenge is past its expiry time.
    ChallengeExpired,
    /// The request differs from the saved challenge context.
    ChallengeBindingMismatch,
    /// A different proof attempted to reuse a consumed challenge.
    ReplayDetected,
    /// The activation identifier is already bound to another operation.
    ActivationIdConflict,
    /// No seat remains available under the configured policy.
    SeatLimitExceeded,
    /// The challenge's reserved seat is no longer valid.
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
    /// Unique license identifier.
    pub license_id: LicenseId,
    /// Value for `finalized_license_digest` as defined by this MJKLIC V1 type.
    pub finalized_license_digest: LicenseDigest,
    /// Publisher identity resolved against independent trust.
    pub issuer_id: IssuerId,
    /// Value for `license_issued_at` as defined by this MJKLIC V1 type.
    pub license_issued_at: IsoDateTime,
    /// Value for `license_not_before` as defined by this MJKLIC V1 type.
    pub license_not_before: Option<IsoDateTime>,
    /// Value for `license_expires_at` as defined by this MJKLIC V1 type.
    pub license_expires_at: Option<IsoDateTime>,
    /// Subject identifier resolved from authenticated account context.
    pub subject_id: SubjectId,
    /// Fingerprint of the recipient public-key binding.
    pub recipient_key_fingerprint: KeyFingerprint,
    /// Optional independently enrolled subject-key binding expected by verification.
    pub expected_subject_key_binding: Option<SubjectKeyBinding>,
    /// Value for `recipient_key_enrollment` as defined by this MJKLIC V1 type.
    pub recipient_key_enrollment: ActivationRecipientKeyEnrollment,
    /// Must come from the local device-key resolver, never from the receipt itself.
    pub device_key_fingerprint: Option<KeyFingerprint>,
    /// Trusted activation-host time, never a client-supplied timestamp.
    pub now: IsoDateTime,
}

/// Minimal result of checking a detached activation receipt and its durable state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivationReceiptVerificationResult {
    /// Whether the configured validation and verification checks passed.
    pub valid: bool,
    /// Value for `reason_code` as defined by this MJKLIC V1 type.
    pub reason_code: Option<String>,
}

/// Host integration contract implemented at the application trust boundary.
pub trait ActivationReceiptVerifier: Send + Sync {
    /// Implement this operation with authenticated host identity and the provider's established trust boundary.
    fn verify(
        &self,
        receipt: &ActivationReceiptV1,
        context: &ActivationReceiptVerificationContext,
    ) -> ActivationReceiptVerificationResult;
}
