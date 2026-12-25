//! Activation-time enrollment, detached receipt verification, authority trust, and seat-state contracts.

pub mod enrollment;
pub mod receipt;

pub use enrollment::{
    build_activation_recipient_key_proof_statement_v1,
    compute_activation_recipient_key_binding_digest_v1,
    create_activation_recipient_key_proof_v1,
    issue_activation_challenge_v1,
    verify_activation_recipient_key_proof_v1,
    ActivationChallengePreparationResult,
    BuildActivationRecipientKeyProofStatementV1Options,
    CreateActivationRecipientKeyProofV1Options,
    VerifyActivationRecipientKeyProofV1Options,
};
pub use receipt::{
    parse_activation_receipt_v1,
    MajikLicenseActivationReceiptVerifierV1,
};
pub use crate::protocol::v1::activation_receipt::{
    activation_receipt_statement_to_wire,
    encode_activation_receipt_statement_v1,
    encode_activation_recipient_key_proof_statement_v1,
};
pub use crate::core::types::activation::{
    ActivationAuthorityDescriptor,
    ActivationAuthorityTrustProvider,
    ActivationChallengeIssueResult,
    ActivationChallengeRequest,
    ActivationChallengeV1,
    ActivationEnrollmentSigningProvider,
    ActivationEnrollmentSigningRequest,
    ActivationReceiptV1,
    ActivationReceiptVerificationContext,
    ActivationReceiptVerificationResult,
    ActivationReceiptVerifier,
    ActivationRecipientKeyEnrollment,
    ActivationRecipientKeyProofStatementV1,
    ActivationRecipientKeyProofV1,
    ActivationStateConsumptionRequest,
    ActivationStateConsumptionResult,
    ActivationStateProvider,
    LicenseActivationPolicyV1,
    TrustedActivationAuthority,
    TrustedActivationAuthorityStatus,
    MAX_ACTIVATION_ENROLLMENT_CHALLENGE_AGE_SECONDS,
};
