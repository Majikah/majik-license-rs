//! Public issuer lifecycle inputs and provider contracts.

use crate::core::model::{MajikLicense, MajikLicenseDraft};
use crate::core::types::algorithm::SignatureAlgorithmPolicy;
use crate::core::types::common::{KeyFingerprint, SubjectId};
use crate::core::types::subject_enrollment::{
    SubjectEnrollmentChallengeV1, SubjectEnrollmentProofInputV1,
};
use crate::provisioning::GeneratedRecipientKeyIssueResult;

#[derive(Debug, Clone, Default)]
/// Data and configuration for issue options.
pub struct IssueOptions {
    /// Value for `signature_policy` as defined by the MJKLIC V1 type.
    pub signature_policy: Option<SignatureAlgorithmPolicy>,
    /// Value for `subject_enrollment_proofs` as defined by the MJKLIC V1 type.
    pub subject_enrollment_proofs: Vec<SubjectEnrollmentProofInputV1>,
}

#[derive(Debug, Clone, Default)]
/// Data and configuration for create subject enrollment challenge options.
pub struct CreateSubjectEnrollmentChallengeOptions {
    /// Subject identifier resolved from authenticated account context.
    pub subject_id: SubjectId,
    /// Fingerprint of the complete public-key set.
    pub key_fingerprint: KeyFingerprint,
    /// Value for `signature_policy` as defined by the MJKLIC V1 type.
    pub signature_policy: Option<SignatureAlgorithmPolicy>,
}

/// Data and configuration for issue with generated recipient key options.
pub struct IssueWithGeneratedRecipientKeyOptions<'a> {
    /// Subject identifier resolved from authenticated account context.
    pub subject_id: SubjectId,
    /// Value for `signature_policy` as defined by the MJKLIC V1 type.
    pub signature_policy: Option<SignatureAlgorithmPolicy>,
    /// Value for `provisioner` as defined by the MJKLIC V1 type.
    pub provisioner: &'a dyn crate::provisioning::RecipientKeyProvisioningProvider,
}

/// Host integration contract for majik license issuer port.
pub trait MajikLicenseIssuerPort: Send + Sync {
    /// Implement this operation using authenticated host context and the provider's trust boundary.
    fn issue(
        &self,
        draft: &MajikLicenseDraft,
        options: &IssueOptions,
    ) -> super::LifecycleResult<MajikLicense>;
    /// Implement this operation using authenticated host context and the provider's trust boundary.
    fn create_subject_enrollment_challenge(
        &self,
        draft: &MajikLicenseDraft,
        options: &CreateSubjectEnrollmentChallengeOptions,
    ) -> super::LifecycleResult<SubjectEnrollmentChallengeV1>;
    /// Implement this operation using authenticated host context and the provider's trust boundary.
    fn issue_with_generated_recipient_key(
        &self,
        draft: &MajikLicenseDraft,
        options: &IssueWithGeneratedRecipientKeyOptions<'_>,
    ) -> super::LifecycleResult<GeneratedRecipientKeyIssueResult>;
    /// Implement this operation using authenticated host context and the provider's trust boundary.
    fn collect_acceptance(
        &self,
        current_pending: &MajikLicense,
        recipient_response: &MajikLicense,
    ) -> super::LifecycleResult<MajikLicense>;
    /// Implement this operation using authenticated host context and the provider's trust boundary.
    fn finalize(&self, pending: &MajikLicense) -> super::LifecycleResult<MajikLicense>;
}
