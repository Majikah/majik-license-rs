//! Public issuer lifecycle inputs and provider contracts.

use crate::core::model::{MajikLicense, MajikLicenseDraft};
use crate::core::types::algorithm::SignatureAlgorithmPolicy;
use crate::core::types::common::{KeyFingerprint, SubjectId};
use crate::core::types::subject_enrollment::{
    SubjectEnrollmentChallengeV1, SubjectEnrollmentProofInputV1,
};
use crate::provisioning::GeneratedRecipientKeyIssueResult;

#[derive(Debug, Clone, Default)]
pub struct IssueOptions {
    pub signature_policy: Option<SignatureAlgorithmPolicy>,
    pub subject_enrollment_proofs: Vec<SubjectEnrollmentProofInputV1>,
}

#[derive(Debug, Clone, Default)]
pub struct CreateSubjectEnrollmentChallengeOptions {
    pub subject_id: SubjectId,
    pub key_fingerprint: KeyFingerprint,
    pub signature_policy: Option<SignatureAlgorithmPolicy>,
}

pub struct IssueWithGeneratedRecipientKeyOptions<'a> {
    pub subject_id: SubjectId,
    pub signature_policy: Option<SignatureAlgorithmPolicy>,
    pub provisioner: &'a dyn crate::provisioning::RecipientKeyProvisioningProvider,
}

pub trait MajikLicenseIssuerPort: Send + Sync {
    fn issue(
        &self,
        draft: &MajikLicenseDraft,
        options: &IssueOptions,
    ) -> super::LifecycleResult<MajikLicense>;
    fn create_subject_enrollment_challenge(
        &self,
        draft: &MajikLicenseDraft,
        options: &CreateSubjectEnrollmentChallengeOptions,
    ) -> super::LifecycleResult<SubjectEnrollmentChallengeV1>;
    fn issue_with_generated_recipient_key(
        &self,
        draft: &MajikLicenseDraft,
        options: &IssueWithGeneratedRecipientKeyOptions<'_>,
    ) -> super::LifecycleResult<GeneratedRecipientKeyIssueResult>;
    fn collect_acceptance(
        &self,
        current_pending: &MajikLicense,
        recipient_response: &MajikLicense,
    ) -> super::LifecycleResult<MajikLicense>;
    fn finalize(&self, pending: &MajikLicense) -> super::LifecycleResult<MajikLicense>;
}
