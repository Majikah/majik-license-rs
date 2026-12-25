//! Public recipient lifecycle options and port contract.

use crate::adapters::majik_key::MajikKeyProvider;
use crate::core::model::MajikLicense;
use crate::core::types::common::{AudienceId, SubjectId};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientAcceptOptions {
    pub subject_id: SubjectId,
    pub audience: AudienceId,
    pub accepted_at: Option<String>,
}

/// Recipient acceptance is explicitly tied to a host-resolved local key provider.
pub trait MajikLicenseRecipientPort: Send + Sync {
    fn accept(
        &self,
        pending: &MajikLicense,
        options: &RecipientAcceptOptions,
        key_provider: &dyn MajikKeyProvider,
    ) -> crate::issuer::LifecycleResult<MajikLicense>;
}
