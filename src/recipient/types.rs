//! Public recipient lifecycle options and port contract.

use crate::adapters::majik_key::MajikKeyProvider;
use crate::core::model::MajikLicense;
use crate::core::types::common::{AudienceId, SubjectId};

#[derive(Debug, Clone, PartialEq, Eq)]
/// Data and configuration for recipient accept options.
pub struct RecipientAcceptOptions {
    /// Subject ID resolved from authenticated account context.
    pub subject_id: SubjectId,
    /// Exact application audience selected by trusted host configuration.
    pub audience: AudienceId,
    /// Value for `accepted_at` as defined by the MJKLIC V1 type.
    pub accepted_at: Option<String>,
}

/// Recipient acceptance is explicitly tied to a host-resolved local key provider.
pub trait MajikLicenseRecipientPort: Send + Sync {
    /// Implement this operation using authenticated host context and the provider's trust boundary.
    fn accept(
        &self,
        pending: &MajikLicense,
        options: &RecipientAcceptOptions,
        key_provider: &dyn MajikKeyProvider,
    ) -> crate::issuer::LifecycleResult<MajikLicense>;
}
