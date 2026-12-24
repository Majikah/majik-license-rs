//! Validated drafts/document models and their protocol-neutral contracts.

pub mod draft;
pub mod license;
pub mod types;

pub use draft::MajikLicenseDraft;
pub use license::MajikLicense;
pub use types::{LicenseDocumentModel, LicenseWorkflowState, VersionedLicenseDocumentModel};
