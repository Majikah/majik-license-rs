//! MJKLIC V1 validation, canonicalization, purpose domains, and wire mapping.
pub mod activation_receipt;
pub mod canonical;
pub mod handler;
pub mod wire;
pub use canonical::{
    DeterministicCborV1PayloadCanonicalizer, V1SigningPurpose, MJKLIC_V1_ACCEPTANCE_DOMAIN,
    MJKLIC_V1_ACTIVATION_ENROLLMENT_DOMAIN, MJKLIC_V1_ACTIVATION_RECEIPT_DOMAIN,
    MJKLIC_V1_DEVICE_SESSION_DOMAIN, MJKLIC_V1_FINALIZATION_DOMAIN,
    MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN, MJKLIC_V1_SUBJECT_ENROLLMENT_DOMAIN,
    MJKLIC_V1_SUBJECT_SESSION_DOMAIN,
};
pub use handler::MajikLicenseV1Handler;
pub use wire::MajikLicenseV1WireMapper;
