//! Recipient acceptance against independently configured issuer trust.

mod service;
mod types;

pub use service::{
    MajikLicenseRecipient, MajikLicenseRecipientV1Service, MajikLicenseRecipientV1ServiceOptions,
};
pub use types::{MajikLicenseRecipientPort, RecipientAcceptOptions};
