//! Adapters for first-party Majik Key and Majik Signature Rust SDKs.

mod algorithms;
mod error;

#[path = "majik-key/mod.rs"]
pub mod majik_key;
#[path = "majik-signature/mod.rs"]
pub mod majik_signature;

pub use error::MajikLicenseAdapterError;
pub(crate) use error::{crypto_cause, input_cause};
