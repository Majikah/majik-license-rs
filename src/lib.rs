//! Native Rust implementation of the MajikLicense SDK.
//!
//! This crate is being ported from the TypeScript SDK. Public APIs are introduced
//! incrementally; the current repository initialization does not imply feature completeness.

#![forbid(unsafe_code)]

pub mod activation;
pub mod adapters;
#[path = "cli-core/mod.rs"]
pub mod cli_core;
pub mod core;
pub mod device;
pub mod factory;
pub mod format;
pub mod issuer;
pub mod majik_license;
pub use majik_license::{MajikLicense, MajikLicenseOptions, MajikLicenseV1Api};
pub mod protocol;
pub mod provisioning;
pub mod recipient;
pub mod revocation;
pub mod runtime;
pub mod serialization;
#[path = "subject-enrollment/mod.rs"]
pub mod subject_enrollment;
#[path = "subject-proof/mod.rs"]
pub mod subject_proof;
pub mod verifier;

#[cfg(feature = "cli")]
pub mod cli;
