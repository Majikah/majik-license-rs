//! Native Rust implementation of the MajikLicense SDK.
//!
//! This crate is being ported from the TypeScript SDK. Public APIs are introduced
//! incrementally; the current repository initialization does not imply feature completeness.

#![forbid(unsafe_code)]

/// Module containing activation functionality.
pub mod activation;
/// Module containing adapters functionality.
pub mod adapters;
#[path = "cli-core/mod.rs"]
/// Module containing cli core functionality.
pub mod cli_core;
/// Module containing core functionality.
pub mod core;
/// Module containing device functionality.
pub mod device;
/// Module containing factory functionality.
pub mod factory;
/// Module containing format functionality.
pub mod format;
/// Module containing issuer functionality.
pub mod issuer;
/// Module containing majik license functionality.
pub mod majik_license;
pub use majik_license::{MajikLicense, MajikLicenseOptions, MajikLicenseV1Api};
/// Module containing protocol functionality.
pub mod protocol;
/// Module containing provisioning functionality.
pub mod provisioning;
/// Module containing recipient functionality.
pub mod recipient;
/// Module containing revocation functionality.
pub mod revocation;
/// Module containing runtime functionality.
pub mod runtime;
/// Module containing serialization functionality.
pub mod serialization;
#[path = "subject-enrollment/mod.rs"]
/// Module containing subject enrollment functionality.
pub mod subject_enrollment;
#[path = "subject-proof/mod.rs"]
/// Module containing subject proof functionality.
pub mod subject_proof;
/// Module containing verifier functionality.
pub mod verifier;

#[cfg(feature = "cli")]
/// Module containing cli functionality.
pub mod cli;
