//! Shared protocol-neutral domain types and typed value contracts.
//!
//! These serde representations make the Rust contracts inspectable, but they
//! are not the normative MJKLIC V1 wire codec. Strict JSON and deterministic
//! CBOR behavior is implemented in the serialization phase.

pub mod acceptance;
pub mod activation;
pub mod algorithm;
pub mod audience;
pub mod common;
pub mod constraints;
pub mod device;
pub mod document;
pub mod entitlement;
pub mod extensions;
pub mod issuer;
pub mod key;
pub mod license_metadata;
pub mod options;
pub mod payload;
pub mod proofs;
pub mod result;
pub mod revocation;
pub mod subject;
#[path = "subject_enrollment.rs"]
pub mod subject_enrollment;
#[path = "subject_proof.rs"]
pub mod subject_proof;
pub mod validity;
