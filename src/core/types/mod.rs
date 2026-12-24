//! Shared protocol-neutral domain types and typed value contracts.
//!
//! These serde representations make the Rust contracts inspectable, but they
//! are not the normative MJKLIC V1 wire codec. Strict JSON and deterministic
//! CBOR behavior is implemented in the serialization phase.

pub mod acceptance;
pub mod activation;
pub mod algorithm;
pub mod audience;
pub mod constraints;
pub mod entitlement;
pub mod errors;
pub mod issuer;
pub mod key;
pub mod result;
pub mod subject;
pub mod validity;
pub mod common;
