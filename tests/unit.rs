//! Rust counterparts for the TypeScript unit-test suites ported so far.

// This file is an integration-test crate root. Explicit paths keep the nested
// suite modules under tests/unit/ rather than resolving siblings in tests/.
#[path = "unit/core_types.rs"]
mod core_types;
#[path = "unit/errors.rs"]
mod errors;
#[path = "unit/limits.rs"]
mod limits;
#[path = "unit/protocol_types.rs"]
mod protocol_types;
#[path = "unit/schema.rs"]
mod schema;
#[path = "unit/validation_guards.rs"]
mod validation_guards;
#[path = "unit/payload_validator.rs"]
mod payload_validator;
#[path = "unit/document_validator.rs"]
mod document_validator;
#[path = "unit/license_metadata.rs"]
mod license_metadata;
#[path = "unit/models.rs"]
mod models;
#[path = "unit/secrets.rs"]
mod secrets;
