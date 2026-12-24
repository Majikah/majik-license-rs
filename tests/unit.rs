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
