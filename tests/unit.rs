//! Rust counterparts for the TypeScript unit-test suites ported so far.

// This file is an integration-test crate root. Explicit paths keep the nested
// suite modules under tests/unit/ rather than resolving siblings in tests/.
#[path = "unit/activation_enrollment.rs"]
mod activation_enrollment;
#[path = "unit/activation_receipt_verifier_v1.rs"]
mod activation_receipt_verifier_v1;
#[path = "unit/cbor_codec.rs"]
mod cbor_codec;
#[path = "unit/core_types.rs"]
mod core_types;
#[path = "unit/crypto_adapters.rs"]
mod crypto_adapters;
#[path = "unit/device_proof.rs"]
mod device_proof;
#[path = "unit/document_validator.rs"]
mod document_validator;
#[path = "unit/errors.rs"]
mod errors;
#[path = "unit/issuer_recipient_lifecycle.rs"]
mod issuer_recipient_lifecycle;
#[path = "unit/license_metadata.rs"]
mod license_metadata;
#[path = "unit/limits.rs"]
mod limits;
#[path = "unit/mjklic_container.rs"]
mod mjklic_container;
#[path = "unit/models.rs"]
mod models;
#[path = "unit/payload_validator.rs"]
mod payload_validator;
#[path = "unit/phase6_conformance_vectors.rs"]
mod phase6_conformance_vectors;
#[path = "unit/protocol_types.rs"]
mod protocol_types;
#[path = "unit/schema.rs"]
mod schema;
#[path = "unit/secrets.rs"]
mod secrets;
#[path = "unit/strict_json_codec.rs"]
mod strict_json_codec;
#[path = "unit/subject_session_proof.rs"]
mod subject_session_proof;
#[path = "unit/validation_guards.rs"]
mod validation_guards;

#[path = "unit/canonical_purpose.rs"]
mod canonical_purpose;
#[path = "unit/factory.rs"]
mod factory;
#[path = "fixtures/phase4.rs"]
mod phase4_fixture;
#[path = "unit/protocol_dispatch.rs"]
mod protocol_dispatch;
#[path = "unit/root_orchestrator.rs"]
mod root_orchestrator;

#[path = "unit/verifier_runtime_phase8.rs"]
mod verifier_runtime_phase8;
