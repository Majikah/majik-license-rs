//! Shared structural, semantic, relationship, and secret-field validation.

pub mod document;
pub mod error;
pub mod guards;
pub mod metadata;
pub mod payload;

pub use document::validate_license_document_v1;
pub use error::CoreValidationError;
pub use guards::{
    assert_dense_array, assert_exact_keys, assert_plain_record, clone_bounded_json,
    clone_bounded_json_object, is_json_object_value, require_canonical_timestamp, require_string,
    ValidationGuardError,
};
pub use metadata::validate_license_metadata;
pub use payload::validate_license_payload_v1;
