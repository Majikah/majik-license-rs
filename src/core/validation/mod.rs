//! Shared structural, semantic, relationship, and secret-field validation.

pub mod guards;

pub use guards::{
    assert_dense_array, assert_exact_keys, assert_plain_record, clone_bounded_json,
    clone_bounded_json_object, is_json_object_value, require_canonical_timestamp, require_string,
    ValidationGuardError,
};
