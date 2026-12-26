use majik_license::core::validation::{
    assert_dense_array, assert_exact_keys, assert_plain_record, clone_bounded_json,
    clone_bounded_json_object, is_json_object_value, require_canonical_timestamp, require_string,
    ValidationGuardError,
};
use serde_json::json;

#[test]
fn plain_record_and_exact_key_guards_enforce_object_boundaries() {
    let valid = json!({"name": "MajikLicense"});
    let record = assert_plain_record(&valid, "document").expect("object is accepted");
    assert_exact_keys(record, &["name"], "document").expect("known key is accepted");

    assert!(matches!(
        assert_plain_record(&json!([]), "document"),
        Err(ValidationGuardError::Input(_))
    ));
    assert!(matches!(
        assert_plain_record(&json!(null), "document"),
        Err(ValidationGuardError::Input(_))
    ));
    assert!(matches!(
        assert_exact_keys(record, &["format"], "document"),
        Err(ValidationGuardError::Input(_))
    ));
}

#[test]
fn require_string_enforces_trimmed_non_empty_utf8_bounded_values() {
    assert_eq!(
        require_string(&json!("license-1"), "licenseId", 32).unwrap(),
        "license-1"
    );

    for invalid in [json!(""), json!(" padded "), json!(42), json!(null)] {
        assert!(matches!(
            require_string(&invalid, "licenseId", 32),
            Err(ValidationGuardError::Input(_))
        ));
    }

    assert!(matches!(
        require_string(&json!("éé"), "label", 3),
        Err(ValidationGuardError::Input(_))
    ));
}

#[test]
fn dense_array_guard_enforces_inclusive_item_count_limits() {
    let values = json!(["one", "two"]);
    assert_eq!(
        assert_dense_array(&values, "audience", 2, 1).unwrap().len(),
        2
    );

    for invalid in [
        json!([]),
        json!(["one", "two", "three"]),
        json!("not-an-array"),
    ] {
        assert!(matches!(
            assert_dense_array(&invalid, "audience", 2, 1),
            Err(ValidationGuardError::Limit(_))
        ));
    }
}

#[test]
fn canonical_timestamp_guard_requires_millisecond_utc_representation() {
    let valid = json!("2026-01-01T00:00:00.000Z");
    assert_eq!(
        require_canonical_timestamp(&valid, "issuedAt").unwrap(),
        "2026-01-01T00:00:00.000Z"
    );

    for invalid in [
        json!("2026-01-01T00:00:00Z"),
        json!("2026-01-01T08:00:00.000+08:00"),
        json!("2026-02-30T00:00:00.000Z"),
        json!("2026-01-01T00:00:60.000Z"),
        json!(123),
    ] {
        assert!(matches!(
            require_canonical_timestamp(&invalid, "issuedAt"),
            Err(ValidationGuardError::Input(_))
        ));
    }
}

#[test]
fn bounded_json_clone_copies_values_and_rejects_unsafe_content() {
    let source = json!({"profile": {"level": 1}, "enabled": true});
    let mut cloned = clone_bounded_json(&source, 4, "metadata", 16).unwrap();
    cloned["profile"]["level"] = json!(2);
    assert_eq!(source["profile"]["level"], json!(1));
    assert_eq!(cloned["profile"]["level"], json!(2));

    assert!(clone_bounded_json(&json!({"value": 1.0}), 4, "value", 16).is_ok());
    assert!(clone_bounded_json(&json!({"value": 1.5}), 4, "value", 16).is_err());
    assert!(
        clone_bounded_json(&json!({"value": 9_007_199_254_740_992_u64}), 4, "value", 16).is_err()
    );
    assert!(clone_bounded_json(&json!({"value": "éé"}), 4, "value", 3).is_err());
    assert!(clone_bounded_json(&json!({"outer": {"inner": true}}), 1, "value", 16).is_err());
    assert!(clone_bounded_json(&json!({"constructor": "blocked"}), 4, "value", 16).is_err());
}

#[test]
fn bounded_json_object_clone_requires_an_object() {
    let object = json!({"field": "value"});
    let cloned = clone_bounded_json_object(&object, 2, "metadata", 64).unwrap();
    assert!(is_json_object_value(&serde_json::Value::Object(
        cloned.clone()
    )));
    assert_eq!(cloned.get("field"), Some(&json!("value")));

    assert!(clone_bounded_json_object(&json!(["not", "an", "object"]), 2, "metadata", 64).is_err());
}


#[test]
fn bounded_json_clone_enforces_node_and_property_name_limits_for_in_memory_values() {
    use majik_license::core::limits::DEFAULT_LICENSE_LIMITS;
    use serde_json::Value;

    // The root object and every child value count toward the aggregate node cap.
    // The caller already owns this tree; the guard must reject before cloning it.
    let oversized_array = Value::Array(
        (0..DEFAULT_LICENSE_LIMITS.max_nodes())
            .map(|_| Value::Null)
            .collect(),
    );
    assert!(matches!(
        clone_bounded_json(&oversized_array, 16, "metadata", 16 * 1024),
        Err(ValidationGuardError::Limit(_))
    ));

    // Property names are strings too: they must obey both individual and aggregate bounds.
    let oversized_key = json!({ "key-too-long": true });
    assert!(matches!(
        clone_bounded_json(&oversized_key, 16, "metadata", 4),
        Err(ValidationGuardError::Limit(_))
    ));
}

#[test]
fn bounded_json_clone_enforces_aggregate_utf8_byte_budget() {
    use majik_license::core::limits::DEFAULT_LICENSE_LIMITS;
    use serde_json::{Map, Value};

    let maximum_string_bytes = DEFAULT_LICENSE_LIMITS.max_metadata_string_bytes();
    let entry_count = DEFAULT_LICENSE_LIMITS.max_document_bytes() / maximum_string_bytes + 1;
    let mut object = Map::new();
    for index in 0..entry_count {
        object.insert(
            format!("item-{index}"),
            Value::String("x".repeat(maximum_string_bytes)),
        );
    }

    assert!(matches!(
        clone_bounded_json(
            &Value::Object(object),
            16,
            "metadata",
            maximum_string_bytes,
        ),
        Err(ValidationGuardError::Limit(_))
    ));
}
