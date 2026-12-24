use majik_license::core::limits::LicenseLimitsOverrides;
use majik_license::core::validation::{validate_license_payload_v1, CoreValidationError};
use serde_json::{json, Value};

fn base_payload() -> Value {
    json!({
        "schema": "MJKLIC-PAYLOAD",
        "schemaVersion": 1,
        "licenseId": "license-001",
        "issuer": {
            "issuerId": "publisher.example",
            "keyId": "issuer-key-1",
            "signerId": "issuer-fingerprint"
        },
        "audience": ["com.publisher.desktop"],
        "subjects": [{"subjectId": "subject-001"}],
        "entitlements": [],
        "validity": {"issuedAt": "2026-01-01T00:00:00.000Z"},
        "acceptancePolicy": {"mode": "none"},
        "activationPolicy": {"mode": "none"}
    })
}

fn valid_key_binding(fingerprint: &str, public_key: &str) -> Value {
    json!({
        "fingerprint": fingerprint,
        "keys": [{
            "keyId": "recipient-ed25519",
            "algorithmId": "classic:ed25519",
            "encoding": "base64url",
            "publicKey": public_key
        }]
    })
}

#[test]
fn accepts_minimal_provider_neutral_single_subject_payload() {
    let result = validate_license_payload_v1(&base_payload(), None).unwrap();
    assert_eq!(result.schema, "MJKLIC-PAYLOAD");
    assert_eq!(result.schema_version, 1);
    assert_eq!(result.subjects.len(), 1);
    assert_eq!(result.subjects[0].subject_id, "subject-001");
}

#[test]
fn rejects_duplicate_subjects_and_audiences() {
    let mut duplicate_subjects = base_payload();
    duplicate_subjects["subjects"]
        .as_array_mut()
        .unwrap()
        .push(json!({"subjectId":"subject-001"}));
    assert!(validate_license_payload_v1(&duplicate_subjects, None).is_err());

    let mut duplicate_audience = base_payload();
    duplicate_audience["audience"]
        .as_array_mut()
        .unwrap()
        .push(json!("com.publisher.desktop"));
    assert!(validate_license_payload_v1(&duplicate_audience, None).is_err());
}

#[test]
fn rejects_unsupported_schema_identifiers_versions_and_unknown_fields() {
    let mut invalid_schema = base_payload();
    invalid_schema["schema"] = json!("OTHER");
    assert!(matches!(
        validate_license_payload_v1(&invalid_schema, None),
        Err(CoreValidationError::Schema(_))
    ));

    let mut invalid_version = base_payload();
    invalid_version["schemaVersion"] = json!(2);
    assert!(matches!(
        validate_license_payload_v1(&invalid_version, None),
        Err(CoreValidationError::UnsupportedVersion(_))
    ));

    let mut unknown = base_payload();
    unknown["unexpected"] = json!(true);
    assert!(validate_license_payload_v1(&unknown, None).is_err());
}

#[test]
fn requires_explicit_supported_activation_policy_and_separate_subject_proof_policy() {
    let mut missing = base_payload();
    missing.as_object_mut().unwrap().remove("activationPolicy");
    assert!(validate_license_payload_v1(&missing, None).is_err());

    for policy in ["none", "required"] {
        let mut input = base_payload();
        input["activationPolicy"] = json!({"mode":policy});
        assert!(validate_license_payload_v1(&input, None).is_ok());
    }

    let mut unsupported = base_payload();
    unsupported["activationPolicy"] = json!({"mode":"optional"});
    assert!(validate_license_payload_v1(&unsupported, None).is_err());

    let mut mixed = base_payload();
    mixed["subjectProofPolicy"] = json!({"mode":"activation"});
    assert!(validate_license_payload_v1(&mixed, None).is_err());
}

#[test]
fn enforces_threshold_and_acceptance_key_binding_policy() {
    let mut invalid_threshold = base_payload();
    invalid_threshold["acceptancePolicy"] = json!({"mode":"threshold","threshold":2});
    assert!(matches!(
        validate_license_payload_v1(&invalid_threshold, None),
        Err(CoreValidationError::Policy(_))
    ));

    let mut accepted = base_payload();
    accepted["acceptancePolicy"] = json!({"mode":"all"});
    accepted["subjects"][0]["keyBindings"] =
        json!([valid_key_binding("fingerprint-a", "YWJj")]);
    accepted["subjects"][0]["acceptanceKeyBindingFingerprint"] = json!("fingerprint-a");
    assert!(validate_license_payload_v1(&accepted, None).is_ok());

    let mut missing = accepted.clone();
    missing["subjects"][0]
        .as_object_mut()
        .unwrap()
        .remove("acceptanceKeyBindingFingerprint");
    assert!(validate_license_payload_v1(&missing, None).is_err());

    let mut wrong = accepted.clone();
    wrong["subjects"][0]["acceptanceKeyBindingFingerprint"] = json!("not-enrolled");
    assert!(validate_license_payload_v1(&wrong, None).is_err());
}

#[test]
fn enrollment_and_session_proof_require_exactly_one_embedded_key_binding() {
    let mut no_binding = base_payload();
    no_binding["subjectProofPolicy"] = json!({"mode":"enrollment"});
    assert!(validate_license_payload_v1(&no_binding, None).is_err());

    let mut one_binding = base_payload();
    one_binding["subjectProofPolicy"] = json!({"mode":"session","maxAgeSeconds":300});
    one_binding["subjects"][0]["keyBindings"] =
        json!([valid_key_binding("fingerprint-a", "YWJj")]);
    assert!(validate_license_payload_v1(&one_binding, None).is_ok());

    let mut multiple = one_binding.clone();
    multiple["subjects"][0]["keyBindings"] = json!([
        valid_key_binding("fingerprint-a", "YWJj"),
        valid_key_binding("fingerprint-b", "ZGVm")
    ]);
    assert!(validate_license_payload_v1(&multiple, None).is_err());

    let mut too_old = one_binding;
    too_old["subjectProofPolicy"] = json!({"mode":"session","maxAgeSeconds":86_401});
    assert!(validate_license_payload_v1(&too_old, None).is_err());
}

#[test]
fn rejects_invalid_or_non_increasing_validity_timestamps() {
    let mut malformed = base_payload();
    malformed["validity"] = json!({"issuedAt":"yesterday"});
    assert!(validate_license_payload_v1(&malformed, None).is_err());

    let mut expired_at_start = base_payload();
    expired_at_start["validity"] = json!({
        "issuedAt":"2026-01-01T00:00:00.000Z",
        "expiresAt":"2026-01-01T00:00:00.000Z"
    });
    assert!(matches!(
        validate_license_payload_v1(&expired_at_start, None),
        Err(CoreValidationError::Validity(_))
    ));
}

#[test]
fn enforces_entitlement_scope_and_rejects_cross_scope_name_collisions() {
    let mut valid_subject_license_named = base_payload();
    valid_subject_license_named["subjects"] = json!([{
        "subjectId":"license",
        "entitlements":[{
            "name":"subject.feature",
            "scope":{"kind":"subject","subjectId":"license"},
            "quantity":1
        }]
    }]);
    assert!(validate_license_payload_v1(&valid_subject_license_named, None).is_ok());

    let mut overlap = base_payload();
    overlap["entitlements"] = json!([{
        "name":"feature.export","scope":{"kind":"license"},"value":true
    }]);
    overlap["subjects"][0]["entitlements"] = json!([{
        "name":"feature.export",
        "scope":{"kind":"subject","subjectId":"subject-001"},
        "value":false
    }]);
    assert!(matches!(
        validate_license_payload_v1(&overlap, None),
        Err(CoreValidationError::Policy(_))
    ));
}

#[test]
fn enforces_safe_integer_json_values_and_configured_string_bounds() {
    let mut decimal = base_payload();
    decimal["extensions"] = json!([{
        "namespace":"publisher.example",
        "critical":false,
        "value":{"decimal":1.5}
    }]);
    assert!(validate_license_payload_v1(&decimal, None).is_err());

    let mut long_value = base_payload();
    long_value["extensions"] = json!([{
        "namespace":"publisher.example",
        "critical":false,
        "value":{"note":"a".repeat(100)}
    }]);
    let limits = LicenseLimitsOverrides {
        max_metadata_string_bytes: Some(64),
        ..LicenseLimitsOverrides::default()
    };
    assert!(validate_license_payload_v1(&long_value, Some(&limits)).is_err());
}

#[test]
fn validates_constraints_device_binding_and_extension_contracts() {
    let mut valid = base_payload();
    valid["constraints"] = json!([
        {"type":"max-devices","maximum":5,"subjectId":"subject-001"},
        {"type":"minimum-version","version":"1.2.0"},
        {"type":"maximum-version","version":"9.9.9"},
        {"type":"region-allowlist","regions":["PH","SG"]},
        {"type":"custom","namespace":"publisher.example","value":{"mode":"strict"}}
    ]);
    valid["deviceBindingPolicy"] = json!({
        "mode":"registered-key",
        "required":true,
        "allowedFingerprints":["device-fingerprint"]
    });
    valid["extensions"] = json!([{
        "namespace":"publisher.example.policy",
        "critical":true,
        "value":{"enabled":true}
    }]);
    assert!(validate_license_payload_v1(&valid, None).is_ok());

    let mut optional_device = base_payload();
    optional_device["deviceBindingPolicy"] = json!({
        "mode":"registered-key",
        "required":false
    });
    assert!(validate_license_payload_v1(&optional_device, None).is_err());

    let mut duplicate_extensions = base_payload();
    duplicate_extensions["extensions"] = json!([
        {"namespace":"publisher.example","critical":false,"value":1},
        {"namespace":"publisher.example","critical":true,"value":2}
    ]);
    assert!(validate_license_payload_v1(&duplicate_extensions, None).is_err());

    let mut invalid_critical = base_payload();
    invalid_critical["extensions"] = json!([{
        "namespace":"publisher.example","critical":"yes","value":1
    }]);
    assert!(validate_license_payload_v1(&invalid_critical, None).is_err());
}

#[test]
fn rejects_duplicate_subject_entitlement_names_and_invalid_public_key_descriptors() {
    let mut duplicate = base_payload();
    duplicate["subjects"][0]["entitlements"] = json!([
        {"name":"feature.one","scope":{"kind":"subject","subjectId":"subject-001"}},
        {"name":"feature.one","scope":{"kind":"subject","subjectId":"subject-001"}}
    ]);
    assert!(validate_license_payload_v1(&duplicate, None).is_err());

    let mut invalid_key = base_payload();
    invalid_key["subjects"][0]["keyBindings"] =
        json!([valid_key_binding("fp-a", "YWJj")]);
    invalid_key["subjects"][0]["keyBindings"][0]["keys"][0]["encoding"] =
        json!("base64");
    assert!(validate_license_payload_v1(&invalid_key, None).is_err());

    let mut missing_public_bytes = base_payload();
    missing_public_bytes["subjects"][0]["keyBindings"] = json!([{
        "fingerprint":"fp-a",
        "keys":[{
            "keyId":"recipient-ed25519",
            "algorithmId":"classic:ed25519",
            "encoding":"base64url"
        }]
    }]);
    assert!(validate_license_payload_v1(&missing_public_bytes, None).is_err());
}

#[test]
fn validates_revocation_url_scheme_and_authority() {
    let mut uppercase_scheme = base_payload();
    uppercase_scheme["revocation"] = json!({
        "revocationId":"revocation-001",
        "statusUrl":"HTTPS://example.com/status"
    });
    assert!(validate_license_payload_v1(&uppercase_scheme, None).is_ok());

    let mut invalid_port = base_payload();
    invalid_port["revocation"] = json!({
        "revocationId":"revocation-001",
        "statusUrl":"https://example.com:not-a-port/status"
    });
    assert!(validate_license_payload_v1(&invalid_port, None).is_err());
}

#[test]
fn rejects_self_relationships_duplicate_relationship_targets_and_bad_constraints() {
    let mut self_relation = base_payload();
    self_relation["relationships"] = json!([{
        "kind":"supersedes","licenseId":"license-001"
    }]);
    assert!(validate_license_payload_v1(&self_relation, None).is_err());

    let mut duplicate = base_payload();
    duplicate["relationships"] = json!([
        {"kind":"supersedes","licenseId":"license-old"},
        {"kind":"revokes","licenseId":"license-old"}
    ]);
    assert!(validate_license_payload_v1(&duplicate, None).is_err());

    let mut unknown_subject_constraint = base_payload();
    unknown_subject_constraint["constraints"] = json!([{
        "type":"max-devices","maximum":2,"subjectId":"not-a-subject"
    }]);
    assert!(validate_license_payload_v1(&unknown_subject_constraint, None).is_err());
}
