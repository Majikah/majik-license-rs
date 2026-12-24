use majik_license::core::limits::LicenseLimitsOverrides;
use majik_license::core::validation::validate_license_metadata;
use serde_json::{json, Value};

fn base_metadata() -> Value {
    json!({
        "software":{
            "name":"Majik Suite",
            "version":"4.2.0",
            "websiteUrl":"https://example.com/software"
        },
        "issuer":{
            "name":"Example Publisher",
            "websiteUrl":"https://example.com",
            "supportUrl":"https://example.com/support"
        },
        "application":{
            "name":"Majik Desktop",
            "identifier":"com.example.desktop",
            "iconUrl":"https://cdn.example.com/icon.png"
        },
        "platform":{
            "name":"Windows",
            "version":"11",
            "architecture":"x64"
        },
        "description":"Display-only publisher information",
        "com.example.licenseTier":"professional"
    })
}

#[test]
fn requires_core_display_sections_and_all_required_names() {
    let minimal = json!({
        "software":{"name":"Software"},
        "issuer":{"name":"Publisher"},
        "application":{"name":"Application"}
    });
    assert!(validate_license_metadata(&minimal, None).is_ok());

    let missing_application = json!({
        "software":{"name":"Software"},
        "issuer":{"name":"Publisher"}
    });
    assert!(validate_license_metadata(&missing_application, None).is_err());

    let missing_platform_name = json!({
        "software":{"name":"Software"},
        "issuer":{"name":"Publisher"},
        "application":{"name":"Application"},
        "platform":{"version":"1"}
    });
    assert!(validate_license_metadata(&missing_platform_name, None).is_err());
}

#[test]
fn validates_http_urls_without_credentials_or_other_schemes() {
    let mut bad_scheme = base_metadata();
    bad_scheme["software"]["websiteUrl"] = json!("javascript:alert(1)");
    assert!(validate_license_metadata(&bad_scheme, None).is_err());

    let mut credentials = base_metadata();
    credentials["issuer"]["supportUrl"] =
        json!("https://user:password@example.com/help");
    assert!(validate_license_metadata(&credentials, None).is_err());

    let mut malformed_port = base_metadata();
    malformed_port["software"]["websiteUrl"] = json!("https://example.com:not-a-port/help");
    assert!(validate_license_metadata(&malformed_port, None).is_err());
}

#[test]
fn rejects_unsafe_numbers_reserved_keys_and_secret_bearing_custom_fields() {
    let mut decimal = base_metadata();
    decimal["com.example.score"] = json!(1.5);
    assert!(validate_license_metadata(&decimal, None).is_err());

    for key in [
        "privateKey",
        "access_token",
        "com.example.refreshToken",
        "api_secret",
        "constructor",
    ] {
        let mut invalid = base_metadata();
        invalid[key] = json!("not-allowed");
        assert!(validate_license_metadata(&invalid, None).is_err(), "{key}");
    }
}

#[test]
fn enforces_custom_field_node_depth_and_aggregate_byte_limits() {
    let mut metadata = base_metadata();
    metadata["com.example.second"] = json!("two");
    let extensions = LicenseLimitsOverrides {
        max_extensions: Some(1),
        ..LicenseLimitsOverrides::default()
    };
    assert!(validate_license_metadata(&metadata, Some(&extensions)).is_err());

    let nodes = LicenseLimitsOverrides {
        max_nodes: Some(4),
        ..LicenseLimitsOverrides::default()
    };
    assert!(validate_license_metadata(&metadata, Some(&nodes)).is_err());

    let depth = LicenseLimitsOverrides {
        max_nesting_depth: Some(1),
        ..LicenseLimitsOverrides::default()
    };
    assert!(validate_license_metadata(&metadata, Some(&depth)).is_err());

    let strings = LicenseLimitsOverrides {
        max_metadata_string_bytes: Some(8),
        ..LicenseLimitsOverrides::default()
    };
    assert!(validate_license_metadata(&metadata, Some(&strings)).is_err());

    let bytes = LicenseLimitsOverrides {
        max_document_bytes: Some(10),
        ..LicenseLimitsOverrides::default()
    };
    assert!(validate_license_metadata(&metadata, Some(&bytes)).is_err());
}

#[test]
fn snapshots_flattened_custom_metadata_and_does_not_retain_mutable_input() {
    let mut source = base_metadata();
    source["com.example.custom"] = json!({"labels":["one","two"]});
    let validated = validate_license_metadata(&source, None).unwrap();

    source["software"]["name"] = json!("Changed");
    source["com.example.custom"]["labels"][0] = json!("changed");

    assert_eq!(validated.software.name, "Majik Suite");
    assert_eq!(
        validated.custom_fields["com.example.custom"]["labels"][0],
        json!("one")
    );
    assert_eq!(
        validated.custom_fields["com.example.custom"]["labels"][1],
        json!("two")
    );
}
