use majik_license::core::schema::{SchemaVersionDescriptor, VersionedSchema};
use serde_json::{json, Value};

struct TextSchema;

impl VersionedSchema<String> for TextSchema {
    type Error = &'static str;

    fn version(&self) -> u64 {
        1
    }

    fn validate(&self, input: &Value) -> Result<String, Self::Error> {
        input
            .as_str()
            .map(str::to_owned)
            .ok_or("expected a JSON string")
    }
}

#[test]
fn schema_version_descriptor_uses_camel_case_fields() {
    let descriptor = SchemaVersionDescriptor {
        protocol_version: 1,
        payload_schema_version: 1,
        container_version: 1,
    };

    assert_eq!(
        serde_json::to_value(descriptor).unwrap(),
        json!({
            "protocolVersion": 1,
            "payloadSchemaVersion": 1,
            "containerVersion": 1
        })
    );
}

#[test]
fn versioned_schema_exposes_version_and_validates_untrusted_json() {
    let schema = TextSchema;

    assert_eq!(schema.version(), 1);
    assert_eq!(schema.validate(&json!("valid")).unwrap(), "valid");
    assert_eq!(schema.validate(&json!(true)), Err("expected a JSON string"));
}
