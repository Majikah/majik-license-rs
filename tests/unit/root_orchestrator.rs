use crate::phase4_fixture::pending_document;
use majik_license::core::model::types::VersionedLicenseDocumentModel;
use majik_license::core::schema::SchemaVersionDescriptor;
use majik_license::majik_license::{MajikLicense, MajikLicenseOptions};
use majik_license::protocol::{ProtocolError, ProtocolHandler, ProtocolModelContext};
use serde_json::{json, Value};
use std::any::Any;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

struct FutureModel {
    descriptor: SchemaVersionDescriptor,
    document: Value,
}
impl VersionedLicenseDocumentModel for FutureModel {
    fn protocol_descriptor(&self) -> SchemaVersionDescriptor {
        self.descriptor
    }
    fn to_json_value(&self) -> Result<Value, serde_json::Error> {
        Ok(self.document.clone())
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}
struct FutureHandler {
    calls: Arc<AtomicUsize>,
    model_descriptor: SchemaVersionDescriptor,
}
impl ProtocolHandler for FutureHandler {
    fn protocol_version(&self) -> u64 {
        2
    }
    fn supported_payload_schema_versions(&self) -> Vec<u64> {
        vec![2]
    }
    fn supported_container_versions(&self) -> Vec<u64> {
        vec![2]
    }
    fn validate_payload(
        &self,
        input: &Value,
        _limits: majik_license::core::limits::LicenseLimits,
    ) -> Result<Value, ProtocolError> {
        Ok(input.clone())
    }
    fn validate_document(
        &self,
        input: &Value,
        _limits: majik_license::core::limits::LicenseLimits,
    ) -> Result<Value, ProtocolError> {
        Ok(input.clone())
    }
    fn canonicalize_payload(
        &self,
        _input: &Value,
        _limits: majik_license::core::limits::LicenseLimits,
    ) -> Result<Vec<u8>, ProtocolError> {
        Ok(vec![2])
    }
    fn create_model(
        &self,
        input: &Value,
        _context: &ProtocolModelContext,
    ) -> Result<Box<dyn VersionedLicenseDocumentModel>, ProtocolError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(FutureModel {
            descriptor: self.model_descriptor,
            document: input.clone(),
        }))
    }
}
#[test]
fn root_facade_defaults_to_v1_and_round_trips_document_representations() {
    let root = MajikLicense::with_default_codecs().unwrap();
    let source = pending_document();
    assert_eq!(root.current_protocol_version(), 1);
    assert_eq!(MajikLicense::get_protocol_version(&source).unwrap(), 1);
    let model = root.from_json(&source).unwrap();
    assert_eq!(
        model.protocol_descriptor(),
        SchemaVersionDescriptor {
            protocol_version: 1,
            payload_schema_version: 1,
            container_version: 1
        }
    );
    assert_eq!(
        MajikLicense::get_model_protocol_version(model.as_ref()).unwrap(),
        1
    );
    assert!(model
        .as_any()
        .is::<majik_license::core::model::MajikLicense>());
    let json = serde_json::to_string(&source).unwrap();
    assert_eq!(
        root.parse_json(&json)
            .unwrap()
            .protocol_descriptor()
            .protocol_version,
        1
    );
    let typed = root.v1.from_json(&source).unwrap();
    let bytes = root.factory().to_cbor(&typed).unwrap();
    assert_eq!(
        root.from_cbor(&bytes)
            .unwrap()
            .protocol_descriptor()
            .protocol_version,
        1
    );
    let decoded = root
        .deserialize(majik_license::core::types::document::LicenseDocumentInput::Json(source))
        .unwrap();
    assert_eq!(decoded.protocol_descriptor().protocol_version, 1);
}
#[test]
fn root_routes_future_protocols_and_rejects_tuple_mismatch_without_fallback() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut options = MajikLicenseOptions::default();
    options
        .additional_protocol_handlers
        .push(Arc::new(FutureHandler {
            calls: calls.clone(),
            model_descriptor: SchemaVersionDescriptor {
                protocol_version: 2,
                payload_schema_version: 2,
                container_version: 2,
            },
        }));
    let root = MajikLicense::new(options).unwrap();
    let future = json!({"format":"MJKLIC","protocolVersion":2,"containerVersion":2,"payload":{"schemaVersion":2}});
    assert_eq!(
        root.from_json(&future)
            .unwrap()
            .protocol_descriptor()
            .protocol_version,
        2
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let mismatch = json!({"format":"MJKLIC","protocolVersion":1,"containerVersion":1,"payload":{"schemaVersion":2}});
    assert!(matches!(
        root.from_json(&mismatch),
        Err(ProtocolError::UnsupportedVersion(_))
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}
#[test]
fn root_rejects_untrusted_extra_descriptor_metadata() {
    let root = MajikLicense::with_default_codecs().unwrap();
    let mut document = pending_document();
    document["protocolDescriptor"] =
        json!({"protocolVersion":2,"payloadSchemaVersion":2,"containerVersion":2});
    assert!(root.from_json(&document).is_err());
}

#[test]
fn root_rejects_a_handler_model_with_a_mismatched_version_tuple() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut options = MajikLicenseOptions::default();
    options
        .additional_protocol_handlers
        .push(Arc::new(FutureHandler {
            calls: calls.clone(),
            model_descriptor: SchemaVersionDescriptor {
                protocol_version: 2,
                payload_schema_version: 1,
                container_version: 2,
            },
        }));
    let root = MajikLicense::new(options).unwrap();
    let document = json!({"format":"MJKLIC","protocolVersion":2,"containerVersion":2,"payload":{"schemaVersion":2}});
    assert!(matches!(
        root.from_json(&document),
        Err(ProtocolError::Configuration(_))
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn root_exposes_v1_draft_profiles_at_the_default_sdk_level() {
    let root = MajikLicense::with_default_codecs().unwrap();
    let single = crate::phase4_fixture::draft_claims("root-single");
    let mut single = single;
    single
        .as_object_mut()
        .unwrap()
        .insert("subject".into(), json!({"subjectId":"subject-root"}));
    let draft = root.create_single_user_license_draft(&single).unwrap();
    assert_eq!(draft.payload().subjects.len(), 1);
    assert_eq!(draft.payload().subjects[0].subject_id, "subject-root");
}

struct FixedCanonicalizer;
impl majik_license::protocol::V1PayloadCanonicalizer for FixedCanonicalizer {
    fn encode(
        &self,
        _input: &Value,
        _limits: majik_license::core::limits::LicenseLimits,
    ) -> Result<Vec<u8>, ProtocolError> {
        Ok(vec![0x42])
    }
}
#[test]
fn root_accepts_a_custom_v1_canonicalizer() {
    let options = MajikLicenseOptions {
        v1_canonicalizer: Some(Arc::new(FixedCanonicalizer)),
        ..MajikLicenseOptions::default()
    };
    let root = MajikLicense::new(options).unwrap();
    let payload = pending_document()["payload"].clone();
    assert_eq!(
        root.v1
            .handler
            .canonicalize_payload(
                &payload,
                majik_license::core::limits::DEFAULT_LICENSE_LIMITS
            )
            .unwrap(),
        vec![0x42]
    );
}
