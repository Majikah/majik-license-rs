use ciborium::value::Value as CborValue;
use majik_license::core::errors::MajikLicenseConfigurationError;
use majik_license::core::model::VersionedLicenseDocumentModel;
use majik_license::protocol::{
    MajikLicenseProtocolDispatcher, ProtocolError, ProtocolHandler, ProtocolModelContext,
    ProtocolVersionDescriptor,
};
use serde_json::Value;
use std::sync::{Arc, Mutex};

struct TestHandler {
    protocol: u64,
    schemas: Arc<Mutex<Vec<u64>>>,
    containers: Vec<u64>,
}
impl TestHandler {
    fn new(protocol: u64, schemas: Vec<u64>, containers: Vec<u64>) -> Self {
        Self {
            protocol,
            schemas: Arc::new(Mutex::new(schemas)),
            containers,
        }
    }
}
impl ProtocolHandler for TestHandler {
    fn protocol_version(&self) -> u64 {
        self.protocol
    }
    fn supported_payload_schema_versions(&self) -> Vec<u64> {
        self.schemas.lock().unwrap().clone()
    }
    fn supported_container_versions(&self) -> Vec<u64> {
        self.containers.clone()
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
        Ok(vec![self.protocol as u8])
    }
    fn decode_wire_document(
        &self,
        _input: CborValue,
        _limits: majik_license::core::limits::LicenseLimits,
    ) -> Result<Value, ProtocolError> {
        Err(MajikLicenseConfigurationError::new("wire decode is not part of this test").into())
    }
    fn create_model(
        &self,
        _input: &Value,
        _context: &ProtocolModelContext,
    ) -> Result<Box<dyn VersionedLicenseDocumentModel>, ProtocolError> {
        Err(MajikLicenseConfigurationError::new("model creation is not part of this test").into())
    }
}
fn descriptor(protocol: u64, schema: u64, container: u64) -> ProtocolVersionDescriptor {
    ProtocolVersionDescriptor {
        protocol_version: protocol,
        payload_schema_version: schema,
        container_version: container,
    }
}
#[test]
fn dispatcher_resolves_only_the_exact_registered_version_tuple() {
    let dispatcher = MajikLicenseProtocolDispatcher::new(vec![
        Arc::new(TestHandler::new(1, vec![1], vec![1])),
        Arc::new(TestHandler::new(2, vec![2], vec![2])),
    ])
    .unwrap();
    assert_eq!(
        dispatcher
            .require(descriptor(1, 1, 1))
            .unwrap()
            .protocol_version(),
        1
    );
    assert_eq!(
        dispatcher
            .require(descriptor(2, 2, 2))
            .unwrap()
            .protocol_version(),
        2
    );
    assert!(matches!(
        dispatcher.require(descriptor(1, 2, 1)),
        Err(ProtocolError::UnsupportedVersion(_))
    ));
    assert!(matches!(
        dispatcher.require(descriptor(1, 1, 2)),
        Err(ProtocolError::UnsupportedVersion(_))
    ));
    assert!(matches!(
        dispatcher.require(descriptor(3, 1, 1)),
        Err(ProtocolError::UnsupportedVersion(_))
    ));
}
#[test]
fn dispatcher_rejects_duplicate_and_invalid_handler_registrations() {
    let duplicate = Arc::new(TestHandler::new(1, vec![1], vec![1]));
    assert!(matches!(
        MajikLicenseProtocolDispatcher::new(vec![duplicate.clone(), duplicate]),
        Err(ProtocolError::Input(_))
    ));
    assert!(
        MajikLicenseProtocolDispatcher::new(vec![Arc::new(TestHandler::new(0, vec![1], vec![1]))])
            .is_err()
    );
    assert!(
        MajikLicenseProtocolDispatcher::new(vec![Arc::new(TestHandler::new(1, vec![], vec![1]))])
            .is_err()
    );
    assert!(
        MajikLicenseProtocolDispatcher::new(vec![Arc::new(TestHandler::new(
            1,
            vec![1, 1],
            vec![1]
        ))])
        .is_err()
    );
    assert!(
        MajikLicenseProtocolDispatcher::new(vec![Arc::new(TestHandler::new(
            1,
            vec![1],
            vec![1, 1]
        ))])
        .is_err()
    );
}
#[test]
fn dispatcher_snapshots_supported_version_declarations_at_registration() {
    let handler = Arc::new(TestHandler::new(1, vec![1], vec![1]));
    let dispatcher = MajikLicenseProtocolDispatcher::new(vec![handler.clone()]).unwrap();
    handler.schemas.lock().unwrap().push(2);
    assert!(dispatcher.require(descriptor(1, 1, 1)).is_ok());
    assert!(matches!(
        dispatcher.require(descriptor(1, 2, 1)),
        Err(ProtocolError::UnsupportedVersion(_))
    ));
    assert_eq!(dispatcher.registered_protocol_versions(), vec![1]);
}

#[test]
fn default_wire_decoder_handles_json_compatible_cbor_values_and_rejects_bytes() {
    let handler = TestHandler::new(9, vec![1], vec![1]);
    let decoded = handler
        .decode_wire_document(
            CborValue::Map(vec![
                (
                    CborValue::Text("name".to_owned()),
                    CborValue::Text("future".to_owned()),
                ),
                (CborValue::Text("enabled".to_owned()), CborValue::Bool(true)),
            ]),
            majik_license::core::limits::DEFAULT_LICENSE_LIMITS,
        )
        .unwrap();
    assert_eq!(decoded, serde_json::json!({"name":"future","enabled":true}));

    assert!(handler
        .decode_wire_document(
            CborValue::Bytes(vec![1, 2, 3]),
            majik_license::core::limits::DEFAULT_LICENSE_LIMITS,
        )
        .is_err());

    assert!(handler
        .encode_wire_document(
            &serde_json::json!({"constructor": "blocked"}),
            majik_license::core::limits::DEFAULT_LICENSE_LIMITS,
        )
        .is_err());
    assert!(handler
        .encode_wire_document(
            &serde_json::json!({"quantity": 1.5}),
            majik_license::core::limits::DEFAULT_LICENSE_LIMITS,
        )
        .is_err());
}
