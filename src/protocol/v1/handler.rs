//! Concrete V1 handler binding validation, wire mapping, canonicalization, and models.
use crate::core::cbor::DeterministicCborCodec;
use crate::core::limits::LicenseLimits;
use crate::core::model::{MajikLicense, VersionedLicenseDocumentModel};
use crate::core::validation::document::validate_license_document_v1_with_limits;
use crate::core::validation::payload::validate_license_payload_v1_with_limits;
use crate::protocol::error::ProtocolError;
use crate::protocol::handler::{ProtocolHandler, ProtocolModelContext, V1PayloadCanonicalizer};
use crate::protocol::v1::canonical::DeterministicCborV1PayloadCanonicalizer;
use crate::protocol::v1::wire::MajikLicenseV1WireMapper;
use ciborium::value::Value as CborValue;
use serde_json::Value;
use std::sync::Arc;

/// MJKLIC V1 supports protocol 1, payload schema 1, and container 1.
pub struct MajikLicenseV1Handler {
    canonicalizer: Arc<dyn V1PayloadCanonicalizer>,
}
impl MajikLicenseV1Handler {
    pub fn new(cbor: Arc<dyn DeterministicCborCodec>) -> Self {
        Self {
            canonicalizer: Arc::new(DeterministicCborV1PayloadCanonicalizer::new(cbor)),
        }
    }
    pub fn with_canonicalizer(canonicalizer: Arc<dyn V1PayloadCanonicalizer>) -> Self {
        Self { canonicalizer }
    }
}
impl ProtocolHandler for MajikLicenseV1Handler {
    fn protocol_version(&self) -> u64 {
        1
    }
    fn supported_payload_schema_versions(&self) -> Vec<u64> {
        vec![1]
    }
    fn supported_container_versions(&self) -> Vec<u64> {
        vec![1]
    }

    fn validate_payload(
        &self,
        input: &Value,
        limits: LicenseLimits,
    ) -> Result<Value, ProtocolError> {
        let payload = validate_license_payload_v1_with_limits(input, &limits)?;
        serde_json::to_value(payload).map_err(|e| {
            crate::core::errors::MajikLicenseInputError::new(format!(
                "Payload normalization failed: {e}"
            ))
            .into()
        })
    }
    fn validate_document(
        &self,
        input: &Value,
        limits: LicenseLimits,
    ) -> Result<Value, ProtocolError> {
        let document = validate_license_document_v1_with_limits(input, &limits)?;
        serde_json::to_value(document).map_err(|e| {
            crate::core::errors::MajikLicenseInputError::new(format!(
                "Document normalization failed: {e}"
            ))
            .into()
        })
    }
    fn canonicalize_payload(
        &self,
        input: &Value,
        limits: LicenseLimits,
    ) -> Result<Vec<u8>, ProtocolError> {
        self.canonicalizer.encode(input, limits)
    }
    fn decode_wire_document(
        &self,
        input: CborValue,
        limits: LicenseLimits,
    ) -> Result<Value, ProtocolError> {
        let document = MajikLicenseV1WireMapper::new()
            .document_from_wire_with_resolved_limits(input, limits)?;
        serde_json::to_value(document).map_err(|e| {
            crate::core::errors::MajikLicenseParseError::new(format!(
                "V1 wire document normalization failed: {e}"
            ))
            .into()
        })
    }
    fn encode_wire_document(
        &self,
        input: &Value,
        limits: LicenseLimits,
    ) -> Result<CborValue, ProtocolError> {
        let document = validate_license_document_v1_with_limits(input, &limits)?;
        Ok(MajikLicenseV1WireMapper::new().document_to_wire(&document)?)
    }
    fn create_model(
        &self,
        input: &Value,
        context: &ProtocolModelContext,
    ) -> Result<Box<dyn VersionedLicenseDocumentModel>, ProtocolError> {
        Ok(Box::new(MajikLicense::from_document_with_resolved_limits(
            input,
            context.limits,
        )?))
    }
}
