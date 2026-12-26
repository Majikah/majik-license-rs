//! V1 draft construction, document parsing, and serialization.
use crate::core::cbor::{CborDecodeOptions, CborMapKeys, CborProfile, MJKLIC_V1_CBOR_OPTIONS};
use crate::core::errors::{
    MajikLicenseInputError, MajikLicenseLimitError, MajikLicenseParseError,
    MajikLicenseUnsupportedVersionError,
};
use crate::core::limits::{resolve_license_limits, LicenseLimits};
use crate::core::model::{MajikLicense, MajikLicenseDraft};
use crate::core::types::document::MjklicDocumentV1;
use crate::core::validation::error::CoreValidationError;
use crate::factory::types::{FactoryOptions, LicenseDocumentCodecs, SerializationFormat};
use crate::protocol::descriptor::ProtocolVersionDescriptor;
use crate::protocol::error::ProtocolError;
use crate::protocol::v1::wire::MajikLicenseV1WireMapper;
use crate::serialization::json::StrictJsonDecodeOptions;
use serde_json::Value;

#[derive(Clone)]
/// Data and configuration for majik license factory.
pub struct MajikLicenseFactory {
    codecs: LicenseDocumentCodecs,
    limits: LicenseLimits,
    wire_mapper: MajikLicenseV1WireMapper,
}
impl MajikLicenseFactory {
    /// Create or configure new using the supplied inputs.
    pub fn new(codecs: LicenseDocumentCodecs) -> Result<Self, ProtocolError> {
        Self::with_options(codecs, FactoryOptions::default())
    }
    /// Create or configure with options using the supplied inputs.
    pub fn with_options(
        codecs: LicenseDocumentCodecs,
        options: FactoryOptions,
    ) -> Result<Self, ProtocolError> {
        let limits = resolve_license_limits(options.limits.as_ref())?;
        Ok(Self {
            codecs,
            limits,
            wire_mapper: MajikLicenseV1WireMapper::new(),
        })
    }
    /// Perform limits and return a typed result or error.
    pub const fn limits(&self) -> LicenseLimits {
        self.limits
    }
    /// Perform create draft using validated input and host providers.
    pub fn create_draft(&self, input: &Value) -> Result<MajikLicenseDraft, CoreValidationError> {
        MajikLicenseDraft::create_with_resolved_limits(input, self.limits)
    }
    /// Perform create single user license draft using validated input and host providers.
    pub fn create_single_user_license_draft(
        &self,
        input: &Value,
    ) -> Result<MajikLicenseDraft, CoreValidationError> {
        let mut claims = input.as_object().cloned().ok_or_else(|| {
            crate::core::validation::error::invalid_input("singleUserLicense must be an object")
        })?;
        let subject = claims.remove("subject").ok_or_else(|| {
            crate::core::validation::error::invalid_input("singleUserLicense.subject is required")
        })?;
        claims.insert("schema".into(), Value::String("MJKLIC-PAYLOAD".into()));
        claims.insert("schemaVersion".into(), Value::from(1));
        claims.insert("subjects".into(), Value::Array(vec![subject]));
        self.create_draft(&Value::Object(claims))
    }
    /// Perform create multi user license draft using validated input and host providers.
    pub fn create_multi_user_license_draft(
        &self,
        input: &Value,
    ) -> Result<MajikLicenseDraft, CoreValidationError> {
        let mut claims = input.as_object().cloned().ok_or_else(|| {
            crate::core::validation::error::invalid_input("multiUserLicense must be an object")
        })?;
        let subjects = claims
            .remove("subjects")
            .and_then(|v| v.as_array().cloned())
            .ok_or_else(|| {
                crate::core::validation::error::invalid_input(
                    "multiUserLicense.subjects must be an array",
                )
            })?;
        if subjects.len() < 2 {
            return Err(crate::core::validation::error::invalid_input(
                "Multi-user license options must include at least two subjects",
            ));
        }
        claims.insert("schema".into(), Value::String("MJKLIC-PAYLOAD".into()));
        claims.insert("schemaVersion".into(), Value::from(1));
        claims.insert("subjects".into(), Value::Array(subjects));
        self.create_draft(&Value::Object(claims))
    }
    /// Perform create perpetual license draft using validated input and host providers.
    pub fn create_perpetual_license_draft(
        &self,
        input: &Value,
    ) -> Result<MajikLicenseDraft, CoreValidationError> {
        let mut claims = input.as_object().cloned().ok_or_else(|| {
            crate::core::validation::error::invalid_input("perpetualLicense must be an object")
        })?;
        let validity = claims
            .get("validity")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                crate::core::validation::error::invalid_input(
                    "perpetualLicense.validity must be an object",
                )
            })?;
        if validity.contains_key("expiresAt") {
            return Err(crate::core::validation::error::invalid_input(
                "Perpetual license validity must not include expiresAt",
            ));
        }
        claims.insert("schema".into(), Value::String("MJKLIC-PAYLOAD".into()));
        claims.insert("schemaVersion".into(), Value::from(1));
        self.create_draft(&Value::Object(claims))
    }
    /// Perform from json and return a typed result or error.
    pub fn from_json(&self, input: &Value) -> Result<MajikLicense, CoreValidationError> {
        MajikLicense::from_document_with_resolved_limits(input, self.limits)
    }
    /// Read and validate parse json, rejecting malformed or unsupported input.
    pub fn parse_json(&self, input: &str) -> Result<MajikLicense, ProtocolError> {
        if input.is_empty() {
            return Err(MajikLicenseParseError::new("JSON input must not be empty").into());
        }
        if input.len() > self.limits.max_document_bytes() {
            return Err(MajikLicenseLimitError::new(
                "JSON document exceeds the configured size limit",
            )
            .into());
        }
        let decoded = self
            .codecs
            .json
            .decode(input, StrictJsonDecodeOptions::required(self.limits))?;
        require_v1(ProtocolVersionDescriptor::from_document(&decoded)?)?;
        self.from_json(&decoded).map_err(ProtocolError::from)
    }
    /// Read and validate parse cbor, rejecting malformed or unsupported input.
    pub fn parse_cbor(&self, input: &[u8]) -> Result<MajikLicense, ProtocolError> {
        if input.is_empty() {
            return Err(MajikLicenseParseError::new("CBOR document must not be empty").into());
        }
        if input.len() > self.limits.max_document_bytes() {
            return Err(MajikLicenseLimitError::new(
                "CBOR document exceeds the configured size limit",
            )
            .into());
        }
        let decoded = self.codecs.cbor.decode(
            input,
            CborDecodeOptions {
                limits: self.limits,
                profile: CborProfile::Rfc8949CoreDeterministic,
                require_deterministic: true,
                allow_tags: false,
                allow_indefinite_lengths: false,
                map_keys: CborMapKeys::TextOnly,
                reject_duplicate_map_keys: true,
                reject_trailing_data: true,
            },
        )?;
        require_v1(ProtocolVersionDescriptor::from_cbor_document(&decoded)?)?;
        let document = self
            .wire_mapper
            .document_from_wire_with_resolved_limits(decoded, self.limits)?;
        let value = serde_json::to_value(document).map_err(|e| {
            MajikLicenseParseError::new(format!("MJKLIC document normalization failed: {e}"))
        })?;
        self.from_json(&value).map_err(ProtocolError::from)
    }
    /// Read and validate parse, rejecting malformed or unsupported input.
    pub fn parse(
        &self,
        input: &[u8],
        format: SerializationFormat,
    ) -> Result<MajikLicense, ProtocolError> {
        match format {
            SerializationFormat::Cbor | SerializationFormat::Mjklic => self.parse_cbor(input),
        }
    }
    /// Perform to cbor and return a typed result or error.
    pub fn to_cbor(&self, license: &MajikLicense) -> Result<Vec<u8>, ProtocolError> {
        let wire = self.wire_mapper.document_to_wire(&license.to_json())?;
        let bytes = self.codecs.cbor.encode(&wire, MJKLIC_V1_CBOR_OPTIONS)?;
        if bytes.is_empty() || bytes.len() > self.limits.max_document_bytes() {
            return Err(MajikLicenseLimitError::new(
                "Encoded MJKLIC document exceeds the configured document-size limit",
            )
            .into());
        }
        Ok(bytes)
    }
    /// Perform stringify json and return a typed result or error.
    pub fn stringify_json(&self, license: &MajikLicense) -> Result<String, ProtocolError> {
        let document = serde_json::to_value(license.to_json()).map_err(|e| {
            MajikLicenseInputError::new(format!("Document serialization failed: {e}"))
        })?;
        let text = self.codecs.json.encode(&document)?;
        if text.len() > self.limits.max_document_bytes() {
            return Err(MajikLicenseLimitError::new(
                "Encoded JSON document exceeds the configured document-size limit",
            )
            .into());
        }
        Ok(text)
    }
    /// Perform to document and return a typed result or error.
    pub fn to_document(&self, input: &Value) -> Result<MjklicDocumentV1, CoreValidationError> {
        Ok(self.from_json(input)?.to_json())
    }
}
fn require_v1(descriptor: ProtocolVersionDescriptor) -> Result<(), ProtocolError> {
    if descriptor != ProtocolVersionDescriptor::V1 {
        return Err(MajikLicenseUnsupportedVersionError::new(
            "The V1 factory cannot parse an unsupported protocol/schema/container version tuple",
        )
        .into());
    }
    Ok(())
}
