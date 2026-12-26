//! Version-aware root SDK facade for MJKLIC document construction and parsing.
//!
//! The root selects a protocol handler from the declared version tuple before
//! protocol-specific wire decoding. Unsupported tuples fail closed; no older
//! handler is used as a fallback. Signing and issuer lifecycle methods are
//! intentionally outside this phase.

use crate::core::errors::{
    MajikLicenseConfigurationError, MajikLicenseInputError, MajikLicenseLimitError,
    MajikLicenseParseError,
};
use crate::core::limits::{resolve_license_limits, LicenseLimits, LicenseLimitsOverrides};
use crate::core::model::{MajikLicenseDraft, VersionedLicenseDocumentModel};
use crate::core::types::document::LicenseDocumentInput;
use crate::core::validation::error::CoreValidationError;
use crate::factory::{FactoryOptions, LicenseDocumentCodecs, MajikLicenseFactory};
use crate::protocol::v1::MajikLicenseV1Handler;
use crate::protocol::{
    MajikLicenseProtocolDispatcher, ProtocolError, ProtocolHandler, ProtocolModelContext,
    ProtocolVersionDescriptor, RegisteredProtocolHandler, V1PayloadCanonicalizer,
};
use crate::serialization::json::StrictJsonDecodeOptions;
use ciborium::value::Value as CborValue;
use serde_json::Value;
use std::sync::Arc;

/// Configuration for the root SDK, including codecs, limits, and protocol handlers.
#[derive(Default)]
pub struct MajikLicenseOptions {
    /// Value for `codecs` as defined by the MJKLIC V1 type.
    pub codecs: LicenseDocumentCodecs,
    /// Value for `limits` as defined by the MJKLIC V1 type.
    pub limits: Option<LicenseLimitsOverrides>,
    /// Value for `additional_protocol_handlers` as defined by the MJKLIC V1 type.
    pub additional_protocol_handlers: Vec<Arc<dyn ProtocolHandler>>,
    /// Optional replacement for the default V1 payload canonicalizer.
    pub v1_canonicalizer: Option<Arc<dyn V1PayloadCanonicalizer>>,
}

/// Explicit V1 construction and parsing facade.
#[derive(Clone)]
pub struct MajikLicenseV1Api {
    /// Value for `version` as defined by the MJKLIC V1 type.
    pub version: u64,
    /// Validated document factory used for parsing and serialization.
    pub factory: Arc<MajikLicenseFactory>,
    /// Value for `handler` as defined by the MJKLIC V1 type.
    pub handler: Arc<MajikLicenseV1Handler>,
}

impl MajikLicenseV1Api {
    /// Perform create draft using validated input and host providers.
    pub fn create_draft(&self, input: &Value) -> Result<MajikLicenseDraft, CoreValidationError> {
        self.factory.create_draft(input)
    }

    /// Perform create single user license draft using validated input and host providers.
    pub fn create_single_user_license_draft(
        &self,
        input: &Value,
    ) -> Result<MajikLicenseDraft, CoreValidationError> {
        self.factory.create_single_user_license_draft(input)
    }

    /// Perform create multi user license draft using validated input and host providers.
    pub fn create_multi_user_license_draft(
        &self,
        input: &Value,
    ) -> Result<MajikLicenseDraft, CoreValidationError> {
        self.factory.create_multi_user_license_draft(input)
    }

    /// Perform create perpetual license draft using validated input and host providers.
    pub fn create_perpetual_license_draft(
        &self,
        input: &Value,
    ) -> Result<MajikLicenseDraft, CoreValidationError> {
        self.factory.create_perpetual_license_draft(input)
    }

    /// Perform from json and return a typed result or error.
    pub fn from_json(
        &self,
        input: &Value,
    ) -> Result<crate::core::model::MajikLicense, CoreValidationError> {
        self.factory.from_json(input)
    }

    /// Read and validate parse json, rejecting malformed or unsupported input.
    pub fn parse_json(
        &self,
        input: &str,
    ) -> Result<crate::core::model::MajikLicense, ProtocolError> {
        self.factory.parse_json(input)
    }

    /// Read and validate parse cbor, rejecting malformed or unsupported input.
    pub fn parse_cbor(
        &self,
        input: &[u8],
    ) -> Result<crate::core::model::MajikLicense, ProtocolError> {
        self.factory.parse_cbor(input)
    }
}

/// Version-aware root SDK facade. V1 is registered automatically.
pub struct MajikLicense {
    limits: LicenseLimits,
    codecs: LicenseDocumentCodecs,
    dispatcher: MajikLicenseProtocolDispatcher,
    factory: Arc<MajikLicenseFactory>,
    /// Value for `v1` as defined by the MJKLIC V1 type.
    pub v1: MajikLicenseV1Api,
}

impl MajikLicense {
    /// Data and configuration for current protocol version.
    pub const CURRENT_PROTOCOL_VERSION: u64 = 1;

    /// Create or configure new using the supplied inputs.
    pub fn new(options: MajikLicenseOptions) -> Result<Self, ProtocolError> {
        let limits = resolve_license_limits(options.limits.as_ref())?;
        let factory = Arc::new(MajikLicenseFactory::with_options(
            options.codecs.clone(),
            FactoryOptions {
                limits: options.limits,
            },
        )?);

        let v1_handler = Arc::new(match options.v1_canonicalizer.clone() {
            Some(canonicalizer) => MajikLicenseV1Handler::with_canonicalizer(canonicalizer),
            None => MajikLicenseV1Handler::new(options.codecs.cbor.clone()),
        });
        let v1_handler_trait: Arc<dyn ProtocolHandler> = v1_handler.clone();

        let mut handlers = Vec::with_capacity(1 + options.additional_protocol_handlers.len());
        handlers.push(v1_handler_trait);
        handlers.extend(options.additional_protocol_handlers);

        let dispatcher = MajikLicenseProtocolDispatcher::new(handlers)?;
        let v1 = MajikLicenseV1Api {
            version: Self::CURRENT_PROTOCOL_VERSION,
            factory: factory.clone(),
            handler: v1_handler,
        };

        Ok(Self {
            limits,
            codecs: options.codecs,
            dispatcher,
            factory,
            v1,
        })
    }

    /// Create or configure with default codecs using the supplied inputs.
    pub fn with_default_codecs() -> Result<Self, ProtocolError> {
        Self::new(MajikLicenseOptions::default())
    }

    /// Perform current protocol version and return a typed result or error.
    pub const fn current_protocol_version(&self) -> u64 {
        Self::CURRENT_PROTOCOL_VERSION
    }

    /// Extract the declared tuple from an already-decoded document.
    pub fn get_protocol_descriptor(
        input: &Value,
    ) -> Result<ProtocolVersionDescriptor, ProtocolError> {
        ProtocolVersionDescriptor::from_document(input)
    }

    /// Resolve get protocol version from the independently configured context.
    pub fn get_protocol_version(input: &Value) -> Result<u64, ProtocolError> {
        Ok(Self::get_protocol_descriptor(input)?.protocol_version)
    }

    fn declared_model_descriptor(
        model: &dyn VersionedLicenseDocumentModel,
    ) -> Result<ProtocolVersionDescriptor, ProtocolError> {
        let descriptor = model.protocol_descriptor();
        ProtocolVersionDescriptor {
            protocol_version: descriptor.protocol_version,
            payload_schema_version: descriptor.payload_schema_version,
            container_version: descriptor.container_version,
        }
        .validate()
    }

    fn validate_model_snapshot(
        descriptor: ProtocolVersionDescriptor,
        document: Value,
    ) -> Result<Value, ProtocolError> {
        if Self::get_protocol_descriptor(&document)? != descriptor {
            return Err(MajikLicenseInputError::new(
                "Document model contents do not match its protocol descriptor",
            )
            .into());
        }
        Ok(document)
    }

    /// Read a model's immutable descriptor and verify it against its document snapshot.
    pub fn get_model_protocol_descriptor(
        model: &dyn VersionedLicenseDocumentModel,
    ) -> Result<ProtocolVersionDescriptor, ProtocolError> {
        let declared = Self::declared_model_descriptor(model)?;
        let document = model.to_json_value().map_err(|error| {
            MajikLicenseInputError::new(format!("Unable to inspect versioned model: {error}"))
        })?;
        Self::validate_model_snapshot(declared, document)?;
        Ok(declared)
    }

    /// Resolve get model protocol version from the independently configured context.
    pub fn get_model_protocol_version(
        model: &dyn VersionedLicenseDocumentModel,
    ) -> Result<u64, ProtocolError> {
        Ok(Self::get_model_protocol_descriptor(model)?.protocol_version)
    }

    /// Perform protocols and return a typed result or error.
    pub fn protocols(&self) -> &MajikLicenseProtocolDispatcher {
        &self.dispatcher
    }

    /// Perform factory and return a typed result or error.
    pub fn factory(&self) -> &Arc<MajikLicenseFactory> {
        &self.factory
    }

    /// Resolve resolve protocol from the independently configured context.
    pub fn resolve_protocol(
        &self,
        input: &Value,
    ) -> Result<&RegisteredProtocolHandler, ProtocolError> {
        self.dispatcher
            .require(Self::get_protocol_descriptor(input)?)
    }

    /// Perform create draft using validated input and host providers.
    pub fn create_draft(&self, input: &Value) -> Result<MajikLicenseDraft, CoreValidationError> {
        self.v1.create_draft(input)
    }

    /// Perform create single user license draft using validated input and host providers.
    pub fn create_single_user_license_draft(
        &self,
        input: &Value,
    ) -> Result<MajikLicenseDraft, CoreValidationError> {
        self.v1.create_single_user_license_draft(input)
    }

    /// Perform create multi user license draft using validated input and host providers.
    pub fn create_multi_user_license_draft(
        &self,
        input: &Value,
    ) -> Result<MajikLicenseDraft, CoreValidationError> {
        self.v1.create_multi_user_license_draft(input)
    }

    /// Perform create perpetual license draft using validated input and host providers.
    pub fn create_perpetual_license_draft(
        &self,
        input: &Value,
    ) -> Result<MajikLicenseDraft, CoreValidationError> {
        self.v1.create_perpetual_license_draft(input)
    }

    /// Validate and materialize through the exact handler selected by the tuple.
    pub fn from_json(
        &self,
        input: &Value,
    ) -> Result<Box<dyn VersionedLicenseDocumentModel>, ProtocolError> {
        let descriptor = Self::get_protocol_descriptor(input)?;
        let registered = self.dispatcher.require(descriptor)?;
        self.create_model_with_handler(input, descriptor, registered)
    }

    fn create_model_with_handler(
        &self,
        input: &Value,
        descriptor: ProtocolVersionDescriptor,
        registered: &RegisteredProtocolHandler,
    ) -> Result<Box<dyn VersionedLicenseDocumentModel>, ProtocolError> {
        let model = registered.handler().create_model(
            input,
            &ProtocolModelContext {
                limits: self.limits,
            },
        )?;
        let model_descriptor = model.protocol_descriptor();
        let model_json = model.to_json_value().map_err(|error| {
            MajikLicenseConfigurationError::new(format!(
                "Protocol handler model could not be serialized: {error}"
            ))
        })?;
        let content_descriptor = Self::get_protocol_descriptor(&model_json)?;

        if model_descriptor.protocol_version != descriptor.protocol_version
            || model_descriptor.payload_schema_version != descriptor.payload_schema_version
            || model_descriptor.container_version != descriptor.container_version
            || content_descriptor != descriptor
        {
            return Err(MajikLicenseConfigurationError::new(
                "Protocol handler returned a model with a mismatched version descriptor",
            )
            .into());
        }
        Ok(model)
    }

    /// Strictly decode JSON text, then dispatch from its declared version tuple.
    pub fn parse_json(
        &self,
        input: &str,
    ) -> Result<Box<dyn VersionedLicenseDocumentModel>, ProtocolError> {
        if input.is_empty() {
            return Err(MajikLicenseParseError::new("JSON input must not be empty").into());
        }
        if input.len() > self.limits.max_document_bytes() {
            return Err(MajikLicenseLimitError::new(
                "JSON input exceeds the configured size limit",
            )
            .into());
        }

        let decoded = self
            .codecs
            .json
            .decode(input, StrictJsonDecodeOptions::required(self.limits))?;
        self.from_json(&decoded)
    }

    /// Decode one deterministic-CBOR item and dispatch without protocol fallback.
    pub fn from_cbor(
        &self,
        input: &[u8],
    ) -> Result<Box<dyn VersionedLicenseDocumentModel>, ProtocolError> {
        if input.is_empty() {
            return Err(MajikLicenseParseError::new("CBOR document must not be empty").into());
        }
        if input.len() > self.limits.max_document_bytes() {
            return Err(MajikLicenseLimitError::new(
                "CBOR input exceeds the configured size limit",
            )
            .into());
        }

        let decoded: CborValue = self.codecs.cbor.decode(
            input,
            crate::core::cbor::CborDecodeOptions {
                limits: self.limits,
                profile: crate::core::cbor::CborProfile::Rfc8949CoreDeterministic,
                require_deterministic: true,
                allow_tags: false,
                allow_indefinite_lengths: false,
                map_keys: crate::core::cbor::CborMapKeys::TextOnly,
                reject_duplicate_map_keys: true,
                reject_trailing_data: true,
            },
        )?;
        let descriptor = ProtocolVersionDescriptor::from_cbor_document(&decoded)?;
        let registered = self.dispatcher.require(descriptor)?;
        let normalized = registered
            .handler()
            .decode_wire_document(decoded, self.limits)?;

        if Self::get_protocol_descriptor(&normalized)? != descriptor {
            return Err(MajikLicenseConfigurationError::new(
                "Protocol handler decoded a document with a mismatched version descriptor",
            )
            .into());
        }
        self.create_model_with_handler(&normalized, descriptor, registered)
    }

    /// Select an explicit in-memory representation; no content-based format guessing is used.
    pub fn deserialize(
        &self,
        input: LicenseDocumentInput,
    ) -> Result<Box<dyn VersionedLicenseDocumentModel>, ProtocolError> {
        match input {
            LicenseDocumentInput::Document(document) => {
                let json = serde_json::to_value(*document).map_err(|error| {
                    MajikLicenseInputError::new(format!("Document serialization failed: {error}"))
                })?;
                self.from_json(&json)
            }
            LicenseDocumentInput::Bytes(bytes) => self.from_cbor(&bytes),
            LicenseDocumentInput::JsonText(text) => self.parse_json(&text),
            LicenseDocumentInput::Json(value) => self.from_json(&value),
        }
    }

    /// Revalidate a model snapshot and reject descriptor/content substitution.
    pub fn from_model(
        &self,
        model: &dyn VersionedLicenseDocumentModel,
    ) -> Result<Box<dyn VersionedLicenseDocumentModel>, ProtocolError> {
        let descriptor = Self::get_model_protocol_descriptor(model)?;
        let document = model.to_json_value().map_err(|error| {
            MajikLicenseInputError::new(format!("Unable to read versioned model document: {error}"))
        })?;
        let document = Self::validate_model_snapshot(descriptor, document)?;
        self.from_json(&document)
    }
}
