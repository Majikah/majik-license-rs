//! Version-neutral protocol handler and immutable model contracts.

use crate::core::errors::{MajikLicenseInputError, MajikLicenseLimitError};
use crate::core::limits::LicenseLimits;
use crate::core::model::VersionedLicenseDocumentModel;
use crate::protocol::descriptor::ProtocolVersionDescriptor;
use crate::protocol::error::ProtocolError;
use ciborium::value::Value as CborValue;
use serde_json::{Map, Number, Value};
use std::collections::HashSet;

const MAX_SAFE_INTEGER: i128 = 9_007_199_254_740_991;

/// Dependencies available to a version-specific model factory.
#[derive(Debug, Clone, Copy)]
pub struct ProtocolModelContext {
    pub limits: LicenseLimits,
}

/// Contract implemented by each protocol generation. The handler owns its
/// validation, wire translation, canonical bytes, and immutable model creation.
pub trait ProtocolHandler: Send + Sync {
    fn protocol_version(&self) -> u64;
    fn supported_payload_schema_versions(&self) -> Vec<u64>;
    fn supported_container_versions(&self) -> Vec<u64>;
    fn validate_payload(
        &self,
        input: &Value,
        limits: LicenseLimits,
    ) -> Result<Value, ProtocolError>;
    fn validate_document(
        &self,
        input: &Value,
        limits: LicenseLimits,
    ) -> Result<Value, ProtocolError>;
    fn canonicalize_payload(
        &self,
        input: &Value,
        limits: LicenseLimits,
    ) -> Result<Vec<u8>, ProtocolError>;

    /// Normalize the generic CBOR data model. Protocol handlers with special
    /// byte-string fields should override this with their schema-specific mapper.
    fn decode_wire_document(
        &self,
        input: CborValue,
        limits: LicenseLimits,
    ) -> Result<Value, ProtocolError> {
        let mut budget = WireBudget::default();
        cbor_to_json(&input, "document", 0, limits, &mut budget)
    }

    /// Encode a generic JSON data model. Protocol handlers with protocol-specific
    /// binary fields should override this with their schema-specific mapper.
    fn encode_wire_document(
        &self,
        input: &Value,
        limits: LicenseLimits,
    ) -> Result<CborValue, ProtocolError> {
        let mut budget = WireBudget::default();
        json_to_cbor(input, "document", 0, limits, &mut budget)
    }

    fn create_model(
        &self,
        input: &Value,
        context: &ProtocolModelContext,
    ) -> Result<Box<dyn VersionedLicenseDocumentModel>, ProtocolError>;

    fn descriptor(&self) -> ProtocolVersionDescriptor {
        ProtocolVersionDescriptor {
            protocol_version: self.protocol_version(),
            payload_schema_version: self
                .supported_payload_schema_versions()
                .first()
                .copied()
                .unwrap_or(0),
            container_version: self
                .supported_container_versions()
                .first()
                .copied()
                .unwrap_or(0),
        }
    }
}

/// Canonical V1 payload encoder dependency. Implementations return owned bytes.
pub trait V1PayloadCanonicalizer: Send + Sync {
    fn encode(&self, input: &Value, limits: LicenseLimits) -> Result<Vec<u8>, ProtocolError>;
}

#[derive(Default)]
struct WireBudget {
    nodes: usize,
    bytes: usize,
}

impl WireBudget {
    fn count_node(&mut self, limits: LicenseLimits, field: &str) -> Result<(), ProtocolError> {
        self.nodes = self.nodes.saturating_add(1);
        if self.nodes > limits.max_nodes() {
            return Err(MajikLicenseLimitError::new(format!(
                "{field} exceeds the configured wire node limit"
            ))
            .into());
        }
        Ok(())
    }

    fn consume_bytes(
        &mut self,
        limits: LicenseLimits,
        length: usize,
        field: &str,
    ) -> Result<(), ProtocolError> {
        if length > limits.max_document_bytes().saturating_sub(self.bytes) {
            return Err(MajikLicenseLimitError::new(format!(
                "{field} exceeds the configured aggregate wire byte limit"
            ))
            .into());
        }
        self.bytes += length;
        if length > limits.max_metadata_string_bytes() {
            return Err(MajikLicenseLimitError::new(format!(
                "{field} exceeds the configured string byte limit"
            ))
            .into());
        }
        Ok(())
    }
}

fn json_to_cbor(
    input: &Value,
    field: &str,
    depth: usize,
    limits: LicenseLimits,
    budget: &mut WireBudget,
) -> Result<CborValue, ProtocolError> {
    if depth > limits.max_nesting_depth() {
        return Err(MajikLicenseLimitError::new(format!(
            "{field} exceeds the CBOR nesting-depth limit"
        ))
        .into());
    }
    budget.count_node(limits, field)?;
    match input {
        Value::Null => Ok(CborValue::Null),
        Value::Bool(value) => Ok(CborValue::Bool(*value)),
        Value::String(value) => {
            budget.consume_bytes(limits, value.len(), field)?;
            Ok(CborValue::Text(value.clone()))
        }
        Value::Number(number) => {
            if let Some(value) = number.as_i64() {
                if i128::from(value).abs() <= MAX_SAFE_INTEGER {
                    return Ok(CborValue::Integer(value.into()));
                }
            }
            if let Some(value) = number.as_u64() {
                if i128::from(value) <= MAX_SAFE_INTEGER {
                    return Ok(CborValue::Integer(value.into()));
                }
            }
            if let Some(value) = number.as_f64() {
                if value.is_finite()
                    && value.fract() == 0.0
                    && value.abs() <= MAX_SAFE_INTEGER as f64
                {
                    if value < 0.0 {
                        return Ok(CborValue::Integer((value as i64).into()));
                    }
                    return Ok(CborValue::Integer((value as u64).into()));
                }
            }
            Err(MajikLicenseInputError::new(format!(
                "{field} must contain only safe integer numbers"
            ))
            .into())
        }
        Value::Array(values) => values
            .iter()
            .enumerate()
            .map(|(index, value)| {
                json_to_cbor(
                    value,
                    &format!("{field}[{index}]"),
                    depth + 1,
                    limits,
                    budget,
                )
            })
            .collect::<Result<Vec<_>, _>>()
            .map(CborValue::Array),
        Value::Object(values) => {
            let mut entries = Vec::with_capacity(values.len());
            for (key, value) in values {
                if matches!(key.as_str(), "__proto__" | "prototype" | "constructor") {
                    return Err(MajikLicenseInputError::new(format!(
                        "{field} contains a prototype-sensitive map key"
                    ))
                    .into());
                }
                budget.count_node(limits, &format!("{field}.{key} key"))?;
                budget.consume_bytes(limits, key.len(), &format!("{field}.{key} key"))?;
                entries.push((
                    CborValue::Text(key.clone()),
                    json_to_cbor(
                        value,
                        &format!("{field}.{key}"),
                        depth + 1,
                        limits,
                        budget,
                    )?,
                ));
            }
            Ok(CborValue::Map(entries))
        }
    }
}

fn cbor_to_json(
    input: &CborValue,
    field: &str,
    depth: usize,
    limits: LicenseLimits,
    budget: &mut WireBudget,
) -> Result<Value, ProtocolError> {
    if depth > limits.max_nesting_depth() {
        return Err(MajikLicenseLimitError::new(format!(
            "{field} exceeds the CBOR nesting-depth limit"
        ))
        .into());
    }
    budget.count_node(limits, field)?;
    match input {
        CborValue::Null => Ok(Value::Null),
        CborValue::Bool(value) => Ok(Value::Bool(*value)),
        CborValue::Integer(integer) => {
            let integer = i128::from(*integer);
            if integer.abs() > MAX_SAFE_INTEGER {
                return Err(MajikLicenseInputError::new(format!(
                    "{field} contains an unsafe integer"
                ))
                .into());
            }
            if let Ok(value) = i64::try_from(integer) {
                Ok(Value::Number(Number::from(value)))
            } else if let Ok(value) = u64::try_from(integer) {
                Ok(Value::Number(Number::from(value)))
            } else {
                Err(MajikLicenseInputError::new(format!(
                    "{field} contains an unsupported integer"
                ))
                .into())
            }
        }
        CborValue::Text(value) => {
            budget.consume_bytes(limits, value.len(), field)?;
            Ok(Value::String(value.clone()))
        }
        CborValue::Array(values) => values
            .iter()
            .enumerate()
            .map(|(index, value)| {
                cbor_to_json(
                    value,
                    &format!("{field}[{index}]"),
                    depth + 1,
                    limits,
                    budget,
                )
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array),
        CborValue::Map(entries) => {
            let mut result = Map::new();
            let mut seen = HashSet::with_capacity(entries.len());
            for (key, value) in entries {
                let CborValue::Text(key) = key else {
                    return Err(MajikLicenseInputError::new(format!(
                        "{field} contains a non-text map key"
                    ))
                    .into());
                };
                if matches!(key.as_str(), "__proto__" | "prototype" | "constructor") {
                    return Err(MajikLicenseInputError::new(format!(
                        "{field} contains a prototype-sensitive map key"
                    ))
                    .into());
                }
                if !seen.insert(key) {
                    return Err(MajikLicenseInputError::new(format!(
                        "{field} contains a duplicate map key"
                    ))
                    .into());
                }
                budget.count_node(limits, &format!("{field}.{key} key"))?;
                budget.consume_bytes(limits, key.len(), &format!("{field}.{key} key"))?;
                result.insert(
                    key.clone(),
                    cbor_to_json(
                        value,
                        &format!("{field}.{key}"),
                        depth + 1,
                        limits,
                        budget,
                    )?,
                );
            }
            Ok(Value::Object(result))
        }
        CborValue::Bytes(_) => Err(MajikLicenseInputError::new(format!(
            "{field} contains a byte string that requires a protocol-specific wire decoder"
        ))
        .into()),
        CborValue::Float(_) | CborValue::Tag(_, _) => Err(MajikLicenseInputError::new(
            format!("{field} contains a value outside the MJKLIC JSON data model"),
        )
        .into()),
        _ => Err(MajikLicenseInputError::new(format!(
            "{field} contains an unsupported CBOR simple value"
        ))
        .into()),
    }
}
