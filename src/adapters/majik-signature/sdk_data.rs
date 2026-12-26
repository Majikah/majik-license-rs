//! Bounded snapshots at the Majik Signature JSON/CBOR adapter boundary.

use crate::adapters::MajikLicenseAdapterError;
use crate::core::errors::{MajikLicenseInputError, MajikLicenseLimitError};
use crate::core::limits::{LicenseLimits, DEFAULT_LICENSE_LIMITS, MAX_SAFE_INTEGER};
use crate::core::types::{common::JsonObject, proofs::MajikSignatureEnvelopeV2Data};
use ciborium::value::Value as CborValue;
use std::collections::HashSet;

/// Owned external value shape used when adapting SDK-produced values into CBOR.
///
/// Rust ownership already prevents JavaScript-style accessor properties and
/// cyclic object graphs. This enum retains explicit byte arrays and maps so
/// adapters can still enforce deep-copy and text-key-only semantics.
#[derive(Debug, Clone, PartialEq)]
pub enum ExternalCborValue {
    Null,
    Bool(bool),
    Integer(i64),
    Number(f64),
    Text(String),
    Bytes(Vec<u8>),
    Array(Vec<ExternalCborValue>),
    Map(Vec<(ExternalCborValue, ExternalCborValue)>),
}

/// Error from bounded JSON-to-CBOR value conversion.
#[derive(Debug)]
pub(crate) enum JsonCborValueError {
    Input(MajikLicenseInputError),
    Limit(MajikLicenseLimitError),
}

impl std::fmt::Display for JsonCborValueError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Input(error) => std::fmt::Display::fmt(error, formatter),
            Self::Limit(error) => std::fmt::Display::fmt(error, formatter),
        }
    }
}

impl From<MajikLicenseInputError> for JsonCborValueError {
    fn from(error: MajikLicenseInputError) -> Self {
        Self::Input(error)
    }
}

impl From<MajikLicenseLimitError> for JsonCborValueError {
    fn from(error: MajikLicenseLimitError) -> Self {
        Self::Limit(error)
    }
}

/// Convert JSON data into the owned CBOR adapter representation under the
/// configured resource limits while preserving caller-specific validation messages.
pub(crate) fn json_to_external_cbor_value(
    input: &serde_json::Value,
    limits: LicenseLimits,
    integer_range_message: &str,
    unsafe_number_message: &str,
) -> Result<ExternalCborValue, JsonCborValueError> {
    let mut budget = Budget::default();
    json_to_external_inner(
        input,
        "value",
        0,
        limits,
        integer_range_message,
        unsafe_number_message,
        &mut budget,
    )
}

fn json_to_external_inner(
    input: &serde_json::Value,
    field: &str,
    depth: usize,
    limits: LicenseLimits,
    integer_range_message: &str,
    unsafe_number_message: &str,
    budget: &mut Budget,
) -> Result<ExternalCborValue, JsonCborValueError> {
    if depth > limits.max_nesting_depth() {
        return Err(MajikLicenseLimitError::new(format!(
            "{field} exceeds the configured adapter nesting limit"
        ))
        .into());
    }
    budget.node(limits, field).map_err(map_json_cbor_budget_error)?;

    match input {
        serde_json::Value::Null => Ok(ExternalCborValue::Null),
        serde_json::Value::Bool(value) => Ok(ExternalCborValue::Bool(*value)),
        serde_json::Value::String(value) => {
            budget
                .bytes(limits, value.len(), field)
                .map_err(map_json_cbor_budget_error)?;
            Ok(ExternalCborValue::Text(value.clone()))
        }
        serde_json::Value::Number(number) => {
            if let Some(value) = number.as_i64() {
                if value.unsigned_abs() > MAX_SAFE_INTEGER {
                    return Err(MajikLicenseInputError::new(unsafe_number_message).into());
                }
                Ok(ExternalCborValue::Integer(value))
            } else if let Some(value) = number.as_u64() {
                let value = i64::try_from(value)
                    .map_err(|_| MajikLicenseInputError::new(integer_range_message))?;
                if value as u64 > MAX_SAFE_INTEGER {
                    return Err(MajikLicenseInputError::new(unsafe_number_message).into());
                }
                Ok(ExternalCborValue::Integer(value))
            } else {
                Err(MajikLicenseInputError::new(unsafe_number_message).into())
            }
        }
        serde_json::Value::Array(values) => {
            if values.len() > limits.max_nodes().saturating_sub(budget.nodes) {
                return Err(MajikLicenseLimitError::new(format!(
                    "{field} exceeds the configured adapter node limit"
                ))
                .into());
            }
            let mut converted = Vec::new();
            converted.try_reserve(values.len()).map_err(|_| {
                MajikLicenseLimitError::new(format!(
                    "{field} exceeds the available adapter allocation budget"
                ))
            })?;
            for (index, value) in values.iter().enumerate() {
                converted.push(json_to_external_inner(
                    value,
                    &format!("{field}[{index}]"),
                    depth + 1,
                    limits,
                    integer_range_message,
                    unsafe_number_message,
                    budget,
                )?);
            }
            Ok(ExternalCborValue::Array(converted))
        }
        serde_json::Value::Object(values) => {
            if values.len() > limits.max_nodes().saturating_sub(budget.nodes) {
                return Err(MajikLicenseLimitError::new(format!(
                    "{field} exceeds the configured adapter node limit"
                ))
                .into());
            }
            let mut converted = Vec::new();
            converted.try_reserve(values.len()).map_err(|_| {
                MajikLicenseLimitError::new(format!(
                    "{field} exceeds the available adapter allocation budget"
                ))
            })?;
            for (key, value) in values {
                if matches!(key.as_str(), "__proto__" | "prototype" | "constructor") {
                    return Err(MajikLicenseInputError::new(format!(
                        "{field} contains a prototype-sensitive map key"
                    ))
                    .into());
                }
                budget
                    .bytes(limits, key.len(), &format!("{field} map key"))
                    .map_err(map_json_cbor_budget_error)?;
                converted.push((
                    ExternalCborValue::Text(key.clone()),
                    json_to_external_inner(
                        value,
                        &format!("{field}.{key}"),
                        depth + 1,
                        limits,
                        integer_range_message,
                        unsafe_number_message,
                        budget,
                    )?,
                ));
            }
            Ok(ExternalCborValue::Map(converted))
        }
    }
}

fn map_json_cbor_budget_error(error: MajikLicenseAdapterError) -> JsonCborValueError {
    match error {
        MajikLicenseAdapterError::Input(error) => JsonCborValueError::Input(error),
        MajikLicenseAdapterError::Limit(error) => JsonCborValueError::Limit(error),
        other => JsonCborValueError::Input(MajikLicenseInputError::new(other.to_string())),
    }
}

#[derive(Default)]
struct Budget {
    nodes: usize,
    bytes: usize,
}

impl Budget {
    fn node(&mut self, limits: LicenseLimits, field: &str) -> Result<(), MajikLicenseAdapterError> {
        self.nodes = self.nodes.saturating_add(1);
        if self.nodes > limits.max_nodes() {
            return Err(MajikLicenseLimitError::new(format!(
                "{field} exceeds the configured adapter node limit"
            ))
            .into());
        }
        Ok(())
    }

    fn bytes(
        &mut self,
        limits: LicenseLimits,
        count: usize,
        field: &str,
    ) -> Result<(), MajikLicenseAdapterError> {
        if count > limits.max_document_bytes().saturating_sub(self.bytes) {
            return Err(MajikLicenseLimitError::new(format!(
                "{field} exceeds the configured adapter byte limit"
            ))
            .into());
        }
        self.bytes += count;
        if count > limits.max_metadata_string_bytes() {
            return Err(MajikLicenseLimitError::new(format!(
                "{field} exceeds the configured string/byte limit"
            ))
            .into());
        }
        Ok(())
    }
}

/// Convert a caller-owned external value into an independent bounded CBOR tree.
pub fn to_cbor_value(
    input: &ExternalCborValue,
    limits: LicenseLimits,
) -> Result<CborValue, MajikLicenseAdapterError> {
    let mut budget = Budget::default();
    external_to_cbor(input, "value", 0, limits, &mut budget)
}

fn external_to_cbor(
    input: &ExternalCborValue,
    field: &str,
    depth: usize,
    limits: LicenseLimits,
    budget: &mut Budget,
) -> Result<CborValue, MajikLicenseAdapterError> {
    if depth > limits.max_nesting_depth() {
        return Err(MajikLicenseLimitError::new(format!(
            "{field} exceeds the configured adapter nesting limit"
        ))
        .into());
    }
    budget.node(limits, field)?;
    match input {
        ExternalCborValue::Null => Ok(CborValue::Null),
        ExternalCborValue::Bool(value) => Ok(CborValue::Bool(*value)),
        ExternalCborValue::Integer(value) => {
            if value.unsigned_abs() > MAX_SAFE_INTEGER {
                return Err(
                    MajikLicenseInputError::new(format!("{field} must be a safe integer")).into(),
                );
            }
            Ok(CborValue::Integer((*value).into()))
        }
        ExternalCborValue::Number(value) => {
            if !value.is_finite() || value.fract() != 0.0 || value.abs() > MAX_SAFE_INTEGER as f64 {
                return Err(
                    MajikLicenseInputError::new(format!("{field} must be a safe integer")).into(),
                );
            }
            Ok(CborValue::Integer((*value as i64).into()))
        }
        ExternalCborValue::Text(value) => {
            budget.bytes(limits, value.len(), field)?;
            Ok(CborValue::Text(value.clone()))
        }
        ExternalCborValue::Bytes(value) => {
            budget.bytes(limits, value.len(), field)?;
            Ok(CborValue::Bytes(value.clone()))
        }
        ExternalCborValue::Array(values) => values
            .iter()
            .enumerate()
            .map(|(index, value)| {
                external_to_cbor(
                    value,
                    &format!("{field}[{index}]"),
                    depth + 1,
                    limits,
                    budget,
                )
            })
            .collect::<Result<Vec<_>, _>>()
            .map(CborValue::Array),
        ExternalCborValue::Map(entries) => {
            let mut output = Vec::with_capacity(entries.len());
            let mut seen = HashSet::with_capacity(entries.len());
            for (index, (key, value)) in entries.iter().enumerate() {
                let ExternalCborValue::Text(key) = key else {
                    return Err(MajikLicenseInputError::new(format!(
                        "{field} map keys must be strings"
                    ))
                    .into());
                };
                if !seen.insert(key) {
                    return Err(MajikLicenseInputError::new(format!(
                        "{field} contains duplicate map key {key}"
                    ))
                    .into());
                }
                budget.bytes(limits, key.len(), &format!("{field} map key"))?;
                output.push((
                    CborValue::Text(key.clone()),
                    external_to_cbor(
                        value,
                        &format!("{field}.{key}[{index}]"),
                        depth + 1,
                        limits,
                        budget,
                    )?,
                ));
            }
            Ok(CborValue::Map(output))
        }
    }
}

fn validate_json(
    value: &serde_json::Value,
    field: &str,
    depth: usize,
    limits: LicenseLimits,
    budget: &mut Budget,
) -> Result<(), MajikLicenseAdapterError> {
    if depth > limits.max_nesting_depth() {
        return Err(MajikLicenseLimitError::new(format!(
            "{field} exceeds the configured adapter nesting limit"
        ))
        .into());
    }
    budget.node(limits, field)?;
    match value {
        serde_json::Value::Null | serde_json::Value::Bool(_) => Ok(()),
        serde_json::Value::String(value) => budget.bytes(limits, value.len(), field),
        serde_json::Value::Number(number) => {
            let valid_integer = number
                .as_i64()
                .is_some_and(|value| value.unsigned_abs() <= MAX_SAFE_INTEGER)
                || number
                    .as_u64()
                    .is_some_and(|value| value <= MAX_SAFE_INTEGER);
            if valid_integer {
                Ok(())
            } else {
                Err(MajikLicenseInputError::new(format!(
                    "{field} must contain only safe integer numbers"
                ))
                .into())
            }
        }
        serde_json::Value::Array(values) => {
            for (index, item) in values.iter().enumerate() {
                validate_json(
                    item,
                    &format!("{field}[{index}]"),
                    depth + 1,
                    limits,
                    budget,
                )?;
            }
            Ok(())
        }
        serde_json::Value::Object(values) => {
            for (key, item) in values {
                budget.bytes(limits, key.len(), &format!("{field} key"))?;
                validate_json(item, &format!("{field}.{key}"), depth + 1, limits, budget)?;
            }
            Ok(())
        }
    }
}

/// Validate and detach a V2 envelope JSON object.
pub fn to_majik_signature_envelope_v2_data(
    input: &serde_json::Value,
) -> Result<MajikSignatureEnvelopeV2Data, MajikLicenseAdapterError> {
    let serde_json::Value::Object(_) = input else {
        return Err(MajikLicenseInputError::new(
            "Majik Signature V2 envelope must be a JSON object",
        )
        .into());
    };
    let mut budget = Budget::default();
    validate_json(
        input,
        "Majik Signature V2 envelope",
        0,
        DEFAULT_LICENSE_LIMITS,
        &mut budget,
    )?;
    if input.get("version").and_then(serde_json::Value::as_u64) != Some(2) {
        return Err(MajikLicenseInputError::new(
            "Majik Signature V2 envelope must identify version 2",
        )
        .into());
    }
    serde_json::from_value(input.clone()).map_err(|error| {
        crate::adapters::input_cause(
            "Majik Signature V2 envelope has an invalid JSON data shape",
            error,
        )
    })
}

/// Validate and detach one Majik Signature V2 record JSON object.
pub fn to_majik_signature_record_json_object(
    input: &serde_json::Value,
) -> Result<JsonObject, MajikLicenseAdapterError> {
    let serde_json::Value::Object(object) = input else {
        return Err(
            MajikLicenseInputError::new("Majik Signature V2 record must be a JSON object").into(),
        );
    };
    let mut budget = Budget::default();
    validate_json(
        input,
        "Majik Signature V2 record",
        0,
        DEFAULT_LICENSE_LIMITS,
        &mut budget,
    )?;
    Ok(object.clone())
}
