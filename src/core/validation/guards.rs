//! Strict JSON guard primitives shared by payload, document, and metadata validators.
//!
//! Serde JSON values cannot contain JavaScript-only states such as accessors,
//! symbol keys, sparse arrays, inherited properties, or undefined fields. Those
//! checks are enforced by the TypeScript ingress boundary; this module preserves
//! the equivalent constraints that remain representable after JSON decoding.

use crate::core::errors::{
    MajikLicenseErrorOptions, MajikLicenseInputError, MajikLicenseLimitError, SafeErrorContext,
    SafeErrorValue,
};
use crate::core::limits::{DEFAULT_LICENSE_LIMITS, MAX_SAFE_INTEGER};
use jiff::Timestamp;
use serde_json::{Map, Value};
use std::error::Error as StdError;
use std::fmt;

/// Error returned by shared validation guards.
#[derive(Debug)]
pub enum ValidationGuardError {
    Input(MajikLicenseInputError),
    Limit(MajikLicenseLimitError),
}

impl fmt::Display for ValidationGuardError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input(error) => fmt::Display::fmt(error, formatter),
            Self::Limit(error) => fmt::Display::fmt(error, formatter),
        }
    }
}

impl StdError for ValidationGuardError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Input(error) => Some(error),
            Self::Limit(error) => Some(error),
        }
    }
}

impl From<MajikLicenseInputError> for ValidationGuardError {
    fn from(error: MajikLicenseInputError) -> Self {
        Self::Input(error)
    }
}

impl From<MajikLicenseLimitError> for ValidationGuardError {
    fn from(error: MajikLicenseLimitError) -> Self {
        Self::Limit(error)
    }
}

fn input_error(message: impl Into<String>, context: SafeErrorContext) -> ValidationGuardError {
    ValidationGuardError::Input(MajikLicenseInputError::with_options(
        message,
        MajikLicenseErrorOptions {
            cause: None,
            context: Some(context),
        },
    ))
}

fn limit_error(message: impl Into<String>, context: SafeErrorContext) -> ValidationGuardError {
    ValidationGuardError::Limit(MajikLicenseLimitError::with_options(
        message,
        MajikLicenseErrorOptions {
            cause: None,
            context: Some(context),
        },
    ))
}

fn field_context(field: &str) -> SafeErrorContext {
    let mut context = SafeErrorContext::new();
    context.insert("field".to_owned(), SafeErrorValue::from(field));
    context
}

/// Require a JSON object at an untrusted input boundary.
pub fn assert_plain_record<'a>(
    value: &'a Value,
    field: &str,
) -> Result<&'a Map<String, Value>, ValidationGuardError> {
    match value {
        Value::Object(record) => Ok(record),
        _ => Err(input_error(
            format!("{field} must be a plain object without inherited properties"),
            field_context(field),
        )),
    }
}

/// Reject object keys outside the schema's explicit allowlist.
pub fn assert_exact_keys(
    value: &Map<String, Value>,
    allowed: &[&str],
    field: &str,
) -> Result<(), ValidationGuardError> {
    for key in value.keys() {
        if !allowed.contains(&key.as_str()) {
            let mut context = field_context(field);
            context.insert(
                "unexpected".to_owned(),
                SafeErrorValue::from(key.chars().take(128).collect::<String>()),
            );
            return Err(input_error(
                format!("{field} contains unsupported field(s)"),
                context,
            ));
        }
    }
    Ok(())
}

/// Require a non-empty trimmed string within a UTF-8 byte limit.
pub fn require_string<'a>(
    value: &'a Value,
    field: &str,
    maximum_length: usize,
) -> Result<&'a str, ValidationGuardError> {
    let Some(string) = value.as_str() else {
        let mut context = field_context(field);
        context.insert(
            "maximumLength".to_owned(),
            SafeErrorValue::from(maximum_length),
        );
        return Err(input_error(
            format!("{field} must be a non-empty bounded string"),
            context,
        ));
    };

    if string.is_empty() || string.trim() != string || string.len() > maximum_length {
        let mut context = field_context(field);
        context.insert(
            "maximumLength".to_owned(),
            SafeErrorValue::from(maximum_length),
        );
        return Err(input_error(
            format!("{field} must be a non-empty bounded string"),
            context,
        ));
    }

    Ok(string)
}

/// Require an array within the supplied inclusive item-count bounds.
///
/// JSON arrays are necessarily dense and cannot carry custom properties, so
/// those JavaScript object-shape checks are not representable here.
pub fn assert_dense_array<'a>(
    value: &'a Value,
    field: &str,
    maximum_length: usize,
    minimum_length: usize,
) -> Result<&'a [Value], ValidationGuardError> {
    let Some(items) = value.as_array() else {
        let mut context = field_context(field);
        context.insert(
            "minimumLength".to_owned(),
            SafeErrorValue::from(minimum_length),
        );
        context.insert(
            "maximumLength".to_owned(),
            SafeErrorValue::from(maximum_length),
        );
        return Err(limit_error(
            format!("{field} must contain between {minimum_length} and {maximum_length} entries"),
            context,
        ));
    };

    if items.len() < minimum_length || items.len() > maximum_length {
        let mut context = field_context(field);
        context.insert(
            "minimumLength".to_owned(),
            SafeErrorValue::from(minimum_length),
        );
        context.insert(
            "maximumLength".to_owned(),
            SafeErrorValue::from(maximum_length),
        );
        return Err(limit_error(
            format!("{field} must contain between {minimum_length} and {maximum_length} entries"),
            context,
        ));
    }

    Ok(items)
}

/// Require the exact canonical UTC timestamp form emitted by Date#toISOString.
///
/// The V1 boundary uses a four-digit year and millisecond precision, for example
/// 2026-01-01T00:00:00.000Z. Alternate offsets and omitted milliseconds are
/// intentionally rejected rather than normalized.
pub fn require_canonical_timestamp<'a>(
    value: &'a Value,
    field: &str,
) -> Result<&'a str, ValidationGuardError> {
    let Some(timestamp) = value.as_str() else {
        return Err(input_error(
            format!("{field} must be a canonical ISO 8601 UTC timestamp"),
            field_context(field),
        ));
    };

    let bytes = timestamp.as_bytes();
    let has_canonical_shape = bytes.len() == 24
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[10] == b'T'
        && bytes[13] == b':'
        && bytes[16] == b':'
        && bytes[19] == b'.'
        && bytes[23] == b'Z'
        && [0..4, 5..7, 8..10, 11..13, 14..16, 17..19, 20..23]
            .iter()
            .all(|range| bytes[range.clone()].iter().all(u8::is_ascii_digit));

    let seconds = if has_canonical_shape {
        timestamp[17..19].parse::<u8>().ok()
    } else {
        None
    };

    if !has_canonical_shape
        || seconds.is_none_or(|value| value > 59)
        || timestamp.parse::<Timestamp>().is_err()
    {
        return Err(input_error(
            format!("{field} must be a canonical ISO 8601 UTC timestamp"),
            field_context(field),
        ));
    }

    Ok(timestamp)
}

/// Clone JSON data into an owned tree while enforcing both caller and protocol bounds.
///
/// The input is already materialized by the caller, but the clone is an additional
/// allocation boundary. Count every value node and every key/string byte before
/// copying so callers cannot bypass parser limits by constructing `serde_json::Value`
/// trees directly in memory.
pub fn clone_bounded_json(
    value: &Value,
    maximum_depth: usize,
    field: &str,
    maximum_string_bytes: usize,
) -> Result<Value, ValidationGuardError> {
    let mut budget = JsonCloneBudget::default();
    let effective_depth = maximum_depth.min(DEFAULT_LICENSE_LIMITS.max_nesting_depth());
    clone_bounded_json_inner(
        value,
        effective_depth,
        field,
        maximum_string_bytes.min(DEFAULT_LICENSE_LIMITS.max_metadata_string_bytes()),
        0,
        &mut budget,
    )
}

#[derive(Default)]
struct JsonCloneBudget {
    nodes: usize,
    bytes: usize,
}

fn consume_clone_node(
    budget: &mut JsonCloneBudget,
    depth: usize,
    maximum_depth: usize,
    field: &str,
) -> Result<(), ValidationGuardError> {
    if depth > maximum_depth {
        let mut context = field_context(field);
        context.insert(
            "maximumDepth".to_owned(),
            SafeErrorValue::from(maximum_depth),
        );
        return Err(limit_error(
            format!("{field} exceeds the maximum nesting depth"),
            context,
        ));
    }

    budget.nodes = budget.nodes.saturating_add(1);
    if budget.nodes > DEFAULT_LICENSE_LIMITS.max_nodes() {
        let mut context = field_context(field);
        context.insert(
            "maximumNodes".to_owned(),
            SafeErrorValue::from(DEFAULT_LICENSE_LIMITS.max_nodes()),
        );
        return Err(limit_error(
            format!("{field} exceeds the maximum aggregate node limit"),
            context,
        ));
    }
    Ok(())
}

fn consume_clone_string(
    budget: &mut JsonCloneBudget,
    value: &str,
    maximum_string_bytes: usize,
    field: &str,
) -> Result<(), ValidationGuardError> {
    if value.len() > maximum_string_bytes {
        let mut context = field_context(field);
        context.insert(
            "maximumStringBytes".to_owned(),
            SafeErrorValue::from(maximum_string_bytes),
        );
        return Err(limit_error(
            format!("{field} string exceeds the configured byte limit"),
            context,
        ));
    }

    if value.len()
        > DEFAULT_LICENSE_LIMITS
            .max_document_bytes()
            .saturating_sub(budget.bytes)
    {
        let mut context = field_context(field);
        context.insert(
            "maximumDocumentBytes".to_owned(),
            SafeErrorValue::from(DEFAULT_LICENSE_LIMITS.max_document_bytes()),
        );
        return Err(limit_error(
            format!("{field} exceeds the maximum aggregate JSON byte limit"),
            context,
        ));
    }
    budget.bytes += value.len();
    Ok(())
}

fn clone_bounded_json_inner(
    value: &Value,
    maximum_depth: usize,
    field: &str,
    maximum_string_bytes: usize,
    depth: usize,
    budget: &mut JsonCloneBudget,
) -> Result<Value, ValidationGuardError> {
    consume_clone_node(budget, depth, maximum_depth, field)?;

    match value {
        Value::Null => Ok(Value::Null),
        Value::Bool(value) => Ok(Value::Bool(*value)),
        Value::String(value) => {
            consume_clone_string(budget, value, maximum_string_bytes, field)?;
            let mut cloned = String::new();
            cloned.try_reserve_exact(value.len()).map_err(|_| {
                limit_error(
                    format!("{field} exceeds the available JSON clone allocation budget"),
                    field_context(field),
                )
            })?;
            cloned.push_str(value);
            Ok(Value::String(cloned))
        }
        Value::Number(number) => {
            let maximum = MAX_SAFE_INTEGER as i64;
            let safe_integer = number
                .as_i64()
                .is_some_and(|value| (-maximum..=maximum).contains(&value))
                || number
                    .as_u64()
                    .is_some_and(|value| value <= MAX_SAFE_INTEGER)
                || number.as_f64().is_some_and(|value| {
                    value.is_finite()
                        && value.fract() == 0.0
                        && value.abs() <= MAX_SAFE_INTEGER as f64
                });

            if !safe_integer {
                return Err(input_error(
                    format!("{field} numbers must be finite safe integers"),
                    field_context(field),
                ));
            }
            Ok(Value::Number(number.clone()))
        }
        Value::Array(items) => {
            if items.len()
                > DEFAULT_LICENSE_LIMITS
                    .max_nodes()
                    .saturating_sub(budget.nodes)
            {
                return Err(limit_error(
                    format!("{field} exceeds the maximum aggregate node limit"),
                    field_context(field),
                ));
            }
            let mut cloned = Vec::new();
            cloned.try_reserve_exact(items.len()).map_err(|_| {
                limit_error(
                    format!("{field} exceeds the available JSON clone allocation budget"),
                    field_context(field),
                )
            })?;
            for (index, item) in items.iter().enumerate() {
                cloned.push(clone_bounded_json_inner(
                    item,
                    maximum_depth,
                    &format!("{field}[{index}]"),
                    maximum_string_bytes,
                    depth + 1,
                    budget,
                )?);
            }
            Ok(Value::Array(cloned))
        }
        Value::Object(entries) => {
            if entries.len()
                > DEFAULT_LICENSE_LIMITS
                    .max_nodes()
                    .saturating_sub(budget.nodes)
            {
                return Err(limit_error(
                    format!("{field} exceeds the maximum aggregate node limit"),
                    field_context(field),
                ));
            }

            let mut cloned = Map::new();
            for (key, item) in entries {
                if matches!(key.as_str(), "__proto__" | "prototype" | "constructor") {
                    return Err(input_error(
                        format!("{field} contains a forbidden property name"),
                        field_context(field),
                    ));
                }
                consume_clone_string(
                    budget,
                    key,
                    maximum_string_bytes,
                    &format!("{field} key"),
                )?;
                let mut cloned_key = String::new();
                cloned_key.try_reserve_exact(key.len()).map_err(|_| {
                    limit_error(
                        format!("{field} exceeds the available JSON clone allocation budget"),
                        field_context(field),
                    )
                })?;
                cloned_key.push_str(key);
                cloned.insert(
                    cloned_key,
                    clone_bounded_json_inner(
                        item,
                        maximum_depth,
                        &format!("{field}.{key}"),
                        maximum_string_bytes,
                        depth + 1,
                        budget,
                    )?,
                );
            }
            Ok(Value::Object(cloned))
        }
    }
}

/// Check whether a value is a JSON object rather than a scalar or array.
pub fn is_json_object_value(value: &Value) -> bool {
    value.is_object()
}

/// Clone and validate a JSON object, rejecting scalar and array inputs.
pub fn clone_bounded_json_object(
    value: &Value,
    maximum_depth: usize,
    field: &str,
    maximum_string_bytes: usize,
) -> Result<Map<String, Value>, ValidationGuardError> {
    assert_plain_record(value, field)?;
    match clone_bounded_json(value, maximum_depth, field, maximum_string_bytes)? {
        Value::Object(object) => Ok(object),
        _ => Err(input_error(
            format!("{field} must be a JSON object"),
            field_context(field),
        )),
    }
}
