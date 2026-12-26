//! Duplicate-aware strict JSON parsing and bounded normalized serialization.
//!
//! A recursive-descent reader detects duplicate object keys before insertion
//! into serde_json maps can overwrite an earlier value.

use crate::core::errors::{
    MajikLicenseCodecError, MajikLicenseConfigurationError, MajikLicenseInputError,
    MajikLicenseLimitError, MajikLicenseParseError,
};
use crate::core::limits::{
    resolve_license_limits, LicenseLimits, LicenseLimitsOverrides, DEFAULT_LICENSE_LIMITS,
    MAX_SAFE_INTEGER,
};
use serde_json::{Map, Number, Value};

/// Required strict JSON options. Disabling either security check is rejected.
#[derive(Debug, Clone, Copy)]
pub struct StrictJsonDecodeOptions {
    pub limits: LicenseLimits,
    pub reject_duplicate_object_keys: bool,
    pub reject_prototype_sensitive_keys: bool,
}

impl StrictJsonDecodeOptions {
    pub const fn required(limits: LicenseLimits) -> Self {
        Self {
            limits,
            reject_duplicate_object_keys: true,
            reject_prototype_sensitive_keys: true,
        }
    }
}

impl Default for StrictJsonDecodeOptions {
    fn default() -> Self {
        Self::required(DEFAULT_LICENSE_LIMITS)
    }
}

/// Duplicate-aware, bounded JSON codec for the secondary MJKLIC interchange format.
#[derive(Debug, Clone, Copy)]
pub struct StrictJsonCodecV1 {
    limits: LicenseLimits,
}

impl Default for StrictJsonCodecV1 {
    fn default() -> Self {
        Self {
            limits: DEFAULT_LICENSE_LIMITS,
        }
    }
}

impl StrictJsonCodecV1 {
    /// Construct a codec with the protocol defaults.
    pub const fn new() -> Self {
        Self {
            limits: DEFAULT_LICENSE_LIMITS,
        }
    }

    /// Construct a codec with application limits that cannot exceed protocol ceilings.
    pub fn with_limits(
        overrides: Option<&LicenseLimitsOverrides>,
    ) -> Result<Self, MajikLicenseCodecError> {
        let limits = resolve_license_limits(overrides).map_err(map_limits_error)?;
        Ok(Self { limits })
    }

    /// Decode strict JSON while rejecting duplicates, unsafe keys, unsafe numbers,
    /// malformed strings, trailing data, and oversized input.
    pub fn decode(
        &self,
        text: &str,
        options: StrictJsonDecodeOptions,
    ) -> Result<Value, MajikLicenseCodecError> {
        if !options.reject_duplicate_object_keys || !options.reject_prototype_sensitive_keys {
            return Err(MajikLicenseConfigurationError::new(
                "MJKLIC strict JSON decoding requires duplicate-key and prototype-key rejection",
            )
            .into());
        }

        let limits = self.limits.stricter_than(options.limits);
        if text.is_empty() {
            return Err(MajikLicenseParseError::new("JSON input must not be empty").into());
        }
        if text.len() > limits.max_document_bytes() {
            return Err(MajikLicenseLimitError::new(
                "JSON input exceeds the configured document-size limit",
            )
            .into());
        }

        Parser::new(text, limits).parse()
    }

    /// Serialize JSON after validating the full tree and applying all protocol bounds.
    pub fn encode(&self, value: &Value) -> Result<String, MajikLicenseCodecError> {
        let mut budget = Budget { nodes: 0, bytes: 0 };
        let normalized = normalize_json(value, self.limits, "value", 0, &mut budget)?;
        let encoded = serde_json::to_string(&normalized).map_err(|error| {
            MajikLicenseInputError::new(format!("JSON serialization failed: {error}"))
        })?;
        if encoded.len() > self.limits.max_document_bytes() {
            return Err(MajikLicenseLimitError::new(
                "Encoded JSON exceeds the configured document-size limit",
            )
            .into());
        }
        Ok(encoded)
    }

    pub const fn limits(&self) -> LicenseLimits {
        self.limits
    }
}

fn map_limits_error(error: crate::core::limits::LicenseLimitsError) -> MajikLicenseCodecError {
    match error {
        crate::core::limits::LicenseLimitsError::Input(error) => {
            MajikLicenseCodecError::Input(error)
        }
        crate::core::limits::LicenseLimitsError::Limit(error) => {
            MajikLicenseCodecError::Limit(error)
        }
    }
}

#[derive(Default)]
struct Budget {
    nodes: usize,
    bytes: usize,
}

fn consume_bytes(
    limits: LicenseLimits,
    budget: &mut Budget,
    byte_length: usize,
    field: &str,
) -> Result<(), MajikLicenseCodecError> {
    if byte_length > limits.max_document_bytes().saturating_sub(budget.bytes) {
        return Err(MajikLicenseLimitError::new(format!(
            "{field} exceeds the aggregate JSON byte limit"
        ))
        .into());
    }
    budget.bytes += byte_length;
    Ok(())
}

fn count_node(
    limits: LicenseLimits,
    depth: usize,
    budget: &mut Budget,
) -> Result<(), MajikLicenseCodecError> {
    if depth > limits.max_nesting_depth() {
        return Err(MajikLicenseLimitError::new(
            "JSON input exceeds the configured nesting-depth limit",
        )
        .into());
    }
    budget.nodes += 1;
    if budget.nodes > limits.max_nodes() {
        return Err(MajikLicenseLimitError::new(
            "JSON input exceeds the configured aggregate node limit",
        )
        .into());
    }
    Ok(())
}

fn check_key(key: &str, limits: LicenseLimits) -> Result<(), MajikLicenseCodecError> {
    if key.len() > limits.max_metadata_string_bytes() {
        return Err(MajikLicenseLimitError::new(
            "JSON object key exceeds the configured string byte limit (UTF-8)",
        )
        .into());
    }
    if matches!(key, "__proto__" | "prototype" | "constructor") {
        return Err(
            MajikLicenseInputError::new("JSON object contains a prototype-sensitive key").into(),
        );
    }
    Ok(())
}

fn normalize_number(number: &Number, field: &str) -> Result<Value, MajikLicenseCodecError> {
    if let Some(value) = number.as_i64() {
        if (-(MAX_SAFE_INTEGER as i64)..=(MAX_SAFE_INTEGER as i64)).contains(&value) {
            return Ok(Value::Number(Number::from(value)));
        }
    }
    if let Some(value) = number.as_u64() {
        if value <= MAX_SAFE_INTEGER {
            return Ok(Value::Number(Number::from(value)));
        }
    }
    let Some(value) = number.as_f64() else {
        return Err(
            MajikLicenseInputError::new(format!("{field} must be a finite safe integer")).into(),
        );
    };
    if !value.is_finite() || value.fract() != 0.0 || value.abs() > MAX_SAFE_INTEGER as f64 {
        return Err(
            MajikLicenseInputError::new(format!("{field} must be a finite safe integer")).into(),
        );
    }
    Ok(Value::Number(Number::from(value as i64)))
}

fn duplicate_json_string(value: &str, field: &str) -> Result<String, MajikLicenseCodecError> {
    let mut output = String::new();
    output.try_reserve_exact(value.len()).map_err(|_| {
        MajikLicenseLimitError::new(format!(
            "{field} exceeds the available JSON allocation budget"
        ))
    })?;
    output.push_str(value);
    Ok(output)
}

fn normalize_json(
    value: &Value,
    limits: LicenseLimits,
    path: &str,
    depth: usize,
    budget: &mut Budget,
) -> Result<Value, MajikLicenseCodecError> {
    count_node(limits, depth, budget)?;
    match value {
        Value::Null => Ok(Value::Null),
        Value::Bool(value) => Ok(Value::Bool(*value)),
        Value::String(value) => {
            consume_bytes(limits, budget, value.len(), path)?;
            if value.len() > limits.max_metadata_string_bytes() {
                return Err(MajikLicenseLimitError::new(format!(
                    "{path} exceeds the configured string byte limit (UTF-8)"
                ))
                .into());
            }
            Ok(Value::String(duplicate_json_string(value, path)?))
        }
        Value::Number(value) => normalize_number(value, path),
        Value::Array(values) => {
            if values.len() > limits.max_nodes().saturating_sub(budget.nodes) {
                return Err(MajikLicenseLimitError::new(
                    "JSON array exceeds the configured aggregate node limit",
                )
                .into());
            }
            let mut result = Vec::new();
            result.try_reserve_exact(values.len()).map_err(|_| {
                MajikLicenseLimitError::new(
                    "JSON array exceeds the available normalization allocation budget",
                )
            })?;
            for (index, item) in values.iter().enumerate() {
                result.push(normalize_json(
                    item,
                    limits,
                    &format!("{path}[{index}]"),
                    depth + 1,
                    budget,
                )?);
            }
            Ok(Value::Array(result))
        }
        Value::Object(values) => {
            if values.len() > limits.max_nodes().saturating_sub(budget.nodes) / 2 {
                return Err(MajikLicenseLimitError::new(
                    "JSON object exceeds the configured aggregate node limit",
                )
                .into());
            }
            let mut result = Map::new();
            for (key, item) in values {
                count_node(limits, depth + 1, budget)?;
                consume_bytes(limits, budget, key.len(), path)?;
                check_key(key, limits)?;
                result.insert(
                    duplicate_json_string(key, path)?,
                    normalize_json(item, limits, &format!("{path}.{key}"), depth + 1, budget)?,
                );
            }
            Ok(Value::Object(result))
        }
    }
}

struct Parser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    offset: usize,
    limits: LicenseLimits,
    budget: Budget,
}

impl<'a> Parser<'a> {
    fn new(text: &'a str, limits: LicenseLimits) -> Self {
        Self {
            text,
            bytes: text.as_bytes(),
            offset: 0,
            limits,
            budget: Budget::default(),
        }
    }

    fn parse(mut self) -> Result<Value, MajikLicenseCodecError> {
        self.skip_whitespace();
        let result = self.read_value(0)?;
        self.skip_whitespace();
        if self.offset != self.bytes.len() {
            return self.fail("JSON input contains trailing data");
        }
        Ok(result)
    }

    fn fail<T>(&self, message: &str) -> Result<T, MajikLicenseCodecError> {
        Err(MajikLicenseParseError::new(format!("{message} at JSON byte {}", self.offset)).into())
    }

    fn skip_whitespace(&mut self) {
        while matches!(
            self.bytes.get(self.offset),
            Some(b' ' | b'\t' | b'\n' | b'\r')
        ) {
            self.offset += 1;
        }
    }

    fn count(&mut self, depth: usize) -> Result<(), MajikLicenseCodecError> {
        count_node(self.limits, depth, &mut self.budget)
    }

    fn read_value(&mut self, depth: usize) -> Result<Value, MajikLicenseCodecError> {
        self.count(depth)?;
        self.skip_whitespace();
        match self.bytes.get(self.offset).copied() {
            Some(b'{') => self.read_object(depth),
            Some(b'[') => self.read_array(depth),
            Some(b'"') => self.read_string("JSON string").map(Value::String),
            Some(b't') => self.read_literal(b"true", Value::Bool(true)),
            Some(b'f') => self.read_literal(b"false", Value::Bool(false)),
            Some(b'n') => self.read_literal(b"null", Value::Null),
            Some(b'-' | b'0'..=b'9') => self.read_number(),
            _ => self.fail("Expected a JSON value"),
        }
    }

    fn read_literal(
        &mut self,
        expected: &[u8],
        value: Value,
    ) -> Result<Value, MajikLicenseCodecError> {
        let end = self.offset.saturating_add(expected.len());
        if self.bytes.get(self.offset..end) != Some(expected) {
            return self.fail("Malformed JSON literal");
        }
        self.offset = end;
        Ok(value)
    }

    fn read_string(&mut self, field: &str) -> Result<String, MajikLicenseCodecError> {
        let start = self.offset;
        if self.bytes.get(self.offset) != Some(&b'"') {
            return self.fail("Expected a quoted JSON string");
        }
        self.offset += 1;
        let mut closed = false;
        let maximum_encoded_content_bytes = self
            .limits
            .max_metadata_string_bytes()
            .saturating_mul(6);
        while let Some(byte) = self.bytes.get(self.offset).copied() {
            if byte == b'"' {
                self.offset += 1;
                closed = true;
                break;
            }
            if byte < 0x20 {
                return self.fail("Unescaped control character in JSON string");
            }
            if byte == b'\\' {
                self.offset += 1;
                match self.bytes.get(self.offset).copied() {
                    Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => {
                        self.offset += 1;
                    }
                    Some(b'u') => {
                        let start_hex = self.offset + 1;
                        let end_hex = start_hex + 4;
                        let Some(hex) = self.bytes.get(start_hex..end_hex) else {
                            return self.fail("Incomplete JSON Unicode escape");
                        };
                        if !hex.iter().all(u8::is_ascii_hexdigit) {
                            return self.fail("Invalid JSON Unicode escape");
                        }
                        self.offset = end_hex;
                    }
                    _ => return self.fail("Invalid JSON string escape"),
                }
            } else {
                self.offset += 1;
            }

            // Even the longest valid JSON escape ( ) uses at most six
            // source bytes per decoded UTF-8 byte. Reject impossible-to-fit
            // strings before asking serde_json to allocate their decoded copy.
            if self.offset.saturating_sub(start.saturating_add(1))
                > maximum_encoded_content_bytes
            {
                return Err(MajikLicenseLimitError::new(format!(
                    "{field} exceeds the maximum encoded string byte limit"
                ))
                .into());
            }
        }
        if !closed {
            return self.fail("Unterminated JSON string");
        }
        let raw = &self.text[start..self.offset];
        let decoded: String = serde_json::from_str(raw).map_err(|error| {
            MajikLicenseParseError::new(format!("Malformed JSON string: {error}"))
        })?;
        if decoded.len() > self.limits.max_metadata_string_bytes() {
            return Err(MajikLicenseLimitError::new(format!(
                "{field} exceeds the configured string byte limit (UTF-8)"
            ))
            .into());
        }
        Ok(decoded)
    }

    fn read_number(&mut self) -> Result<Value, MajikLicenseCodecError> {
        let start = self.offset;
        while let Some(byte) = self.bytes.get(self.offset).copied() {
            if matches!(byte, b',' | b']' | b'}' | b' ' | b'\t' | b'\n' | b'\r') {
                break;
            }
            self.offset += 1;
        }
        if start == self.offset {
            return self.fail("Malformed JSON number");
        }
        let raw = &self.text[start..self.offset];
        let number: Number = serde_json::from_str(raw)
            .map_err(|_| MajikLicenseParseError::new("Malformed JSON number"))?;
        normalize_number(&number, "JSON number")
    }

    fn read_array(&mut self, depth: usize) -> Result<Value, MajikLicenseCodecError> {
        self.offset += 1;
        self.skip_whitespace();
        let mut result = Vec::new();
        if self.bytes.get(self.offset) == Some(&b']') {
            self.offset += 1;
            return Ok(Value::Array(result));
        }
        loop {
            result.try_reserve(1).map_err(|_| {
                MajikLicenseLimitError::new(
                    "JSON array exceeds the available parser allocation budget",
                )
            })?;
            result.push(self.read_value(depth + 1)?);
            self.skip_whitespace();
            match self.bytes.get(self.offset).copied() {
                Some(b']') => {
                    self.offset += 1;
                    return Ok(Value::Array(result));
                }
                Some(b',') => {
                    self.offset += 1;
                    self.skip_whitespace();
                }
                _ => return self.fail("Expected ',' or ']' in JSON array"),
            }
        }
    }

    fn read_object(&mut self, depth: usize) -> Result<Value, MajikLicenseCodecError> {
        self.offset += 1;
        self.skip_whitespace();
        let mut result = Map::new();
        if self.bytes.get(self.offset) == Some(&b'}') {
            self.offset += 1;
            return Ok(Value::Object(result));
        }
        loop {
            self.count(depth + 1)?;
            let key = self.read_string("JSON object key")?;
            if result.contains_key(&key) {
                return Err(MajikLicenseParseError::new(format!(
                    "JSON object contains a duplicate key: {}",
                    key.chars().take(128).collect::<String>()
                ))
                .into());
            }
            check_key(&key, self.limits)?;
            self.skip_whitespace();
            if self.bytes.get(self.offset) != Some(&b':') {
                return self.fail("Expected ':' after JSON object key");
            }
            self.offset += 1;
            let value = self.read_value(depth + 1)?;
            result.insert(key, value);
            self.skip_whitespace();
            match self.bytes.get(self.offset).copied() {
                Some(b'}') => {
                    self.offset += 1;
                    return Ok(Value::Object(result));
                }
                Some(b',') => {
                    self.offset += 1;
                    self.skip_whitespace();
                }
                _ => return self.fail("Expected ',' or '}' in JSON object"),
            }
        }
    }
}
