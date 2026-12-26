//! RFC 8949 core-deterministic CBOR codec and strict preflight scanner.

use crate::core::errors::{
    MajikLicenseCodecError, MajikLicenseConfigurationError, MajikLicenseInputError,
    MajikLicenseLimitError, MajikLicenseParseError,
};
use crate::core::limits::{LicenseLimits, DEFAULT_LICENSE_LIMITS, MAX_SAFE_INTEGER};
use ciborium::value::Value;
use std::io::{self, Write};

const MAX_U32_CBOR_LENGTH: usize = u32::MAX as usize;

/// Scalar and recursive values supported by the MJKLIC CBOR data model.
pub type CborValue = Value;

/// Required MJKLIC V1 CBOR encoding profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CborEncodeOptions {
    /// Value for `profile` in this MJKLIC SDK type.
    pub profile: CborProfile,
    /// Value for `allow_tags` in this MJKLIC SDK type.
    pub allow_tags: bool,
    /// Value for `allow_indefinite_lengths` in this MJKLIC SDK type.
    pub allow_indefinite_lengths: bool,
    /// Value for `map_keys` in this MJKLIC SDK type.
    pub map_keys: CborMapKeys,
    /// Value for `map_key_order` in this MJKLIC SDK type.
    pub map_key_order: CborMapKeyOrder,
}

/// Required MJKLIC V1 CBOR decoding profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CborDecodeOptions {
    /// Value for `limits` in this MJKLIC SDK type.
    pub limits: LicenseLimits,
    /// Value for `profile` in this MJKLIC SDK type.
    pub profile: CborProfile,
    /// Value for `require_deterministic` in this MJKLIC SDK type.
    pub require_deterministic: bool,
    /// Value for `allow_tags` in this MJKLIC SDK type.
    pub allow_tags: bool,
    /// Value for `allow_indefinite_lengths` in this MJKLIC SDK type.
    pub allow_indefinite_lengths: bool,
    /// Value for `map_keys` in this MJKLIC SDK type.
    pub map_keys: CborMapKeys,
    /// Value for `reject_duplicate_map_keys` in this MJKLIC SDK type.
    pub reject_duplicate_map_keys: bool,
    /// Value for `reject_trailing_data` in this MJKLIC SDK type.
    pub reject_trailing_data: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Available cases in this MJKLIC SDK type.
pub enum CborProfile {
    /// The `Rfc8949CoreDeterministic` case of this protocol type.
    Rfc8949CoreDeterministic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Available cases in this MJKLIC SDK type.
pub enum CborMapKeys {
    /// The `TextOnly` case of this protocol type.
    TextOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Available cases in this MJKLIC SDK type.
pub enum CborMapKeyOrder {
    /// The `BytewiseLexicographic` case of this protocol type.
    BytewiseLexicographic,
}

/// Normative MJKLIC V1 encoder options.
pub const MJKLIC_V1_CBOR_OPTIONS: CborEncodeOptions = CborEncodeOptions {
    profile: CborProfile::Rfc8949CoreDeterministic,
    allow_tags: false,
    allow_indefinite_lengths: false,
    map_keys: CborMapKeys::TextOnly,
    map_key_order: CborMapKeyOrder::BytewiseLexicographic,
};

/// Port for a deterministic-CBOR implementation.
pub trait DeterministicCborCodec: Send + Sync {
    /// Implement this operation using authenticated subject context and the provider's established trust boundary.
    fn encode(
        &self,
        value: &CborValue,
        options: CborEncodeOptions,
    ) -> Result<Vec<u8>, MajikLicenseCodecError>;

    /// Implement this operation using authenticated subject context and the provider's established trust boundary.
    fn decode(
        &self,
        bytes: &[u8],
        options: CborDecodeOptions,
    ) -> Result<CborValue, MajikLicenseCodecError>;
}

/// Bounded concrete CBOR codec. The decoder never sees bytes until strict preflight succeeds.
#[derive(Debug, Clone, Copy)]
pub struct CborV1Codec {
    limits: LicenseLimits,
}

impl Default for CborV1Codec {
    fn default() -> Self {
        Self {
            limits: DEFAULT_LICENSE_LIMITS,
        }
    }
}

impl CborV1Codec {
    /// Create or configure this codec, error, or provider value.
    pub const fn new() -> Self {
        Self {
            limits: DEFAULT_LICENSE_LIMITS,
        }
    }

    /// Create or configure this codec, error, or provider value.
    pub const fn with_limits(limits: LicenseLimits) -> Self {
        Self { limits }
    }

    /// Perform this operation and return a typed result or error.
    pub const fn limits(&self) -> LicenseLimits {
        self.limits
    }

    fn validate_encode_options(options: CborEncodeOptions) -> Result<(), MajikLicenseCodecError> {
        if options.profile != CborProfile::Rfc8949CoreDeterministic
            || options.allow_tags
            || options.allow_indefinite_lengths
            || options.map_keys != CborMapKeys::TextOnly
            || options.map_key_order != CborMapKeyOrder::BytewiseLexicographic
        {
            return Err(MajikLicenseConfigurationError::new(
                "MJKLIC requires RFC 8949 core-deterministic CBOR with text-only bytewise-sorted map keys",
            )
            .into());
        }
        Ok(())
    }

    fn validate_decode_options(options: CborDecodeOptions) -> Result<(), MajikLicenseCodecError> {
        if options.profile != CborProfile::Rfc8949CoreDeterministic
            || !options.require_deterministic
            || options.allow_tags
            || options.allow_indefinite_lengths
            || options.map_keys != CborMapKeys::TextOnly
            || !options.reject_duplicate_map_keys
            || !options.reject_trailing_data
        {
            return Err(MajikLicenseConfigurationError::new(
                "MJKLIC requires strict deterministic CBOR decoding",
            )
            .into());
        }
        Ok(())
    }
}

impl DeterministicCborCodec for CborV1Codec {
    fn encode(
        &self,
        value: &CborValue,
        options: CborEncodeOptions,
    ) -> Result<Vec<u8>, MajikLicenseCodecError> {
        Self::validate_encode_options(options)?;
        let mut budget = Budget { nodes: 0, bytes: 0 };
        let normalized = normalize_value(value, self.limits, "value", 0, &mut budget)?;

        let mut writer = BoundedWriter::new(self.limits.max_document_bytes());
        ciborium::ser::into_writer(&normalized, &mut writer).map_err(|error| {
            if error.to_string().contains("CBOR output limit exceeded") {
                MajikLicenseCodecError::Limit(MajikLicenseLimitError::new(
                    "CBOR encoded document exceeds the configured document-size limit",
                ))
            } else {
                MajikLicenseCodecError::Configuration(MajikLicenseConfigurationError::new(format!(
                    "CBOR serialization failed: {error}"
                )))
            }
        })?;
        let bytes = writer.into_inner();
        if bytes.is_empty() {
            return Err(MajikLicenseParseError::new("CBOR encoder produced an empty item").into());
        }
        assert_deterministic_cbor(&bytes, self.limits)?;
        Ok(bytes)
    }

    fn decode(
        &self,
        bytes: &[u8],
        options: CborDecodeOptions,
    ) -> Result<CborValue, MajikLicenseCodecError> {
        Self::validate_decode_options(options)?;
        let limits = self.limits.stricter_than(options.limits);
        assert_deterministic_cbor(bytes, limits)?;

        let mut remaining = bytes;
        let value: Value = ciborium::de::from_reader(&mut remaining).map_err(|error| {
            MajikLicenseParseError::new(format!("Malformed CBOR item: {error}"))
        })?;
        if !remaining.is_empty() {
            return Err(MajikLicenseParseError::new(
                "CBOR input must contain exactly one data item with no trailing bytes",
            )
            .into());
        }
        Ok(value)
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
            "{field} exceeds the aggregate CBOR byte budget"
        ))
        .into());
    }
    budget.bytes += byte_length;
    Ok(())
}

fn duplicate_cbor_text(value: &str, field: &str) -> Result<String, MajikLicenseCodecError> {
    let mut output = String::new();
    output.try_reserve_exact(value.len()).map_err(|_| {
        MajikLicenseLimitError::new(format!(
            "{field} exceeds the available CBOR normalization allocation budget"
        ))
    })?;
    output.push_str(value);
    Ok(output)
}

fn duplicate_cbor_bytes(value: &[u8], field: &str) -> Result<Vec<u8>, MajikLicenseCodecError> {
    let mut output = Vec::new();
    output.try_reserve_exact(value.len()).map_err(|_| {
        MajikLicenseLimitError::new(format!(
            "{field} exceeds the available CBOR normalization allocation budget"
        ))
    })?;
    output.extend_from_slice(value);
    Ok(output)
}

fn normalize_value(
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
        Value::Integer(value) => {
            let integer = i128::from(*value);
            if integer < -(MAX_SAFE_INTEGER as i128) || integer > MAX_SAFE_INTEGER as i128 {
                return Err(
                    MajikLicenseInputError::new(format!("{path} must be a safe integer")).into(),
                );
            }
            Ok(Value::Integer(*value))
        }
        Value::Float(_) => Err(MajikLicenseInputError::new(format!(
            "{path} floating-point values are not supported by MJKLIC CBOR"
        ))
        .into()),
        Value::Bytes(value) => {
            consume_bytes(limits, budget, value.len(), path)?;
            if value.len() > limits.max_document_bytes() {
                return Err(MajikLicenseLimitError::new(format!(
                    "{path} byte string exceeds the document-size limit"
                ))
                .into());
            }
            Ok(Value::Bytes(duplicate_cbor_bytes(value, path)?))
        }
        Value::Text(value) => {
            consume_bytes(limits, budget, value.len(), path)?;
            if value.len() > limits.max_metadata_string_bytes() {
                return Err(MajikLicenseLimitError::new(format!(
                    "{path} exceeds the configured string byte limit (UTF-8)"
                ))
                .into());
            }
            Ok(Value::Text(duplicate_cbor_text(value, path)?))
        }
        Value::Array(values) => {
            if values.len() > limits.max_nodes().saturating_sub(budget.nodes) {
                return Err(MajikLicenseLimitError::new(
                    "CBOR array exceeds the configured aggregate node limit",
                )
                .into());
            }
            let mut result = Vec::new();
            result.try_reserve_exact(values.len()).map_err(|_| {
                MajikLicenseLimitError::new(
                    "CBOR array exceeds the available normalization allocation budget",
                )
            })?;
            for (index, item) in values.iter().enumerate() {
                result.push(normalize_value(
                    item,
                    limits,
                    &format!("{path}[{index}]"),
                    depth + 1,
                    budget,
                )?);
            }
            Ok(Value::Array(result))
        }
        Value::Map(entries) => {
            if entries.len() > limits.max_nodes().saturating_sub(budget.nodes) / 2 {
                return Err(MajikLicenseLimitError::new(
                    "CBOR map exceeds the configured aggregate node limit",
                )
                .into());
            }
            let mut normalized = Vec::new();
            normalized.try_reserve_exact(entries.len()).map_err(|_| {
                MajikLicenseLimitError::new(
                    "CBOR map exceeds the available normalization allocation budget",
                )
            })?;
            for (key, item) in entries {
                let Value::Text(text_key) = key else {
                    return Err(MajikLicenseInputError::new(format!(
                        "{path} map keys must be text strings"
                    ))
                    .into());
                };
                consume_bytes(limits, budget, text_key.len(), path)?;
                if text_key.len() > limits.max_metadata_string_bytes() {
                    return Err(MajikLicenseLimitError::new(format!(
                        "{path} map key exceeds the configured string byte limit"
                    ))
                    .into());
                }
                if matches!(text_key.as_str(), "__proto__" | "prototype" | "constructor") {
                    return Err(MajikLicenseInputError::new(format!(
                        "{path} contains a prototype-sensitive map key"
                    ))
                    .into());
                }
                count_node(limits, depth + 1, budget)?;
                let normalized_item = normalize_value(
                    item,
                    limits,
                    &format!("{path}.{text_key}"),
                    depth + 1,
                    budget,
                )?;
                let encoded_key = encode_deterministic_text_key(text_key)?;
                normalized.push((
                    encoded_key,
                    Value::Text(duplicate_cbor_text(text_key, path)?),
                    normalized_item,
                ));
            }
            normalized.sort_unstable_by(|left, right| left.0.cmp(&right.0));
            for pair in normalized.windows(2) {
                if pair[0].0 == pair[1].0 {
                    return Err(MajikLicenseInputError::new(format!(
                        "{path} contains a duplicate map key"
                    ))
                    .into());
                }
            }
            let mut result = Vec::new();
            result.try_reserve_exact(normalized.len()).map_err(|_| {
                MajikLicenseLimitError::new(
                    "CBOR map exceeds the available output allocation budget",
                )
            })?;
            for (_, key, item) in normalized {
                result.push((key, item));
            }
            Ok(Value::Map(result))
        }
        Value::Tag(_, _) => {
            Err(MajikLicenseInputError::new(format!("{path} CBOR tags are not permitted")).into())
        }
        _ => Err(MajikLicenseInputError::new(format!(
            "{path} contains a CBOR value unsupported by the MJKLIC profile"
        ))
        .into()),
    }
}

fn count_node(
    limits: LicenseLimits,
    depth: usize,
    budget: &mut Budget,
) -> Result<(), MajikLicenseCodecError> {
    if depth > limits.max_nesting_depth() {
        return Err(MajikLicenseLimitError::new(
            "CBOR value exceeds the configured nesting-depth limit",
        )
        .into());
    }
    budget.nodes += 1;
    if budget.nodes > limits.max_nodes() {
        return Err(MajikLicenseLimitError::new(
            "CBOR value exceeds the configured aggregate node limit",
        )
        .into());
    }
    Ok(())
}

/// Preflight one complete CBOR item before the general decoder materializes it.
pub fn assert_deterministic_cbor(
    bytes: &[u8],
    limits: LicenseLimits,
) -> Result<(), MajikLicenseCodecError> {
    if bytes.is_empty() {
        return Err(MajikLicenseParseError::new("CBOR input must not be empty").into());
    }
    if bytes.len() > limits.max_document_bytes() {
        return Err(MajikLicenseLimitError::new(
            "CBOR input exceeds the configured document-size limit",
        )
        .into());
    }
    let mut scanner = Scanner {
        bytes,
        offset: 0,
        limits,
        nodes: 0,
    };
    scanner.scan_item(0)?;
    if scanner.offset != bytes.len() {
        return Err(MajikLicenseParseError::new(
            "CBOR input must contain exactly one data item with no trailing bytes",
        )
        .into());
    }
    Ok(())
}

struct Scanner<'a> {
    bytes: &'a [u8],
    offset: usize,
    limits: LicenseLimits,
    nodes: usize,
}

struct ItemInfo {
    major: u8,
    text: Option<String>,
}

impl Scanner<'_> {
    fn byte_at(&self, index: usize, field: &str) -> Result<u8, MajikLicenseCodecError> {
        self.bytes.get(index).copied().ok_or_else(|| {
            MajikLicenseParseError::new(format!("Truncated CBOR data while reading {field}")).into()
        })
    }

    fn require_bytes(&self, length: usize, field: &str) -> Result<(), MajikLicenseCodecError> {
        if length > self.bytes.len().saturating_sub(self.offset) {
            return Err(MajikLicenseParseError::new(format!(
                "Truncated CBOR data while reading {field}"
            ))
            .into());
        }
        Ok(())
    }

    fn read_argument(
        &mut self,
        additional: u8,
        field: &str,
    ) -> Result<u64, MajikLicenseCodecError> {
        if additional < 24 {
            return Ok(u64::from(additional));
        }
        if additional == 31 {
            return Err(MajikLicenseParseError::new(
                "Indefinite-length CBOR items are not permitted",
            )
            .into());
        }
        if !(24..=27).contains(&additional) {
            return Err(MajikLicenseParseError::new(format!(
                "Reserved CBOR additional-information value in {field}"
            ))
            .into());
        }
        let width = match additional {
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            _ => unreachable!(),
        };
        self.require_bytes(width, field)?;
        let mut value = 0u64;
        for _ in 0..width {
            value = (value << 8) | u64::from(self.byte_at(self.offset, field)?);
            self.offset += 1;
        }
        let minimum = match width {
            1 => 24,
            2 => 256,
            4 => 65_536,
            8 => 4_294_967_296,
            _ => unreachable!(),
        };
        if value < minimum {
            return Err(MajikLicenseParseError::new(format!(
                "Non-preferred CBOR integer/length encoding in {field}"
            ))
            .into());
        }
        Ok(value)
    }

    fn scan_item(&mut self, depth: usize) -> Result<ItemInfo, MajikLicenseCodecError> {
        if depth > self.limits.max_nesting_depth() {
            return Err(MajikLicenseLimitError::new(
                "CBOR input exceeds the configured nesting-depth limit",
            )
            .into());
        }
        self.nodes += 1;
        if self.nodes > self.limits.max_nodes() {
            return Err(MajikLicenseLimitError::new(
                "CBOR input exceeds the configured aggregate node limit",
            )
            .into());
        }

        let initial = self.byte_at(self.offset, "item header")?;
        self.offset += 1;
        let major = initial >> 5;
        let additional = initial & 0x1f;

        if major == 7 {
            if matches!(additional, 20..=22) {
                return Ok(ItemInfo { major, text: None });
            }
            if additional == 31 {
                return Err(MajikLicenseParseError::new(
                    "Indefinite-length CBOR break/simple values are not permitted",
                )
                .into());
            }
            return Err(MajikLicenseParseError::new(
                "CBOR floating-point, undefined, and unassigned simple values are not permitted",
            )
            .into());
        }
        if major == 6 {
            return Err(
                MajikLicenseParseError::new("CBOR tags are not permitted by MJKLIC V1").into(),
            );
        }

        let argument = self.read_argument(additional, "item argument")?;
        match major {
            0 => {
                if argument > MAX_SAFE_INTEGER {
                    return Err(MajikLicenseLimitError::new(
                        "CBOR integer exceeds the safe-integer range",
                    )
                    .into());
                }
                Ok(ItemInfo { major, text: None })
            }
            1 => {
                if argument >= MAX_SAFE_INTEGER {
                    return Err(MajikLicenseLimitError::new(
                        "CBOR integer exceeds the safe-integer range",
                    )
                    .into());
                }
                Ok(ItemInfo { major, text: None })
            }
            2 | 3 => {
                let length = usize::try_from(argument).map_err(|_| {
                    MajikLicenseLimitError::new("CBOR string length exceeds the supported range")
                })?;
                if major == 3 && length > self.limits.max_metadata_string_bytes() {
                    return Err(MajikLicenseLimitError::new(
                        "CBOR text string exceeds the configured metadata string limit",
                    )
                    .into());
                }
                self.require_bytes(
                    length,
                    if major == 2 {
                        "byte string"
                    } else {
                        "text string"
                    },
                )?;
                let start = self.offset;
                self.offset += length;
                if major == 2 {
                    Ok(ItemInfo { major, text: None })
                } else {
                    let text =
                        std::str::from_utf8(&self.bytes[start..self.offset]).map_err(|error| {
                            MajikLicenseParseError::new(format!(
                                "CBOR text string is not valid UTF-8: {error}"
                            ))
                        })?;
                    Ok(ItemInfo {
                        major,
                        text: Some(text.to_owned()),
                    })
                }
            }
            4 => {
                let length = usize::try_from(argument).map_err(|_| {
                    MajikLicenseLimitError::new("CBOR array length exceeds the supported range")
                })?;
                if length > self.limits.max_nodes().saturating_sub(self.nodes) {
                    return Err(MajikLicenseLimitError::new(
                        "CBOR array exceeds the configured aggregate node limit",
                    )
                    .into());
                }
                for _ in 0..length {
                    self.scan_item(depth + 1)?;
                }
                Ok(ItemInfo { major, text: None })
            }
            5 => {
                let length = usize::try_from(argument).map_err(|_| {
                    MajikLicenseLimitError::new("CBOR map length exceeds the supported range")
                })?;
                if length > self.limits.max_nodes().saturating_sub(self.nodes) / 2 {
                    return Err(MajikLicenseLimitError::new(
                        "CBOR map exceeds the configured aggregate node limit",
                    )
                    .into());
                }
                let mut seen = std::collections::HashSet::with_capacity(length);
                let mut previous: Option<Vec<u8>> = None;
                for _ in 0..length {
                    let key_start = self.offset;
                    let key = self.scan_item(depth + 1)?;
                    let key_end = self.offset;
                    let Some(text_key) = key.text else {
                        return Err(MajikLicenseParseError::new(
                            "MJKLIC CBOR map keys must all be text strings",
                        )
                        .into());
                    };
                    if key.major != 3 {
                        return Err(MajikLicenseParseError::new(
                            "MJKLIC CBOR map keys must all be text strings",
                        )
                        .into());
                    }
                    if matches!(text_key.as_str(), "__proto__" | "prototype" | "constructor") {
                        return Err(MajikLicenseInputError::new(
                            "CBOR map contains a prototype-sensitive key",
                        )
                        .into());
                    }
                    if !seen.insert(text_key) {
                        return Err(
                            MajikLicenseParseError::new("Duplicate CBOR map key detected").into(),
                        );
                    }
                    let encoded_key = self.bytes[key_start..key_end].to_vec();
                    if previous.as_ref().is_some_and(|prior| prior >= &encoded_key) {
                        return Err(MajikLicenseParseError::new(
                            "CBOR map keys are not in RFC 8949 core-deterministic bytewise order",
                        )
                        .into());
                    }
                    previous = Some(encoded_key);
                    self.scan_item(depth + 1)?;
                }
                Ok(ItemInfo { major, text: None })
            }
            _ => Err(MajikLicenseParseError::new("Unsupported CBOR major type").into()),
        }
    }
}

fn encode_deterministic_text_key(value: &str) -> Result<Vec<u8>, MajikLicenseCodecError> {
    let bytes = value.as_bytes();
    let length = bytes.len();
    let mut encoded = Vec::new();
    encoded
        .try_reserve_exact(length.saturating_add(5))
        .map_err(|_| {
            MajikLicenseLimitError::new(
                "CBOR map key exceeds the available encoding allocation budget",
            )
        })?;
    match length {
        0..=23 => encoded.push(0x60 | length as u8),
        24..=255 => encoded.extend_from_slice(&[0x78, length as u8]),
        256..=65_535 => {
            encoded.push(0x79);
            encoded.extend_from_slice(&(length as u16).to_be_bytes());
        }
        65_536..=MAX_U32_CBOR_LENGTH => {
            encoded.push(0x7a);
            encoded.extend_from_slice(&(length as u32).to_be_bytes());
        }
        _ => {
            return Err(MajikLicenseLimitError::new("CBOR map key is too long").into());
        }
    }
    encoded.extend_from_slice(bytes);
    Ok(encoded)
}

struct BoundedWriter {
    bytes: Vec<u8>,
    limit: usize,
}

impl BoundedWriter {
    fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::new(),
            limit,
        }
    }

    fn into_inner(self) -> Vec<u8> {
        self.bytes
    }
}

impl Write for BoundedWriter {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        let remaining = self.limit.saturating_sub(self.bytes.len());
        if input.len() > remaining {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "CBOR output limit exceeded",
            ));
        }
        self.bytes
            .try_reserve(input.len())
            .map_err(|error| io::Error::other(format!("CBOR output allocation failed: {error}")))?;
        self.bytes.extend_from_slice(input);
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
