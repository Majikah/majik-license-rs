//! Strict validator for unsigned, display-only license metadata.

use crate::core::limits::{resolve_license_limits, LicenseLimits, LicenseLimitsOverrides};
use crate::core::types::license_metadata::LicenseMetadata;
use crate::core::validation::error::{invalid_input, limit_error, CoreValidationError};
use crate::core::validation::guards::{
    assert_exact_keys, assert_plain_record, clone_bounded_json_object,
};
use serde_json::{Map, Value};

const ROOT_FIELDS: &[&str] = &[
    "software",
    "issuer",
    "application",
    "platform",
    "description",
];
const PROTOTYPE_SENSITIVE_KEYS: &[&str] = &[
    "__proto__",
    "prototype",
    "constructor",
    "tostring",
    "tolocalestring",
    "valueof",
    "hasownproperty",
    "isprototypeof",
    "propertyisenumerable",
    "__definegetter__",
    "__definesetter__",
    "__lookupgetter__",
    "__lookupsetter__",
];

fn normalize_key(key: &str, field: &str, maximum_bytes: usize) -> Result<(), CoreValidationError> {
    if key.is_empty() || key.trim() != key || key.len() > maximum_bytes {
        return Err(invalid_input(format!(
            "{field} must be a non-empty bounded string"
        )));
    }
    let lower = key.to_ascii_lowercase();
    let normalized = lower.replace('-', "").replace('_', "");
    let reserved = PROTOTYPE_SENSITIVE_KEYS.contains(&lower.as_str());
    let contains_in_order = |first: &str, second: &str| {
        normalized
            .find(first)
            .is_some_and(|start| normalized[start + first.len()..].contains(second))
    };
    let secret = contains_in_order("private", "key")
        || contains_in_order("key", "private")
        || contains_in_order("secret", "key")
        || contains_in_order("secret", "material")
        || contains_in_order("private", "material")
        || normalized.contains("mnemonic")
        || normalized.contains("passphrase")
        || normalized.contains("password")
        || normalized.contains("recovery")
        || normalized.contains("seedphrase")
        || normalized.contains("seedbytes")
        || (normalized.contains("symmetric") && normalized.contains("secret"))
        || (normalized.contains("derived") && normalized.contains("secret"))
        || normalized.contains("secret")
        || normalized.contains("credential")
        || normalized.contains("token");
    if reserved || secret {
        return Err(invalid_input(format!(
            "{field} uses a reserved or secret-bearing property name"
        )));
    }
    Ok(())
}

fn budget_value(
    value: &Value,
    limits: &LicenseLimits,
    depth: usize,
    path: &str,
    nodes: &mut usize,
    bytes: &mut usize,
) -> Result<(), CoreValidationError> {
    *nodes += 1;
    if *nodes > limits.max_nodes() {
        return Err(limit_error(
            "License metadata exceeds the aggregate node limit",
        ));
    }
    if depth > limits.max_nesting_depth() {
        return Err(limit_error(format!(
            "License metadata exceeds the maximum nesting depth at {path}"
        )));
    }

    match value {
        Value::String(text) => {
            *bytes = bytes.saturating_add(text.len());
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                budget_value(
                    item,
                    limits,
                    depth + 1,
                    &format!("{path}[{index}]"),
                    nodes,
                    bytes,
                )?;
            }
        }
        Value::Object(entries) => {
            for (key, item) in entries {
                normalize_key(
                    key,
                    &format!("{path}.{key}"),
                    limits.max_metadata_string_bytes(),
                )?;
                *bytes = bytes.saturating_add(key.len());
                budget_value(
                    item,
                    limits,
                    depth + 1,
                    &format!("{path}.{key}"),
                    nodes,
                    bytes,
                )?;
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }

    if *bytes > limits.max_document_bytes() {
        return Err(limit_error(
            "License metadata exceeds the aggregate document byte limit",
        ));
    }
    Ok(())
}

fn section<'a>(
    root: &'a Map<String, Value>,
    key: &str,
    allowed: &[&str],
) -> Result<&'a Map<String, Value>, CoreValidationError> {
    let value = root
        .get(key)
        .ok_or_else(|| invalid_input(format!("metadata.{key} is required")))?;
    let record = assert_plain_record(value, &format!("metadata.{key}"))?;
    assert_exact_keys(record, allowed, &format!("metadata.{key}"))?;
    Ok(record)
}

fn require_section_name(
    record: &Map<String, Value>,
    field: &str,
    limits: &LicenseLimits,
) -> Result<(), CoreValidationError> {
    let name = record
        .get("name")
        .ok_or_else(|| invalid_input(format!("{field}.name is required")))?;
    crate::core::validation::guards::require_string(
        name,
        &format!("{field}.name"),
        limits.max_metadata_string_bytes(),
    )?;
    Ok(())
}

fn optional_section_strings(
    record: &Map<String, Value>,
    field: &str,
    keys: &[&str],
    url_keys: &[&str],
    limits: &LicenseLimits,
) -> Result<(), CoreValidationError> {
    for key in keys {
        if let Some(value) = record.get(*key) {
            let value = crate::core::validation::guards::require_string(
                value,
                &format!("{field}.{key}"),
                limits.max_metadata_string_bytes(),
            )?;
            if url_keys.contains(key) {
                validate_http_url(value, &format!("{field}.{key}"))?;
            }
        }
    }
    Ok(())
}

fn validate_http_url(value: &str, field: &str) -> Result<(), CoreValidationError> {
    let invalid = || invalid_input(format!("{field} must be a valid absolute HTTP(S) URL"));
    let Some((scheme, remainder)) = value.split_once("://") else {
        return Err(invalid());
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err(invalid());
    }

    let authority_end = remainder
        .find(|character| matches!(character, '/' | '?' | '#'))
        .unwrap_or(remainder.len());
    let authority = &remainder[..authority_end];
    if authority.is_empty()
        || authority.contains('@')
        || authority.chars().any(char::is_whitespace)
        || authority.contains(char::from(92))
    {
        return Err(invalid());
    }

    if authority.starts_with('[') {
        let Some(close) = authority.find(']') else {
            return Err(invalid());
        };
        authority[1..close]
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| invalid())?;
        let suffix = &authority[close + 1..];
        if !suffix.is_empty() {
            let port = suffix
                .strip_prefix(':')
                .filter(|value| !value.is_empty())
                .ok_or_else(|| invalid())?;
            port.parse::<u16>().map_err(|_| invalid())?;
        }
    } else {
        if authority.matches(':').count() > 1 {
            return Err(invalid());
        }
        let (host, port) = authority
            .split_once(':')
            .map_or((authority, None), |(host, port)| (host, Some(port)));
        if host.is_empty() {
            return Err(invalid());
        }
        if let Some(port) = port {
            if port.is_empty() {
                return Err(invalid());
            }
            port.parse::<u16>().map_err(|_| invalid())?;
        }
    }
    Ok(())
}

fn validate_sections(
    root: &Map<String, Value>,
    limits: &LicenseLimits,
) -> Result<(), CoreValidationError> {
    let software = section(
        root,
        "software",
        &[
            "name",
            "identifier",
            "version",
            "vendor",
            "description",
            "websiteUrl",
            "logoUrl",
        ],
    )?;
    require_section_name(software, "metadata.software", limits)?;
    optional_section_strings(
        software,
        "metadata.software",
        &[
            "identifier",
            "version",
            "vendor",
            "description",
            "websiteUrl",
            "logoUrl",
        ],
        &["websiteUrl", "logoUrl"],
        limits,
    )?;

    let issuer = section(
        root,
        "issuer",
        &[
            "name",
            "websiteUrl",
            "supportUrl",
            "privacyPolicyUrl",
            "termsOfServiceUrl",
        ],
    )?;
    require_section_name(issuer, "metadata.issuer", limits)?;
    optional_section_strings(
        issuer,
        "metadata.issuer",
        &[
            "websiteUrl",
            "supportUrl",
            "privacyPolicyUrl",
            "termsOfServiceUrl",
        ],
        &[
            "websiteUrl",
            "supportUrl",
            "privacyPolicyUrl",
            "termsOfServiceUrl",
        ],
        limits,
    )?;

    let application = section(
        root,
        "application",
        &[
            "name",
            "identifier",
            "version",
            "build",
            "channel",
            "websiteUrl",
            "iconUrl",
        ],
    )?;
    require_section_name(application, "metadata.application", limits)?;
    optional_section_strings(
        application,
        "metadata.application",
        &[
            "identifier",
            "version",
            "build",
            "channel",
            "websiteUrl",
            "iconUrl",
        ],
        &["websiteUrl", "iconUrl"],
        limits,
    )?;

    if root.contains_key("platform") {
        let platform = section(
            root,
            "platform",
            &[
                "name",
                "version",
                "architecture",
                "runtime",
                "runtimeVersion",
            ],
        )?;
        require_section_name(platform, "metadata.platform", limits)?;
        optional_section_strings(
            platform,
            "metadata.platform",
            &["version", "architecture", "runtime", "runtimeVersion"],
            &[],
            limits,
        )?;
    }

    if let Some(description) = root.get("description") {
        crate::core::validation::guards::require_string(
            description,
            "metadata.description",
            limits.max_metadata_string_bytes(),
        )?;
    }

    Ok(())
}

fn parse_metadata(value: Value) -> Result<LicenseMetadata, CoreValidationError> {
    serde_json::from_value(value)
        .map_err(|error| invalid_input(format!("Invalid license metadata: {error}")))
}

/// Validate and snapshot unsigned display metadata.
///
/// Required/optional application-defined custom fields cannot be represented as
/// TypeScript-style generics in a runtime Rust value. They are retained in the
/// flattened custom-field map and are still subject to all key/value safety
/// checks. Metadata never establishes issuer trust or authorization.
pub fn validate_license_metadata(
    input: &Value,
    overrides: Option<&LicenseLimitsOverrides>,
) -> Result<LicenseMetadata, CoreValidationError> {
    let limits = resolve_license_limits(overrides)?;
    validate_license_metadata_with_limits(input, &limits)
}

pub(crate) fn validate_license_metadata_with_limits(
    input: &Value,
    limits: &LicenseLimits,
) -> Result<LicenseMetadata, CoreValidationError> {
    assert_plain_record(input, "metadata")?;
    let cloned = clone_bounded_json_object(
        input,
        limits.max_nesting_depth(),
        "metadata",
        limits.max_metadata_string_bytes(),
    )?;

    let mut nodes = 0;
    let mut bytes = 0;
    budget_value(
        &Value::Object(cloned.clone()),
        limits,
        0,
        "metadata",
        &mut nodes,
        &mut bytes,
    )?;

    let custom_count = cloned
        .keys()
        .filter(|key| !ROOT_FIELDS.contains(&key.as_str()))
        .count();
    if custom_count > limits.max_extensions() {
        return Err(limit_error(
            "License metadata contains too many custom fields",
        ));
    }

    for key in cloned.keys() {
        normalize_key(
            key,
            &format!("metadata.{key}"),
            limits.max_metadata_string_bytes(),
        )?;
    }
    validate_sections(&cloned, limits)?;
    if !cloned.contains_key("software")
        || !cloned.contains_key("issuer")
        || !cloned.contains_key("application")
    {
        return Err(invalid_input(
            "metadata.software, metadata.issuer, and metadata.application are required",
        ));
    }

    parse_metadata(Value::Object(cloned))
}
