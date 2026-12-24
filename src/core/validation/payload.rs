//! Strict MJKLIC V1 payload validation and normalization.

use crate::core::limits::{
    resolve_license_limits, LicenseLimits, LicenseLimitsOverrides,
    MAX_SUBJECT_SESSION_PROOF_AGE_SECONDS,
};
use crate::core::types::acceptance::{RecipientAcceptancePolicy, SubjectProofPolicy};
use crate::core::types::activation::LicenseActivationPolicyV1;
use crate::core::types::entitlement::EntitlementScope;
use crate::core::types::payload::LicensePayloadV1;
use crate::core::validation::error::{
    invalid_input, invalid_schema, policy_error, CoreValidationError,
};
use crate::core::validation::guards::{
    assert_dense_array, assert_exact_keys, assert_plain_record, clone_bounded_json,
    clone_bounded_json_object, require_canonical_timestamp, require_string,
};
use jiff::Timestamp;
use serde_json::{Map, Value};
use std::collections::HashSet;

const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

fn object<'a>(
    value: &'a Value,
    field: &str,
    allowed: &[&str],
) -> Result<&'a Map<String, Value>, CoreValidationError> {
    let record = assert_plain_record(value, field)?;
    assert_exact_keys(record, allowed, field)?;
    Ok(record)
}

fn required<'a>(
    record: &'a Map<String, Value>,
    key: &str,
    field: &str,
) -> Result<&'a Value, CoreValidationError> {
    record
        .get(key)
        .ok_or_else(|| invalid_input(format!("{field}.{key} is required")))
}

fn text(value: &Value, field: &str, maximum: usize) -> Result<String, CoreValidationError> {
    Ok(require_string(value, field, maximum)?.to_owned())
}

fn safe_integer(value: &Value, field: &str) -> Result<u64, CoreValidationError> {
    let number = value
        .as_number()
        .ok_or_else(|| invalid_input(format!("{field} must be a safe integer")))?;
    let integer = number
        .as_u64()
        .filter(|value| *value <= MAX_SAFE_INTEGER)
        .or_else(|| {
            number
                .as_i64()
                .filter(|value| *value >= 0 && (*value as u64) <= MAX_SAFE_INTEGER)
                .map(|value| value as u64)
        })
        .or_else(|| {
            number.as_f64().and_then(|value| {
                (value.is_finite()
                    && value.fract() == 0.0
                    && value >= 0.0
                    && value <= MAX_SAFE_INTEGER as f64)
                    .then_some(value as u64)
            })
        });
    integer.ok_or_else(|| invalid_input(format!("{field} must be a safe integer")))
}

fn string_array(
    value: &Value,
    field: &str,
    maximum_string_bytes: usize,
    maximum_items: usize,
    minimum_items: usize,
) -> Result<Vec<String>, CoreValidationError> {
    let items = assert_dense_array(value, field, maximum_items, minimum_items)?;
    items
        .iter()
        .enumerate()
        .map(|(index, item)| text(item, &format!("{field}[{index}]"), maximum_string_bytes))
        .collect()
}

fn unique(values: &[String], field: &str) -> Result<(), CoreValidationError> {
    let mut seen = HashSet::with_capacity(values.len());
    if values.iter().any(|value| !seen.insert(value)) {
        return Err(invalid_input(format!("{field} values must be unique")));
    }
    Ok(())
}

fn timestamp(value: &Value, field: &str) -> Result<String, CoreValidationError> {
    Ok(require_canonical_timestamp(value, field)?.to_owned())
}

fn validate_public_key(value: &Value, field: &str) -> Result<(), CoreValidationError> {
    let key = object(
        value,
        field,
        &["keyId", "algorithmId", "encoding", "publicKey"],
    )?;
    text(
        required(key, "keyId", field)?,
        &format!("{field}.keyId"),
        128,
    )?;
    text(
        required(key, "algorithmId", field)?,
        &format!("{field}.algorithmId"),
        128,
    )?;
    if key.get("encoding").and_then(Value::as_str) != Some("base64url") {
        return Err(invalid_input("Public key encoding must be base64url"));
    }
    let public_key = text(
        required(key, "publicKey", field)?,
        &format!("{field}.publicKey"),
        16_384,
    )?;
    if public_key.is_empty()
        || public_key.len() % 4 == 1
        || !public_key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return Err(invalid_input(
            "Public key value must use canonical unpadded base64url encoding",
        ));
    }
    Ok(())
}

fn validate_key_binding(value: &Value, field: &str) -> Result<(), CoreValidationError> {
    let binding = object(
        value,
        field,
        &["fingerprint", "keys", "enrolledAt", "enrollmentProofId"],
    )?;
    text(
        required(binding, "fingerprint", field)?,
        &format!("{field}.fingerprint"),
        256,
    )?;

    let keys_value = required(binding, "keys", field)?;
    let keys = assert_dense_array(keys_value, &format!("{field}.keys"), 16, 1)?;
    let mut key_ids = Vec::with_capacity(keys.len());
    let mut algorithm_ids = Vec::with_capacity(keys.len());
    for (index, key) in keys.iter().enumerate() {
        let key_field = format!("{field}.keys[{index}]");
        validate_public_key(key, &key_field)?;
        let record = key.as_object().expect("validated as object");
        key_ids.push(text(
            required(record, "keyId", &key_field)?,
            &format!("{key_field}.keyId"),
            128,
        )?);
        algorithm_ids.push(text(
            required(record, "algorithmId", &key_field)?,
            &format!("{key_field}.algorithmId"),
            128,
        )?);
    }
    unique(&key_ids, &format!("{field}.keys.keyId"))?;
    unique(&algorithm_ids, &format!("{field}.keys.algorithmId"))?;

    if let Some(value) = binding.get("enrolledAt") {
        timestamp(value, &format!("{field}.enrolledAt"))?;
    }
    if let Some(value) = binding.get("enrollmentProofId") {
        text(value, &format!("{field}.enrollmentProofId"), 256)?;
    }
    Ok(())
}

fn validate_entitlement(
    value: &Value,
    field: &str,
    expected_subject: Option<&str>,
) -> Result<(), CoreValidationError> {
    let item = object(
        value,
        field,
        &["name", "scope", "value", "quantity", "unit"],
    )?;
    text(
        required(item, "name", field)?,
        &format!("{field}.name"),
        256,
    )?;

    let scope_value = required(item, "scope", field)?;
    let scope = if let Some(subject_id) = expected_subject {
        let scope = object(
            scope_value,
            &format!("{field}.scope"),
            &["kind", "subjectId"],
        )?;
        if scope.get("kind").and_then(Value::as_str) != Some("subject")
            || scope.get("subjectId").and_then(Value::as_str) != Some(subject_id)
        {
            return Err(invalid_input(format!(
                "{field} must be scoped to its containing subject"
            )));
        }
        EntitlementScope::Subject {
            subject_id: subject_id.to_owned(),
        }
    } else {
        let scope = object(scope_value, &format!("{field}.scope"), &["kind"])?;
        if scope.get("kind").and_then(Value::as_str) != Some("license") {
            return Err(invalid_input(format!("{field} must be license-scoped")));
        }
        EntitlementScope::License
    };

    if let Some(quantity) = item.get("quantity") {
        safe_integer(quantity, &format!("{field}.quantity"))?;
    }
    if let Some(unit) = item.get("unit") {
        text(unit, &format!("{field}.unit"), 64)?;
    }
    if let Some(grant_value) = item.get("value") {
        clone_bounded_json(grant_value, 8, &format!("{field}.value"), 16 * 1024)?;
    }

    let _ = scope;
    Ok(())
}

fn validate_subject(
    value: &Value,
    index: usize,
    limits: &LicenseLimits,
) -> Result<String, CoreValidationError> {
    let field = format!("subjects[{index}]");
    let subject = object(
        value,
        &field,
        &[
            "subjectId",
            "identity",
            "keyBindings",
            "acceptanceKeyBindingFingerprint",
            "entitlements",
            "metadata",
        ],
    )?;
    let subject_id = text(
        required(subject, "subjectId", &field)?,
        &format!("{field}.subjectId"),
        256,
    )?;

    if let Some(identity) = subject.get("identity") {
        let identity = object(identity, &format!("{field}.identity"), &["type", "value"])?;
        text(
            required(identity, "type", &format!("{field}.identity"))?,
            &format!("{field}.identity.type"),
            128,
        )?;
        text(
            required(identity, "value", &format!("{field}.identity"))?,
            &format!("{field}.identity.value"),
            512,
        )?;
    }

    if let Some(bindings_value) = subject.get("keyBindings") {
        let bindings = assert_dense_array(bindings_value, &format!("{field}.keyBindings"), 32, 0)?;
        let mut fingerprints = Vec::with_capacity(bindings.len());
        for (binding_index, binding) in bindings.iter().enumerate() {
            let binding_field = format!("{field}.keyBindings[{binding_index}]");
            validate_key_binding(binding, &binding_field)?;
            let binding_record = binding.as_object().expect("validated as object");
            fingerprints.push(text(
                required(binding_record, "fingerprint", &binding_field)?,
                &format!("{binding_field}.fingerprint"),
                256,
            )?);
        }
        unique(&fingerprints, &format!("{field}.keyBindings.fingerprint"))?;
    }

    if let Some(fingerprint) = subject.get("acceptanceKeyBindingFingerprint") {
        text(
            fingerprint,
            &format!("{field}.acceptanceKeyBindingFingerprint"),
            256,
        )?;
    }

    if let Some(entitlements_value) = subject.get("entitlements") {
        let entitlements = assert_dense_array(
            entitlements_value,
            &format!("{field}.entitlements"),
            limits.max_entitlements_per_collection(),
            0,
        )?;
        let mut names = Vec::with_capacity(entitlements.len());
        for (grant_index, grant) in entitlements.iter().enumerate() {
            let grant_field = format!("{field}.entitlements[{grant_index}]");
            validate_entitlement(grant, &grant_field, Some(&subject_id))?;
            let grant_record = grant.as_object().expect("validated as object");
            names.push(text(
                required(grant_record, "name", &grant_field)?,
                &format!("{grant_field}.name"),
                256,
            )?);
        }
        unique(&names, &format!("{field}.entitlements.name"))?;
    }

    if let Some(metadata) = subject.get("metadata") {
        clone_bounded_json_object(
            metadata,
            limits.max_nesting_depth(),
            &format!("{field}.metadata"),
            limits.max_metadata_string_bytes(),
        )?;
    }

    Ok(subject_id)
}

fn validate_issuer(value: &Value) -> Result<(), CoreValidationError> {
    let issuer = object(
        value,
        "issuer",
        &["issuerId", "keyId", "signerId", "displayName"],
    )?;
    text(
        required(issuer, "issuerId", "issuer")?,
        "issuer.issuerId",
        256,
    )?;
    text(required(issuer, "keyId", "issuer")?, "issuer.keyId", 128)?;
    text(
        required(issuer, "signerId", "issuer")?,
        "issuer.signerId",
        256,
    )?;
    if let Some(display_name) = issuer.get("displayName") {
        text(display_name, "issuer.displayName", 256)?;
    }
    Ok(())
}

fn validate_acceptance_policy(
    value: &Value,
    subject_count: usize,
) -> Result<RecipientAcceptancePolicy, CoreValidationError> {
    let Some(policy) = value.as_object() else {
        return Err(invalid_input("acceptancePolicy must be a plain object"));
    };
    match policy.get("mode").and_then(Value::as_str) {
        Some("none") => {
            object(value, "acceptancePolicy", &["mode"])?;
            Ok(RecipientAcceptancePolicy::None)
        }
        Some("all") => {
            object(value, "acceptancePolicy", &["mode"])?;
            Ok(RecipientAcceptancePolicy::All)
        }
        Some("threshold") => {
            let record = object(value, "acceptancePolicy", &["mode", "threshold"])?;
            let threshold = safe_integer(
                required(record, "threshold", "acceptancePolicy")?,
                "acceptancePolicy.threshold",
            )?;
            if threshold == 0 || threshold > subject_count as u64 {
                return Err(policy_error(
                    "Acceptance threshold must be between one and the number of subjects",
                ));
            }
            Ok(RecipientAcceptancePolicy::Threshold { threshold })
        }
        _ => Err(invalid_input("Unsupported recipient acceptance policy")),
    }
}

fn validate_activation_policy(
    value: &Value,
) -> Result<LicenseActivationPolicyV1, CoreValidationError> {
    let Some(policy) = value.as_object() else {
        return Err(invalid_input("activationPolicy must be a plain object"));
    };
    match policy.get("mode").and_then(Value::as_str) {
        Some("none") => {
            object(value, "activationPolicy", &["mode"])?;
            Ok(LicenseActivationPolicyV1::None)
        }
        Some("required") => {
            object(value, "activationPolicy", &["mode"])?;
            Ok(LicenseActivationPolicyV1::Required)
        }
        _ => Err(invalid_input("Unsupported license activation policy")),
    }
}

fn validate_proof_policy(
    value: Option<&Value>,
) -> Result<Option<SubjectProofPolicy>, CoreValidationError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let Some(policy) = value.as_object() else {
        return Err(invalid_input("subjectProofPolicy must be a plain object"));
    };
    match policy.get("mode").and_then(Value::as_str) {
        Some("none") => {
            object(value, "subjectProofPolicy", &["mode"])?;
            Ok(Some(SubjectProofPolicy::None))
        }
        Some("enrollment") => {
            object(value, "subjectProofPolicy", &["mode"])?;
            Ok(Some(SubjectProofPolicy::Enrollment))
        }
        Some("session") => {
            let record = object(value, "subjectProofPolicy", &["mode", "maxAgeSeconds"])?;
            let maximum_age = safe_integer(
                required(record, "maxAgeSeconds", "subjectProofPolicy")?,
                "subjectProofPolicy.maxAgeSeconds",
            )?;
            if maximum_age == 0 || maximum_age > MAX_SUBJECT_SESSION_PROOF_AGE_SECONDS {
                return Err(invalid_input(format!(
                    "subjectProofPolicy.maxAgeSeconds must be a positive safe integer no greater than {MAX_SUBJECT_SESSION_PROOF_AGE_SECONDS}"
                )));
            }
            Ok(Some(SubjectProofPolicy::Session {
                max_age_seconds: maximum_age,
            }))
        }
        _ => Err(invalid_input("Unsupported subject proof policy")),
    }
}

fn validate_validity(value: &Value) -> Result<(), CoreValidationError> {
    let validity = object(value, "validity", &["issuedAt", "notBefore", "expiresAt"])?;
    let issued_at = timestamp(
        required(validity, "issuedAt", "validity")?,
        "validity.issuedAt",
    )?;
    let not_before = validity
        .get("notBefore")
        .map(|value| timestamp(value, "validity.notBefore"))
        .transpose()?;
    let expires_at = validity
        .get("expiresAt")
        .map(|value| timestamp(value, "validity.expiresAt"))
        .transpose()?;
    if let Some(expires_at) = expires_at {
        let start = not_before.as_deref().unwrap_or(&issued_at);
        let start = start
            .parse::<Timestamp>()
            .map_err(|_| invalid_input("Invalid validity timestamp"))?;
        let end = expires_at
            .parse::<Timestamp>()
            .map_err(|_| invalid_input("Invalid validity timestamp"))?;
        if end <= start {
            return Err(crate::core::errors::MajikLicenseValidityError::new(
                "validity.expiresAt must be later than notBefore or issuedAt",
            )
            .into());
        }
    }
    Ok(())
}

fn validate_relationships(
    value: Option<&Value>,
    license_id: &str,
) -> Result<(), CoreValidationError> {
    let Some(value) = value else {
        return Ok(());
    };
    let relationships = assert_dense_array(value, "relationships", 32, 1)?;
    let mut identifiers = Vec::with_capacity(relationships.len());
    for (index, relation) in relationships.iter().enumerate() {
        let field = format!("relationships[{index}]");
        let Some(record) = relation.as_object() else {
            return Err(invalid_input(format!("{field} must be a plain object")));
        };
        let kind = record.get("kind").and_then(Value::as_str);
        if !matches!(kind, Some("supersedes" | "revokes")) {
            return Err(invalid_input("Unsupported license relationship kind"));
        }
        let record = object(relation, &field, &["kind", "licenseId", "reason"])?;
        let related = text(
            required(record, "licenseId", &field)?,
            &format!("{field}.licenseId"),
            256,
        )?;
        if related == license_id {
            return Err(policy_error("A license cannot supersede or revoke itself"));
        }
        if let Some(reason) = record.get("reason") {
            text(reason, &format!("{field}.reason"), 1_024)?;
        }
        identifiers.push(related);
    }
    unique(&identifiers, "relationships.licenseId")?;
    Ok(())
}

fn validate_constraints(
    value: Option<&Value>,
    subjects: &[String],
    limits: &LicenseLimits,
) -> Result<(), CoreValidationError> {
    let Some(value) = value else {
        return Ok(());
    };
    let constraints = assert_dense_array(value, "constraints", 256, 0)?;
    for (index, constraint) in constraints.iter().enumerate() {
        let field = format!("constraints[{index}]");
        let Some(record) = constraint.as_object() else {
            return Err(invalid_input(format!("{field} must be a plain object")));
        };
        match record.get("type").and_then(Value::as_str) {
            Some("max-devices") => {
                let record = object(constraint, &field, &["type", "maximum", "subjectId"])?;
                let maximum =
                    safe_integer(required(record, "maximum", &field)?, "max-devices.maximum")?;
                if maximum == 0 {
                    return Err(invalid_input(
                        "max-devices.maximum must be a positive integer",
                    ));
                }
                if let Some(subject_id) = record.get("subjectId") {
                    let subject_id = text(subject_id, "constraint.subjectId", 256)?;
                    if !subjects.iter().any(|item| item == &subject_id) {
                        return Err(policy_error(
                            "max-devices constraint references an unknown subject",
                        ));
                    }
                }
            }
            Some("minimum-version") | Some("maximum-version") => {
                let record = object(constraint, &field, &["type", "version"])?;
                text(
                    required(record, "version", &field)?,
                    "constraint.version",
                    128,
                )?;
            }
            Some("region-allowlist") => {
                let record = object(constraint, &field, &["type", "regions"])?;
                let regions = string_array(
                    required(record, "regions", &field)?,
                    "constraint.regions",
                    64,
                    256,
                    1,
                )?;
                unique(&regions, "constraint.regions")?;
            }
            Some("custom") => {
                let record = object(constraint, &field, &["type", "namespace", "value"])?;
                text(
                    required(record, "namespace", &field)?,
                    "constraint.namespace",
                    256,
                )?;
                clone_bounded_json(
                    required(record, "value", &field)?,
                    limits.max_nesting_depth(),
                    "constraint.value",
                    limits.max_metadata_string_bytes(),
                )?;
            }
            _ => return Err(invalid_input("Unsupported constraint type")),
        }
    }
    Ok(())
}

fn validate_device_binding_policy(value: Option<&Value>) -> Result<(), CoreValidationError> {
    let Some(value) = value else {
        return Ok(());
    };
    let Some(policy) = value.as_object() else {
        return Err(invalid_input("deviceBindingPolicy must be a plain object"));
    };
    match policy.get("mode").and_then(Value::as_str) {
        Some("none") => {
            object(value, "deviceBindingPolicy", &["mode"])?;
        }
        Some("registered-key") => {
            let record = object(
                value,
                "deviceBindingPolicy",
                &["mode", "required", "allowedFingerprints"],
            )?;
            if record.get("required").and_then(Value::as_bool) != Some(true) {
                return Err(invalid_input(
                    "registered-key device policy must be required",
                ));
            }
            if let Some(fingerprints) = record.get("allowedFingerprints") {
                let fingerprints = string_array(
                    fingerprints,
                    "deviceBindingPolicy.allowedFingerprints",
                    256,
                    256,
                    0,
                )?;
                unique(&fingerprints, "deviceBindingPolicy.allowedFingerprints")?;
            }
        }
        _ => return Err(invalid_input("Unsupported device binding policy")),
    }
    Ok(())
}

fn validate_revocation(value: Option<&Value>) -> Result<(), CoreValidationError> {
    let Some(value) = value else {
        return Ok(());
    };
    let record = object(value, "revocation", &["revocationId", "statusUrl"])?;
    text(
        required(record, "revocationId", "revocation")?,
        "revocation.revocationId",
        256,
    )?;
    if let Some(status_url) = record.get("statusUrl") {
        let url = text(status_url, "revocation.statusUrl", 2_048)?;
        let Some((scheme, remainder)) = url.split_once("://") else {
            return Err(invalid_input("revocation.statusUrl must use HTTPS"));
        };
        if !scheme.eq_ignore_ascii_case("https") {
            return Err(invalid_input("revocation.statusUrl must use HTTPS"));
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
            return Err(invalid_input("revocation.statusUrl must use HTTPS"));
        }

        if authority.starts_with('[') {
            let Some(close) = authority.find(']') else {
                return Err(invalid_input("revocation.statusUrl must use HTTPS"));
            };
            let address = &authority[1..close];
            address
                .parse::<std::net::Ipv6Addr>()
                .map_err(|_| invalid_input("revocation.statusUrl must use HTTPS"))?;
            let suffix = &authority[close + 1..];
            if !suffix.is_empty() {
                let port = suffix
                    .strip_prefix(':')
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| invalid_input("revocation.statusUrl must use HTTPS"))?;
                port.parse::<u16>()
                    .map_err(|_| invalid_input("revocation.statusUrl must use HTTPS"))?;
            }
        } else {
            if authority.matches(':').count() > 1 {
                return Err(invalid_input("revocation.statusUrl must use HTTPS"));
            }
            let (host, port) = authority
                .split_once(':')
                .map_or((authority, None), |(host, port)| (host, Some(port)));
            if host.is_empty() {
                return Err(invalid_input("revocation.statusUrl must use HTTPS"));
            }
            if let Some(port) = port {
                if port.is_empty() {
                    return Err(invalid_input("revocation.statusUrl must use HTTPS"));
                }
                port.parse::<u16>()
                    .map_err(|_| invalid_input("revocation.statusUrl must use HTTPS"))?;
            }
        }
    }
    Ok(())
}

fn validate_extensions(
    value: Option<&Value>,
    limits: &LicenseLimits,
) -> Result<(), CoreValidationError> {
    let Some(value) = value else {
        return Ok(());
    };
    let extensions = assert_dense_array(value, "extensions", limits.max_extensions(), 0)?;
    let mut namespaces = Vec::with_capacity(extensions.len());
    for (index, extension) in extensions.iter().enumerate() {
        let field = format!("extensions[{index}]");
        let record = object(extension, &field, &["namespace", "critical", "value"])?;
        namespaces.push(text(
            required(record, "namespace", &field)?,
            "extension.namespace",
            256,
        )?);
        if record.get("critical").and_then(Value::as_bool).is_none() {
            return Err(invalid_input("extension.critical must be boolean"));
        }
        clone_bounded_json(
            required(record, "value", &field)?,
            limits.max_nesting_depth(),
            "extension.value",
            limits.max_metadata_string_bytes(),
        )?;
    }
    unique(&namespaces, "extensions.namespace")?;
    Ok(())
}

fn parse_payload(value: &Value) -> Result<LicensePayloadV1, CoreValidationError> {
    serde_json::from_value(value.clone())
        .map_err(|error| invalid_input(format!("Invalid MJKLIC payload structure: {error}")))
}

/// Validate an untrusted MJKLIC V1 payload and return its owned normalized representation.
///
/// This function validates claims and policy structure only. It does not authenticate the
/// issuer, verify signatures, establish trust, or make the license usable.
pub fn validate_license_payload_v1(
    input: &Value,
    overrides: Option<&LicenseLimitsOverrides>,
) -> Result<LicensePayloadV1, CoreValidationError> {
    let limits = resolve_license_limits(overrides)?;
    validate_license_payload_v1_with_limits(input, &limits)
}

pub(crate) fn validate_license_payload_v1_with_limits(
    input: &Value,
    limits: &LicenseLimits,
) -> Result<LicensePayloadV1, CoreValidationError> {
    let payload = object(
        input,
        "payload",
        &[
            "schema",
            "schemaVersion",
            "licenseId",
            "issuer",
            "audience",
            "subjects",
            "entitlements",
            "constraints",
            "validity",
            "acceptancePolicy",
            "activationPolicy",
            "subjectProofPolicy",
            "deviceBindingPolicy",
            "revocation",
            "relationships",
            "extensions",
        ],
    )?;
    if payload.get("schema").and_then(Value::as_str) != Some("MJKLIC-PAYLOAD") {
        return Err(invalid_schema(
            "Payload schema identifier must be MJKLIC-PAYLOAD",
        ));
    }
    if payload.get("schemaVersion").and_then(Value::as_u64) != Some(1) {
        return Err(
            crate::core::errors::MajikLicenseUnsupportedVersionError::new(
                "Unsupported payload schema version",
            )
            .into(),
        );
    }

    let license_id = text(required(payload, "licenseId", "payload")?, "licenseId", 256)?;
    validate_issuer(required(payload, "issuer", "payload")?)?;

    let audience = string_array(
        required(payload, "audience", "payload")?,
        "audience",
        256,
        128,
        1,
    )?;
    unique(&audience, "audience")?;

    let subject_values = assert_dense_array(
        required(payload, "subjects", "payload")?,
        "subjects",
        limits.max_subjects(),
        1,
    )?;
    let mut subject_ids = Vec::with_capacity(subject_values.len());
    for (index, subject) in subject_values.iter().enumerate() {
        subject_ids.push(validate_subject(subject, index, limits)?);
    }
    unique(&subject_ids, "subjects.subjectId")?;

    let entitlement_values = assert_dense_array(
        required(payload, "entitlements", "payload")?,
        "entitlements",
        limits.max_entitlements_per_collection(),
        0,
    )?;
    let mut license_entitlement_names = Vec::with_capacity(entitlement_values.len());
    for (index, entitlement) in entitlement_values.iter().enumerate() {
        let field = format!("entitlements[{index}]");
        validate_entitlement(entitlement, &field, None)?;
        let record = entitlement.as_object().expect("validated as object");
        license_entitlement_names.push(text(
            required(record, "name", &field)?,
            &format!("{field}.name"),
            256,
        )?);
    }
    unique(&license_entitlement_names, "entitlements.name")?;

    for subject in subject_values {
        let record = subject.as_object().expect("validated as object");
        let subject_id = record
            .get("subjectId")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let subject_names: Vec<String> = record
            .get("entitlements")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|grant| grant.get("name").and_then(Value::as_str).map(str::to_owned))
            .collect();
        if subject_names
            .iter()
            .any(|name| license_entitlement_names.contains(name))
        {
            return Err(policy_error(
                "License-scoped and subject-scoped entitlements cannot share a name",
            ));
        }
        let _ = subject_id;
    }

    validate_constraints(payload.get("constraints"), &subject_ids, limits)?;
    validate_validity(required(payload, "validity", "payload")?)?;
    let acceptance_policy = validate_acceptance_policy(
        required(payload, "acceptancePolicy", "payload")?,
        subject_ids.len(),
    )?;
    let _activation_policy =
        validate_activation_policy(required(payload, "activationPolicy", "payload")?)?;
    let subject_proof_policy = validate_proof_policy(payload.get("subjectProofPolicy"))?;

    if matches!(
        subject_proof_policy,
        Some(SubjectProofPolicy::Enrollment | SubjectProofPolicy::Session { .. })
    ) {
        for (index, subject) in subject_values.iter().enumerate() {
            let bindings_count = subject
                .get("keyBindings")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            if bindings_count != 1 {
                return Err(policy_error(
                    "Enrollment/session proof policy requires exactly one embedded public-key binding per subject",
                ));
            }
            let _ = index;
        }
    }

    validate_relationships(payload.get("relationships"), &license_id)?;

    if !matches!(acceptance_policy, RecipientAcceptancePolicy::None) {
        let mut fingerprints = Vec::with_capacity(subject_values.len());
        for subject in subject_values {
            let record = subject.as_object().expect("validated as object");
            let subject_id = record
                .get("subjectId")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let Some(fingerprint) = record
                .get("acceptanceKeyBindingFingerprint")
                .and_then(Value::as_str)
            else {
                return Err(policy_error(
                    "Every acceptance-enabled subject must designate an acceptance key binding",
                ));
            };
            let has_binding = record
                .get("keyBindings")
                .and_then(Value::as_array)
                .is_some_and(|bindings| {
                    bindings.iter().any(|binding| {
                        binding.get("fingerprint").and_then(Value::as_str) == Some(fingerprint)
                    })
                });
            if !has_binding {
                return Err(policy_error(
                    "Acceptance key fingerprint must match an enrolled subject key binding",
                ));
            }
            fingerprints.push(fingerprint.to_owned());
            let _ = subject_id;
        }
        unique(&fingerprints, "acceptanceKeyBindingFingerprint")?;
    }

    validate_device_binding_policy(payload.get("deviceBindingPolicy"))?;
    validate_revocation(payload.get("revocation"))?;
    validate_extensions(payload.get("extensions"), limits)?;

    parse_payload(input)
}
