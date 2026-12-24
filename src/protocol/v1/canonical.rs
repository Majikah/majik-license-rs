//! MJKLIC V1 canonical payload bytes and purpose-separated signing domains.
use crate::core::cbor::{DeterministicCborCodec, MJKLIC_V1_CBOR_OPTIONS};
use crate::core::errors::MajikLicenseLimitError;
use crate::core::limits::LicenseLimits;
use crate::core::validation::payload::validate_license_payload_v1_with_limits;
use crate::protocol::error::ProtocolError;
use crate::protocol::handler::V1PayloadCanonicalizer;
use crate::protocol::v1::wire::MajikLicenseV1WireMapper;
use serde_json::Value;
use std::sync::Arc;

pub const MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN: &str = "MJKLIC:LICENSE-PAYLOAD:V1\0";
pub const MJKLIC_V1_ACCEPTANCE_DOMAIN: &str = "MJKLIC:RECIPIENT-ACCEPTANCE:V1\0";
pub const MJKLIC_V1_FINALIZATION_DOMAIN: &str = "MJKLIC:FINALIZATION:V1\0";
pub const MJKLIC_V1_ACTIVATION_RECEIPT_DOMAIN: &str = "MJKLIC:ACTIVATION-RECEIPT:V1\0";
pub const MJKLIC_V1_SUBJECT_SESSION_DOMAIN: &str = "MJKLIC:SUBJECT-SESSION:V1\0";
pub const MJKLIC_V1_DEVICE_SESSION_DOMAIN: &str = "MJKLIC:DEVICE-SESSION:V1\0";
pub const MJKLIC_V1_SUBJECT_ENROLLMENT_DOMAIN: &str = "MJKLIC:SUBJECT-ENROLLMENT:V1\0";
pub const MJKLIC_V1_ACTIVATION_ENROLLMENT_DOMAIN: &str = "MJKLIC:ACTIVATION-ENROLLMENT:V1\0";

/// Protocol-defined signature purposes. Domain strings include their terminal NUL byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum V1SigningPurpose {
    LicensePayload,
    RecipientAcceptance,
    Finalization,
    ActivationReceipt,
    SubjectSession,
    DeviceSession,
    SubjectEnrollment,
    ActivationEnrollment,
}
impl V1SigningPurpose {
    pub const fn domain(self) -> &'static str {
        match self {
            Self::LicensePayload => MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
            Self::RecipientAcceptance => MJKLIC_V1_ACCEPTANCE_DOMAIN,
            Self::Finalization => MJKLIC_V1_FINALIZATION_DOMAIN,
            Self::ActivationReceipt => MJKLIC_V1_ACTIVATION_RECEIPT_DOMAIN,
            Self::SubjectSession => MJKLIC_V1_SUBJECT_SESSION_DOMAIN,
            Self::DeviceSession => MJKLIC_V1_DEVICE_SESSION_DOMAIN,
            Self::SubjectEnrollment => MJKLIC_V1_SUBJECT_ENROLLMENT_DOMAIN,
            Self::ActivationEnrollment => MJKLIC_V1_ACTIVATION_ENROLLMENT_DOMAIN,
        }
    }

    /// Concatenate the exact UTF-8 domain (including NUL) and payload bytes.
    pub fn separated_bytes(self, payload: &[u8]) -> Vec<u8> {
        let domain = self.domain().as_bytes();
        let mut output = Vec::with_capacity(domain.len().saturating_add(payload.len()));
        output.extend_from_slice(domain);
        output.extend_from_slice(payload);
        output
    }
}

/// RFC 8949 core-deterministic canonicalizer for the issuer-authenticated V1 payload.
pub struct DeterministicCborV1PayloadCanonicalizer {
    cbor: Arc<dyn DeterministicCborCodec>,
}
impl DeterministicCborV1PayloadCanonicalizer {
    pub fn new(cbor: Arc<dyn DeterministicCborCodec>) -> Self {
        Self { cbor }
    }

    pub fn encode(&self, input: &Value, limits: LicenseLimits) -> Result<Vec<u8>, ProtocolError> {
        let payload = validate_license_payload_v1_with_limits(input, &limits)?;
        let wire = MajikLicenseV1WireMapper::new().payload_to_wire(&payload)?;
        let bytes = self.cbor.encode(&wire, MJKLIC_V1_CBOR_OPTIONS)?;
        if bytes.is_empty() || bytes.len() > limits.max_payload_bytes() {
            return Err(MajikLicenseLimitError::new(
                "Canonical V1 payload exceeds the configured payload-size limit",
            )
            .into());
        }
        Ok(bytes)
    }
}
impl V1PayloadCanonicalizer for DeterministicCborV1PayloadCanonicalizer {
    fn encode(&self, input: &Value, limits: LicenseLimits) -> Result<Vec<u8>, ProtocolError> {
        DeterministicCborV1PayloadCanonicalizer::encode(self, input, limits)
    }
}
