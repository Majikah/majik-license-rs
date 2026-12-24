//! Immutable validated MJKLIC V1 document model.

use crate::core::limits::{resolve_license_limits, LicenseLimits, LicenseLimitsOverrides};
use crate::core::model::types::LicenseDocumentModel;
use crate::core::schema::SchemaVersionDescriptor;
use crate::core::types::document::{LicenseLifecycleState, MjklicDocumentV1};
use crate::core::types::entitlement::EntitlementGrant;
use crate::core::types::license_metadata::LicenseMetadata;
use crate::core::types::payload::LicensePayloadV1;
use crate::core::validation::document::validate_license_document_v1_with_limits;
use crate::core::validation::error::CoreValidationError;
use serde_json::Value;

/// Immutable V1 license document model.
///
/// Construction validates document structure only. It does not establish
/// issuer trust, verify signatures, or imply that a license is usable.
#[derive(Debug, Clone, PartialEq)]
pub struct MajikLicense {
    document: MjklicDocumentV1,
    limits: LicenseLimits,
}

impl MajikLicense {
    /// Validate and construct an immutable model from an in-memory JSON document.
    pub fn from_document(
        input: &Value,
        overrides: Option<&LicenseLimitsOverrides>,
    ) -> Result<Self, CoreValidationError> {
        let limits = resolve_license_limits(overrides)?;
        Self::from_document_with_limits(input, limits)
    }

    pub(crate) fn from_document_with_resolved_limits(
        input: &Value,
        limits: LicenseLimits,
    ) -> Result<Self, CoreValidationError> {
        Self::from_document_with_limits(input, limits)
    }

    fn from_document_with_limits(
        input: &Value,
        limits: LicenseLimits,
    ) -> Result<Self, CoreValidationError> {
        let document = validate_license_document_v1_with_limits(input, &limits)?;
        Ok(Self { document, limits })
    }

    /// Protocol/schema/container version tuple for this model.
    pub const fn protocol_descriptor(&self) -> SchemaVersionDescriptor {
        SchemaVersionDescriptor {
            protocol_version: 1,
            payload_schema_version: 1,
            container_version: 1,
        }
    }

    /// Return the outer validated document.
    pub fn document(&self) -> &MjklicDocumentV1 {
        &self.document
    }

    /// Return issuer-authenticated payload claims. Authenticity still requires verification.
    pub fn payload(&self) -> &LicensePayloadV1 {
        &self.document.payload
    }

    /// Return optional unverified display metadata.
    pub fn metadata(&self) -> Option<&LicenseMetadata> {
        self.document.metadata.as_ref()
    }

    /// Lifecycle derived from finalization-attestation presence only.
    pub fn lifecycle_state(&self) -> LicenseLifecycleState {
        if self.document.proofs.finalization_attestation.is_some() {
            LicenseLifecycleState::Finalized
        } else {
            LicenseLifecycleState::Pending
        }
    }

    pub fn is_finalized(&self) -> bool {
        self.lifecycle_state() == LicenseLifecycleState::Finalized
    }

    pub fn is_pending(&self) -> bool {
        self.lifecycle_state() == LicenseLifecycleState::Pending
    }

    /// Return a new document with replacement display metadata; None removes it.
    ///
    /// The payload and proof bundle are copied unchanged. Metadata remains outside
    /// every authenticated payload/proof scope.
    pub fn with_metadata(&self, input: Option<&Value>) -> Result<Self, CoreValidationError> {
        let mut value = serde_json::to_value(&self.document).map_err(|error| {
            crate::core::validation::error::invalid_input(format!(
                "Unable to snapshot license document: {error}"
            ))
        })?;
        let record = value
            .as_object_mut()
            .expect("a serialized MJKLIC document is an object");
        match input {
            Some(metadata) => {
                record.insert("metadata".to_owned(), metadata.clone());
            }
            None => {
                record.remove("metadata");
            }
        }
        Self::from_document_with_limits(&value, self.limits)
    }

    /// Claim-presence helper only; this does not perform cryptographic verification.
    pub fn has_entitlement(&self, name: &str, subject_id: Option<&str>) -> bool {
        if let Some(subject_id) = subject_id {
            let Some(subject) = self
                .document
                .payload
                .subjects
                .iter()
                .find(|subject| subject.subject_id == subject_id)
            else {
                return false;
            };
            if self
                .document
                .payload
                .entitlements
                .iter()
                .any(|grant| grant.name == name)
            {
                return true;
            }
            return subject
                .entitlements
                .as_ref()
                .is_some_and(|grants| grants.iter().any(|grant| grant.name == name));
        }

        self.document
            .payload
            .entitlements
            .iter()
            .any(|grant| grant.name == name)
    }

    /// Return license-wide grants and, when selected, the named subject's additive grants.
    pub fn entitlements(&self, subject_id: Option<&str>) -> Vec<&EntitlementGrant> {
        let mut grants: Vec<&EntitlementGrant> =
            self.document.payload.entitlements.iter().collect();
        if let Some(subject_id) = subject_id {
            if let Some(subject) = self
                .document
                .payload
                .subjects
                .iter()
                .find(|subject| subject.subject_id == subject_id)
            {
                if let Some(subject_grants) = &subject.entitlements {
                    grants.extend(subject_grants.iter());
                }
            } else {
                grants.clear();
            }
        }
        grants
    }

    /// Return an owned normalized document snapshot.
    pub fn to_json(&self) -> MjklicDocumentV1 {
        self.document.clone()
    }
}

impl LicenseDocumentModel for MajikLicense {
    type Document = MjklicDocumentV1;
    type Payload = LicensePayloadV1;

    fn protocol_descriptor(&self) -> SchemaVersionDescriptor {
        MajikLicense::protocol_descriptor(self)
    }

    fn document(&self) -> &Self::Document {
        MajikLicense::document(self)
    }

    fn payload(&self) -> &Self::Payload {
        MajikLicense::payload(self)
    }
}

impl crate::core::model::types::VersionedLicenseDocumentModel for MajikLicense {
    fn protocol_descriptor(&self) -> SchemaVersionDescriptor {
        MajikLicense::protocol_descriptor(self)
    }
    fn to_json_value(&self) -> Result<Value, serde_json::Error> {
        serde_json::to_value(&self.document)
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}
