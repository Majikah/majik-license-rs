//! Exact protocol version-tuple dispatch with immutable registration snapshots.
use crate::core::errors::{MajikLicenseInputError, MajikLicenseUnsupportedVersionError};
use crate::protocol::descriptor::ProtocolVersionDescriptor;
use crate::protocol::error::ProtocolError;
use crate::protocol::handler::ProtocolHandler;
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Registered handler plus the supported versions captured at registration.
pub struct RegisteredProtocolHandler {
    handler: Arc<dyn ProtocolHandler>,
    protocol_version: u64,
    payload_schema_versions: Vec<u64>,
    container_versions: Vec<u64>,
}
impl RegisteredProtocolHandler {
    pub const fn protocol_version(&self) -> u64 {
        self.protocol_version
    }
    pub fn supported_payload_schema_versions(&self) -> &[u64] {
        &self.payload_schema_versions
    }
    pub fn supported_container_versions(&self) -> &[u64] {
        &self.container_versions
    }
    pub fn handler(&self) -> &dyn ProtocolHandler {
        self.handler.as_ref()
    }
}

/// Resolves exactly one handler from a declared tuple. It never retries another
/// protocol when a selected version or schema fails validation.
pub struct MajikLicenseProtocolDispatcher {
    handlers: BTreeMap<u64, RegisteredProtocolHandler>,
}
impl MajikLicenseProtocolDispatcher {
    pub fn new(handlers: Vec<Arc<dyn ProtocolHandler>>) -> Result<Self, ProtocolError> {
        let mut registry = BTreeMap::new();
        for handler in handlers {
            let version = handler.protocol_version();
            if version == 0 || version > MAX_SAFE_INTEGER {
                return Err(MajikLicenseInputError::new(
                    "Protocol handler version must be a positive safe integer",
                )
                .into());
            }
            if registry.contains_key(&version) {
                return Err(MajikLicenseInputError::new(format!(
                    "Duplicate protocol handler registration for version {version}"
                ))
                .into());
            }
            let payload_versions = handler.supported_payload_schema_versions();
            let container_versions = handler.supported_container_versions();
            if payload_versions.is_empty() || container_versions.is_empty() {
                return Err(MajikLicenseInputError::new(
                    "Protocol handlers must declare payload-schema and container versions",
                )
                .into());
            }
            validate_versions(&payload_versions, "payload schema")?;
            validate_versions(&container_versions, "container")?;
            registry.insert(
                version,
                RegisteredProtocolHandler {
                    handler,
                    protocol_version: version,
                    payload_schema_versions: payload_versions,
                    container_versions,
                },
            );
        }
        Ok(Self { handlers: registry })
    }

    pub fn get(&self, protocol_version: u64) -> Option<&RegisteredProtocolHandler> {
        self.handlers.get(&protocol_version)
    }

    pub fn require(
        &self,
        descriptor: ProtocolVersionDescriptor,
    ) -> Result<&RegisteredProtocolHandler, ProtocolError> {
        descriptor.validate()?;
        let handler = self
            .handlers
            .get(&descriptor.protocol_version)
            .ok_or_else(|| {
                MajikLicenseUnsupportedVersionError::new(format!(
                    "Unsupported MJKLIC protocol version {}",
                    descriptor.protocol_version
                ))
            })?;
        if !handler
            .payload_schema_versions
            .contains(&descriptor.payload_schema_version)
        {
            return Err(MajikLicenseUnsupportedVersionError::new(format!(
                "Unsupported MJKLIC payload schema version {} for protocol {}",
                descriptor.payload_schema_version, descriptor.protocol_version
            ))
            .into());
        }
        if !handler
            .container_versions
            .contains(&descriptor.container_version)
        {
            return Err(MajikLicenseUnsupportedVersionError::new(format!(
                "Unsupported MJKLIC container version {} for protocol {}",
                descriptor.container_version, descriptor.protocol_version
            ))
            .into());
        }
        Ok(handler)
    }

    pub fn dispatch(
        &self,
        descriptor: ProtocolVersionDescriptor,
    ) -> Result<&RegisteredProtocolHandler, ProtocolError> {
        self.require(descriptor)
    }

    pub fn registered_protocol_versions(&self) -> Vec<u64> {
        self.handlers.keys().copied().collect()
    }
}
fn validate_versions(versions: &[u64], label: &str) -> Result<(), ProtocolError> {
    let mut seen = HashSet::with_capacity(versions.len());
    for version in versions {
        if *version == 0 || *version > MAX_SAFE_INTEGER {
            return Err(MajikLicenseInputError::new(format!(
                "Supported {label} versions must be positive safe integers"
            ))
            .into());
        }
        if !seen.insert(*version) {
            return Err(MajikLicenseInputError::new(format!(
                "Supported {label} version declarations must be unique"
            ))
            .into());
        }
    }
    Ok(())
}
