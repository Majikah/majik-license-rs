//! Trusted revocation evidence lookup and fail-closed freshness validation.

pub use crate::core::types::revocation::{
    RevocationCheckContext, RevocationProvider, RevocationReference, RevocationStatus,
    RevocationStatusValue, DEFAULT_REVOCATION_STATUS_MAX_AGE_SECONDS,
    MAX_REVOCATION_STATUS_MAX_AGE_SECONDS,
};
