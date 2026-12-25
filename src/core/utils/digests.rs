//! Canonical digest helpers shared by proof and activation services.
use crate::core::types::proofs::LicenseDigest;
use majik_signature::core::hash::{HashAlgorithmId, MajikHash};

/// Compute the protocol's explicit SHA-256 digest representation.
pub fn sha256_digest(bytes: &[u8]) -> LicenseDigest {
    let hash = MajikHash::digest(bytes, HashAlgorithmId::Sha256).to_json();
    LicenseDigest {
        algorithm: hash
            .alg
            .strip_prefix("hash:")
            .unwrap_or(&hash.alg)
            .to_owned(),
        value: hash.hash,
    }
}
