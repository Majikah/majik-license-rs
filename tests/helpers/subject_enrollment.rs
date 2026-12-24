//! Deterministic, non-cryptographic data for tests only.
//!
//! Never use this helper for production challenges, nonces, or signatures.

pub(crate) const SUBJECT_ENROLLMENT_DOMAIN: &[u8] =
    b"MJKLIC:SUBJECT-ENROLLMENT:V1\0";

pub(crate) fn deterministic_challenge_nonce(sequence: u8) -> [u8; 32] {
    [sequence; 32]
}
