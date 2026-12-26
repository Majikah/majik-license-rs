//! Stable comparisons for immutable subject-key binding snapshots.

use crate::core::types::key::SubjectKeyBinding;

/// Compare binding identity and descriptors without depending on input key order.
pub(crate) fn same_subject_key_binding(
    left: &SubjectKeyBinding,
    right: &SubjectKeyBinding,
) -> bool {
    if left.fingerprint != right.fingerprint
        || left.enrolled_at != right.enrolled_at
        || left.enrollment_proof_id != right.enrollment_proof_id
        || left.keys.len() != right.keys.len()
    {
        return false;
    }

    let mut left_keys = left.keys.clone();
    let mut right_keys = right.keys.clone();
    left_keys.sort_by(|a, b| {
        a.algorithm_id
            .cmp(&b.algorithm_id)
            .then(a.key_id.cmp(&b.key_id))
    });
    right_keys.sort_by(|a, b| {
        a.algorithm_id
            .cmp(&b.algorithm_id)
            .then(a.key_id.cmp(&b.key_id))
    });
    left_keys == right_keys
}
