//! Deterministic comparisons for protocol collections.

/// Compare two string collections as multisets, ignoring order but preserving duplicates.
pub(crate) fn same_string_set(left: &[String], right: &[String]) -> bool {
    if left.len() != right.len() {
        return false;
    }

    let mut left = left.to_vec();
    let mut right = right.to_vec();
    left.sort_unstable();
    right.sort_unstable();
    left == right
}
