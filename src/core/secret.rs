//! Non-cloneable secret containers with best-effort zeroization on drop.

use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Secret byte material.
///
/// The type deliberately does not implement Clone, Serialize, or Display.
/// Debug output is redacted. The owned buffer is zeroized when dropped; callers
/// should keep its lifetime short and avoid copying the exposed byte slice.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes {
    value: Vec<u8>,
}

impl SecretBytes {
    pub fn new(value: Vec<u8>) -> Self {
        Self { value }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.value
    }

    pub fn len(&self) -> usize {
        self.value.len()
    }

    pub fn is_empty(&self) -> bool {
        self.value.is_empty()
    }

    /// Immediately zeroize and clear the owned buffer.
    pub fn clear(&mut self) {
        self.value.zeroize();
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecretBytes")
            .field("value", &"[REDACTED]")
            .finish()
    }
}

/// Secret UTF-8 text, such as a passphrase.
///
/// The type deliberately does not implement Clone, Serialize, or Display.
/// Debug output is redacted and the owned string is zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretString {
    value: String,
}

impl SecretString {
    pub fn new(value: String) -> Self {
        Self { value }
    }

    pub fn as_str(&self) -> &str {
        &self.value
    }

    pub fn is_empty(&self) -> bool {
        self.value.is_empty()
    }

    /// Immediately zeroize and clear the owned string.
    pub fn clear(&mut self) {
        self.value.zeroize();
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecretString")
            .field("value", &"[REDACTED]")
            .finish()
    }
}
