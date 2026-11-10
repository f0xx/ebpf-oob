//! Stable identifier syntax used by detectors, patterns, and plugins.

/// Identifiers are `2..=64` bytes: a leading ASCII lowercase letter, then
/// lowercase letters, digits, or `_`.
pub fn is_stable_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    if !(2..=64).contains(&bytes.len()) || !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_')
}
