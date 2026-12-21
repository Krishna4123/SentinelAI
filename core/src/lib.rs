#[cfg(feature = "extension-module")]
mod ffi;

pub mod app_launch;
pub mod approval;
pub mod audit;
pub mod contracts;
pub mod engine;
pub mod executor;
pub mod fs_ops;
pub mod net_policy;
pub mod policy;
pub mod sysmon;

/// Calculates used memory as a whole-number percentage (`0..=100`).
///
/// # Inputs
/// - `total_bytes`: Total memory capacity in bytes (`u64`).
/// - `available_bytes`: Currently available memory in bytes (`u64`).
///
/// # Edge cases and `Option<u8>`
/// Instead of raising an exception or silently clamping invalid inputs, Rust
/// returns [`Option<u8>`] (similar to Python's `int | None`):
/// - Returns `None` when `total_bytes == 0` (division by zero is undefined).
/// - Returns `None` when `available_bytes > total_bytes` (invalid input:
///   available memory cannot exceed total memory).
/// - Returns `Some(percent)` in `0..=100` for valid inputs.
///
/// # Integer truncation and overflow safety
/// Intermediate arithmetic widens both values with `u128::from(...)` so
/// `used_bytes * 100` cannot overflow even when `total_bytes` is near
/// `u64::MAX`. Division uses integer division, which truncates toward zero
/// (like Python's `//` on non-negative integers) rather than rounding:
/// - `1 / 3` used (`total_bytes = 3, available_bytes = 2`) -> `Some(33)`
/// - `999 / 1000` used (`total_bytes = 1000, available_bytes = 1`) -> `Some(99)`
///
/// [`u8::try_from`] performs a checked conversion to `u8` (`.ok()`) instead
/// of a potentially truncating `as u8` cast.
///
/// # Examples
/// ```
/// use sentinelai_core::used_memory_percent;
///
/// assert_eq!(used_memory_percent(8_000, 2_000), Some(75));
/// assert_eq!(used_memory_percent(3, 2), Some(33));
/// assert_eq!(used_memory_percent(1_000, 1), Some(99));
/// assert_eq!(used_memory_percent(0, 0), None);
/// assert_eq!(used_memory_percent(8_000, 9_000), None);
/// ```
pub fn used_memory_percent(total_bytes: u64, available_bytes: u64) -> Option<u8> {
    if total_bytes == 0 {
        return None;
    }

    let used_bytes = total_bytes.checked_sub(available_bytes)?;
    let percent = (u128::from(used_bytes) * 100) / u128::from(total_bytes);

    u8::try_from(percent).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calculates_normal_used_memory_percentage() {
        assert_eq!(used_memory_percent(8_000, 2_000), Some(75));
        assert_eq!(used_memory_percent(16_000, 12_000), Some(25));
    }

    #[test]
    fn returns_none_for_zero_total() {
        assert_eq!(used_memory_percent(0, 0), None);
        assert_eq!(used_memory_percent(0, 1), None);
    }

    #[test]
    fn returns_none_when_available_exceeds_total() {
        assert_eq!(used_memory_percent(8_000, 9_000), None);
        assert_eq!(used_memory_percent(u64::MAX - 1, u64::MAX), None);
    }

    #[test]
    fn returns_zero_when_available_equals_total() {
        assert_eq!(used_memory_percent(8_000, 8_000), Some(0));
        assert_eq!(used_memory_percent(u64::MAX, u64::MAX), Some(0));
    }

    #[test]
    fn returns_hundred_when_available_is_zero() {
        assert_eq!(used_memory_percent(8_000, 0), Some(100));
        assert_eq!(used_memory_percent(1, 0), Some(100));
    }

    #[test]
    fn handles_large_u64_values_without_overflow() {
        assert_eq!(used_memory_percent(u64::MAX, 0), Some(100));
        assert_eq!(used_memory_percent(u64::MAX, u64::MAX / 2), Some(50));
    }

    #[test]
    fn truncates_fractional_percentages_toward_zero() {
        assert_eq!(used_memory_percent(3, 2), Some(33));
        assert_eq!(used_memory_percent(1_000, 1), Some(99));
        assert_eq!(used_memory_percent(1_000, 999), Some(0));
    }
}
