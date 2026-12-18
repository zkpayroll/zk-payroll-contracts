//! Payroll schedule timezone boundary validation (#1268).
use soroban_sdk::contracterror;

pub const MIN_OFFSET_SECS: i32 = -43_200; // UTC-12:00
pub const MAX_OFFSET_SECS: i32 = 50_400;  // UTC+14:00
pub const OFFSET_STEP_SECS: i32 = 900;    // 15 minutes

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum TimezoneValidationError {
    OffsetOutOfRange = 12680,
    UnalignedOffset = 12681,
    InvalidWindow = 12682,
}

/// Validates UTC offset bounds, 15-minute alignment, and schedule window order.
pub fn validate_timezone_boundary(
    window_start: u64,
    window_end: u64,
    utc_offset_secs: i32,
) -> Result<(), TimezoneValidationError> {
    if !(MIN_OFFSET_SECS..=MAX_OFFSET_SECS).contains(&utc_offset_secs) {
        return Err(TimezoneValidationError::OffsetOutOfRange);
    }
    if utc_offset_secs % OFFSET_STEP_SECS != 0 {
        return Err(TimezoneValidationError::UnalignedOffset);
    }
    if window_end <= window_start {
        return Err(TimezoneValidationError::InvalidWindow);
    }
    Ok(())
}
