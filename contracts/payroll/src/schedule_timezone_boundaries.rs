//! Payroll schedule timezone boundary enforcement (#1267, #1269).
use soroban_sdk::contracterror;

/// Minimum supported UTC offset in seconds (UTC-12:00).
pub const MIN_UTC_OFFSET_SECS: i32 = -43_200;
/// Maximum supported UTC offset in seconds (UTC+14:00).
pub const MAX_UTC_OFFSET_SECS: i32 = 50_400;
/// Required offset granularity in seconds (15 minutes).
pub const OFFSET_GRANULARITY_SECS: i32 = 900;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum TimezoneBoundaryError {
    OffsetOutOfRange = 12670,
    InvalidOffsetGranularity = 12671,
    InvalidUtcWindow = 12672,
    TimestampOverflow = 12673,
}

/// Enforces UTC offset bounds and quarter-hour alignment, then converts a
/// local schedule boundary timestamp to UTC.
pub fn enforce_timezone_boundary(
    local_start: u64,
    local_end: u64,
    utc_offset_secs: i32,
) -> Result<(u64, u64), TimezoneBoundaryError> {
    if !(MIN_UTC_OFFSET_SECS..=MAX_UTC_OFFSET_SECS).contains(&utc_offset_secs) {
        return Err(TimezoneBoundaryError::OffsetOutOfRange);
    }
    if utc_offset_secs % OFFSET_GRANULARITY_SECS != 0 {
        return Err(TimezoneBoundaryError::InvalidOffsetGranularity);
    }
    if local_end <= local_start {
        return Err(TimezoneBoundaryError::InvalidUtcWindow);
    }
    let utc_start = shift_to_utc(local_start, utc_offset_secs)?;
    let utc_end = shift_to_utc(local_end, utc_offset_secs)?;
    Ok((utc_start, utc_end))
}

fn shift_to_utc(local_ts: u64, utc_offset_secs: i32) -> Result<u64, TimezoneBoundaryError> {
    let offset = i64::from(utc_offset_secs);
    if offset >= 0 {
        local_ts
            .checked_sub(offset as u64)
            .ok_or(TimezoneBoundaryError::TimestampOverflow)
    } else {
        local_ts
            .checked_add((-offset) as u64)
            .ok_or(TimezoneBoundaryError::TimestampOverflow)
    }
}
