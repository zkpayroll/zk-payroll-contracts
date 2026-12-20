//! Focused tests for payroll schedule timezone boundaries (#1270).
use payroll::timezone_boundary_validation::{
    validate_timezone_boundary, TimezoneValidationError, MAX_OFFSET_SECS, MIN_OFFSET_SECS,
};

#[test]
fn valid_offsets_and_boundaries_pass() {
    assert_eq!(validate_timezone_boundary(100, 200, 0), Ok(()));
    assert_eq!(
        validate_timezone_boundary(100, 200, MIN_OFFSET_SECS),
        Ok(())
    );
    assert_eq!(
        validate_timezone_boundary(100, 200, MAX_OFFSET_SECS),
        Ok(())
    );
    assert_eq!(validate_timezone_boundary(100, 200, 19_800), Ok(())); // UTC+05:30
}

#[test]
fn out_of_range_and_unaligned_offsets_fail() {
    assert_eq!(
        validate_timezone_boundary(100, 200, MIN_OFFSET_SECS - 900),
        Err(TimezoneValidationError::OffsetOutOfRange)
    );
    assert_eq!(
        validate_timezone_boundary(100, 200, MAX_OFFSET_SECS + 900),
        Err(TimezoneValidationError::OffsetOutOfRange)
    );
    assert_eq!(
        validate_timezone_boundary(100, 200, 100),
        Err(TimezoneValidationError::UnalignedOffset)
    );
}

#[test]
fn inverted_or_zero_length_window_fails() {
    assert_eq!(
        validate_timezone_boundary(200, 200, 0),
        Err(TimezoneValidationError::InvalidWindow)
    );
    assert_eq!(
        validate_timezone_boundary(300, 200, 0),
        Err(TimezoneValidationError::InvalidWindow)
    );
}
