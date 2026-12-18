//! Payroll export integrity validation (#1276).
use soroban_sdk::{contracterror, BytesN};

/// Maximum supported export schema version.
pub const MAX_EXPORT_SCHEMA_VERSION: u32 = 1;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum ExportValidationError {
    UnsupportedSchemaVersion = 12760,
    ZeroRecordCount = 12761,
    ZeroDigest = 12762,
    DigestMismatch = 12763,
}

/// Validates export schema version, record count, and digest equality without
/// logging or exposing any underlying payroll contents.
pub fn validate_export_integrity(
    schema_version: u32,
    record_count: u32,
    actual_digest: &BytesN<32>,
    expected_digest: &BytesN<32>,
) -> Result<(), ExportValidationError> {
    if schema_version == 0 || schema_version > MAX_EXPORT_SCHEMA_VERSION {
        return Err(ExportValidationError::UnsupportedSchemaVersion);
    }
    if record_count == 0 {
        return Err(ExportValidationError::ZeroRecordCount);
    }
    if actual_digest.to_array().iter().all(|b| *b == 0) {
        return Err(ExportValidationError::ZeroDigest);
    }
    if actual_digest != expected_digest {
        return Err(ExportValidationError::DigestMismatch);
    }
    Ok(())
}
