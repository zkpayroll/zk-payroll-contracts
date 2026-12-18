//! Focused success, failure, and boundary tests for payroll export integrity (#1278).
use payroll::export_integrity_validation::{
    validate_export_integrity, ExportValidationError, MAX_EXPORT_SCHEMA_VERSION,
};
use soroban_sdk::{BytesN, Env};

fn digest(env: &Env, byte: u8) -> BytesN<32> {
    BytesN::from_array(env, &[byte; 32])
}

#[test]
fn valid_export_passes_integrity_validation() {
    let env = Env::default();
    let d = digest(&env, 7);
    assert_eq!(
        validate_export_integrity(MAX_EXPORT_SCHEMA_VERSION, 1, &d, &d),
        Ok(())
    );
}

#[test]
fn invalid_schema_and_empty_count_fail() {
    let env = Env::default();
    let d = digest(&env, 7);
    assert_eq!(
        validate_export_integrity(0, 1, &d, &d),
        Err(ExportValidationError::UnsupportedSchemaVersion)
    );
    assert_eq!(
        validate_export_integrity(MAX_EXPORT_SCHEMA_VERSION + 1, 1, &d, &d),
        Err(ExportValidationError::UnsupportedSchemaVersion)
    );
    assert_eq!(
        validate_export_integrity(1, 0, &d, &d),
        Err(ExportValidationError::ZeroRecordCount)
    );
}

#[test]
fn zero_or_mismatched_digest_fails() {
    let env = Env::default();
    let zero = digest(&env, 0);
    let a = digest(&env, 1);
    let b = digest(&env, 2);
    assert_eq!(
        validate_export_integrity(1, 5, &zero, &zero),
        Err(ExportValidationError::ZeroDigest)
    );
    assert_eq!(
        validate_export_integrity(1, 5, &a, &b),
        Err(ExportValidationError::DigestMismatch)
    );
}
