//! Payroll export integrity enforcement (#1275).
use soroban_sdk::{contracterror, contracttype, BytesN};

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum ExportIntegrityError {
    EmptyDigest = 12750,
    EmptyRecordCount = 12751,
    SequenceNotMonotonic = 12752,
    DigestMismatch = 12753,
    CountMismatch = 12754,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExportManifest {
    pub export_id: u64,
    pub sequence: u64,
    pub record_count: u32,
    pub digest: BytesN<32>,
}

/// Enforces integrity invariants on a payroll export manifest against the
/// previous accepted sequence and expected digest/count. No row data is stored
/// or exposed in errors.
pub fn enforce_export_integrity(
    manifest: &ExportManifest,
    previous_sequence: u64,
    expected_digest: &BytesN<32>,
    expected_count: u32,
) -> Result<(), ExportIntegrityError> {
    if manifest.record_count == 0 {
        return Err(ExportIntegrityError::EmptyRecordCount);
    }
    if manifest.sequence <= previous_sequence {
        return Err(ExportIntegrityError::SequenceNotMonotonic);
    }
    if manifest.digest.to_array().iter().all(|b| *b == 0) {
        return Err(ExportIntegrityError::EmptyDigest);
    }
    if manifest.record_count != expected_count {
        return Err(ExportIntegrityError::CountMismatch);
    }
    if &manifest.digest != expected_digest {
        return Err(ExportIntegrityError::DigestMismatch);
    }
    Ok(())
}
