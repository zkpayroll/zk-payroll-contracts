//! Privacy-safe events and helpers for contract event version compatibility (#1249).
use soroban_sdk::{contracterror, Env, Symbol};

use crate::{payroll_topic, publish};

/// Current event schema version emitted by the payroll contracts.
pub const CURRENT_EVENT_SCHEMA_VERSION: u32 = 1;

/// Minimum event schema version supported for backward-compatible consumers.
pub const MIN_SUPPORTED_EVENT_SCHEMA_VERSION: u32 = 1;

/// Error codes returned when validating contract event schema version compatibility.
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum EventVersionCompatibilityError {
    ZeroVersion = 12490,
    UnsupportedVersion = 12491,
    InvalidRange = 12492,
}

/// Validates that `requested_version` falls within `[supported_min, supported_max]`.
///
/// Rejects zero versions and inverted version ranges so invalid states fail closed.
pub fn validate_event_version_compatibility(
    supported_min: u32,
    supported_max: u32,
    requested_version: u32,
) -> Result<(), EventVersionCompatibilityError> {
    if supported_min == 0 || supported_max == 0 || requested_version == 0 {
        return Err(EventVersionCompatibilityError::ZeroVersion);
    }
    if supported_min > supported_max {
        return Err(EventVersionCompatibilityError::InvalidRange);
    }
    if requested_version < supported_min || requested_version > supported_max {
        return Err(EventVersionCompatibilityError::UnsupportedVersion);
    }
    Ok(())
}

/// Emitted when a requested contract event schema version is compatible.
///
/// Privacy-safe: exposes only the requested version, contract schema version,
/// and ledger timestamp. No salary, employee, proof, or payroll data is included.
pub fn emit_event_version_compatible(e: &Env, requested_version: u32, contract_version: u32) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "evt_ver_ok")),
        (requested_version, contract_version, e.ledger().timestamp()),
    );
}

/// Emitted when a requested contract event schema version is incompatible or invalid.
///
/// Privacy-safe: exposes only the requested version, contract schema version,
/// bounded error code, and ledger timestamp. No salary, employee, proof, or
/// payroll data is included.
pub fn emit_event_version_incompatible(
    e: &Env,
    requested_version: u32,
    contract_version: u32,
    code: u32,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "evt_ver_rej")),
        (
            requested_version,
            contract_version,
            code,
            e.ledger().timestamp(),
        ),
    );
}

/// Validates event schema version compatibility and emits the corresponding
/// privacy-safe compatibility event.
pub fn check_and_emit_event_version(
    e: &Env,
    supported_min: u32,
    supported_max: u32,
    requested_version: u32,
) -> Result<(), EventVersionCompatibilityError> {
    match validate_event_version_compatibility(supported_min, supported_max, requested_version) {
        Ok(()) => {
            emit_event_version_compatible(e, requested_version, supported_max);
            Ok(())
        }
        Err(err) => {
            emit_event_version_incompatible(e, requested_version, supported_max, err as u32);
            Err(err)
        }
    }
}
