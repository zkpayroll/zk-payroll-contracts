//! Privacy-safe events for payroll export integrity (#1277).
use soroban_sdk::{Env, Symbol};

use crate::{payroll_topic, publish};

/// Emitted when a payroll export passes integrity verification.
/// Exposes only opaque export ID, sequence, and ledger timestamp.
pub fn emit_export_integrity_verified(e: &Env, export_id: u64, sequence: u64) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "export_int_ok")),
        (export_id, sequence, e.ledger().timestamp()),
    );
}

/// Emitted when a payroll export fails integrity verification.
/// Exposes only opaque export ID and error code.
pub fn emit_export_integrity_failed(e: &Env, export_id: u64, code: u32) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "export_int_fail")),
        (export_id, code, e.ledger().timestamp()),
    );
}
