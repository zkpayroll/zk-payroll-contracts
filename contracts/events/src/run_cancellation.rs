//! Privacy-safe events for payroll run cancellation (#1261).
use soroban_sdk::{Env, Symbol};

use crate::{payroll_topic, publish};

/// Emitted when a payroll run is cancelled.
/// Exposes only opaque run ID and ledger timestamp.
pub fn emit_run_cancellation_completed(e: &Env, run_id: u64) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "run_cancelled")),
        (run_id, e.ledger().timestamp()),
    );
}

/// Emitted when a payroll run cancellation request is rejected.
/// Exposes only opaque run ID and error code.
pub fn emit_run_cancellation_rejected(e: &Env, run_id: u64, code: u32) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "run_cancel_rej")),
        (run_id, code, e.ledger().timestamp()),
    );
}
