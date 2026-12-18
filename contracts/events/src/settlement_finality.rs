//! Privacy-safe events for settlement transaction finality (#1273).
use soroban_sdk::{Env, Symbol};

use crate::{payroll_topic, publish};

/// Emitted when a settlement transaction reaches finality.
/// Carries only opaque run ID, ledger height, and confirmation count.
pub fn emit_settlement_finality_confirmed(
    e: &Env,
    run_id: u64,
    settlement_ledger: u32,
    confirmations: u32,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "settle_final_ok")),
        (run_id, settlement_ledger, confirmations),
    );
}

/// Emitted when a settlement finality check fails.
/// Carries only opaque run ID and error code.
pub fn emit_settlement_finality_rejected(e: &Env, run_id: u64, code: u32) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "settle_final_rej")),
        (run_id, code, e.ledger().timestamp()),
    );
}
