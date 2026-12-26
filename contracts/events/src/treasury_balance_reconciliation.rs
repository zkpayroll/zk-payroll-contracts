//! Privacy-safe events for treasury balance reconciliation (#1237).
use soroban_sdk::{Address, Env, Symbol};

use crate::{payroll_topic, publish};

/// Emitted when a treasury balance reconciliation checkpoint matches expected
/// and actual reserved amounts.
///
/// Privacy-safe: exposes only the opaque run ID, checkpoint stage code, asset
/// address, and ledger timestamp. Expected/actual amounts, salary rows,
/// employee addresses, and proof data are deliberately omitted.
pub fn emit_treasury_reconciliation_matched(e: &Env, run_id: u64, stage: u32, asset: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "treas_recon_ok")),
        (run_id, stage, asset, e.ledger().timestamp()),
    );
}

/// Emitted when a treasury balance reconciliation checkpoint detects a mismatch
/// between expected and actual reserved amounts.
///
/// Privacy-safe: exposes only the opaque run ID, checkpoint stage code, asset
/// address, bounded error code, and ledger timestamp. Balance amounts, deltas,
/// employee addresses, and proof data are deliberately omitted.
pub fn emit_treasury_reconciliation_mismatch(
    e: &Env,
    run_id: u64,
    stage: u32,
    asset: Address,
    code: u32,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "treas_recon_mis")),
        (run_id, stage, asset, code, e.ledger().timestamp()),
    );
}

/// Emitted when a treasury balance reconciliation request is rejected due to
/// an invalid input state (e.g. negative amount).
///
/// Privacy-safe: exposes only the opaque run ID, error code, and ledger
/// timestamp.
pub fn emit_treasury_reconciliation_rejected(e: &Env, run_id: u64, code: u32) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "treas_recon_rej")),
        (run_id, code, e.ledger().timestamp()),
    );
}
