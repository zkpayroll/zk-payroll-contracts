//! Privacy-safe events for approval snapshot freshness (#1265).
use soroban_sdk::{Env, Symbol};

use crate::{payroll_topic, publish};

/// Emitted when an approval snapshot passes freshness checks.
/// Exposes only opaque draft ID and snapshot revision.
pub fn emit_snapshot_freshness_ok(e: &Env, draft_id: u64, revision: u64) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "snap_fresh_ok")),
        (draft_id, revision, e.ledger().timestamp()),
    );
}

/// Emitted when an approval snapshot fails freshness checks.
/// Exposes only opaque draft ID and error code.
pub fn emit_snapshot_freshness_stale(e: &Env, draft_id: u64, code: u32) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "snap_fresh_stale")),
        (draft_id, code, e.ledger().timestamp()),
    );
}
