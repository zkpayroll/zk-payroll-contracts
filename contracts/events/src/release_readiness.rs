//! Privacy-safe events for payroll run release readiness (#1244).
use soroban_sdk::{Env, Symbol};

use crate::{payroll_topic, publish};

/// Emitted when a payroll run is confirmed ready to release.
/// Carries only the opaque run ID.
pub fn emit_release_ready(e: &Env, run_id: u64) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "release_ready")),
        (run_id,),
    );
}

/// Emitted when a release-readiness check fails.
/// Carries only the opaque run ID and the blocking error code.
pub fn emit_release_not_ready(e: &Env, run_id: u64, code: u32) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "release_not_ready")),
        (run_id, code, e.ledger().timestamp()),
    );
}
