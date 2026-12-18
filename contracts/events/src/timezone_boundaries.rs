//! Privacy-safe events for payroll schedule timezone boundaries (#1269).
use soroban_sdk::{Env, Symbol};

use crate::{payroll_topic, publish};

/// Emitted when a schedule timezone boundary check succeeds.
/// Carries only opaque schedule ID, UTC offset in seconds, and ledger timestamp.
pub fn emit_timezone_boundary_enforced(e: &Env, schedule_id: u64, utc_offset_secs: i32) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "tz_boundary_ok")),
        (schedule_id, utc_offset_secs, e.ledger().timestamp()),
    );
}

/// Emitted when a schedule timezone boundary check is rejected.
/// Carries only opaque schedule ID and error code; no payroll data is exposed.
pub fn emit_timezone_boundary_rejected(e: &Env, schedule_id: u64, code: u32) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "tz_boundary_rej")),
        (schedule_id, code, e.ledger().timestamp()),
    );
}
