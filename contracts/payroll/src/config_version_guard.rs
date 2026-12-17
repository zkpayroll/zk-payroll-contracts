//! Stale payroll configuration version guard (#1070).
//!
//! Every audited configuration change (asset allowlist, settlement windows,
//! capacity limits, treasury buffer, retention policy, ...) bumps the
//! contract-wide configuration revision maintained by `config_audit`.
//!
//! Approvers sign off on a draft under the configuration that was live at the
//! time. If the configuration changes afterwards, the approval no longer
//! describes what will execute. So when a draft's approval snapshot is locked,
//! the current configuration revision is **pinned** for that draft, and
//! execution is refused while the live revision differs from the pin:
//!
//! - `submit_run_draft` rejects a draft whose pin is stale.
//! - `verify_draft_approval_snapshot` reports it as
//!   `ConfigChangedSinceSnapshot`, so executors that prove a draft before
//!   running it see the same answer.
//!
//! To proceed after a configuration change, release the snapshot (which
//! discards approvals, as for any other change) and re-approve.
//!
//! Drafts that were never snapshot-locked have no pin and are unaffected,
//! which keeps existing flows backward compatible.
//!
//! Privacy: only draft ids and revision counters are stored or emitted.

use soroban_sdk::{contracterror, contracttype, Env};

/// Storage keys for pinned configuration revisions.
///
/// Kept apart from `DataKey`, which is past the Soroban contract-spec ceiling
/// for enum cases.
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigVersionKey {
    /// Configuration revision a draft's approval snapshot was locked under.
    Draft(u64),
}

/// Why execution was refused for configuration-version reasons (#1070).
///
/// Codes are append-only in the 10700–10709 range.
#[contracterror]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum ConfigVersionError {
    /// The configuration changed after the draft was approved.
    StaleConfigVersion = 10700,
    /// The pinned revision is newer than the live one, which can only happen
    /// if stored state is inconsistent. Do not execute; investigate.
    ConfigVersionAhead = 10701,
    /// The draft has no pinned configuration revision.
    ConfigVersionNotPinned = 10702,
}

impl ConfigVersionError {
    /// Fixed, data-free panic message for contract entrypoints.
    pub fn message(self) -> &'static str {
        match self {
            Self::StaleConfigVersion => {
                "Stale payroll configuration version: configuration changed since approval; release the snapshot and re-approve"
            }
            Self::ConfigVersionAhead => {
                "Invalid payroll configuration version: pinned revision is ahead of the live configuration"
            }
            Self::ConfigVersionNotPinned => "No payroll configuration version pinned for this draft",
        }
    }
}

/// Compare a pinned configuration revision against the live one.
pub fn check_config_version(pinned: u64, current: u64) -> Result<(), ConfigVersionError> {
    if pinned < current {
        Err(ConfigVersionError::StaleConfigVersion)
    } else if pinned > current {
        Err(ConfigVersionError::ConfigVersionAhead)
    } else {
        Ok(())
    }
}

/// Pinned configuration revision for `draft_id`, if any.
pub fn pinned_for_draft(e: &Env, draft_id: u64) -> Option<u64> {
    e.storage()
        .persistent()
        .get(&ConfigVersionKey::Draft(draft_id))
}

/// Pin `current_revision` for `draft_id` and emit
/// `("payroll", "config_version_pinned")`.
pub fn pin_for_draft(e: &Env, draft_id: u64, current_revision: u64) {
    e.storage()
        .persistent()
        .set(&ConfigVersionKey::Draft(draft_id), &current_revision);
    payroll_events::emit_config_version_pinned(e, draft_id, current_revision);
}

/// Remove the pin for `draft_id`. Idempotent.
pub fn clear_for_draft(e: &Env, draft_id: u64) {
    e.storage()
        .persistent()
        .remove(&ConfigVersionKey::Draft(draft_id));
}

/// Check that a pinned draft still matches the live configuration.
///
/// Drafts without a pin pass: they were never snapshot-locked, so there is
/// no approved configuration to compare against.
pub fn require_current_for_draft(
    e: &Env,
    draft_id: u64,
    current_revision: u64,
) -> Result<(), ConfigVersionError> {
    match pinned_for_draft(e, draft_id) {
        Some(pinned) => check_config_version(pinned, current_revision),
        None => Ok(()),
    }
}

/// Strict variant for executors: the draft must have a pin, and it must
/// match the live configuration. Returns the pinned revision.
pub fn verify_pinned_for_draft(
    e: &Env,
    draft_id: u64,
    current_revision: u64,
) -> Result<u64, ConfigVersionError> {
    let pinned = pinned_for_draft(e, draft_id).ok_or(ConfigVersionError::ConfigVersionNotPinned)?;
    check_config_version(pinned, current_revision)?;
    Ok(pinned)
}
