//! Payroll release readiness gate (#1244).
//!
//! Releasing a prepared payroll run — transferring funds out to employees —
//! is irreversible once it happens, and happens after several independent
//! checks that today live in separate modules: [`crate::approvals`] (quorum),
//! [`crate::treasury_reservation`] (funding), and
//! [`crate::settlement_asset_guard`] (asset allowlisting). Each is already
//! enforced individually, but there was no single place that answered "is
//! this run actually ready to release" before an operator (or an SDK/dashboard
//! preflighting the call) commits to the attempt.
//!
//! This module is a pure aggregation gate, mirroring the pattern used by
//! [`crate::period_closure_prerequisites`]: it takes already-computed
//! booleans/counts from the individual checks and reports a single verdict,
//! plus which specific prerequisite is blocking release when it isn't ready.
//! It does not read storage, call into other modules, or duplicate their
//! logic — composing their results is the caller's job, exactly as with the
//! period-closure gate.
//!
//! Privacy: only counts and booleans are inspected here. No salary amount,
//! employee identity, or proof material is read or surfaced.
use soroban_sdk::contracterror;

/// Reasons a payroll run's release may be blocked.
///
/// Codes are append-only and permanently assigned in the 12440-12449 range
/// (issue #1244 x10), following the convention used by
/// [`crate::settlement_finality::SettlementFinalityError`]; they must never
/// be reused or renumbered.
#[contracterror]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum ReleaseReadinessError {
    /// The run's approval quorum has not been met.
    ApprovalQuorumNotMet = 12440,
    /// The treasury reservation for this run's total has not been confirmed.
    TreasuryNotReserved = 12441,
    /// The settlement asset for this run has not passed the asset guard.
    SettlementAssetNotGuarded = 12442,
    /// One or more payment instructions for this run are still pending.
    PendingPaymentInstructions = 12443,
    /// The run has already been released and cannot be released again.
    AlreadyReleased = 12444,
}

/// Snapshot of all prerequisite checks for a payroll run release attempt.
///
/// Every field must be `true` (and `already_released` must be `false`) for
/// [`assert_release_ready`] to succeed. Clients may call
/// [`check_release_readiness`] first to display a structured status without
/// triggering an error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseReadiness {
    /// `true` when the run's configured approval quorum has been met.
    pub approval_quorum_met: bool,
    /// `true` when the treasury reservation covering the run's total has
    /// been confirmed.
    pub treasury_reserved: bool,
    /// `true` when the run's settlement asset has passed the asset guard.
    pub settlement_asset_guarded: bool,
    /// `true` when no payment instructions for the run are still pending.
    pub no_pending_instructions: bool,
    /// `true` when the run has already been released.
    pub already_released: bool,
}

impl ReleaseReadiness {
    /// Returns `true` when the run may be released right now.
    pub fn is_ready(&self) -> bool {
        !self.already_released
            && self.approval_quorum_met
            && self.treasury_reserved
            && self.settlement_asset_guarded
            && self.no_pending_instructions
    }

    /// Returns the first unsatisfied prerequisite, or `None` if the run is
    /// ready to release.
    pub fn first_unmet(&self) -> Option<ReleaseReadinessError> {
        if self.already_released {
            return Some(ReleaseReadinessError::AlreadyReleased);
        }
        if !self.approval_quorum_met {
            return Some(ReleaseReadinessError::ApprovalQuorumNotMet);
        }
        if !self.treasury_reserved {
            return Some(ReleaseReadinessError::TreasuryNotReserved);
        }
        if !self.settlement_asset_guarded {
            return Some(ReleaseReadinessError::SettlementAssetNotGuarded);
        }
        if !self.no_pending_instructions {
            return Some(ReleaseReadinessError::PendingPaymentInstructions);
        }
        None
    }
}

/// Build a [`ReleaseReadiness`] snapshot from caller-supplied state.
///
/// The arguments are deliberately primitive so callers can supply whatever
/// state source is appropriate (storage, computed values, results from the
/// individual check modules) without this module depending on any specific
/// storage layout or on the other modules' internals.
pub fn check_release_readiness(
    approval_quorum_met: bool,
    treasury_reserved: bool,
    settlement_asset_guarded: bool,
    pending_instruction_count: u32,
    already_released: bool,
) -> ReleaseReadiness {
    ReleaseReadiness {
        approval_quorum_met,
        treasury_reserved,
        settlement_asset_guarded,
        no_pending_instructions: pending_instruction_count == 0,
        already_released,
    }
}

/// Assert that a payroll run is ready to release.
///
/// Returns `Ok(())` when the run may be released. Returns the first
/// [`ReleaseReadinessError`] that describes the blocking condition
/// otherwise.
pub fn assert_release_ready(
    approval_quorum_met: bool,
    treasury_reserved: bool,
    settlement_asset_guarded: bool,
    pending_instruction_count: u32,
    already_released: bool,
) -> Result<(), ReleaseReadinessError> {
    let readiness = check_release_readiness(
        approval_quorum_met,
        treasury_reserved,
        settlement_asset_guarded,
        pending_instruction_count,
        already_released,
    );
    match readiness.first_unmet() {
        None => Ok(()),
        Some(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_conditions_met_allows_release() {
        assert!(assert_release_ready(true, true, true, 0, false).is_ok());
    }

    #[test]
    fn already_released_blocks_release_even_if_everything_else_passes() {
        assert_eq!(
            assert_release_ready(true, true, true, 0, true),
            Err(ReleaseReadinessError::AlreadyReleased),
        );
    }

    #[test]
    fn unmet_approval_quorum_blocks_release() {
        assert_eq!(
            assert_release_ready(false, true, true, 0, false),
            Err(ReleaseReadinessError::ApprovalQuorumNotMet),
        );
    }

    #[test]
    fn unreserved_treasury_blocks_release() {
        assert_eq!(
            assert_release_ready(true, false, true, 0, false),
            Err(ReleaseReadinessError::TreasuryNotReserved),
        );
    }

    #[test]
    fn unguarded_settlement_asset_blocks_release() {
        assert_eq!(
            assert_release_ready(true, true, false, 0, false),
            Err(ReleaseReadinessError::SettlementAssetNotGuarded),
        );
    }

    #[test]
    fn pending_instructions_block_release() {
        assert_eq!(
            assert_release_ready(true, true, true, 2, false),
            Err(ReleaseReadinessError::PendingPaymentInstructions),
        );
    }

    #[test]
    fn already_released_takes_priority_over_every_other_failure() {
        assert_eq!(
            assert_release_ready(false, false, false, 5, true),
            Err(ReleaseReadinessError::AlreadyReleased),
        );
    }

    #[test]
    fn approval_quorum_takes_priority_over_treasury_and_asset_and_instructions() {
        assert_eq!(
            assert_release_ready(false, false, false, 5, false),
            Err(ReleaseReadinessError::ApprovalQuorumNotMet),
        );
    }

    #[test]
    fn treasury_takes_priority_over_asset_and_instructions() {
        assert_eq!(
            assert_release_ready(true, false, false, 5, false),
            Err(ReleaseReadinessError::TreasuryNotReserved),
        );
    }

    #[test]
    fn asset_guard_takes_priority_over_pending_instructions() {
        assert_eq!(
            assert_release_ready(true, true, false, 5, false),
            Err(ReleaseReadinessError::SettlementAssetNotGuarded),
        );
    }

    #[test]
    fn snapshot_reports_all_satisfied_correctly() {
        let readiness = check_release_readiness(true, true, true, 0, false);
        assert!(readiness.is_ready());
        assert!(readiness.first_unmet().is_none());
    }

    #[test]
    fn snapshot_reports_individual_failures() {
        let readiness = check_release_readiness(true, false, true, 0, false);
        assert!(!readiness.is_ready());
        assert!(readiness.approval_quorum_met);
        assert!(!readiness.treasury_reserved);
        assert!(readiness.settlement_asset_guarded);
        assert!(readiness.no_pending_instructions);
        assert!(!readiness.already_released);
    }

    #[test]
    fn zero_pending_instructions_is_reported_as_satisfied() {
        // Edge case: the boundary between 0 and 1 pending instructions.
        let zero = check_release_readiness(true, true, true, 0, false);
        assert!(zero.no_pending_instructions);
        let one = check_release_readiness(true, true, true, 1, false);
        assert!(!one.no_pending_instructions);
    }

    #[test]
    fn error_codes_are_stable() {
        assert_eq!(ReleaseReadinessError::ApprovalQuorumNotMet as u32, 12440);
        assert_eq!(ReleaseReadinessError::TreasuryNotReserved as u32, 12441);
        assert_eq!(
            ReleaseReadinessError::SettlementAssetNotGuarded as u32,
            12442
        );
        assert_eq!(
            ReleaseReadinessError::PendingPaymentInstructions as u32,
            12443
        );
        assert_eq!(ReleaseReadinessError::AlreadyReleased as u32, 12444);
    }
}
