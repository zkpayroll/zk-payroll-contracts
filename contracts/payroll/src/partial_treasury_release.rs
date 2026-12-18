//! Partial treasury release accounting (#1071).
//!
//! `prepare_payroll_run` reserves a pending run's total in the contract-wide
//! locked funds (`LockedPayrollFunds`). Until now that reservation could only
//! be released in one piece, and the release itself was not validated:
//! `subtract_locked_funds` used `i128::checked_sub`, which only catches i128
//! overflow, so releasing more than was locked silently drove the locked total
//! negative, and a negative "release" silently increased it. A negative lock
//! inflates the available treasury balance and lets withdrawals spend funds
//! other runs still rely on.
//!
//! This module keeps release accounting exact:
//!
//! - **Aggregate never negative.** Any release must be positive and no larger
//!   than the aggregate locked total ([`plan_aggregate_release`]).
//! - **Per-run ledger.** Partial releases of a pending run are tracked by run
//!   id. The cumulative released amount can never exceed the run's
//!   reservation ([`plan_release`]).
//! - **No double release.** When the run finalizes, is cancelled, or expires,
//!   only the remainder (`reserved - released`) is returned to the treasury
//!   ([`plan_final_release`]), and the per-run record is cleared.
//!
//! The planners are pure and side-effect free so the arithmetic is tested
//! without a Soroban host. Errors are unit-only codes with fixed messages
//! that never echo an amount.

use soroban_sdk::{contracterror, contracttype, Env};

/// Storage keys for per-run partial release accounting.
///
/// Kept apart from `DataKey`, which is past the Soroban contract-spec ceiling
/// for enum cases.
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartialReleaseKey {
    /// Cumulative amount already released from a pending run's reservation.
    Released(u64),
}

/// Outcome of a validated release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleasePlan {
    /// Amount this release returns to the treasury.
    pub amount: i128,
    /// Cumulative amount released from the run after this release.
    pub released_after: i128,
    /// Amount of the run's reservation still locked after this release.
    pub remaining_after: i128,
    /// Aggregate locked total for the asset after this release.
    pub aggregate_locked_after: i128,
}

/// Why a treasury release was rejected (#1071).
///
/// Codes are append-only in the 10710–10719 range.
#[contracterror]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum PartialReleaseError {
    /// The release amount is zero or negative.
    NonPositiveAmount = 10710,
    /// The release exceeds what is still reserved for the run.
    ExceedsRemainingReservation = 10711,
    /// The release exceeds the aggregate locked total, so accounting is
    /// already inconsistent. Do not proceed; investigate.
    AggregateLockUnderflow = 10712,
    /// Stored reservation state is invalid (negative values, or more released
    /// than was reserved).
    InvalidReservationState = 10713,
    /// The cumulative released amount cannot be represented.
    AccountingOverflow = 10714,
    /// No pending run exists for this id.
    RunNotPending = 10715,
    /// The caller is not the configured payroll admin.
    Unauthorized = 10716,
    /// Payroll has not been initialized.
    NotInitialized = 10717,
}

impl PartialReleaseError {
    /// Fixed, data-free panic message for contract entrypoints.
    pub fn message(self) -> &'static str {
        match self {
            Self::NonPositiveAmount => "Release amount must be positive",
            Self::ExceedsRemainingReservation => {
                "Release exceeds the run's remaining treasury reservation"
            }
            Self::AggregateLockUnderflow => {
                "Locked funds underflow: release exceeds the locked treasury total"
            }
            Self::InvalidReservationState => "Invalid treasury reservation state",
            Self::AccountingOverflow => "Treasury release accounting overflow",
            Self::RunNotPending => "Pending run not found",
            Self::Unauthorized => "Unauthorized",
            Self::NotInitialized => "Not initialized",
        }
    }
}

/// Validate a release against the aggregate locked total only, returning the
/// new aggregate. Used for every decrement of `LockedPayrollFunds`.
pub fn plan_aggregate_release(
    aggregate_locked: i128,
    amount: i128,
) -> Result<i128, PartialReleaseError> {
    if aggregate_locked < 0 {
        return Err(PartialReleaseError::InvalidReservationState);
    }
    if amount <= 0 {
        return Err(PartialReleaseError::NonPositiveAmount);
    }
    if amount > aggregate_locked {
        return Err(PartialReleaseError::AggregateLockUnderflow);
    }
    Ok(aggregate_locked - amount)
}

fn check_run_state(reserved: i128, already_released: i128) -> Result<i128, PartialReleaseError> {
    if reserved < 0 || already_released < 0 || already_released > reserved {
        return Err(PartialReleaseError::InvalidReservationState);
    }
    Ok(reserved - already_released)
}

/// Validate releasing `amount` from a run that reserved `reserved` and has
/// already released `already_released`.
pub fn plan_release(
    reserved: i128,
    already_released: i128,
    amount: i128,
    aggregate_locked: i128,
) -> Result<ReleasePlan, PartialReleaseError> {
    let remaining = check_run_state(reserved, already_released)?;
    if amount <= 0 {
        return Err(PartialReleaseError::NonPositiveAmount);
    }
    if amount > remaining {
        return Err(PartialReleaseError::ExceedsRemainingReservation);
    }
    let aggregate_locked_after = plan_aggregate_release(aggregate_locked, amount)?;
    let released_after = already_released
        .checked_add(amount)
        .ok_or(PartialReleaseError::AccountingOverflow)?;
    Ok(ReleasePlan {
        amount,
        released_after,
        remaining_after: remaining - amount,
        aggregate_locked_after,
    })
}

/// Validate releasing whatever is still reserved for a run, as done when the
/// run finalizes, is cancelled, or expires.
///
/// A run whose reservation was already fully released yields a zero-amount
/// plan that leaves the aggregate unchanged.
pub fn plan_final_release(
    reserved: i128,
    already_released: i128,
    aggregate_locked: i128,
) -> Result<ReleasePlan, PartialReleaseError> {
    let remaining = check_run_state(reserved, already_released)?;
    if remaining == 0 {
        if aggregate_locked < 0 {
            return Err(PartialReleaseError::InvalidReservationState);
        }
        return Ok(ReleasePlan {
            amount: 0,
            released_after: already_released,
            remaining_after: 0,
            aggregate_locked_after: aggregate_locked,
        });
    }
    plan_release(reserved, already_released, remaining, aggregate_locked)
}

/// Cumulative amount already released from `run_id`'s reservation.
pub fn released_for_run(e: &Env, run_id: u64) -> i128 {
    e.storage()
        .persistent()
        .get(&PartialReleaseKey::Released(run_id))
        .unwrap_or(0)
}

/// Record the cumulative released amount for `run_id`.
pub fn set_released_for_run(e: &Env, run_id: u64, released: i128) {
    e.storage()
        .persistent()
        .set(&PartialReleaseKey::Released(run_id), &released);
}

/// Drop the per-run record once the run's reservation is fully settled.
pub fn clear_run(e: &Env, run_id: u64) {
    e.storage()
        .persistent()
        .remove(&PartialReleaseKey::Released(run_id));
}
