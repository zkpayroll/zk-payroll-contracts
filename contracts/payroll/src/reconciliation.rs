use payroll_events::treasury_balance_reconciliation::{
    emit_treasury_reconciliation_matched, emit_treasury_reconciliation_mismatch,
    emit_treasury_reconciliation_rejected,
};
use soroban_sdk::{contracterror, contracttype, Address, Env};

/// Error codes returned when validating treasury balance reconciliation inputs (#1237).
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum TreasuryReconciliationError {
    NegativeAmount = 12370,
    AmountMismatch = 12371,
}

/// Lifecycle stage for treasury reservation reconciliation checkpoints.
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum CheckpointStage {
    Lock = 1,
    Execution = 2,
    Cancellation = 3,
    Expiry = 4,
    Close = 5,
}

/// Record of a treasury reservation reconciliation check.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReservationCheckpoint {
    pub run_id: u64,
    pub stage: CheckpointStage,
    pub expected_reserved_amount: i128,
    pub actual_reserved_amount: i128,
    pub asset: Address,
    pub is_reconciled: bool,
    pub timestamp: u64,
}

/// Create a new reservation checkpoint record.
pub fn create_checkpoint(
    env: &Env,
    run_id: u64,
    stage: CheckpointStage,
    expected_reserved_amount: i128,
    actual_reserved_amount: i128,
    asset: Address,
) -> ReservationCheckpoint {
    let is_reconciled = expected_reserved_amount == actual_reserved_amount;
    ReservationCheckpoint {
        run_id,
        stage,
        expected_reserved_amount,
        actual_reserved_amount,
        asset,
        is_reconciled,
        timestamp: env.ledger().timestamp(),
    }
}

/// Emit the privacy-safe event corresponding to a reservation checkpoint (#1237).
///
/// Expected and actual amounts are deliberately omitted from emitted events so
/// treasury reconciliation signals cannot leak payroll or salary totals.
pub fn emit_checkpoint_event(env: &Env, checkpoint: &ReservationCheckpoint) {
    let stage = checkpoint.stage as u32;
    if checkpoint.expected_reserved_amount < 0 || checkpoint.actual_reserved_amount < 0 {
        emit_treasury_reconciliation_rejected(
            env,
            checkpoint.run_id,
            TreasuryReconciliationError::NegativeAmount as u32,
        );
    } else if checkpoint.is_reconciled {
        emit_treasury_reconciliation_matched(
            env,
            checkpoint.run_id,
            stage,
            checkpoint.asset.clone(),
        );
    } else {
        emit_treasury_reconciliation_mismatch(
            env,
            checkpoint.run_id,
            stage,
            checkpoint.asset.clone(),
            TreasuryReconciliationError::AmountMismatch as u32,
        );
    }
}

/// Validate amounts, record a treasury reservation checkpoint, and emit the
/// corresponding privacy-safe reconciliation event (#1237).
///
/// Rejects negative expected or actual amounts with
/// [`TreasuryReconciliationError::NegativeAmount`] and emits a rejection event.
/// Mismatched non-negative amounts still return the recorded checkpoint with
/// `is_reconciled == false` and emit a mismatch event so callers can record the
/// discrepancy.
pub fn reconcile_and_emit(
    env: &Env,
    run_id: u64,
    stage: CheckpointStage,
    expected_reserved_amount: i128,
    actual_reserved_amount: i128,
    asset: Address,
) -> Result<ReservationCheckpoint, TreasuryReconciliationError> {
    if expected_reserved_amount < 0 || actual_reserved_amount < 0 {
        emit_treasury_reconciliation_rejected(
            env,
            run_id,
            TreasuryReconciliationError::NegativeAmount as u32,
        );
        return Err(TreasuryReconciliationError::NegativeAmount);
    }

    let checkpoint = create_checkpoint(
        env,
        run_id,
        stage,
        expected_reserved_amount,
        actual_reserved_amount,
        asset,
    );
    emit_checkpoint_event(env, &checkpoint);
    Ok(checkpoint)
}
