//! Payroll run cancellation enforcement and validation (#1259, #1260).
use soroban_sdk::{contracterror, contracttype};

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum RunLifecycleState {
    Draft,
    Scheduled,
    Pending,
    Settling,
    Completed,
    Cancelled,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum RunCancellationError {
    InvalidRunId = 12590,
    Unauthorized = 12591,
    AlreadyCancelled = 12592,
    RunInFlight = 12593,
    RunCompleted = 12594,
}

/// Validates preconditions before cancelling a payroll run.
pub fn validate_run_cancellation(
    run_id: u64,
    state: RunLifecycleState,
    caller_authorized: bool,
) -> Result<(), RunCancellationError> {
    if run_id == 0 {
        return Err(RunCancellationError::InvalidRunId);
    }
    if !caller_authorized {
        return Err(RunCancellationError::Unauthorized);
    }
    match state {
        RunLifecycleState::Draft | RunLifecycleState::Scheduled | RunLifecycleState::Pending => {
            Ok(())
        }
        RunLifecycleState::Cancelled => Err(RunCancellationError::AlreadyCancelled),
        RunLifecycleState::Settling => Err(RunCancellationError::RunInFlight),
        RunLifecycleState::Completed => Err(RunCancellationError::RunCompleted),
    }
}

/// Enforces payroll run cancellation and returns the new lifecycle state.
pub fn enforce_run_cancellation(
    run_id: u64,
    state: RunLifecycleState,
    caller_authorized: bool,
) -> Result<RunLifecycleState, RunCancellationError> {
    validate_run_cancellation(run_id, state, caller_authorized)?;
    Ok(RunLifecycleState::Cancelled)
}
