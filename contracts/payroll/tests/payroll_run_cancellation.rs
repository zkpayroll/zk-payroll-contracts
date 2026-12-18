//! Focused tests for payroll run cancellation (#1262).
use payroll::payroll_run_cancellation::{
    enforce_run_cancellation, validate_run_cancellation, RunCancellationError,
    RunLifecycleState,
};

#[test]
fn cancellable_states_transition_to_cancelled() {
    for state in [
        RunLifecycleState::Draft,
        RunLifecycleState::Scheduled,
        RunLifecycleState::Pending,
    ] {
        assert_eq!(validate_run_cancellation(1, state, true), Ok(()));
        assert_eq!(
            enforce_run_cancellation(1, state, true),
            Ok(RunLifecycleState::Cancelled)
        );
    }
}

#[test]
fn terminal_and_in_flight_states_are_rejected() {
    assert_eq!(
        enforce_run_cancellation(1, RunLifecycleState::Cancelled, true),
        Err(RunCancellationError::AlreadyCancelled)
    );
    assert_eq!(
        enforce_run_cancellation(1, RunLifecycleState::Settling, true),
        Err(RunCancellationError::RunInFlight)
    );
    assert_eq!(
        enforce_run_cancellation(1, RunLifecycleState::Completed, true),
        Err(RunCancellationError::RunCompleted)
    );
}

#[test]
fn invalid_run_id_and_unauthorized_caller_fail() {
    assert_eq!(
        enforce_run_cancellation(0, RunLifecycleState::Draft, true),
        Err(RunCancellationError::InvalidRunId)
    );
    assert_eq!(
        enforce_run_cancellation(1, RunLifecycleState::Draft, false),
        Err(RunCancellationError::Unauthorized)
    );
}
