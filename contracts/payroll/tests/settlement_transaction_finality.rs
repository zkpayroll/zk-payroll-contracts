//! Focused tests for settlement transaction finality invariants (#1274).

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum FinalityState {
    Pending,
    Confirming,
    Finalized,
    Failed,
}

const MIN_CONFIRMATIONS: u32 = 2;

fn is_final(
    state: FinalityState,
    confirmations: u32,
    finalized_ledger: u32,
    current_ledger: u32,
) -> bool {
    state == FinalityState::Finalized
        && confirmations >= MIN_CONFIRMATIONS
        && finalized_ledger > 0
        && current_ledger >= finalized_ledger
}

#[test]
fn finalized_state_requires_confirmations_and_valid_ledger() {
    assert!(is_final(FinalityState::Finalized, 2, 100, 100));
    assert!(is_final(FinalityState::Finalized, 5, 100, 105));
}

#[test]
fn pending_confirming_and_failed_are_not_final() {
    assert!(!is_final(FinalityState::Pending, 5, 100, 105));
    assert!(!is_final(FinalityState::Confirming, 5, 100, 105));
    assert!(!is_final(FinalityState::Failed, 5, 100, 105));
}

#[test]
fn boundary_confirmations_and_future_ledger_rejected() {
    assert!(!is_final(FinalityState::Finalized, 1, 100, 100));
    assert!(!is_final(FinalityState::Finalized, 2, 0, 100));
    assert!(!is_final(FinalityState::Finalized, 2, 101, 100));
}
