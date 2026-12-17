//! Payroll run state transition tests (#1178, #1180).
//!
//! Pins the canonical `PayrollRunState` machine and checks that every writer
//! of a pending run respects it: the admin transition hook,
//! `finalize_payroll_run` and `cancel_payroll_run`. A rejected transition must
//! leave the run's state, pending record and funds reservation untouched.

#![cfg(test)]

mod common;
#[path = "support/active_employee.rs"]
mod employee_fixture;

use payroll::{PayrollClient, PayrollRunState, ReconciliationStatus};
use soroban_sdk::testutils::{Address as _, Events as _};
use soroban_sdk::{xdr, Address, BytesN, Env, Symbol, TryFromVal, Val, Vec};

const ALL_STATES: [PayrollRunState; 11] = [
    PayrollRunState::Draft,
    PayrollRunState::Validating,
    PayrollRunState::ProofPending,
    PayrollRunState::ReadyToSubmit,
    PayrollRunState::Submitted,
    PayrollRunState::Confirming,
    PayrollRunState::Completed,
    PayrollRunState::Failed,
    PayrollRunState::Cancelled,
    PayrollRunState::ReconciliationRequired,
    PayrollRunState::Expired,
];

fn expected_allowed(from: PayrollRunState, to: PayrollRunState) -> bool {
    use PayrollRunState::*;
    matches!(
        (from, to),
        (Draft, Validating)
            | (Draft, Cancelled)
            | (Validating, ProofPending)
            | (Validating, Failed)
            | (Validating, Cancelled)
            | (ProofPending, ReadyToSubmit)
            | (ProofPending, Failed)
            | (ProofPending, Cancelled)
            | (ReadyToSubmit, Submitted)
            | (ReadyToSubmit, Failed)
            | (ReadyToSubmit, Cancelled)
            | (Submitted, Confirming)
            | (Submitted, Failed)
            | (Submitted, Cancelled)
            | (Submitted, Expired)
            | (Confirming, Completed)
            | (Confirming, Failed)
            | (Confirming, ReconciliationRequired)
            | (Failed, Validating)
            | (Failed, ProofPending)
            | (Failed, Cancelled)
            | (ReconciliationRequired, Completed)
            | (ReconciliationRequired, Failed)
    )
}

fn prepare_run(env: &Env, client: &PayrollClient, marker: u8) -> u64 {
    let proofs = Vec::from_array(env, [BytesN::from_array(env, &[1; 256])]);
    let amounts = Vec::from_array(env, [100_i128]);
    let employees = Vec::from_array(env, [employee_fixture::active_employee(env, client)]);
    client.prepare_payroll_run(
        &proofs,
        &amounts,
        &employees,
        &100,
        &common::nonce(env, marker),
        &None,
    )
}

fn setup(env: &Env) -> (PayrollClient<'_>, Address, Address) {
    let (client, token, _employee) = common::setup(env);
    let admin = client.get_addresses().admin;
    (client, admin, token)
}

// ── Canonical table ─────────────────────────────────────────────────────────

#[test]
fn transition_table_matches_canonical_machine_for_every_pair() {
    let env = Env::default();
    let (client, _admin, _token) = setup(&env);
    for from in ALL_STATES {
        for to in ALL_STATES {
            assert_eq!(
                client.is_state_transition_allowed(&from, &to),
                expected_allowed(from, to),
                "unexpected verdict for {:?} -> {:?}",
                from,
                to
            );
        }
    }
}

#[test]
fn no_state_may_transition_to_itself() {
    let env = Env::default();
    let (client, _admin, _token) = setup(&env);
    for state in ALL_STATES {
        assert!(!client.is_state_transition_allowed(&state, &state));
    }
}

#[test]
fn terminal_states_have_no_outgoing_transitions() {
    let env = Env::default();
    let (client, _admin, _token) = setup(&env);
    for from in ALL_STATES {
        let terminal = client.is_payroll_state_terminal(&from);
        assert_eq!(
            terminal,
            matches!(
                from,
                PayrollRunState::Completed | PayrollRunState::Cancelled | PayrollRunState::Expired
            )
        );
        if terminal {
            for to in ALL_STATES {
                assert!(!client.is_state_transition_allowed(&from, &to));
            }
        }
    }
}

// ── Happy path ──────────────────────────────────────────────────────────────

#[test]
fn prepared_run_settles_through_reconciliation_to_completed() {
    let env = Env::default();
    let (client, admin, token) = setup(&env);
    let run_id = prepare_run(&env, &client, 1);
    assert_eq!(
        client.get_payroll_run_state(&run_id),
        PayrollRunState::Submitted
    );
    assert_eq!(client.get_locked_funds(&token), 100);

    client.finalize_payroll_run(&admin, &run_id);
    assert_eq!(
        client.get_payroll_run_state(&run_id),
        PayrollRunState::ReconciliationRequired
    );
    assert_eq!(client.get_locked_funds(&token), 0);

    client.update_reconciliation_status(&admin, &run_id, &ReconciliationStatus::Reconciled);
    assert_eq!(
        client.get_payroll_run_state(&run_id),
        PayrollRunState::Completed
    );
}

#[test]
fn finalize_is_accepted_from_confirming() {
    let env = Env::default();
    let (client, admin, _token) = setup(&env);
    let run_id = prepare_run(&env, &client, 2);
    client.transition_payroll_run_state(&admin, &run_id, &PayrollRunState::Confirming);

    client.finalize_payroll_run(&admin, &run_id);
    assert_eq!(
        client.get_payroll_run_state(&run_id),
        PayrollRunState::ReconciliationRequired
    );
}

#[test]
fn failed_run_can_retry_back_to_submitted_and_finalize() {
    let env = Env::default();
    let (client, admin, _token) = setup(&env);
    let run_id = prepare_run(&env, &client, 3);
    for next in [
        PayrollRunState::Failed,
        PayrollRunState::Validating,
        PayrollRunState::ProofPending,
        PayrollRunState::ReadyToSubmit,
        PayrollRunState::Submitted,
    ] {
        client.transition_payroll_run_state(&admin, &run_id, &next);
        assert_eq!(client.get_payroll_run_state(&run_id), next);
    }

    client.finalize_payroll_run(&admin, &run_id);
    assert_eq!(
        client.get_payroll_run_state(&run_id),
        PayrollRunState::ReconciliationRequired
    );
}

#[test]
fn cancel_is_accepted_from_failed_and_releases_reservation() {
    let env = Env::default();
    let (client, admin, token) = setup(&env);
    let run_id = prepare_run(&env, &client, 4);
    client.transition_payroll_run_state(&admin, &run_id, &PayrollRunState::Failed);

    client.cancel_payroll_run(&admin, &run_id, &Symbol::new(&env, "retry_abandoned"));
    assert_eq!(
        client.get_payroll_run_state(&run_id),
        PayrollRunState::Cancelled
    );
    assert_eq!(client.get_locked_funds(&token), 0);
}

// ── Rejected transitions leave state untouched ──────────────────────────────

#[test]
fn finalize_is_rejected_for_a_failed_run() {
    let env = Env::default();
    let (client, admin, token) = setup(&env);
    let run_id = prepare_run(&env, &client, 5);
    client.transition_payroll_run_state(&admin, &run_id, &PayrollRunState::Failed);

    assert!(client.try_finalize_payroll_run(&admin, &run_id).is_err());
    assert_eq!(
        client.get_payroll_run_state(&run_id),
        PayrollRunState::Failed
    );
    assert_eq!(client.get_locked_funds(&token), 100);
}

#[test]
fn finalize_is_rejected_while_run_is_back_in_validation() {
    let env = Env::default();
    let (client, admin, token) = setup(&env);
    let run_id = prepare_run(&env, &client, 6);
    client.transition_payroll_run_state(&admin, &run_id, &PayrollRunState::Failed);
    client.transition_payroll_run_state(&admin, &run_id, &PayrollRunState::Validating);

    assert!(client.try_finalize_payroll_run(&admin, &run_id).is_err());
    assert_eq!(
        client.get_payroll_run_state(&run_id),
        PayrollRunState::Validating
    );
    assert_eq!(client.get_locked_funds(&token), 100);
}

#[test]
fn cancel_is_rejected_while_run_is_confirming() {
    let env = Env::default();
    let (client, admin, token) = setup(&env);
    let run_id = prepare_run(&env, &client, 7);
    client.transition_payroll_run_state(&admin, &run_id, &PayrollRunState::Confirming);

    assert!(client
        .try_cancel_payroll_run(&admin, &run_id, &Symbol::new(&env, "too_late"))
        .is_err());
    assert_eq!(
        client.get_payroll_run_state(&run_id),
        PayrollRunState::Confirming
    );
    assert_eq!(client.get_locked_funds(&token), 100);
    assert_eq!(client.get_cancelled_batch_status(&run_id), None);
}

#[test]
fn hook_cannot_move_a_pending_run_into_a_terminal_state() {
    let env = Env::default();
    let (client, admin, token) = setup(&env);
    let run_id = prepare_run(&env, &client, 8);

    for terminal in [PayrollRunState::Cancelled, PayrollRunState::Expired] {
        assert!(client
            .try_transition_payroll_run_state(&admin, &run_id, &terminal)
            .is_err());
    }
    assert_eq!(
        client.get_payroll_run_state(&run_id),
        PayrollRunState::Submitted
    );
    assert_eq!(client.get_locked_funds(&token), 100);

    // The run is still recoverable through its lifecycle entrypoint.
    client.cancel_payroll_run(&admin, &run_id, &Symbol::new(&env, "operator"));
    assert_eq!(client.get_locked_funds(&token), 0);
}

#[test]
fn hook_rejects_transitions_outside_the_table() {
    let env = Env::default();
    let (client, admin, _token) = setup(&env);
    let run_id = prepare_run(&env, &client, 9);

    for next in [
        PayrollRunState::Draft,
        PayrollRunState::Validating,
        PayrollRunState::Submitted,
        PayrollRunState::Completed,
        PayrollRunState::ReconciliationRequired,
    ] {
        assert!(
            client
                .try_transition_payroll_run_state(&admin, &run_id, &next)
                .is_err(),
            "Submitted -> {:?} must be rejected",
            next
        );
    }
    assert_eq!(
        client.get_payroll_run_state(&run_id),
        PayrollRunState::Submitted
    );
}

#[test]
fn hook_rejects_unknown_run_and_non_admin_caller() {
    let env = Env::default();
    let (client, admin, _token) = setup(&env);
    let run_id = prepare_run(&env, &client, 10);

    assert!(client
        .try_transition_payroll_run_state(&admin, &(run_id + 100), &PayrollRunState::Confirming)
        .is_err());

    let outsider = Address::generate(&env);
    assert!(client
        .try_transition_payroll_run_state(&outsider, &run_id, &PayrollRunState::Confirming)
        .is_err());
    assert_eq!(
        client.get_payroll_run_state(&run_id),
        PayrollRunState::Submitted
    );
}

#[test]
fn completed_run_is_immutable() {
    let env = Env::default();
    let (client, admin, _token) = setup(&env);
    let run_id = prepare_run(&env, &client, 11);
    client.finalize_payroll_run(&admin, &run_id);
    client.update_reconciliation_status(&admin, &run_id, &ReconciliationStatus::Reconciled);

    for next in ALL_STATES {
        assert!(client
            .try_transition_payroll_run_state(&admin, &run_id, &next)
            .is_err());
    }
    assert!(client
        .try_update_reconciliation_status(&admin, &run_id, &ReconciliationStatus::Failed)
        .is_err());
    assert!(client.try_finalize_payroll_run(&admin, &run_id).is_err());
    assert_eq!(
        client.get_payroll_run_state(&run_id),
        PayrollRunState::Completed
    );
}

#[test]
fn cancelled_run_cannot_be_finalized_or_cancelled_again() {
    let env = Env::default();
    let (client, admin, _token) = setup(&env);
    let run_id = prepare_run(&env, &client, 12);
    let reason = Symbol::new(&env, "duplicate");
    client.cancel_payroll_run(&admin, &run_id, &reason);

    assert!(client.try_finalize_payroll_run(&admin, &run_id).is_err());
    assert!(client
        .try_cancel_payroll_run(&admin, &run_id, &reason)
        .is_err());
    assert_eq!(
        client.get_payroll_run_state(&run_id),
        PayrollRunState::Cancelled
    );
}

// ── Events ──────────────────────────────────────────────────────────────────

#[test]
fn state_change_event_carries_only_run_id_and_state() {
    let env = Env::default();
    let (client, admin, _token) = setup(&env);
    let run_id = prepare_run(&env, &client, 13);
    client.transition_payroll_run_state(&admin, &run_id, &PayrollRunState::Confirming);
    let events = env.events().all().filter_by_contract(&client.address);

    let marker = xdr::ScVal::Symbol(xdr::ScSymbol("run_state".try_into().unwrap()));
    let matching: std::vec::Vec<&xdr::ContractEvent> = events
        .events()
        .iter()
        .filter(|ev| {
            let xdr::ContractEventBody::V0(body) = &ev.body;
            body.topics.get(1) == Some(&marker)
        })
        .collect();
    assert_eq!(matching.len(), 1);
    let xdr::ContractEventBody::V0(body) = &matching[0].body;
    let data = Val::try_from_val(&env, &body.data).unwrap();
    let data = <(u64, PayrollRunState)>::try_from_val(&env, &data).unwrap();
    assert_eq!(data, (run_id, PayrollRunState::Confirming));
}
