//! Partial treasury release accounting (#1071).

#![cfg(test)]

mod common;

use payroll::partial_treasury_release::{
    plan_aggregate_release, plan_final_release, plan_release, ReleasePlan,
};
use payroll::{PartialReleaseError, PayrollClient};
use soroban_sdk::testutils::Address as _;
use soroban_sdk::{Address, Env, Symbol};

// ---------------------------------------------------------------------------
// Pure planners
// ---------------------------------------------------------------------------

#[test]
fn a_partial_release_within_the_reservation_is_planned_exactly() {
    assert_eq!(
        plan_release(100, 0, 30, 250),
        Ok(ReleasePlan {
            amount: 30,
            released_after: 30,
            remaining_after: 70,
            aggregate_locked_after: 220,
        })
    );
    // Releasing exactly the remainder empties the run's reservation.
    let plan = plan_release(100, 30, 70, 220).unwrap();
    assert_eq!(plan.released_after, 100);
    assert_eq!(plan.remaining_after, 0);
    assert_eq!(plan.aggregate_locked_after, 150);
}

#[test]
fn a_release_beyond_the_remaining_reservation_is_rejected() {
    assert_eq!(
        plan_release(100, 30, 71, 1_000),
        Err(PartialReleaseError::ExceedsRemainingReservation)
    );
    assert_eq!(
        plan_release(100, 100, 1, 1_000),
        Err(PartialReleaseError::ExceedsRemainingReservation)
    );
}

#[test]
fn non_positive_releases_are_rejected() {
    assert_eq!(
        plan_release(100, 0, 0, 100),
        Err(PartialReleaseError::NonPositiveAmount)
    );
    assert_eq!(
        plan_release(100, 0, -5, 100),
        Err(PartialReleaseError::NonPositiveAmount)
    );
    assert_eq!(
        plan_aggregate_release(100, -5),
        Err(PartialReleaseError::NonPositiveAmount)
    );
}

#[test]
fn the_aggregate_lock_can_never_go_negative() {
    assert_eq!(plan_aggregate_release(100, 100), Ok(0));
    assert_eq!(
        plan_aggregate_release(100, 101),
        Err(PartialReleaseError::AggregateLockUnderflow)
    );
    // Run-level room exists, but the aggregate is already short.
    assert_eq!(
        plan_release(100, 0, 50, 40),
        Err(PartialReleaseError::AggregateLockUnderflow)
    );
}

#[test]
fn corrupted_reservation_state_is_rejected() {
    for (reserved, released, aggregate) in [(-1, 0, 10), (100, -1, 10), (100, 101, 10)] {
        assert_eq!(
            plan_release(reserved, released, 1, aggregate),
            Err(PartialReleaseError::InvalidReservationState)
        );
    }
    assert_eq!(
        plan_aggregate_release(-1, 1),
        Err(PartialReleaseError::InvalidReservationState)
    );
    assert_eq!(
        plan_final_release(100, 100, -1),
        Err(PartialReleaseError::InvalidReservationState)
    );
}

#[test]
fn the_final_release_returns_only_the_remainder() {
    let plan = plan_final_release(100, 30, 130).unwrap();
    assert_eq!(plan.amount, 70);
    assert_eq!(plan.aggregate_locked_after, 60);

    // A fully released run releases nothing more.
    let plan = plan_final_release(100, 100, 60).unwrap();
    assert_eq!(plan.amount, 0);
    assert_eq!(plan.aggregate_locked_after, 60);
}

#[test]
fn error_messages_never_echo_amounts() {
    for err in [
        PartialReleaseError::NonPositiveAmount,
        PartialReleaseError::ExceedsRemainingReservation,
        PartialReleaseError::AggregateLockUnderflow,
        PartialReleaseError::InvalidReservationState,
        PartialReleaseError::AccountingOverflow,
        PartialReleaseError::RunNotPending,
        PartialReleaseError::Unauthorized,
        PartialReleaseError::NotInitialized,
    ] {
        assert!(!err.message().chars().any(|c| c.is_ascii_digit()));
    }
}

// ---------------------------------------------------------------------------
// Contract entrypoints
// ---------------------------------------------------------------------------

fn prepare(env: &Env, client: &PayrollClient, employee: &Address, marker: u8) -> u64 {
    let (proofs, amounts, employees) = common::one_payment(env, employee);
    client.prepare_payroll_run(
        &proofs,
        &amounts,
        &employees,
        &100,
        &common::nonce(env, marker),
        &None,
    )
}

#[test]
fn partial_releases_reduce_the_lock_and_cancel_releases_only_the_rest() {
    let env = Env::default();
    let (client, token, employee) = common::setup(&env);
    let admin = client.get_addresses().admin;
    let run_id = prepare(&env, &client, &employee, 1);
    assert_eq!(client.get_locked_funds(&token), 100);

    assert_eq!(client.release_run_reserve_partial(&admin, &run_id, &30), 70);
    assert_eq!(client.get_locked_funds(&token), 70);
    assert_eq!(client.get_run_released_amount(&run_id), 30);

    client.cancel_payroll_run_with_reason(&admin, &run_id, &Symbol::new(&env, "scope"));
    // Before #1071 the full 100 was subtracted again, leaving -30.
    assert_eq!(client.get_locked_funds(&token), 0);
    assert_eq!(client.get_run_released_amount(&run_id), 0);
}

#[test]
fn a_fully_released_run_releases_nothing_more_when_cancelled() {
    let env = Env::default();
    let (client, token, employee) = common::setup(&env);
    let admin = client.get_addresses().admin;
    let run_id = prepare(&env, &client, &employee, 1);

    assert_eq!(client.release_run_reserve_partial(&admin, &run_id, &100), 0);
    assert_eq!(client.get_locked_funds(&token), 0);

    client.cancel_payroll_run_with_reason(&admin, &run_id, &Symbol::new(&env, "scope"));
    assert_eq!(client.get_locked_funds(&token), 0);
}

#[test]
fn invalid_partial_releases_are_rejected_and_write_nothing() {
    let env = Env::default();
    let (client, token, employee) = common::setup(&env);
    let admin = client.get_addresses().admin;
    let run_id = prepare(&env, &client, &employee, 1);
    client.release_run_reserve_partial(&admin, &run_id, &30);

    let cases = [
        (
            admin.clone(),
            run_id,
            71,
            PartialReleaseError::ExceedsRemainingReservation,
        ),
        (
            admin.clone(),
            run_id,
            0,
            PartialReleaseError::NonPositiveAmount,
        ),
        (
            admin.clone(),
            run_id,
            -10,
            PartialReleaseError::NonPositiveAmount,
        ),
        (
            admin.clone(),
            run_id + 99,
            1,
            PartialReleaseError::RunNotPending,
        ),
        (
            Address::generate(&env),
            run_id,
            1,
            PartialReleaseError::Unauthorized,
        ),
    ];
    for (caller, run, amount, expected) in cases {
        assert_eq!(
            client
                .try_release_run_reserve_partial(&caller, &run, &amount)
                .unwrap_err()
                .unwrap(),
            expected
        );
    }
    assert_eq!(client.get_locked_funds(&token), 70);
    assert_eq!(client.get_run_released_amount(&run_id), 30);
}

#[test]
fn releases_from_one_run_never_touch_another_runs_reservation() {
    let env = Env::default();
    let (client, token, employee) = common::setup(&env);
    let admin = client.get_addresses().admin;
    let first = prepare(&env, &client, &employee, 1);
    let second = prepare(&env, &client, &employee, 2);
    assert_eq!(client.get_locked_funds(&token), 200);

    client.release_run_reserve_partial(&admin, &first, &60);
    client.cancel_payroll_run_with_reason(&admin, &first, &Symbol::new(&env, "scope"));

    // Only the second run's full reservation remains locked.
    assert_eq!(client.get_locked_funds(&token), 100);
    assert_eq!(client.get_run_released_amount(&second), 0);
    assert_eq!(
        client
            .try_release_run_reserve_partial(&admin, &second, &101)
            .unwrap_err()
            .unwrap(),
        PartialReleaseError::ExceedsRemainingReservation
    );
}
