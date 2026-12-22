//! Tests for recurring payroll schedule state machine (#351).

#![cfg(test)]

use soroban_sdk::{testutils::Address as _, testutils::Ledger as _, Address, BytesN, Env};

use payroll::recurring_schedule::{
    advance_schedule_by_time, create_schedule, get_schedule, get_schedule_state,
    is_valid_transition, transition_schedule, ScheduleState,
};

// ── Helpers ───────────────────────────────────────────────────────────────────

fn in_contract<T>(e: &Env, id: &Address, f: impl FnOnce() -> T) -> T {
    e.as_contract(id, f)
}

fn company_id(e: &Env) -> BytesN<32> {
    BytesN::from_array(e, &[42u8; 32])
}

/// Creates a schedule with a sensible default window starting at `base_time`.
fn make_schedule(e: &Env, admin: &Address, base_time: u64) -> BytesN<32> {
    let period_start = base_time;
    let period_end = base_time + 86_400 * 30; // 30 days
    let exec_open = base_time + 86_400 * 28; // opens 28 days in
    let exec_close = base_time + 86_400 * 29; // closes 29 days in

    create_schedule(
        e,
        admin.clone(),
        company_id(e),
        period_start,
        period_end,
        exec_open,
        exec_close,
    )
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[test]
fn test_create_schedule_draft() {
    let e = Env::default();
    e.mock_all_auths();
    let id = e.register(payroll::Payroll, ());

    let admin = Address::generate(&e);
    e.ledger().set_timestamp(1_000_000);

    let schedule_id = in_contract(&e, &id, || make_schedule(&e, &admin, 1_000_000));

    let schedule =
        in_contract(&e, &id, || get_schedule(&e, &schedule_id)).expect("schedule should exist");
    assert_eq!(schedule.state, ScheduleState::Draft);
    assert_eq!(schedule.company_id, company_id(&e));
}

#[test]
fn test_valid_transitions() {
    assert!(is_valid_transition(
        &ScheduleState::Draft,
        &ScheduleState::Locked
    ));
    assert!(is_valid_transition(
        &ScheduleState::Draft,
        &ScheduleState::Cancelled
    ));
    assert!(is_valid_transition(
        &ScheduleState::Locked,
        &ScheduleState::Cancelled
    ));
    assert!(is_valid_transition(
        &ScheduleState::Executable,
        &ScheduleState::Finalized
    ));
}

#[test]
fn test_invalid_transitions_rejected() {
    assert!(!is_valid_transition(
        &ScheduleState::Finalized,
        &ScheduleState::Draft
    ));
    assert!(!is_valid_transition(
        &ScheduleState::Draft,
        &ScheduleState::Finalized
    ));
    assert!(!is_valid_transition(
        &ScheduleState::Missed,
        &ScheduleState::Finalized
    ));
    assert!(!is_valid_transition(
        &ScheduleState::Executable,
        &ScheduleState::Cancelled
    ));
}

#[test]
fn test_manual_transition_draft_to_locked() {
    let e = Env::default();
    e.mock_all_auths();
    let id = e.register(payroll::Payroll, ());

    let admin = Address::generate(&e);
    e.ledger().set_timestamp(1_000_000);
    let schedule_id = in_contract(&e, &id, || make_schedule(&e, &admin, 1_000_000));

    in_contract(&e, &id, || {
        transition_schedule(
            &e,
            admin.clone(),
            schedule_id.clone(),
            ScheduleState::Locked,
        )
    });

    let state = in_contract(&e, &id, || get_schedule_state(&e, &schedule_id)).unwrap();
    assert_eq!(state, ScheduleState::Locked);
}

#[test]
#[should_panic(expected = "Invalid transition")]
fn test_invalid_transition_rejected() {
    let e = Env::default();
    e.mock_all_auths();
    let id = e.register(payroll::Payroll, ());

    let admin = Address::generate(&e);
    e.ledger().set_timestamp(1_000_000);
    let schedule_id = in_contract(&e, &id, || make_schedule(&e, &admin, 1_000_000));

    in_contract(&e, &id, || {
        transition_schedule(
            &e,
            admin.clone(),
            schedule_id.clone(),
            ScheduleState::Finalized,
        )
    });
}

#[test]
fn test_time_based_advance_locked_to_executable() {
    let e = Env::default();
    e.mock_all_auths();
    let id = e.register(payroll::Payroll, ());

    let admin = Address::generate(&e);
    let base = 1_000_000u64;
    e.ledger().set_timestamp(base);

    let schedule_id = in_contract(&e, &id, || make_schedule(&e, &admin, base));
    in_contract(&e, &id, || {
        transition_schedule(
            &e,
            admin.clone(),
            schedule_id.clone(),
            ScheduleState::Locked,
        )
    });

    e.ledger().set_timestamp(base + 86_400 * 28);
    in_contract(&e, &id, || {
        advance_schedule_by_time(&e, schedule_id.clone())
    });

    let state = in_contract(&e, &id, || get_schedule_state(&e, &schedule_id)).unwrap();
    assert_eq!(state, ScheduleState::Executable);
}

#[test]
fn test_missed_window_transition() {
    let e = Env::default();
    e.mock_all_auths();
    let id = e.register(payroll::Payroll, ());

    let admin = Address::generate(&e);
    let base = 1_000_000u64;
    e.ledger().set_timestamp(base);

    let schedule_id = in_contract(&e, &id, || make_schedule(&e, &admin, base));
    in_contract(&e, &id, || {
        transition_schedule(
            &e,
            admin.clone(),
            schedule_id.clone(),
            ScheduleState::Locked,
        )
    });

    e.ledger().set_timestamp(base + 86_400 * 31);
    in_contract(&e, &id, || {
        advance_schedule_by_time(&e, schedule_id.clone())
    });

    let state = in_contract(&e, &id, || get_schedule_state(&e, &schedule_id)).unwrap();
    assert_eq!(state, ScheduleState::Missed);
}

#[test]
fn test_executable_to_missed_if_window_closes() {
    let e = Env::default();
    e.mock_all_auths();
    let id = e.register(payroll::Payroll, ());

    let admin = Address::generate(&e);
    let base = 1_000_000u64;
    e.ledger().set_timestamp(base);

    let schedule_id = in_contract(&e, &id, || make_schedule(&e, &admin, base));
    in_contract(&e, &id, || {
        transition_schedule(
            &e,
            admin.clone(),
            schedule_id.clone(),
            ScheduleState::Locked,
        )
    });

    e.ledger().set_timestamp(base + 86_400 * 28);
    in_contract(&e, &id, || {
        advance_schedule_by_time(&e, schedule_id.clone())
    });
    assert_eq!(
        in_contract(&e, &id, || get_schedule_state(&e, &schedule_id)).unwrap(),
        ScheduleState::Executable
    );

    e.ledger().set_timestamp(base + 86_400 * 30 + 1);
    in_contract(&e, &id, || {
        advance_schedule_by_time(&e, schedule_id.clone())
    });
    assert_eq!(
        in_contract(&e, &id, || get_schedule_state(&e, &schedule_id)).unwrap(),
        ScheduleState::Missed
    );
}

#[test]
#[should_panic(expected = "already finalized")]
fn test_cannot_transition_finalized_schedule() {
    let e = Env::default();
    e.mock_all_auths();
    let id = e.register(payroll::Payroll, ());

    let admin = Address::generate(&e);
    let base = 1_000_000u64;
    e.ledger().set_timestamp(base);

    let schedule_id = in_contract(&e, &id, || make_schedule(&e, &admin, base));

    in_contract(&e, &id, || {
        transition_schedule(
            &e,
            admin.clone(),
            schedule_id.clone(),
            ScheduleState::Locked,
        )
    });
    e.ledger().set_timestamp(base + 86_400 * 28);
    in_contract(&e, &id, || {
        advance_schedule_by_time(&e, schedule_id.clone())
    });

    in_contract(&e, &id, || {
        transition_schedule(
            &e,
            admin.clone(),
            schedule_id.clone(),
            ScheduleState::Finalized,
        )
    });

    in_contract(&e, &id, || {
        transition_schedule(
            &e,
            admin.clone(),
            schedule_id.clone(),
            ScheduleState::Cancelled,
        )
    });
}

#[test]
#[should_panic(expected = "Overlapping schedule")]
fn test_overlapping_schedule_rejected() {
    let e = Env::default();
    e.mock_all_auths();
    let id = e.register(payroll::Payroll, ());

    let admin = Address::generate(&e);
    let base = 1_000_000u64;
    e.ledger().set_timestamp(base);

    in_contract(&e, &id, || make_schedule(&e, &admin, base));

    // A second schedule for the same company whose period overlaps the
    // first (still in Draft, so it still occupies the slot).
    e.ledger().set_timestamp(base + 1);
    in_contract(&e, &id, || make_schedule(&e, &admin, base + 86_400 * 10));
}

#[test]
fn test_non_overlapping_schedule_accepted() {
    let e = Env::default();
    e.mock_all_auths();
    let id = e.register(payroll::Payroll, ());

    let admin = Address::generate(&e);
    let base = 1_000_000u64;
    e.ledger().set_timestamp(base);

    in_contract(&e, &id, || make_schedule(&e, &admin, base));

    // A second schedule for the same company whose period starts after the
    // first one's period ends.
    e.ledger().set_timestamp(base + 1);
    let second = in_contract(&e, &id, || make_schedule(&e, &admin, base + 86_400 * 31));

    let state = in_contract(&e, &id, || get_schedule_state(&e, &second)).unwrap();
    assert_eq!(state, ScheduleState::Draft);
}

#[test]
fn test_overlapping_schedule_allowed_after_cancellation() {
    let e = Env::default();
    e.mock_all_auths();
    let id = e.register(payroll::Payroll, ());

    let admin = Address::generate(&e);
    let base = 1_000_000u64;
    e.ledger().set_timestamp(base);

    let first = in_contract(&e, &id, || make_schedule(&e, &admin, base));
    in_contract(&e, &id, || {
        transition_schedule(&e, admin.clone(), first.clone(), ScheduleState::Cancelled)
    });

    // Cancelling the first schedule frees its slot, so a second schedule
    // with an overlapping period is now accepted.
    e.ledger().set_timestamp(base + 1);
    let second = in_contract(&e, &id, || make_schedule(&e, &admin, base + 86_400 * 10));

    let state = in_contract(&e, &id, || get_schedule_state(&e, &second)).unwrap();
    assert_eq!(state, ScheduleState::Draft);
}

#[test]
fn test_overlap_check_is_scoped_per_company() {
    let e = Env::default();
    e.mock_all_auths();
    let id = e.register(payroll::Payroll, ());

    let admin = Address::generate(&e);
    let base = 1_000_000u64;
    e.ledger().set_timestamp(base);

    in_contract(&e, &id, || make_schedule(&e, &admin, base));

    // A different company's overlapping period is unaffected.
    let other_company = BytesN::from_array(&e, &[7u8; 32]);
    e.ledger().set_timestamp(base + 1);
    let second = in_contract(&e, &id, || {
        create_schedule(
            &e,
            admin.clone(),
            other_company.clone(),
            base,
            base + 86_400 * 30,
            base + 86_400 * 28,
            base + 86_400 * 29,
        )
    });

    let state = in_contract(&e, &id, || get_schedule_state(&e, &second)).unwrap();
    assert_eq!(state, ScheduleState::Draft);
}

#[test]
fn test_advance_no_op_for_draft() {
    let e = Env::default();
    e.mock_all_auths();
    let id = e.register(payroll::Payroll, ());

    let admin = Address::generate(&e);
    e.ledger().set_timestamp(1_000_000);
    let schedule_id = in_contract(&e, &id, || make_schedule(&e, &admin, 1_000_000));

    e.ledger().set_timestamp(2_000_000_000);
    in_contract(&e, &id, || {
        advance_schedule_by_time(&e, schedule_id.clone())
    });

    let state = in_contract(&e, &id, || get_schedule_state(&e, &schedule_id)).unwrap();
    assert_eq!(state, ScheduleState::Draft);
}
