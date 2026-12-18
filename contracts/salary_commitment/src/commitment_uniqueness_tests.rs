//! Salary commitment uniqueness (#242, #1176).
//!
//! Every commitment value is reserved the first time it is bound to an
//! employee and stays reserved after it is rotated out. These tests cover
//! every write path (store, store with scheme, update, rotate, approved
//! rotate), the boundary between near-identical values, and that a rejected
//! write changes nothing and reserves nothing.

extern crate std;

use super::*;
use soroban_sdk::testutils::{Address as _, Events as _};
use soroban_sdk::{Address, BytesN, Env};

fn setup() -> (Env, SalaryCommitmentContractClient<'static>) {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register(SalaryCommitmentContract, ());
    let client = SalaryCommitmentContractClient::new(&env, &contract_id);
    client.init_commitment_admin(&Address::generate(&env));
    (env, client)
}

fn value(env: &Env, fill: u8) -> BytesN<32> {
    BytesN::from_array(env, &[fill; 32])
}

fn assert_unchanged(
    client: &SalaryCommitmentContractClient,
    employee: &Address,
    commitment: &BytesN<32>,
    version: u32,
    history_len: u32,
) {
    let current = client.get_commitment(employee);
    assert_eq!(&current.commitment, commitment);
    assert_eq!(current.version, version);
    assert_eq!(client.get_commitment_history(employee).len(), history_len);
}

#[test]
fn values_differing_in_a_single_byte_are_distinct() {
    let (env, client) = setup();
    let base = [5u8; 32];
    let mut first_byte = base;
    first_byte[0] = 6;
    let mut last_byte = base;
    last_byte[31] = 6;

    for bytes in [base, first_byte, last_byte] {
        let employee = Address::generate(&env);
        client.store_commitment(&employee, &BytesN::from_array(&env, &bytes));
        assert!(client.is_commitment_active(&employee));
    }
}

#[test]
fn many_employees_with_distinct_values_are_all_accepted() {
    let (env, client) = setup();
    let mut employees = std::vec::Vec::new();
    for fill in 1u8..=20 {
        let employee = Address::generate(&env);
        client.store_commitment(&employee, &value(&env, fill));
        employees.push(employee);
    }
    for (i, employee) in employees.iter().enumerate() {
        assert_eq!(
            client.get_commitment(employee).commitment,
            value(&env, (i + 1) as u8)
        );
    }

    // Every one of those values is now reserved.
    for fill in 1u8..=20 {
        assert!(client
            .try_store_commitment(&Address::generate(&env), &value(&env, fill))
            .is_err());
    }
}

#[test]
fn rejected_duplicate_store_creates_no_record() {
    let (env, client) = setup();
    let alice = Address::generate(&env);
    let bob = Address::generate(&env);
    client.store_commitment(&alice, &value(&env, 7));

    assert!(client.try_store_commitment(&bob, &value(&env, 7)).is_err());
    assert!(!client.has_commitment(&bob));
    assert_unchanged(&client, &alice, &value(&env, 7), 1, 0);
}

#[test]
fn storing_twice_for_the_same_employee_is_rejected() {
    let (env, client) = setup();
    let alice = Address::generate(&env);
    client.store_commitment(&alice, &value(&env, 7));

    assert!(client
        .try_store_commitment(&alice, &value(&env, 7))
        .is_err());
    assert!(client
        .try_store_commitment(&alice, &value(&env, 8))
        .is_err());
    assert_unchanged(&client, &alice, &value(&env, 7), 1, 0);

    // The rejected value 8 was not reserved by the failed attempt.
    client.store_commitment(&Address::generate(&env), &value(&env, 8));
}

#[test]
fn store_with_scheme_enforces_uniqueness() {
    let (env, client) = setup();
    let alice = Address::generate(&env);
    let bob = Address::generate(&env);
    client.store_commitment(&alice, &value(&env, 7));

    assert!(client
        .try_store_commitment_with_scheme(&bob, &value(&env, 7), &COMMITMENT_SCHEME_POSEIDON_V1)
        .is_err());
    assert!(!client.has_commitment(&bob));
    assert_eq!(client.get_commitment_scheme(&bob), None);
}

#[test]
fn rotate_onto_another_employees_value_is_rejected() {
    let (env, client) = setup();
    let alice = Address::generate(&env);
    let bob = Address::generate(&env);
    client.store_commitment(&alice, &value(&env, 1));
    client.store_commitment(&bob, &value(&env, 2));

    assert!(client.try_rotate_commitment(&bob, &value(&env, 1)).is_err());
    assert_unchanged(&client, &bob, &value(&env, 2), 1, 0);
    assert_unchanged(&client, &alice, &value(&env, 1), 1, 0);
}

#[test]
fn approved_rotate_onto_another_employees_value_is_rejected() {
    let (env, client) = setup();
    let alice = Address::generate(&env);
    let bob = Address::generate(&env);
    client.store_commitment(&alice, &value(&env, 1));
    client.store_commitment(&bob, &value(&env, 2));
    client.lock_commitment_updates(&bob);

    assert!(client
        .try_rotate_approved_commitment(&bob, &value(&env, 1))
        .is_err());
    assert_unchanged(&client, &bob, &value(&env, 2), 1, 0);
    assert!(client.is_commitment_locked(&bob));
}

#[test]
fn employee_cannot_return_to_a_retired_value() {
    let (env, client) = setup();
    let alice = Address::generate(&env);
    client.store_commitment(&alice, &value(&env, 1));
    client.rotate_commitment(&alice, &value(&env, 2));

    assert!(client
        .try_rotate_commitment(&alice, &value(&env, 1))
        .is_err());
    assert!(client
        .try_update_commitment(&alice, &value(&env, 1))
        .is_err());
    assert_unchanged(&client, &alice, &value(&env, 2), 2, 1);
}

#[test]
fn update_to_the_current_value_is_rejected() {
    let (env, client) = setup();
    let alice = Address::generate(&env);
    client.store_commitment(&alice, &value(&env, 1));

    assert!(client
        .try_update_commitment(&alice, &value(&env, 1))
        .is_err());
    assert!(client
        .try_rotate_commitment(&alice, &value(&env, 1))
        .is_err());
    assert_unchanged(&client, &alice, &value(&env, 1), 1, 0);
}

#[test]
fn value_retired_by_update_stays_reserved_for_other_employees() {
    let (env, client) = setup();
    let alice = Address::generate(&env);
    client.store_commitment(&alice, &value(&env, 1));
    client.update_commitment(&alice, &value(&env, 2));

    let bob = Address::generate(&env);
    assert!(client.try_store_commitment(&bob, &value(&env, 1)).is_err());
    assert!(!client.has_commitment(&bob));
}

#[test]
fn locked_update_failure_does_not_reserve_the_new_value() {
    let (env, client) = setup();
    let alice = Address::generate(&env);
    client.store_commitment(&alice, &value(&env, 1));
    client.lock_commitment_updates(&alice);

    assert!(client
        .try_update_commitment(&alice, &value(&env, 2))
        .is_err());
    assert!(client
        .try_rotate_commitment(&alice, &value(&env, 2))
        .is_err());
    assert_unchanged(&client, &alice, &value(&env, 1), 1, 0);

    let bob = Address::generate(&env);
    client.store_commitment(&bob, &value(&env, 2));
    assert_eq!(client.get_commitment(&bob).commitment, value(&env, 2));
}

#[test]
fn duplicate_rejection_does_not_emit_a_commitment_event() {
    let (env, client) = setup();
    let alice = Address::generate(&env);
    let bob = Address::generate(&env);
    client.store_commitment(&alice, &value(&env, 1));

    assert!(client.try_store_commitment(&bob, &value(&env, 1)).is_err());
    assert_eq!(
        env.events()
            .all()
            .filter_by_contract(&client.address)
            .events()
            .len(),
        0
    );
}
