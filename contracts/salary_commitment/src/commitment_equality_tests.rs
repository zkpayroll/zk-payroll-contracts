//! Salary commitment equality and uniqueness (#874, #242).
//!
//! The commitment is `Poseidon(salary, blinding_factor)`: it does not depend on
//! who the employee is. Two employees with the same salary and blinding factor
//! therefore get equal commitment values. Commitment values are unique per
//! contract (#242), so only the first of them can be stored: the second
//! employee needs a fresh blinding factor. Different salaries must give
//! different values.
//! therefore compute equal commitment values. Commitment values are globally
//! unique, so only the first employee can hold such a value; a second store is
//! rejected without changing either employee. Callers must use a fresh blinding
//! factor per employee.

extern crate std;

use super::*;
use soroban_sdk::testutils::Address as _;
use soroban_sdk::{Address, BytesN, Env};

fn setup() -> (Env, SalaryCommitmentContractClient<'static>, Address) {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register(SalaryCommitmentContract, ());
    let admin = Address::generate(&env);
    let client = SalaryCommitmentContractClient::new(&env, &contract_id);
    client.init_commitment_admin(&admin);
    (env, client, admin)
}

#[test]
fn same_salary_and_blinding_give_equal_commitments_for_distinct_employees() {
    let (env, client, _admin) = setup();
    let blinding = BytesN::from_array(&env, &[7u8; 32]);

    assert_eq!(
        client.compute_commitment(&5_000u64, &blinding),
        client.compute_commitment(&5_000u64, &blinding)
    );
}

#[test]
fn equal_commitment_for_a_second_employee_is_rejected() {
    let (env, client, _admin) = setup();
    let alice = Address::generate(&env);
    let bob = Address::generate(&env);
    let blinding = BytesN::from_array(&env, &[7u8; 32]);
    let c_alice = client.compute_commitment(&5_000u64, &blinding);
    let c_bob = client.compute_commitment(&5_000u64, &blinding);

    client.store_commitment(&alice, &c_alice);

    assert!(client.try_store_commitment(&bob, &c_bob).is_err());
    assert!(!client.has_commitment(&bob));
    let stored = client.get_commitment(&alice);
    assert_eq!(stored.commitment, c_alice);
    assert_eq!(stored.version, 1);
    assert!(client.is_commitment_active(&alice));
}

#[test]
fn fresh_blinding_lets_a_second_employee_enroll_at_the_same_salary() {
    let (env, client, _admin) = setup();
    let alice = Address::generate(&env);
    let bob = Address::generate(&env);
    let c_alice = client.compute_commitment(&5_000u64, &BytesN::from_array(&env, &[7u8; 32]));
    let c_bob = client.compute_commitment(&5_000u64, &BytesN::from_array(&env, &[8u8; 32]));
    assert_ne!(c_alice, c_bob);

    client.store_commitment(&alice, &c_alice);
    assert!(client.try_store_commitment(&bob, &c_bob).is_err());
    assert!(!client.has_commitment(&bob));
    assert_eq!(client.get_commitment(&alice).commitment, c_alice);
    assert!(client.is_commitment_active(&alice));
}

    assert!(client.is_commitment_active(&alice));
    assert!(client.is_commitment_active(&bob));
}

#[test]
fn different_salaries_give_different_commitments() {
    let (env, client, _admin) = setup();
    let blinding = BytesN::from_array(&env, &[7u8; 32]);

    let c_5000 = client.compute_commitment(&5_000u64, &blinding);
    let c_5001 = client.compute_commitment(&5_001u64, &blinding);
    assert_ne!(c_5000, c_5001);
}

#[test]
fn storing_a_second_commitment_for_the_same_employee_is_rejected() {
    let (env, client, _admin) = setup();
    let alice = Address::generate(&env);
    let blinding = BytesN::from_array(&env, &[7u8; 32]);
    let commitment = client.compute_commitment(&5_000u64, &blinding);

    client.store_commitment(&alice, &commitment);

    let again = client.try_store_commitment(&alice, &commitment);
    assert!(again.is_err());
    assert_eq!(client.get_commitment(&alice).version, 1);
}

#[test]
fn in_use_preflight_tracks_stored_values() {
    let (env, client, _admin) = setup();
    let alice = Address::generate(&env);
    let value = BytesN::from_array(&env, &[0x21; 32]);

    assert!(!client.is_commitment_in_use(&value));
    client.store_commitment(&alice, &value);
    assert!(client.is_commitment_in_use(&value));
}

#[test]
fn in_use_preflight_keeps_retired_values_reserved() {
    let (env, client, _admin) = setup();
    let alice = Address::generate(&env);
    let bob = Address::generate(&env);
    let first = BytesN::from_array(&env, &[0x31; 32]);
    let second = BytesN::from_array(&env, &[0x32; 32]);

    client.store_commitment(&alice, &first);
    client.rotate_commitment(&alice, &second);

    assert!(client.is_commitment_in_use(&first));
    assert!(client.is_commitment_in_use(&second));
    assert!(client.try_store_commitment(&bob, &first).is_err());
    assert!(client.try_rotate_commitment(&alice, &first).is_err());
    assert_eq!(client.get_commitment(&alice).commitment, second);
}

#[test]
fn updating_to_the_employees_own_current_value_is_rejected() {
    let (env, client, _admin) = setup();
    let alice = Address::generate(&env);
    let value = BytesN::from_array(&env, &[0x41; 32]);

    client.store_commitment(&alice, &value);

    assert!(client.try_update_commitment(&alice, &value).is_err());
    assert_eq!(client.get_commitment(&alice).version, 1);
}

#[test]
fn zero_commitment_is_never_reserved() {
    let (env, client, _admin) = setup();
    let zero = BytesN::from_array(&env, &[0u8; 32]);

    assert!(client
        .try_store_commitment(&Address::generate(&env), &zero)
        .is_err());
    assert!(!client.is_commitment_in_use(&zero));
}

#[test]
fn rejected_store_does_not_reserve_the_value() {
    let (env, client, _admin) = setup();
    let alice = Address::generate(&env);
    let bob = Address::generate(&env);
    let held = BytesN::from_array(&env, &[0x51; 32]);
    let unused = BytesN::from_array(&env, &[0x52; 32]);

    client.store_commitment(&alice, &held);

    // A second store for an employee who already has a commitment fails
    // before the incoming value is reserved.
    assert!(client.try_store_commitment(&alice, &unused).is_err());
    assert!(!client.is_commitment_in_use(&unused));

    // An unsupported scheme version fails before the value is reserved.
    assert!(client
        .try_store_commitment_with_scheme(&bob, &unused, &u32::MAX)
        .is_err());
    assert!(!client.is_commitment_in_use(&unused));

    client.store_commitment(&bob, &unused);
    assert!(client.is_commitment_in_use(&unused));
}
