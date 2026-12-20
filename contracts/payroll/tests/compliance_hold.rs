//! Compliance hold authorization and lifecycle (#333).

#![cfg(test)]

mod common;

use payroll::{ComplianceHoldScope, PayrollClient};
use soroban_sdk::testutils::Address as _;
use soroban_sdk::{symbol_short, Address, Env};

fn place(env: &Env, client: &PayrollClient, admin: &Address) -> u64 {
    client.place_compliance_hold(
        admin,
        &ComplianceHoldScope::Employee,
        &Address::generate(env),
        &symbol_short!("audit"),
    )
}

#[test]
fn admin_can_place_and_release_a_hold() {
    let env = Env::default();
    let (client, _token, _employee) = common::setup(&env);
    let admin = client.get_addresses().admin;

    let hold_id = place(&env, &client, &admin);
    assert!(client.is_compliance_hold_active(&hold_id));

    client.release_compliance_hold(&admin, &hold_id);
    assert!(!client.is_compliance_hold_active(&hold_id));
}

#[test]
#[should_panic(expected = "only the admin may manage compliance holds")]
fn non_admin_cannot_place_a_hold() {
    let env = Env::default();
    let (client, _token, _employee) = common::setup(&env);

    place(&env, &client, &Address::generate(&env));
}

#[test]
fn non_admin_cannot_release_a_hold() {
    let env = Env::default();
    let (client, _token, _employee) = common::setup(&env);
    let admin = client.get_addresses().admin;
    let hold_id = place(&env, &client, &admin);

    let outsider = Address::generate(&env);
    assert!(client
        .try_release_compliance_hold(&outsider, &hold_id)
        .is_err());
    assert!(client.is_compliance_hold_active(&hold_id));
}

#[test]
#[should_panic(expected = "Hold is not active")]
fn a_hold_cannot_be_released_twice() {
    let env = Env::default();
    let (client, _token, _employee) = common::setup(&env);
    let admin = client.get_addresses().admin;
    let hold_id = place(&env, &client, &admin);

    client.release_compliance_hold(&admin, &hold_id);
    client.release_compliance_hold(&admin, &hold_id);
}
