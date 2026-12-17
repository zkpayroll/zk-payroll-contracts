//! Settlement receipt replay prevention (#1169).
//!
//! A receipt reference settles exactly one run. These tests pin first use,
//! replay rejection for the same and for a different run, that failed calls
//! consume nothing, that an all-zero reference is invalid, and that the
//! consumption event carries no receipt material.

#![cfg(test)]

mod common;
#[path = "support/active_employee.rs"]
mod employee_fixture;

use payroll::{
    consume_settlement_receipt, validate_settlement_receipt, Payroll, PayrollClient,
    PayrollRunState, ReconciliationStatus, SettlementReceiptError,
};
use soroban_sdk::testutils::{Address as _, Events as _, Ledger as _};
use soroban_sdk::{xdr, Address, BytesN, Env, TryFromVal, Val};

fn run_batch(env: &Env, client: &PayrollClient, employee: &Address, marker: u8) -> u64 {
    let (proofs, amounts, employees) = common::one_payment(env, employee);
    let source = common::authorized_source(env, client);
    client.batch_process_payroll(
        &proofs,
        &amounts,
        &employees,
        &100_i128,
        &common::nonce(env, marker),
        &None,
        &source,
    )
}

fn receipt(env: &Env, byte: u8) -> BytesN<32> {
    BytesN::from_array(env, &[byte; 32])
}

fn receipt_event_data(env: &Env, client: &PayrollClient) -> std::vec::Vec<(u64, u64)> {
    let marker = xdr::ScVal::Symbol(xdr::ScSymbol(
        "settlement_receipt_consumed".try_into().unwrap(),
    ));
    env.events()
        .all()
        .filter_by_contract(&client.address)
        .events()
        .iter()
        .filter_map(|ev| {
            let xdr::ContractEventBody::V0(body) = &ev.body;
            if body.topics.get(1) != Some(&marker) {
                return None;
            }
            let data = Val::try_from_val(env, &body.data).unwrap();
            Some(<(u64, u64)>::try_from_val(env, &data).unwrap())
        })
        .collect()
}

#[test]
fn first_use_finalizes_run_and_consumes_receipt() {
    let env = Env::default();
    let (client, _token, employee) = common::setup(&env);
    let admin = client.get_addresses().admin;
    env.ledger().set_timestamp(1_700_000_000);
    let run_id = run_batch(&env, &client, &employee, 1);
    let r = receipt(&env, 9);

    assert!(!client.is_settlement_receipt_consumed(&r));
    client.finalize_settlement_with_receipt(&admin, &run_id, &r);
    let events = receipt_event_data(&env, &client);

    assert!(client.is_settlement_receipt_consumed(&r));
    assert_eq!(
        client.get_payroll_run_state(&run_id),
        PayrollRunState::Completed
    );
    assert_eq!(events, std::vec![(run_id, 1_700_000_000)]);
}

#[test]
fn replay_on_a_different_run_is_rejected() {
    let env = Env::default();
    let (client, _token, employee) = common::setup(&env);
    let admin = client.get_addresses().admin;
    let other = employee_fixture::active_employee(&env, &client);
    let first = run_batch(&env, &client, &employee, 1);
    let second = run_batch(&env, &client, &other, 2);
    let r = receipt(&env, 9);

    client.finalize_settlement_with_receipt(&admin, &first, &r);
    assert!(client
        .try_finalize_settlement_with_receipt(&admin, &second, &r)
        .is_err());
    assert_ne!(
        client.get_payroll_run_state(&second),
        PayrollRunState::Completed
    );

    // A fresh receipt still settles the second run.
    client.finalize_settlement_with_receipt(&admin, &second, &receipt(&env, 10));
    assert_eq!(
        client.get_payroll_run_state(&second),
        PayrollRunState::Completed
    );
}

#[test]
#[should_panic(expected = "Settlement receipt already consumed: replay rejected")]
fn replay_on_the_same_run_is_rejected_with_stable_message() {
    let env = Env::default();
    let (client, _token, employee) = common::setup(&env);
    let admin = client.get_addresses().admin;
    let run_id = run_batch(&env, &client, &employee, 1);
    let r = receipt(&env, 9);

    client.finalize_settlement_with_receipt(&admin, &run_id, &r);
    client.finalize_settlement_with_receipt(&admin, &run_id, &r);
}

#[test]
fn unauthorized_finalization_does_not_consume_receipt() {
    let env = Env::default();
    let (client, _token, employee) = common::setup(&env);
    let run_id = run_batch(&env, &client, &employee, 1);
    let r = receipt(&env, 9);

    assert!(client
        .try_finalize_settlement_with_receipt(&Address::generate(&env), &run_id, &r)
        .is_err());
    assert!(!client.is_settlement_receipt_consumed(&r));
}

#[test]
fn finalization_of_missing_run_does_not_consume_receipt() {
    let env = Env::default();
    let (client, _token, _employee) = common::setup(&env);
    let admin = client.get_addresses().admin;
    let r = receipt(&env, 9);

    assert!(client
        .try_finalize_settlement_with_receipt(&admin, &u64::MAX, &r)
        .is_err());
    assert!(!client.is_settlement_receipt_consumed(&r));
}

#[test]
fn already_completed_run_does_not_consume_a_new_receipt() {
    let env = Env::default();
    let (client, _token, employee) = common::setup(&env);
    let admin = client.get_addresses().admin;
    let run_id = run_batch(&env, &client, &employee, 1);
    client.update_reconciliation_status(&admin, &run_id, &ReconciliationStatus::Reconciled);
    let r = receipt(&env, 9);

    assert!(client
        .try_finalize_settlement_with_receipt(&admin, &run_id, &r)
        .is_err());
    assert!(!client.is_settlement_receipt_consumed(&r));
}

#[test]
#[should_panic(expected = "Invalid settlement receipt: reference must be non-zero")]
fn all_zero_receipt_is_rejected() {
    let env = Env::default();
    let (client, _token, employee) = common::setup(&env);
    let admin = client.get_addresses().admin;
    let run_id = run_batch(&env, &client, &employee, 1);

    client.finalize_settlement_with_receipt(&admin, &run_id, &receipt(&env, 0));
}

#[test]
fn module_api_rejects_replay_and_keeps_first_binding() {
    let env = Env::default();
    let cid = env.register(Payroll, ());
    env.as_contract(&cid, || {
        let r = receipt(&env, 0xAB);
        assert_eq!(validate_settlement_receipt(&env, &r), Ok(()));
        assert_eq!(consume_settlement_receipt(&env, 1, &r), Ok(()));
        assert_eq!(
            consume_settlement_receipt(&env, 2, &r),
            Err(SettlementReceiptError::ReceiptAlreadyConsumed)
        );
        assert_eq!(
            validate_settlement_receipt(&env, &receipt(&env, 0)),
            Err(SettlementReceiptError::InvalidReceipt)
        );
        let mut one_bit = [0u8; 32];
        one_bit[31] = 1;
        assert_eq!(
            validate_settlement_receipt(&env, &BytesN::from_array(&env, &one_bit)),
            Ok(())
        );
    });
}

#[test]
fn consumption_event_and_errors_carry_no_receipt_material() {
    let env = Env::default();
    let (client, _token, employee) = common::setup(&env);
    let admin = client.get_addresses().admin;
    let run_id = run_batch(&env, &client, &employee, 1);
    let r = receipt(&env, 0x5A);

    client.finalize_settlement_with_receipt(&admin, &run_id, &r);
    let marker = xdr::ScVal::Symbol(xdr::ScSymbol(
        "settlement_receipt_consumed".try_into().unwrap(),
    ));
    let receipt_val = xdr::ScVal::Bytes(xdr::ScBytes([0x5Au8; 32].try_into().unwrap()));
    for ev in env
        .events()
        .all()
        .filter_by_contract(&client.address)
        .events()
    {
        let xdr::ContractEventBody::V0(body) = &ev.body;
        if body.topics.get(1) == Some(&marker) {
            assert!(!body.topics.iter().any(|t| *t == receipt_val));
            assert_ne!(body.data, receipt_val);
            if let xdr::ScVal::Vec(Some(items)) = &body.data {
                assert!(!items.iter().any(|v| *v == receipt_val));
            }
        }
    }

    for err in [
        SettlementReceiptError::InvalidReceipt,
        SettlementReceiptError::ReceiptAlreadyConsumed,
    ] {
        let msg = err.message();
        assert!(!msg.contains("5a5a"), "{msg}");
        assert!(!msg.to_lowercase().contains("salary"), "{msg}");
    }
}
