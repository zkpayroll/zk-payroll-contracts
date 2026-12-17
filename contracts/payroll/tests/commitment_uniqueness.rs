//! Salary commitment uniqueness within a payroll batch (#1173) and its
//! privacy-safe event (#1175).

#![cfg(test)]

mod common;
#[path = "support/active_employee.rs"]
mod employee_fixture;

use payroll::{
    has_duplicate_commitment, require_unique_commitments, CommitmentUniquenessError, Payroll,
};
use soroban_sdk::testutils::Events as _;
use soroban_sdk::{xdr, Address, BytesN, Env, TryFromVal, Val, Vec};

fn c(env: &Env, byte: u8) -> BytesN<32> {
    BytesN::from_array(env, &[byte; 32])
}

fn verified_events(env: &Env, contract: &Address) -> std::vec::Vec<(usize, (u64, u32))> {
    let marker = xdr::ScVal::Symbol(xdr::ScSymbol(
        "commitment_uniqueness_verified".try_into().unwrap(),
    ));
    env.events()
        .all()
        .filter_by_contract(contract)
        .events()
        .iter()
        .filter_map(|ev| {
            let xdr::ContractEventBody::V0(body) = &ev.body;
            if body.topics.get(1) != Some(&marker) {
                return None;
            }
            let data = Val::try_from_val(env, &body.data).unwrap();
            Some((
                body.topics.len(),
                <(u64, u32)>::try_from_val(env, &data).unwrap(),
            ))
        })
        .collect()
}

#[test]
fn distinct_commitments_pass() {
    let env = Env::default();
    let v = Vec::from_array(&env, [c(&env, 1), c(&env, 2), c(&env, 3)]);
    assert!(!has_duplicate_commitment(&v));
}

#[test]
fn empty_and_single_entry_batches_pass() {
    let env = Env::default();
    assert!(!has_duplicate_commitment(&Vec::new(&env)));
    assert!(!has_duplicate_commitment(&Vec::from_array(
        &env,
        [c(&env, 1)]
    )));
}

#[test]
fn adjacent_and_distant_duplicates_are_detected() {
    let env = Env::default();
    assert!(has_duplicate_commitment(&Vec::from_array(
        &env,
        [c(&env, 1), c(&env, 1)]
    )));
    assert!(has_duplicate_commitment(&Vec::from_array(
        &env,
        [c(&env, 7), c(&env, 2), c(&env, 3), c(&env, 7)]
    )));
}

#[test]
fn duplicate_at_batch_ceiling_is_detected() {
    let env = Env::default();
    let mut v = Vec::new(&env);
    for i in 0..50u8 {
        v.push_back(c(&env, i + 1));
    }
    assert!(!has_duplicate_commitment(&v));
    v.set(49, c(&env, 1));
    assert!(has_duplicate_commitment(&v));
}

#[test]
fn require_unique_emits_only_run_id_and_count() {
    let env = Env::default();
    let cid = env.register(Payroll, ());
    env.as_contract(&cid, || {
        let v = Vec::from_array(&env, [c(&env, 1), c(&env, 2)]);
        assert_eq!(require_unique_commitments(&env, 42, &v), Ok(()));
    });
    let events = verified_events(&env, &cid);
    assert_eq!(events.len(), 1);
    let (topic_count, data) = &events[0];
    assert_eq!(*topic_count, 2);
    assert_eq!(*data, (42, 2));
}

#[test]
fn require_unique_rejects_duplicate_without_event() {
    let env = Env::default();
    let cid = env.register(Payroll, ());
    env.as_contract(&cid, || {
        let v = Vec::from_array(&env, [c(&env, 5), c(&env, 5)]);
        assert_eq!(
            require_unique_commitments(&env, 1, &v),
            Err(CommitmentUniquenessError::DuplicateCommitment)
        );
    });
    assert!(verified_events(&env, &cid).is_empty());
}

#[test]
fn rejection_message_carries_no_commitment_or_position() {
    let msg = CommitmentUniquenessError::DuplicateCommitment.message();
    assert!(!msg.chars().any(|ch| ch.is_ascii_digit()), "{msg}");
    assert_eq!(CommitmentUniquenessError::DuplicateCommitment.code(), 1);
}

#[test]
fn batch_execution_emits_uniqueness_event() {
    let env = Env::default();
    let (client, _token, employee) = common::setup(&env);
    let second = employee_fixture::active_employee(&env, &client);
    let source = common::authorized_source(&env, &client);

    let proofs = Vec::from_array(
        &env,
        [
            BytesN::from_array(&env, &[1; 256]),
            BytesN::from_array(&env, &[1; 256]),
        ],
    );
    let amounts = Vec::from_array(&env, [100_i128, 100_i128]);
    let employees = Vec::from_array(&env, [employee, second]);
    let run_id = client.batch_process_payroll(
        &proofs,
        &amounts,
        &employees,
        &200_i128,
        &common::nonce(&env, 3),
        &None,
        &source,
    );

    let events = verified_events(&env, &client.address);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].1, (run_id, 2));
    assert_eq!(client.get_payroll_run(&run_id).total_amount, 200);
}
