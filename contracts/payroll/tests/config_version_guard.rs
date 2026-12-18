//! Stale payroll configuration version guard (#1070).
//!
//! A snapshot-locked draft pins the configuration revision it was approved
//! under; any later audited configuration change blocks its execution until
//! the snapshot is released and the draft re-approved.

#![cfg(test)]

mod common;

use payroll::config_version_guard::check_config_version;
use payroll::{ConfigVersionError, DraftSnapshotError, PayrollClient, RetentionPolicy};
use soroban_sdk::testutils::Address as _;
use soroban_sdk::{Address, BytesN, Env, Symbol};

const TOTAL: i128 = 1_000;
const EMPLOYEES: u32 = 3;

fn digest(env: &Env, byte: u8) -> BytesN<32> {
    BytesN::from_array(env, &[byte; 32])
}

fn retention(seconds: u64) -> RetentionPolicy {
    RetentionPolicy {
        finalized_run_seconds: seconds,
        cancelled_batch_seconds: seconds,
        challenge_seconds: seconds,
    }
}

/// Create a draft for `period`, collect a two-signer quorum, and lock it.
fn locked_draft(env: &Env, client: &PayrollClient, admin: &Address, period: &str) -> u64 {
    let draft_id = client.create_run_draft(admin, &TOTAL, &EMPLOYEES, &Symbol::new(env, period));
    let approval = client.init_draft_approval(
        admin,
        &draft_id,
        &TOTAL,
        &EMPLOYEES,
        &digest(env, 0x11),
        &digest(env, 0x22),
        &2,
    );
    for _ in 0..2 {
        client.submit_draft_approval(
            &Address::generate(env),
            &draft_id,
            &approval.protected_content_hash,
        );
    }
    client.lock_draft_approval_snapshot(admin, &draft_id);
    draft_id
}

// ---------------------------------------------------------------------------
// Pure decision
// ---------------------------------------------------------------------------

#[test]
fn only_the_pinned_revision_is_current() {
    assert_eq!(check_config_version(0, 0), Ok(()));
    assert_eq!(check_config_version(7, 7), Ok(()));
    assert_eq!(
        check_config_version(7, 8),
        Err(ConfigVersionError::StaleConfigVersion)
    );
    assert_eq!(
        check_config_version(8, 7),
        Err(ConfigVersionError::ConfigVersionAhead)
    );
}

// ---------------------------------------------------------------------------
// Contract entrypoints
// ---------------------------------------------------------------------------

#[test]
fn locking_a_snapshot_pins_the_live_configuration_revision() {
    let env = Env::default();
    let (client, _token, _employee) = common::setup(&env);
    let admin = client.get_addresses().admin;

    let draft_id = locked_draft(&env, &client, &admin, "P1");
    let pinned = client.get_draft_config_version(&draft_id).unwrap();
    assert_eq!(client.verify_draft_config_version(&draft_id), pinned);
    assert!(client.try_verify_draft_approval_snapshot(&draft_id).is_ok());
}

#[test]
fn a_configuration_change_after_approval_blocks_execution() {
    let env = Env::default();
    let (client, _token, _employee) = common::setup(&env);
    let admin = client.get_addresses().admin;
    let draft_id = locked_draft(&env, &client, &admin, "P1");
    let state_before = client.get_run_draft(&draft_id).state;

    // Any audited configuration change bumps the revision.
    client.set_retention_policy(&admin, &retention(12_345));

    assert_eq!(
        client
            .try_verify_draft_config_version(&draft_id)
            .unwrap_err()
            .unwrap(),
        ConfigVersionError::StaleConfigVersion
    );
    assert_eq!(
        client
            .try_verify_draft_approval_snapshot(&draft_id)
            .unwrap_err()
            .unwrap(),
        DraftSnapshotError::ConfigChangedSinceSnapshot
    );
    assert!(client.try_submit_run_draft(&admin, &draft_id).is_err());
    assert_eq!(client.get_run_draft(&draft_id).state, state_before);
}

#[test]
fn a_no_op_configuration_write_does_not_make_the_draft_stale() {
    let env = Env::default();
    let (client, _token, _employee) = common::setup(&env);
    let admin = client.get_addresses().admin;
    let current = client.get_retention_policy();
    let draft_id = locked_draft(&env, &client, &admin, "P1");

    // Writing the value already stored does not bump the revision.
    client.set_retention_policy(&admin, &current);

    assert!(client.try_verify_draft_config_version(&draft_id).is_ok());
    client.submit_run_draft(&admin, &draft_id);
}

#[test]
fn releasing_the_snapshot_clears_the_pin() {
    let env = Env::default();
    let (client, _token, _employee) = common::setup(&env);
    let admin = client.get_addresses().admin;
    let draft_id = locked_draft(&env, &client, &admin, "P1");
    client.set_retention_policy(&admin, &retention(12_345));

    client.release_draft_approval_snapshot(&admin, &draft_id);
    assert_eq!(client.get_draft_config_version(&draft_id), None);
    assert_eq!(
        client
            .try_verify_draft_config_version(&draft_id)
            .unwrap_err()
            .unwrap(),
        ConfigVersionError::ConfigVersionNotPinned
    );
}

#[test]
fn drafts_never_snapshot_locked_are_unaffected() {
    let env = Env::default();
    let (client, _token, _employee) = common::setup(&env);
    let admin = client.get_addresses().admin;
    let draft_id = client.create_run_draft(&admin, &TOTAL, &EMPLOYEES, &Symbol::new(&env, "P1"));

    client.set_retention_policy(&admin, &retention(12_345));

    assert_eq!(client.get_draft_config_version(&draft_id), None);
    client.submit_run_draft(&admin, &draft_id);
}
