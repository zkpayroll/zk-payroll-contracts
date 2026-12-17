//! Retention policy revision lineage (#1069).

#![cfg(test)]

mod common;

use payroll::retention_policy_lineage::{check_append, validate_link, MAX_LINEAGE_PAGE};
use payroll::{
    DataKey, PayrollClient, RetentionLineageError, RetentionPolicy, RetentionPolicyRevision,
};
use soroban_sdk::testutils::{Address as _, Ledger as _};
use soroban_sdk::{Address, BytesN, Env};

fn policy(seconds: u64) -> RetentionPolicy {
    RetentionPolicy {
        finalized_run_seconds: seconds,
        cancelled_batch_seconds: seconds,
        challenge_seconds: seconds,
    }
}

fn digest(env: &Env, byte: u8) -> BytesN<32> {
    BytesN::from_array(env, &[byte; 32])
}

fn revision(env: &Env, n: u32, parent: u32, byte: u8, at: u64) -> RetentionPolicyRevision {
    RetentionPolicyRevision {
        revision: n,
        parent_revision: parent,
        policy_ref: digest(env, byte),
        recorded_at: at,
    }
}

fn admin(client: &PayrollClient) -> Address {
    client.get_addresses().admin
}

// ---------------------------------------------------------------------------
// Pure decisions
// ---------------------------------------------------------------------------

#[test]
fn append_requires_the_current_head_as_parent() {
    let env = Env::default();
    let (old, new) = (digest(&env, 1), digest(&env, 2));
    assert_eq!(check_append(0, 0, &old, &new), Ok(1));
    assert_eq!(check_append(4, 4, &old, &new), Ok(5));
    assert_eq!(
        check_append(4, 3, &old, &new),
        Err(RetentionLineageError::StaleParentRevision)
    );
    assert_eq!(
        check_append(4, 5, &old, &new),
        Err(RetentionLineageError::StaleParentRevision)
    );
}

#[test]
fn append_rejects_an_unchanged_policy_and_counter_overflow() {
    let env = Env::default();
    let same = digest(&env, 7);
    assert_eq!(
        check_append(2, 2, &same, &same),
        Err(RetentionLineageError::UnchangedPolicy)
    );
    assert_eq!(
        check_append(u32::MAX, u32::MAX, &digest(&env, 1), &digest(&env, 2)),
        Err(RetentionLineageError::RevisionOverflow)
    );
}

#[test]
fn links_must_be_contiguous_ordered_and_changing() {
    let env = Env::default();
    let first = revision(&env, 1, 0, 1, 10);
    let second = revision(&env, 2, 1, 2, 20);

    assert_eq!(validate_link(&first, None), Ok(()));
    assert_eq!(validate_link(&second, Some(&first)), Ok(()));

    // Skipped parent number.
    let skipped = revision(&env, 3, 1, 3, 30);
    assert_eq!(
        validate_link(&skipped, Some(&first)),
        Err(RetentionLineageError::BrokenLineage)
    );
    // Revision 0 is the unrecorded baseline and can never be a record.
    let zero = revision(&env, 0, 0, 1, 10);
    assert_eq!(
        validate_link(&zero, None),
        Err(RetentionLineageError::BrokenLineage)
    );
    // Recorded before its parent.
    let backdated = revision(&env, 2, 1, 2, 5);
    assert_eq!(
        validate_link(&backdated, Some(&first)),
        Err(RetentionLineageError::BrokenLineage)
    );
    // No policy change between parent and child.
    let unchanged = revision(&env, 2, 1, 1, 20);
    assert_eq!(
        validate_link(&unchanged, Some(&first)),
        Err(RetentionLineageError::BrokenLineage)
    );
    // Parent record expected but missing.
    assert_eq!(
        validate_link(&second, None),
        Err(RetentionLineageError::MissingRevision)
    );
    // Parent record with the wrong number.
    let wrong_parent = revision(&env, 5, 4, 9, 1);
    assert_eq!(
        validate_link(&second, Some(&wrong_parent)),
        Err(RetentionLineageError::BrokenLineage)
    );
}

// ---------------------------------------------------------------------------
// Contract entrypoints
// ---------------------------------------------------------------------------

#[test]
fn baseline_policy_has_an_empty_valid_lineage() {
    let env = Env::default();
    let (client, _token, _employee) = common::setup(&env);
    assert_eq!(client.get_retention_policy_head(), 0);
    assert_eq!(client.get_retention_policy_revision(&0), None);
    assert_eq!(client.verify_retention_policy_lineage(&0, &1), 0);
}

#[test]
fn every_effective_change_appends_one_linked_revision() {
    let env = Env::default();
    let (client, _token, _employee) = common::setup(&env);
    let admin = admin(&client);

    env.ledger().set_timestamp(100);
    client.set_retention_policy(&admin, &policy(1_000));
    assert_eq!(client.get_retention_policy_head(), 1);

    // Re-setting the same policy is a no-op for the lineage.
    client.set_retention_policy(&admin, &policy(1_000));
    assert_eq!(client.get_retention_policy_head(), 1);

    env.ledger().set_timestamp(200);
    let second = client.revise_retention_policy(&admin, &1, &policy(2_000));
    assert_eq!(second.revision, 2);
    assert_eq!(second.parent_revision, 1);
    assert_eq!(second.recorded_at, 200);
    assert_eq!(client.get_retention_policy_revision(&2), Some(second));

    let first = client.get_retention_policy_revision(&1).unwrap();
    assert_eq!(first.parent_revision, 0);
    assert_eq!(first.recorded_at, 100);

    assert_eq!(client.get_retention_policy(), policy(2_000));
    assert_eq!(
        client.verify_retention_policy_lineage(&2, &MAX_LINEAGE_PAGE),
        2
    );
    // A partial page from the head verifies only that many links.
    assert_eq!(client.verify_retention_policy_lineage(&2, &1), 1);
}

#[test]
fn a_change_prepared_against_a_superseded_revision_is_rejected() {
    let env = Env::default();
    let (client, _token, _employee) = common::setup(&env);
    let admin = admin(&client);
    client.revise_retention_policy(&admin, &0, &policy(1_000));
    client.revise_retention_policy(&admin, &1, &policy(2_000));

    // Author read head 1, but head is now 2.
    let stale = client.try_revise_retention_policy(&admin, &1, &policy(3_000));
    assert_eq!(
        stale.unwrap_err().unwrap(),
        RetentionLineageError::StaleParentRevision
    );
    // Nothing was written.
    assert_eq!(client.get_retention_policy_head(), 2);
    assert_eq!(client.get_retention_policy(), policy(2_000));
    assert_eq!(client.get_retention_policy_revision(&3), None);
}

#[test]
fn an_unchanged_revision_is_rejected() {
    let env = Env::default();
    let (client, _token, _employee) = common::setup(&env);
    let admin = admin(&client);
    client.revise_retention_policy(&admin, &0, &policy(1_000));

    let unchanged = client.try_revise_retention_policy(&admin, &1, &policy(1_000));
    assert_eq!(
        unchanged.unwrap_err().unwrap(),
        RetentionLineageError::UnchangedPolicy
    );
    assert_eq!(client.get_retention_policy_head(), 1);
}

#[test]
fn only_the_admin_may_revise() {
    let env = Env::default();
    let (client, _token, _employee) = common::setup(&env);
    let outsider = Address::generate(&env);

    let result = client.try_revise_retention_policy(&outsider, &0, &policy(1_000));
    assert_eq!(
        result.unwrap_err().unwrap(),
        RetentionLineageError::Unauthorized
    );
    assert_eq!(client.get_retention_policy_head(), 0);
}

#[test]
fn verification_rejects_invalid_ranges() {
    let env = Env::default();
    let (client, _token, _employee) = common::setup(&env);
    let admin = admin(&client);
    client.revise_retention_policy(&admin, &0, &policy(1_000));

    for (from, limit) in [(2, 1), (0, 1), (1, 0), (1, MAX_LINEAGE_PAGE + 1)] {
        assert_eq!(
            client
                .try_verify_retention_policy_lineage(&from, &limit)
                .unwrap_err()
                .unwrap(),
            RetentionLineageError::InvalidRange
        );
    }
}

#[test]
fn a_policy_written_outside_the_lineage_is_reported_as_drift() {
    let env = Env::default();
    let (client, _token, _employee) = common::setup(&env);
    let admin = admin(&client);
    client.revise_retention_policy(&admin, &0, &policy(1_000));

    env.as_contract(&client.address, || {
        env.storage()
            .persistent()
            .set(&DataKey::RetentionPolicy, &policy(9_999));
    });

    assert_eq!(
        client
            .try_verify_retention_policy_lineage(&1, &1)
            .unwrap_err()
            .unwrap(),
        RetentionLineageError::PolicyDrift
    );
}

#[test]
fn a_missing_parent_record_breaks_verification() {
    let env = Env::default();
    let (client, _token, _employee) = common::setup(&env);
    let admin = admin(&client);
    client.revise_retention_policy(&admin, &0, &policy(1_000));
    client.revise_retention_policy(&admin, &1, &policy(2_000));

    env.as_contract(&client.address, || {
        env.storage()
            .persistent()
            .remove(&payroll::retention_policy_lineage::RetentionLineageKey::Revision(1));
    });

    assert_eq!(
        client
            .try_verify_retention_policy_lineage(&2, &2)
            .unwrap_err()
            .unwrap(),
        RetentionLineageError::MissingRevision
    );
}
