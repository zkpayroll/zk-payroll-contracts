//! Delegate authority expiry enforcement (#1181, #1184).
//!
//! `require_delegate_authority` is the gate a delegate passes before acting
//! for a delegator. These tests pin its success path, every rejection, and
//! the expiry boundary: a delegation is live while `now < expires_at` and
//! expired from `expires_at` onward.

#![cfg(test)]

use soroban_sdk::{testutils::Address as _, testutils::Ledger as _, Address, Env, String};

use payroll::{
    approver_delegation::{
        delegate_approver, is_delegation_active, require_delegate_authority,
        resolve_effective_approver, revoke_delegation,
    },
    DataKey,
};

const START: u64 = 1_000_000;
const DURATION: u64 = 86_400;
const EXPIRES_AT: u64 = START + DURATION;

struct Setup {
    e: Env,
    contract: Address,
    delegator: Address,
    delegate: Address,
}

fn setup() -> Setup {
    let e = Env::default();
    e.mock_all_auths();
    let contract = e.register(payroll::Payroll, ());
    let delegator = Address::generate(&e);
    let delegate = Address::generate(&e);
    e.as_contract(&contract, || {
        for reviewer in [&delegator, &delegate] {
            e.storage()
                .persistent()
                .set(&DataKey::AuthorizedReviewer(reviewer.clone()), &true);
        }
    });
    Setup {
        e,
        contract,
        delegator,
        delegate,
    }
}

fn delegate_at(s: &Setup, now: u64, duration: u64) {
    s.e.ledger().set_timestamp(now);
    s.e.as_contract(&s.contract, || {
        delegate_approver(
            &s.e,
            s.delegator.clone(),
            s.delegate.clone(),
            duration,
            String::from_str(&s.e, "private cover note"),
        );
    });
}

fn enforce_at(s: &Setup, now: u64, delegate: &Address) {
    s.e.ledger().set_timestamp(now);
    s.e.as_contract(&s.contract, || {
        require_delegate_authority(&s.e, &s.delegator, delegate);
    });
}

#[test]
fn active_delegation_grants_authority() {
    let s = setup();
    delegate_at(&s, START, DURATION);

    s.e.as_contract(&s.contract, || {
        let record = require_delegate_authority(&s.e, &s.delegator, &s.delegate);
        assert_eq!(record.delegator, s.delegator);
        assert_eq!(record.delegate, s.delegate);
        assert_eq!(record.expires_at, EXPIRES_AT);
    });
}

#[test]
fn authority_holds_one_second_before_expiry() {
    let s = setup();
    delegate_at(&s, START, DURATION);
    enforce_at(&s, EXPIRES_AT - 1, &s.delegate.clone());
}

#[test]
#[should_panic(
    expected = "Delegated authority has expired: the delegator must create a new delegation (DelegationError::3)"
)]
fn authority_rejected_exactly_at_expiry() {
    let s = setup();
    delegate_at(&s, START, DURATION);
    enforce_at(&s, EXPIRES_AT, &s.delegate.clone());
}

#[test]
#[should_panic(expected = "(DelegationError::3)")]
fn authority_rejected_after_expiry() {
    let s = setup();
    delegate_at(&s, START, DURATION);
    enforce_at(&s, EXPIRES_AT + 1, &s.delegate.clone());
}

#[test]
#[should_panic(expected = "(DelegationError::3)")]
fn shortest_delegation_expires_after_one_second() {
    let s = setup();
    delegate_at(&s, START, 1);
    enforce_at(&s, START, &s.delegate.clone());
    enforce_at(&s, START + 1, &s.delegate.clone());
}

#[test]
#[should_panic(
    expected = "Delegated authority not held: no delegation names this delegate (DelegationError::1)"
)]
fn authority_rejected_without_delegation() {
    let s = setup();
    enforce_at(&s, START, &s.delegate.clone());
}

#[test]
#[should_panic(expected = "(DelegationError::1)")]
fn authority_rejected_for_a_different_delegate() {
    let s = setup();
    delegate_at(&s, START, DURATION);
    let other = Address::generate(&s.e);
    enforce_at(&s, START + 1, &other);
}

#[test]
#[should_panic(expected = "(DelegationError::1)")]
fn expired_delegation_reports_mismatch_before_expiry() {
    let s = setup();
    delegate_at(&s, START, DURATION);
    let other = Address::generate(&s.e);
    enforce_at(&s, EXPIRES_AT + 1, &other);
}

#[test]
#[should_panic(expected = "(DelegationError::1)")]
fn authority_rejected_after_revocation() {
    let s = setup();
    delegate_at(&s, START, DURATION);
    s.e.as_contract(&s.contract, || {
        revoke_delegation(&s.e, s.delegator.clone());
    });
    enforce_at(&s, START + 1, &s.delegate.clone());
}

#[test]
fn new_delegation_restores_authority_after_expiry() {
    let s = setup();
    delegate_at(&s, START, DURATION);
    delegate_at(&s, EXPIRES_AT, DURATION);
    enforce_at(&s, EXPIRES_AT + DURATION - 1, &s.delegate.clone());
}

#[test]
fn enforcement_agrees_with_read_helpers_at_the_boundary() {
    let s = setup();
    delegate_at(&s, START, DURATION);

    s.e.ledger().set_timestamp(EXPIRES_AT - 1);
    s.e.as_contract(&s.contract, || {
        assert!(is_delegation_active(&s.e, &s.delegator));
        assert_eq!(resolve_effective_approver(&s.e, &s.delegator), s.delegate);
    });

    s.e.ledger().set_timestamp(EXPIRES_AT);
    s.e.as_contract(&s.contract, || {
        assert!(!is_delegation_active(&s.e, &s.delegator));
        assert_eq!(resolve_effective_approver(&s.e, &s.delegator), s.delegator);
    });
}

#[test]
#[should_panic]
fn authority_requires_the_delegates_signature() {
    let s = setup();
    delegate_at(&s, START, DURATION);
    s.e.set_auths(&[]);
    enforce_at(&s, START + 1, &s.delegate.clone());
}
