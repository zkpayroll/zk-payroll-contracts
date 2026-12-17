//! Tests for temporary approver delegation controls (#636).

#![cfg(test)]

use soroban_sdk::{testutils::Address as _, testutils::Ledger as _, Address, Env, String};

use payroll::{
    approver_delegation::{
        delegate_approver, get_active_delegation, is_delegation_active, require_delegate_authority,
        resolve_effective_approver, revoke_delegation, validate_delegate_authority,
    },
    DataKey, DelegationError,
};

// ── Helpers ───────────────────────────────────────────────────────────────────

fn register_reviewer(e: &Env, reviewer: &Address) {
    e.storage()
        .persistent()
        .set(&DataKey::AuthorizedReviewer(reviewer.clone()), &true);
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[test]
fn test_delegate_approver_success() {
    let e = Env::default();
    e.mock_all_auths();
    let __cid = e.register(payroll::Payroll, ());
    e.as_contract(&__cid, || {
        let delegator = Address::generate(&e);
        let delegate = Address::generate(&e);

        // Both must be reviewers
        register_reviewer(&e, &delegator);
        register_reviewer(&e, &delegate);

        e.ledger().set_timestamp(1_000_000);
        let duration = 86_400u64; // 1 day

        delegate_approver(
            &e,
            delegator.clone(),
            delegate.clone(),
            duration,
            String::from_str(&e, "vacation cover"),
        );

        let record = get_active_delegation(&e, &delegator).expect("delegation should exist");
        assert_eq!(record.delegator, delegator);
        assert_eq!(record.delegate, delegate);
        assert_eq!(record.expires_at, 1_000_000 + duration);
        assert!(is_delegation_active(&e, &delegator));
    });
}

#[test]
#[should_panic(expected = "Self-delegation rejected")]
fn test_delegate_to_self_fails() {
    let e = Env::default();
    e.mock_all_auths();
    let __cid = e.register(payroll::Payroll, ());
    e.as_contract(&__cid, || {
        let delegator = Address::generate(&e);
        register_reviewer(&e, &delegator);

        delegate_approver(
            &e,
            delegator.clone(),
            delegator.clone(),
            86_400,
            String::from_str(&e, "self"),
        );
    });
}

#[test]
fn test_expired_delegation_not_active() {
    let e = Env::default();
    e.mock_all_auths();
    let __cid = e.register(payroll::Payroll, ());
    e.as_contract(&__cid, || {
        let delegator = Address::generate(&e);
        let delegate = Address::generate(&e);

        register_reviewer(&e, &delegator);
        register_reviewer(&e, &delegate);

        // Create delegation at t=1000
        e.ledger().set_timestamp(1_000);
        delegate_approver(
            &e,
            delegator.clone(),
            delegate.clone(),
            500, // expires at t=1500
            String::from_str(&e, "short cover"),
        );

        // Advance time past expiry
        e.ledger().set_timestamp(2_000);

        assert!(!is_delegation_active(&e, &delegator));
        assert!(get_active_delegation(&e, &delegator).is_none());

        // resolve_effective_approver should return the delegator since delegation expired
        let resolved = resolve_effective_approver(&e, &delegator);
        assert_eq!(resolved, delegator);
    });
}

#[test]
fn test_revoke_delegation() {
    let e = Env::default();
    e.mock_all_auths();
    let delegator = Address::generate(&e);
    let delegate = Address::generate(&e);
    let __cid = e.register(payroll::Payroll, ());
    e.as_contract(&__cid, || {
        register_reviewer(&e, &delegator);
        register_reviewer(&e, &delegate);

        e.ledger().set_timestamp(1_000_000);
        delegate_approver(
            &e,
            delegator.clone(),
            delegate.clone(),
            86_400,
            String::from_str(&e, "cover"),
        );
        assert!(is_delegation_active(&e, &delegator));
    });
    e.as_contract(&__cid, || {
        revoke_delegation(&e, delegator.clone());
        assert!(!is_delegation_active(&e, &delegator));
        assert!(get_active_delegation(&e, &delegator).is_none());
    });
}

#[test]
#[should_panic(expected = "Delegate is not an authorized reviewer")]
fn test_delegate_non_reviewer_fails() {
    let e = Env::default();
    e.mock_all_auths();
    let __cid = e.register(payroll::Payroll, ());
    e.as_contract(&__cid, || {
        let delegator = Address::generate(&e);
        let not_a_reviewer = Address::generate(&e);

        register_reviewer(&e, &delegator);
        // NOT registering not_a_reviewer

        e.ledger().set_timestamp(1_000_000);
        delegate_approver(
            &e,
            delegator.clone(),
            not_a_reviewer.clone(),
            86_400,
            String::from_str(&e, "invalid"),
        );
    });
}

#[test]
#[should_panic(expected = "Invalid delegation duration")]
fn test_zero_duration_fails() {
    let e = Env::default();
    e.mock_all_auths();
    let __cid = e.register(payroll::Payroll, ());
    e.as_contract(&__cid, || {
        let delegator = Address::generate(&e);
        let delegate = Address::generate(&e);
        register_reviewer(&e, &delegator);
        register_reviewer(&e, &delegate);

        delegate_approver(&e, delegator, delegate, 0, String::from_str(&e, "zero"));
    });
}

#[test]
fn test_resolve_effective_approver_with_active_delegation() {
    let e = Env::default();
    e.mock_all_auths();
    let __cid = e.register(payroll::Payroll, ());
    e.as_contract(&__cid, || {
        let delegator = Address::generate(&e);
        let delegate = Address::generate(&e);

        register_reviewer(&e, &delegator);
        register_reviewer(&e, &delegate);

        e.ledger().set_timestamp(1_000_000);
        delegate_approver(
            &e,
            delegator.clone(),
            delegate.clone(),
            86_400,
            String::from_str(&e, "cover"),
        );

        let resolved = resolve_effective_approver(&e, &delegator);
        assert_eq!(resolved, delegate);
    });
}

// ── #1182: delegate authority expiry validation ──────────────────────────────

const START: u64 = 1_000_000;
const DURATION: u64 = 86_400;

/// Registers both reviewers and creates a one-day delegation at `START`.
fn with_delegation(f: impl FnOnce(&Env, &Address, &Address)) {
    let e = Env::default();
    e.mock_all_auths();
    let cid = e.register(payroll::Payroll, ());
    e.as_contract(&cid, || {
        let delegator = Address::generate(&e);
        let delegate = Address::generate(&e);
        register_reviewer(&e, &delegator);
        register_reviewer(&e, &delegate);
        e.ledger().set_timestamp(START);
        delegate_approver(
            &e,
            delegator.clone(),
            delegate.clone(),
            DURATION,
            String::from_str(&e, "cover"),
        );
        f(&e, &delegator, &delegate);
    });
}

#[test]
fn test_delegate_authority_valid_while_active() {
    with_delegation(|e, delegator, delegate| {
        let record = validate_delegate_authority(e, delegator, delegate).unwrap();
        assert_eq!(record.expires_at, START + DURATION);
        assert_eq!(require_delegate_authority(e, delegator, delegate), record);
    });
}

#[test]
fn test_delegate_authority_valid_one_second_before_expiry() {
    with_delegation(|e, delegator, delegate| {
        e.ledger().set_timestamp(START + DURATION - 1);
        assert!(validate_delegate_authority(e, delegator, delegate).is_ok());
    });
}

#[test]
fn test_delegate_authority_expired_at_exact_expiry() {
    with_delegation(|e, delegator, delegate| {
        e.ledger().set_timestamp(START + DURATION);
        assert_eq!(
            validate_delegate_authority(e, delegator, delegate),
            Err(DelegationError::DelegationExpired)
        );
        assert!(!is_delegation_active(e, delegator));
    });
}

#[test]
fn test_delegate_authority_expired_long_after_expiry() {
    with_delegation(|e, delegator, delegate| {
        e.ledger().set_timestamp(u64::MAX);
        assert_eq!(
            validate_delegate_authority(e, delegator, delegate),
            Err(DelegationError::DelegationExpired)
        );
    });
}

#[test]
#[should_panic(expected = "Delegate authority rejected (DelegationError::3)")]
fn test_require_delegate_authority_panics_after_expiry() {
    with_delegation(|e, delegator, delegate| {
        e.ledger().set_timestamp(START + DURATION);
        require_delegate_authority(e, delegator, delegate);
    });
}

#[test]
fn test_delegate_authority_rejects_other_address() {
    with_delegation(|e, delegator, _delegate| {
        let stranger = Address::generate(e);
        register_reviewer(e, &stranger);
        assert_eq!(
            validate_delegate_authority(e, delegator, &stranger),
            Err(DelegationError::NotAuthorized)
        );
    });
}

#[test]
fn test_delegate_authority_rejects_missing_or_revoked_delegation() {
    with_delegation(|e, delegator, delegate| {
        assert_eq!(
            validate_delegate_authority(e, delegate, delegator),
            Err(DelegationError::NotAuthorized)
        );
        revoke_delegation(e, delegator.clone());
        assert_eq!(
            validate_delegate_authority(e, delegator, delegate),
            Err(DelegationError::NotAuthorized)
        );
    });
}

#[test]
fn test_delegate_authority_rejects_delegate_no_longer_reviewer() {
    with_delegation(|e, delegator, delegate| {
        e.storage()
            .persistent()
            .set(&DataKey::AuthorizedReviewer(delegate.clone()), &false);
        assert_eq!(
            validate_delegate_authority(e, delegator, delegate),
            Err(DelegationError::DelegateNotReviewer)
        );
    });
}

#[test]
fn test_expired_delegation_reported_as_expired_before_reviewer_check() {
    with_delegation(|e, delegator, delegate| {
        e.storage()
            .persistent()
            .set(&DataKey::AuthorizedReviewer(delegate.clone()), &false);
        e.ledger().set_timestamp(START + DURATION);
        assert_eq!(
            validate_delegate_authority(e, delegator, delegate),
            Err(DelegationError::DelegationExpired)
        );
    });
}

#[test]
fn test_expired_delegation_can_be_replaced_and_revalidated() {
    with_delegation(|e, delegator, delegate| {
        e.ledger().set_timestamp(START + DURATION);
        delegate_approver(
            e,
            delegator.clone(),
            delegate.clone(),
            DURATION,
            String::from_str(e, "renewed"),
        );
        let record = validate_delegate_authority(e, delegator, delegate).unwrap();
        assert_eq!(record.expires_at, START + 2 * DURATION);
    });
}

#[test]
fn test_expired_delegation_record_can_still_be_revoked() {
    with_delegation(|e, delegator, delegate| {
        e.ledger().set_timestamp(START + DURATION + 1);
        revoke_delegation(e, delegator.clone());
        assert_eq!(
            validate_delegate_authority(e, delegator, delegate),
            Err(DelegationError::NotAuthorized)
        );
    });
}
