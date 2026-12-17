//! Privacy-safe events for approver delegation expiry (#1183).

#![cfg(test)]

use payroll::{
    delegate_approver, expire_delegation, get_active_delegation, DataKey, DelegationKey,
};
use soroban_sdk::testutils::{Address as _, Events as _, Ledger as _};
use soroban_sdk::{xdr, Address, Env, String, TryFromVal, Val};

const START: u64 = 1_000_000;
const DAY: u64 = 86_400;

fn register_reviewer(e: &Env, reviewer: &Address) {
    e.storage()
        .persistent()
        .set(&DataKey::AuthorizedReviewer(reviewer.clone()), &true);
}

fn setup() -> (Env, Address, Address, Address) {
    let e = Env::default();
    e.mock_all_auths();
    let cid = e.register(payroll::Payroll, ());
    let delegator = Address::generate(&e);
    let delegate = Address::generate(&e);
    e.as_contract(&cid, || {
        register_reviewer(&e, &delegator);
        register_reviewer(&e, &delegate);
        e.ledger().set_timestamp(START);
        delegate_approver(
            &e,
            delegator.clone(),
            delegate.clone(),
            DAY,
            String::from_str(&e, "covering payroll for employee 42"),
        );
    });
    (e, cid, delegator, delegate)
}

fn expired_events(e: &Env, cid: &Address) -> std::vec::Vec<(xdr::ScVal, (Address, u64))> {
    let marker = xdr::ScVal::Symbol(xdr::ScSymbol("delegation_expired".try_into().unwrap()));
    e.events()
        .all()
        .filter_by_contract(cid)
        .events()
        .iter()
        .filter_map(|ev| {
            let xdr::ContractEventBody::V0(body) = &ev.body;
            if body.topics.get(1) != Some(&marker) {
                return None;
            }
            let data = Val::try_from_val(e, &body.data).unwrap();
            Some((
                body.data.clone(),
                <(Address, u64)>::try_from_val(e, &data).unwrap(),
            ))
        })
        .collect()
}

#[test]
fn expire_after_window_clears_record_and_emits_event() {
    let (e, cid, delegator, _delegate) = setup();
    let cleared = e.as_contract(&cid, || {
        e.ledger().set_timestamp(START + DAY);
        expire_delegation(&e, delegator.clone())
    });
    assert!(cleared);
    let events = expired_events(&e, &cid);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].1, (delegator.clone(), START + DAY));
    e.as_contract(&cid, || {
        assert!(!e
            .storage()
            .persistent()
            .has(&DelegationKey::ActiveDelegation(delegator.clone())));
    });
}

#[test]
fn expire_one_second_before_boundary_is_a_noop() {
    let (e, cid, delegator, _delegate) = setup();
    let cleared = e.as_contract(&cid, || {
        e.ledger().set_timestamp(START + DAY - 1);
        expire_delegation(&e, delegator.clone())
    });
    assert!(!cleared);
    assert!(expired_events(&e, &cid).is_empty());
    e.as_contract(&cid, || {
        assert!(get_active_delegation(&e, &delegator).is_some());
    });
}

#[test]
fn expire_without_record_is_a_noop() {
    let e = Env::default();
    let cid = e.register(payroll::Payroll, ());
    let stranger = Address::generate(&e);
    let cleared = e.as_contract(&cid, || expire_delegation(&e, stranger));
    assert!(!cleared);
    assert!(expired_events(&e, &cid).is_empty());
}

#[test]
fn expire_twice_emits_once() {
    let (e, cid, delegator, _delegate) = setup();
    e.as_contract(&cid, || {
        e.ledger().set_timestamp(START + 2 * DAY);
        assert!(expire_delegation(&e, delegator.clone()));
        assert!(!expire_delegation(&e, delegator.clone()));
    });
    assert_eq!(expired_events(&e, &cid).len(), 1);
}

#[test]
fn overwriting_expired_delegation_emits_expiry_first() {
    let (e, cid, delegator, delegate) = setup();
    e.as_contract(&cid, || {
        e.ledger().set_timestamp(START + 3 * DAY);
        delegate_approver(
            &e,
            delegator.clone(),
            delegate.clone(),
            DAY,
            String::from_str(&e, "renewed"),
        );
    });
    let events = expired_events(&e, &cid);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].1, (delegator.clone(), START + DAY));
    e.as_contract(&cid, || {
        let record = get_active_delegation(&e, &delegator).unwrap();
        assert_eq!(record.expires_at, START + 4 * DAY);
    });
}

#[test]
fn expiry_event_omits_delegate_and_reason() {
    let (e, cid, delegator, delegate) = setup();
    e.as_contract(&cid, || {
        e.ledger().set_timestamp(START + DAY);
        expire_delegation(&e, delegator.clone());
    });
    let events = expired_events(&e, &cid);
    let raw = &events[0].0;
    let xdr::ScVal::Vec(Some(items)) = raw else {
        panic!("expected tuple payload");
    };
    assert_eq!(items.len(), 2);
    let delegate_val: xdr::ScVal = (&delegate).try_into().unwrap();
    assert!(!items.iter().any(|v| *v == delegate_val));
    assert!(!items.iter().any(|v| matches!(v, xdr::ScVal::String(_))));
}
