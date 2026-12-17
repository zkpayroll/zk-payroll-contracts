//! Treasury reserve authorization events and coverage (#1187, #1188).
//!
//! A successful `release_reserve` emits `treas_reserve_rel` followed by
//! `treas_rel_authd`, which records who approved the release and whether they
//! acted as admin or as a company authorizer. These tests pin that payload,
//! check that it never carries amounts or balances, and cover the success,
//! rejection, and boundary paths of reserve authorization.

#![cfg(test)]

use payroll_events::{RESERVE_AUTHORITY_ADMIN, RESERVE_AUTHORITY_COMPANY};
use soroban_sdk::testutils::{Address as _, Events as _};
use soroban_sdk::{symbol_short, vec, xdr, Address, Env, IntoVal, Symbol, Val, Vec};
use treasury_isolation::{
    TreasuryIsolationContract, TreasuryIsolationContractClient, TreasuryIsolationError,
};

fn setup() -> (Env, Address, TreasuryIsolationContractClient<'static>) {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register(TreasuryIsolationContract, ());
    let admin = Address::generate(&env);
    let client = TreasuryIsolationContractClient::new(&env, &contract_id);
    client.initialize(&admin);
    (env, admin, client)
}

fn funded(
    env: &Env,
    client: &TreasuryIsolationContractClient<'static>,
    company_id: u64,
    reserved: i128,
) -> Address {
    let asset = Address::generate(env);
    let issuer = Address::generate(env);
    client.register_asset(&company_id, &asset, &issuer, &symbol_short!("USDC"));
    client.credit(&company_id, &asset, &100_000i128);
    client.reserve(&company_id, &asset, &reserved);
    asset
}

fn topics(env: &Env, name: &str) -> Vec<Val> {
    vec![
        env,
        symbol_short!("payroll").into_val(env),
        Symbol::new(env, name).into_val(env),
    ]
}

fn event_count(env: &Env) -> u32 {
    env.events().all().events().len() as u32
}

fn reserved(
    client: &TreasuryIsolationContractClient<'static>,
    company_id: u64,
    asset: &Address,
) -> i128 {
    client.get_balance(&company_id, asset).unwrap().reserved
}

#[test]
fn admin_release_emits_admin_authorization_event() {
    let (env, admin, client) = setup();
    let company_id = 200u64;
    let asset = funded(&env, &client, company_id, 10_000);

    client.release_reserve(&company_id, &asset, &3_000i128, &admin);

    assert_eq!(
        env.events().all(),
        vec![
            &env,
            (
                client.address.clone(),
                topics(&env, "treas_reserve_rel"),
                (company_id, asset, 3_000i128).into_val(&env),
            ),
            (
                client.address.clone(),
                topics(&env, "treas_rel_authd"),
                (company_id, admin, RESERVE_AUTHORITY_ADMIN).into_val(&env),
            ),
        ]
    );
}

#[test]
fn company_authorizer_release_emits_company_authorization_event() {
    let (env, _admin, client) = setup();
    let company_id = 201u64;
    let asset = funded(&env, &client, company_id, 10_000);
    let operator = Address::generate(&env);
    client.set_reserve_authorizer(&company_id, &operator);

    client.release_reserve(&company_id, &asset, &1_000i128, &operator);

    assert_eq!(
        env.events().all(),
        vec![
            &env,
            (
                client.address.clone(),
                topics(&env, "treas_reserve_rel"),
                (company_id, asset, 1_000i128).into_val(&env),
            ),
            (
                client.address.clone(),
                topics(&env, "treas_rel_authd"),
                (company_id, operator, RESERVE_AUTHORITY_COMPANY).into_val(&env),
            ),
        ]
    );
}

#[test]
fn admin_with_company_grant_still_reports_admin_authority() {
    let (env, admin, client) = setup();
    let company_id = 202u64;
    let asset = funded(&env, &client, company_id, 5_000);
    client.set_reserve_authorizer(&company_id, &admin);

    client.release_reserve(&company_id, &asset, &500i128, &admin);

    assert_eq!(
        env.events().all(),
        vec![
            &env,
            (
                client.address.clone(),
                topics(&env, "treas_reserve_rel"),
                (company_id, asset, 500i128).into_val(&env),
            ),
            (
                client.address.clone(),
                topics(&env, "treas_rel_authd"),
                (company_id, admin, RESERVE_AUTHORITY_ADMIN).into_val(&env),
            ),
        ]
    );
}

#[test]
fn authorization_event_omits_amounts_and_balances() {
    let (env, admin, client) = setup();
    let company_id = 203u64;
    let asset = funded(&env, &client, company_id, 7_777);

    client.release_reserve(&company_id, &asset, &7_777i128, &admin);

    let all = env.events().all();
    let xdr::ContractEventBody::V0(body) = &all.events()[1].body;
    let xdr::ScVal::Vec(Some(fields)) = &body.data else {
        panic!("authorization event data must be a vector");
    };
    assert_eq!(fields.len(), 3);
    assert_eq!(fields[0], xdr::ScVal::U64(company_id));
    assert!(matches!(fields[1], xdr::ScVal::Address(_)));
    assert_eq!(fields[2], xdr::ScVal::U32(RESERVE_AUTHORITY_ADMIN));
    assert!(fields
        .iter()
        .all(|field| !matches!(field, xdr::ScVal::I128(_))));
}

#[test]
fn unauthorized_release_emits_nothing_and_keeps_reserve() {
    let (env, _admin, client) = setup();
    let company_id = 204u64;
    let asset = funded(&env, &client, company_id, 4_000);
    let rogue = Address::generate(&env);

    let result = client.try_release_reserve(&company_id, &asset, &1_000i128, &rogue);

    assert_eq!(
        result.unwrap_err().unwrap(),
        TreasuryIsolationError::Unauthorized
    );
    assert_eq!(event_count(&env), 0);
    assert_eq!(reserved(&client, company_id, &asset), 4_000);
}

#[test]
fn revoked_authorizer_release_emits_nothing() {
    let (env, _admin, client) = setup();
    let company_id = 205u64;
    let asset = funded(&env, &client, company_id, 4_000);
    let operator = Address::generate(&env);
    client.set_reserve_authorizer(&company_id, &operator);
    client.remove_reserve_authorizer(&company_id, &operator);

    let result = client.try_release_reserve(&company_id, &asset, &1i128, &operator);

    assert_eq!(
        result.unwrap_err().unwrap(),
        TreasuryIsolationError::Unauthorized
    );
    assert_eq!(event_count(&env), 0);
    assert_eq!(reserved(&client, company_id, &asset), 4_000);
}

#[test]
fn grant_is_scoped_to_its_company() {
    let (env, _admin, client) = setup();
    let company_a = 206u64;
    let company_b = 207u64;
    funded(&env, &client, company_a, 2_000);
    let asset_b = funded(&env, &client, company_b, 2_000);
    let operator = Address::generate(&env);
    client.set_reserve_authorizer(&company_a, &operator);

    assert!(client.is_reserve_authorizer(&company_a, &operator));
    assert!(!client.is_reserve_authorizer(&company_b, &operator));
    let result = client.try_release_reserve(&company_b, &asset_b, &1i128, &operator);
    assert_eq!(
        result.unwrap_err().unwrap(),
        TreasuryIsolationError::Unauthorized
    );
    assert_eq!(reserved(&client, company_b, &asset_b), 2_000);
}

#[test]
fn authorized_release_over_reserve_is_rejected_without_events() {
    let (env, admin, client) = setup();
    let company_id = 208u64;
    let asset = funded(&env, &client, company_id, 1_000);

    let result = client.try_release_reserve(&company_id, &asset, &1_001i128, &admin);

    assert_eq!(
        result.unwrap_err().unwrap(),
        TreasuryIsolationError::InsufficientReserve
    );
    assert_eq!(event_count(&env), 0);
    assert_eq!(reserved(&client, company_id, &asset), 1_000);
}

#[test]
fn authorized_release_of_non_positive_amount_is_rejected() {
    let (env, admin, client) = setup();
    let company_id = 209u64;
    let asset = funded(&env, &client, company_id, 1_000);

    for amount in [0i128, -1i128] {
        let result = client.try_release_reserve(&company_id, &asset, &amount, &admin);
        assert_eq!(
            result.unwrap_err().unwrap(),
            TreasuryIsolationError::InvalidAmount
        );
        assert_eq!(event_count(&env), 0);
    }
    assert_eq!(reserved(&client, company_id, &asset), 1_000);
}

#[test]
fn release_requires_the_authorizers_signature() {
    let (env, _admin, client) = setup();
    let company_id = 210u64;
    let asset = funded(&env, &client, company_id, 1_000);
    let operator = Address::generate(&env);
    client.set_reserve_authorizer(&company_id, &operator);

    env.set_auths(&[]);
    assert!(client
        .try_release_reserve(&company_id, &asset, &100i128, &operator)
        .is_err());
    env.mock_all_auths();
    assert_eq!(reserved(&client, company_id, &asset), 1_000);
}

#[test]
fn grant_and_revoke_events_carry_only_company_and_authorizer() {
    let (env, _admin, client) = setup();
    let company_id = 211u64;
    let operator = Address::generate(&env);

    client.set_reserve_authorizer(&company_id, &operator);
    assert_eq!(
        env.events().all(),
        vec![
            &env,
            (
                client.address.clone(),
                topics(&env, "treas_auth_set"),
                (company_id, operator.clone()).into_val(&env),
            ),
        ]
    );

    client.remove_reserve_authorizer(&company_id, &operator);
    assert_eq!(
        env.events().all(),
        vec![
            &env,
            (
                client.address.clone(),
                topics(&env, "treas_auth_rem"),
                (company_id, operator).into_val(&env),
            ),
        ]
    );
}

#[test]
fn repeated_grant_and_unknown_revoke_emit_nothing() {
    let (env, _admin, client) = setup();
    let company_id = 212u64;
    let operator = Address::generate(&env);
    let stranger = Address::generate(&env);

    client.set_reserve_authorizer(&company_id, &operator);
    client.set_reserve_authorizer(&company_id, &operator);
    assert_eq!(event_count(&env), 0);
    assert!(client.is_reserve_authorizer(&company_id, &operator));

    client.remove_reserve_authorizer(&company_id, &stranger);
    assert_eq!(event_count(&env), 0);
    assert!(client.is_reserve_authorizer(&company_id, &operator));
}

#[test]
fn grant_and_revoke_require_admin_signature() {
    let (env, _admin, client) = setup();
    let company_id = 213u64;
    let operator = Address::generate(&env);

    env.set_auths(&[]);
    assert!(client
        .try_set_reserve_authorizer(&company_id, &operator)
        .is_err());
    env.mock_all_auths();
    assert!(!client.is_reserve_authorizer(&company_id, &operator));

    client.set_reserve_authorizer(&company_id, &operator);
    env.set_auths(&[]);
    assert!(client
        .try_remove_reserve_authorizer(&company_id, &operator)
        .is_err());
    env.mock_all_auths();
    assert!(client.is_reserve_authorizer(&company_id, &operator));
}
