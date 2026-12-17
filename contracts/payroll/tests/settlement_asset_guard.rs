//! Settlement payout asset guard (#1067).
//!
//! Every batch settlement path must reject an unsupported payout asset before
//! any token moves. `batch_process_payroll_bounded` previously transferred
//! tokens with no asset check at all.

#![cfg(test)]

mod common;

use ::token::TokenClient;
use payroll::settlement_asset_guard::validate_settlement_asset;
use payroll::SettlementAssetError;
use soroban_sdk::testutils::Address as _;
use soroban_sdk::{Address, Env};

// ---------------------------------------------------------------------------
// Pure decision
// ---------------------------------------------------------------------------

#[test]
fn canonical_allowed_asset_settles() {
    let env = Env::default();
    let asset = Address::generate(&env);
    assert_eq!(
        validate_settlement_asset(Some(&asset), Some(true), &asset),
        Ok(())
    );
}

#[test]
fn uninitialized_contract_has_no_settlement_asset() {
    let env = Env::default();
    let asset = Address::generate(&env);
    assert_eq!(
        validate_settlement_asset(None, Some(true), &asset),
        Err(SettlementAssetError::NotConfigured)
    );
}

#[test]
fn foreign_asset_is_unsupported_even_if_flagged_allowed() {
    let env = Env::default();
    let canonical = Address::generate(&env);
    let foreign = Address::generate(&env);
    assert_eq!(
        validate_settlement_asset(Some(&canonical), Some(true), &foreign),
        Err(SettlementAssetError::UnsupportedAsset)
    );
}

#[test]
fn deactivated_or_never_enabled_asset_is_not_allowed() {
    let env = Env::default();
    let asset = Address::generate(&env);
    assert_eq!(
        validate_settlement_asset(Some(&asset), Some(false), &asset),
        Err(SettlementAssetError::AssetNotAllowed)
    );
    assert_eq!(
        validate_settlement_asset(Some(&asset), None, &asset),
        Err(SettlementAssetError::AssetNotAllowed)
    );
}

#[test]
fn error_codes_are_stable_and_messages_are_data_free() {
    assert_eq!(SettlementAssetError::NotConfigured.code(), 10670);
    assert_eq!(SettlementAssetError::UnsupportedAsset.code(), 10671);
    assert_eq!(SettlementAssetError::AssetNotAllowed.code(), 10672);
    // Kept byte-identical to the batch entrypoints' previous panic text.
    assert_eq!(
        SettlementAssetError::AssetNotAllowed.message(),
        "Asset not allowed"
    );
    for err in [
        SettlementAssetError::NotConfigured,
        SettlementAssetError::UnsupportedAsset,
        SettlementAssetError::AssetNotAllowed,
    ] {
        assert!(!err.message().chars().any(|c| c.is_ascii_digit()));
    }
}

// ---------------------------------------------------------------------------
// Settlement entrypoints
// ---------------------------------------------------------------------------

#[test]
fn bounded_batch_rejects_a_deactivated_asset_without_paying() {
    let env = Env::default();
    let (client, token, employee) = common::setup(&env);
    let (proofs, amounts, employees) = common::one_payment(&env, &employee);
    let treasury = client.get_addresses().treasury;
    let treasury_before = TokenClient::new(&env, &token).balance(&treasury);

    client.set_asset_allowed(&token, &false);

    let result = client.try_batch_process_payroll_bounded(
        &proofs,
        &amounts,
        &employees,
        &100,
        &common::nonce(&env, 1),
        &None,
        &1,
    );
    assert!(result.is_err());
    assert_eq!(TokenClient::new(&env, &token).balance(&employee), 0);
    assert_eq!(
        TokenClient::new(&env, &token).balance(&treasury),
        treasury_before
    );
}

#[test]
fn bounded_batch_settles_again_once_the_asset_is_re_enabled() {
    let env = Env::default();
    let (client, token, employee) = common::setup(&env);
    let (proofs, amounts, employees) = common::one_payment(&env, &employee);

    client.set_asset_allowed(&token, &false);
    assert!(client
        .try_batch_process_payroll_bounded(
            &proofs,
            &amounts,
            &employees,
            &100,
            &common::nonce(&env, 1),
            &None,
            &1,
        )
        .is_err());

    client.set_asset_allowed(&token, &true);
    client.batch_process_payroll_bounded(
        &proofs,
        &amounts,
        &employees,
        &100,
        &common::nonce(&env, 1),
        &None,
        &1,
    );
    assert_eq!(TokenClient::new(&env, &token).balance(&employee), 100);
}

#[test]
fn deprecated_asset_still_settles_committed_payroll() {
    let env = Env::default();
    let (client, token, employee) = common::setup(&env);
    let (proofs, amounts, employees) = common::one_payment(&env, &employee);

    // Deprecation blocks new commitments only; settlement must still drain.
    client.deprecate_asset(&token);
    client.batch_process_payroll_bounded(
        &proofs,
        &amounts,
        &employees,
        &100,
        &common::nonce(&env, 1),
        &None,
        &1,
    );
    assert_eq!(TokenClient::new(&env, &token).balance(&employee), 100);
}

#[test]
fn unbounded_batch_still_rejects_a_deactivated_asset() {
    let env = Env::default();
    let (client, token, employee) = common::setup(&env);
    let (proofs, amounts, employees) = common::one_payment(&env, &employee);
    let source = common::authorized_source(&env, &client);

    client.set_asset_allowed(&token, &false);
    assert!(client
        .try_batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &100,
            &common::nonce(&env, 1),
            &None,
            &source,
        )
        .is_err());
    assert_eq!(TokenClient::new(&env, &token).balance(&employee), 0);
}
