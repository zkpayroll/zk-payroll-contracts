//! Focused tests for treasury balance reconciliation events (#1237).
use payroll::reconciliation::{
    create_checkpoint, emit_checkpoint_event, reconcile_and_emit, CheckpointStage,
    TreasuryReconciliationError,
};
use soroban_sdk::testutils::{Address as _, Events as _, Ledger as _};
use soroban_sdk::{contract, contractimpl, Address, Env, Symbol, TryFromVal, Val, Vec};

#[contract]
struct EventHost;

#[contractimpl]
impl EventHost {}

fn with_contract_env() -> (Env, Address, Address) {
    let env = Env::default();
    env.ledger().with_mut(|l| l.timestamp = 1_700_000_000);
    let contract_id = env.register(EventHost, ());
    let asset = Address::generate(&env);
    (env, contract_id, asset)
}

#[test]
fn matched_reconciliation_emits_privacy_safe_event() {
    let (env, contract_id, asset) = with_contract_env();
    let expected = 5_000_i128;
    let actual = 5_000_i128;

    let cp = env
        .as_contract(&contract_id, || {
            reconcile_and_emit(
                &env,
                42,
                CheckpointStage::Execution,
                expected,
                actual,
                asset.clone(),
            )
        })
        .expect("valid non-negative reconciliation should succeed");

    assert!(cp.is_reconciled);
    assert_eq!(cp.run_id, 42);
    assert_eq!(cp.stage, CheckpointStage::Execution);

    let events = env.events().all();
    let event_list = events.events();
    assert_eq!(event_list.len(), 1);
    let soroban_sdk::xdr::ContractEventBody::V0(body) = &event_list[0].body;

    let topic_sym = Symbol::try_from_val(&env, body.topics.get(1).unwrap()).unwrap();
    assert_eq!(topic_sym, Symbol::new(&env, "treas_recon_ok"));

    let data_vec: Vec<Val> = Vec::try_from_val(&env, &body.data).unwrap();
    // Payload is (run_id, stage, asset, timestamp) — no balance amounts.
    assert_eq!(data_vec.len(), 4);
    assert_eq!(
        u64::try_from_val(&env, &data_vec.get(0).unwrap()).unwrap(),
        42
    );
    assert_eq!(
        u32::try_from_val(&env, &data_vec.get(1).unwrap()).unwrap(),
        CheckpointStage::Execution as u32
    );
    assert_eq!(
        Address::try_from_val(&env, &data_vec.get(2).unwrap()).unwrap(),
        asset
    );
    assert_eq!(
        u64::try_from_val(&env, &data_vec.get(3).unwrap()).unwrap(),
        1_700_000_000
    );
}

#[test]
fn mismatch_reconciliation_emits_mismatch_event_without_amounts() {
    let (env, contract_id, asset) = with_contract_env();

    let cp = env
        .as_contract(&contract_id, || {
            reconcile_and_emit(
                &env,
                7,
                CheckpointStage::Cancellation,
                1_000,
                950,
                asset.clone(),
            )
        })
        .expect("mismatch with non-negative amounts returns unreconciled checkpoint");

    assert!(!cp.is_reconciled);

    let events = env.events().all();
    let event_list = events.events();
    assert_eq!(event_list.len(), 1);
    let soroban_sdk::xdr::ContractEventBody::V0(body) = &event_list[0].body;

    let topic_sym = Symbol::try_from_val(&env, body.topics.get(1).unwrap()).unwrap();
    assert_eq!(topic_sym, Symbol::new(&env, "treas_recon_mis"));

    let data_vec: Vec<Val> = Vec::try_from_val(&env, &body.data).unwrap();
    // Payload is (run_id, stage, asset, code, timestamp) — no amounts or deltas.
    assert_eq!(data_vec.len(), 5);
    assert_eq!(
        u64::try_from_val(&env, &data_vec.get(0).unwrap()).unwrap(),
        7
    );
    assert_eq!(
        u32::try_from_val(&env, &data_vec.get(3).unwrap()).unwrap(),
        TreasuryReconciliationError::AmountMismatch as u32
    );
}

#[test]
fn negative_amount_is_rejected_and_emits_rejection_event() {
    let (env, contract_id, asset) = with_contract_env();

    let res = env.as_contract(&contract_id, || {
        reconcile_and_emit(&env, 9, CheckpointStage::Lock, -1, 0, asset.clone())
    });
    assert_eq!(res, Err(TreasuryReconciliationError::NegativeAmount));

    let events = env.events().all();
    let event_list = events.events();
    assert_eq!(event_list.len(), 1);
    let soroban_sdk::xdr::ContractEventBody::V0(body) = &event_list[0].body;

    let topic_sym = Symbol::try_from_val(&env, body.topics.get(1).unwrap()).unwrap();
    assert_eq!(topic_sym, Symbol::new(&env, "treas_recon_rej"));

    let data_vec: Vec<Val> = Vec::try_from_val(&env, &body.data).unwrap();
    assert_eq!(data_vec.len(), 3);
    assert_eq!(
        u64::try_from_val(&env, &data_vec.get(0).unwrap()).unwrap(),
        9
    );
    assert_eq!(
        u32::try_from_val(&env, &data_vec.get(1).unwrap()).unwrap(),
        TreasuryReconciliationError::NegativeAmount as u32
    );
}

#[test]
fn zero_balance_boundary_is_reconciled() {
    let (env, contract_id, asset) = with_contract_env();

    let cp = env
        .as_contract(&contract_id, || {
            reconcile_and_emit(&env, 1, CheckpointStage::Close, 0, 0, asset.clone())
        })
        .expect("zero balance is a valid boundary");

    assert!(cp.is_reconciled);
    let events = env.events().all();
    let event_list = events.events();
    assert_eq!(event_list.len(), 1);
    let soroban_sdk::xdr::ContractEventBody::V0(body) = &event_list[0].body;
    let topic_sym = Symbol::try_from_val(&env, body.topics.get(1).unwrap()).unwrap();
    assert_eq!(topic_sym, Symbol::new(&env, "treas_recon_ok"));
}

#[test]
fn emit_checkpoint_event_rejects_negative_actual_amount() {
    let (env, contract_id, asset) = with_contract_env();
    let cp = create_checkpoint(&env, 5, CheckpointStage::Expiry, 100, -5, asset);

    env.as_contract(&contract_id, || emit_checkpoint_event(&env, &cp));

    let events = env.events().all();
    let event_list = events.events();
    assert_eq!(event_list.len(), 1);
    let soroban_sdk::xdr::ContractEventBody::V0(body) = &event_list[0].body;
    let topic_sym = Symbol::try_from_val(&env, body.topics.get(1).unwrap()).unwrap();
    assert_eq!(topic_sym, Symbol::new(&env, "treas_recon_rej"));
}
