//! Settlement receipt replay prevention: preflight validation and the
//! privacy-safe `SettlementReceiptConsumed` event.
//!
//! | Test | Behaviour |
//! |------|-----------|
//! | `test_preflight_accepts_unused_receipt` | `validate_settlement_receipt` is `Ok` and writes nothing |
//! | `test_preflight_rejects_consumed_receipt` | Preflight returns the same error a replay would |
//! | `test_preflight_matches_batch_outcome_after_replay` | Preflight and batch agree after a rejected replay |
//! | `test_successful_batch_emits_one_receipt_event` | Exactly one event with `(company_id)` / `(period, payment_count)` |
//! | `test_receipt_event_counts_every_payment` | `payment_count` equals the number of settled rows |
//! | `test_receipt_event_does_not_expose_receipt_or_payroll_data` | No event carries the receipt ID or an amount |
//! | `test_replay_emits_no_receipt_event` | A rejected replay publishes nothing |
//! | `test_failed_batch_emits_no_receipt_event` | A failed batch publishes nothing and keeps the receipt |
//! | `test_batch_at_size_limit_consumes_receipt` | A batch at the configured limit settles |
//! | `test_batch_over_size_limit_keeps_receipt_unused` | One over the limit is rejected before the receipt is touched |

use ::token::{Token, TokenClient};
use payment_executor::{ContractAddresses, PaymentError, PaymentExecutor, PaymentExecutorClient};
use payroll_registry::{PayrollRegistry, PayrollRegistryClient};
use proof_verifier::{ProofVerifier, ProofVerifierClient, VerificationKey};
use salary_commitment::{SalaryCommitmentContract, SalaryCommitmentContractClient};
use soroban_sdk::testutils::{Address as _, Events};
use soroban_sdk::{xdr, Address, BytesN, Env, Symbol, TryFromVal, Val, Vec};

const RECEIPT_EVENT: &str = "SettlementReceiptConsumed";

fn mock_vk(env: &Env) -> VerificationKey {
    VerificationKey {
        alpha: BytesN::from_array(env, &[0u8; 64]),
        beta: BytesN::from_array(env, &[0u8; 128]),
        gamma: BytesN::from_array(env, &[0u8; 128]),
        delta: BytesN::from_array(env, &[0u8; 128]),
        ic: Vec::from_array(
            env,
            [
                BytesN::from_array(env, &[0u8; 64]),
                BytesN::from_array(env, &[0u8; 64]),
                BytesN::from_array(env, &[0u8; 64]),
            ],
        ),
    }
}

struct Fixture<'a> {
    executor: PaymentExecutorClient<'a>,
    registry: PayrollRegistryClient<'a>,
    commitment: SalaryCommitmentContractClient<'a>,
    company_id: u64,
    employee: Address,
}

fn setup(env: &Env, treasury_balance: i128) -> Fixture<'_> {
    env.mock_all_auths();

    let executor_id = env.register(PaymentExecutor, ());
    let registry_id = env.register(PayrollRegistry, ());
    let commitment_id = env.register(SalaryCommitmentContract, ());
    let verifier_id = env.register(ProofVerifier, ());
    let token_id = env.register(Token, ());

    let executor = PaymentExecutorClient::new(env, &executor_id);
    let registry = PayrollRegistryClient::new(env, &registry_id);
    let commitment = SalaryCommitmentContractClient::new(env, &commitment_id);
    let verifier = ProofVerifierClient::new(env, &verifier_id);
    let token = TokenClient::new(env, &token_id);

    executor.initialize(&ContractAddresses {
        registry: registry_id,
        commitment: commitment_id,
        verifier: verifier_id,
        token: token_id,
    });
    verifier.init_verifier_admin(&Address::generate(env));
    verifier.initialize_verifier(&mock_vk(env));

    commitment.init_commitment_admin(&Address::generate(env));
    commitment.set_payroll_operator(&executor_id);

    let admin = Address::generate(env);
    let treasury = Address::generate(env);
    let company_id = registry.register_company(&admin, &treasury);
    executor.create_period(&company_id);
    token.mint(&treasury, &treasury_balance);

    executor.set_executor_admin(&Address::generate(env));
    executor.set_asset_decimals(&executor.get_addresses().token, &7u32);
    let tax_addr = Address::generate(env);
    executor.set_withholding_config(
        &company_id,
        &0u32,
        &0u32,
        &tax_addr,
        &tax_addr,
        &0i128,
        &0i128,
    );

    let mut fixture = Fixture {
        executor,
        registry,
        commitment,
        company_id,
        employee: Address::generate(env),
    };
    let employee = fixture.employee.clone();
    enroll(env, &mut fixture, &employee, 1);
    fixture
}

fn enroll(env: &Env, f: &mut Fixture, employee: &Address, seed: u8) {
    let value = BytesN::from_array(env, &[seed; 32]);
    f.commitment.store_commitment(employee, &value);
    f.registry.add_employee(&f.company_id, employee, &value);
}

type Batch = (
    Vec<Address>,
    Vec<i128>,
    Vec<BytesN<64>>,
    Vec<BytesN<128>>,
    Vec<BytesN<64>>,
    Vec<BytesN<32>>,
);

fn batch(env: &Env, rows: &[(Address, i128, u8)]) -> Batch {
    let mut out: Batch = (
        Vec::new(env),
        Vec::new(env),
        Vec::new(env),
        Vec::new(env),
        Vec::new(env),
        Vec::new(env),
    );
    for (employee, amount, seed) in rows {
        out.0.push_back(employee.clone());
        out.1.push_back(*amount);
        out.2.push_back(BytesN::from_array(env, &[*seed; 64]));
        out.3.push_back(BytesN::from_array(env, &[*seed; 128]));
        out.4.push_back(BytesN::from_array(env, &[*seed; 64]));
        out.5.push_back(BytesN::from_array(env, &[*seed; 32]));
    }
    out
}

fn settle(f: &Fixture, b: &Batch, period: u32, receipt: &BytesN<32>) -> Result<u32, PaymentError> {
    match f.executor.try_execute_batch_with_receipt(
        &f.company_id,
        &b.0,
        &b.1,
        &b.2,
        &b.3,
        &b.4,
        &b.5,
        &period,
        receipt,
    ) {
        Ok(Ok(records)) => Ok(records.len()),
        Err(Ok(err)) => Err(err),
        other => panic!("unexpected invocation result: {other:?}"),
    }
}

/// Topics and data of every `SettlementReceiptConsumed` event recorded by the
/// most recent invocation.
fn receipt_events(env: &Env) -> std::vec::Vec<(Vec<Val>, Val)> {
    let expected = Symbol::new(env, RECEIPT_EVENT);
    let mut found = std::vec::Vec::new();
    for event in env.events().all().events() {
        let xdr::ContractEventBody::V0(body) = &event.body;
        let mut topics = Vec::new(env);
        for topic in body.topics.iter() {
            topics.push_back(Val::try_from_val(env, topic).unwrap());
        }
        let is_receipt = topics
            .get(0)
            .and_then(|t| Symbol::try_from_val(env, &t).ok())
            .is_some_and(|s| s == expected);
        if is_receipt {
            found.push((topics, Val::try_from_val(env, &body.data).unwrap()));
        }
    }
    found
}

fn scval_contains_bytes(value: &xdr::ScVal, needle: &[u8]) -> bool {
    match value {
        xdr::ScVal::Bytes(bytes) => bytes.as_slice() == needle,
        xdr::ScVal::Vec(Some(items)) => items.iter().any(|v| scval_contains_bytes(v, needle)),
        xdr::ScVal::Map(Some(entries)) => entries
            .iter()
            .any(|e| scval_contains_bytes(&e.key, needle) || scval_contains_bytes(&e.val, needle)),
        _ => false,
    }
}

fn scval_contains_i128(value: &xdr::ScVal, needle: i128) -> bool {
    match value {
        xdr::ScVal::I128(parts) => ((parts.hi as i128) << 64) | (parts.lo as i128) == needle,
        xdr::ScVal::Vec(Some(items)) => items.iter().any(|v| scval_contains_i128(v, needle)),
        _ => false,
    }
}

#[test]
fn test_preflight_accepts_unused_receipt() {
    let env = Env::default();
    let f = setup(&env, 1_000);
    let receipt = BytesN::from_array(&env, &[0x51; 32]);

    assert_eq!(f.executor.validate_settlement_receipt(&receipt), ());
    assert!(!f.executor.is_settlement_receipt_used(&receipt));
}

#[test]
fn test_preflight_rejects_consumed_receipt() {
    let env = Env::default();
    let f = setup(&env, 1_000);
    let receipt = BytesN::from_array(&env, &[0x52; 32]);

    let b = batch(&env, &[(f.employee.clone(), 500, 1)]);
    settle(&f, &b, 1, &receipt).unwrap();

    assert_eq!(
        f.executor.try_validate_settlement_receipt(&receipt),
        Err(Ok(PaymentError::SettlementReceiptAlreadyUsed))
    );
}

#[test]
fn test_preflight_matches_batch_outcome_after_replay() {
    let env = Env::default();
    let f = setup(&env, 1_000);
    let receipt = BytesN::from_array(&env, &[0x53; 32]);

    settle(
        &f,
        &batch(&env, &[(f.employee.clone(), 300, 1)]),
        1,
        &receipt,
    )
    .unwrap();
    let replay = settle(
        &f,
        &batch(&env, &[(f.employee.clone(), 300, 2)]),
        1,
        &receipt,
    );

    assert_eq!(replay, Err(PaymentError::SettlementReceiptAlreadyUsed));
    assert_eq!(
        f.executor.try_validate_settlement_receipt(&receipt),
        Err(Ok(PaymentError::SettlementReceiptAlreadyUsed))
    );
}

#[test]
fn test_successful_batch_emits_one_receipt_event() {
    let env = Env::default();
    let f = setup(&env, 1_000);
    let receipt = BytesN::from_array(&env, &[0x54; 32]);

    settle(
        &f,
        &batch(&env, &[(f.employee.clone(), 500, 1)]),
        1,
        &receipt,
    )
    .unwrap();

    let events = receipt_events(&env);
    assert_eq!(events.len(), 1);
    let (topics, data) = &events[0];
    assert_eq!(topics.len(), 2);
    assert_eq!(
        u64::try_from_val(&env, &topics.get(1).unwrap()).unwrap(),
        f.company_id
    );
    let (period, payment_count): (u32, u32) = <(u32, u32)>::try_from_val(&env, data).unwrap();
    assert_eq!((period, payment_count), (1, 1));
}

#[test]
fn test_receipt_event_counts_every_payment() {
    let env = Env::default();
    let mut f = setup(&env, 10_000);
    let second = Address::generate(&env);
    let third = Address::generate(&env);
    enroll(&env, &mut f, &second, 2);
    enroll(&env, &mut f, &third, 3);
    let receipt = BytesN::from_array(&env, &[0x55; 32]);

    let b = batch(
        &env,
        &[
            (f.employee.clone(), 100, 11),
            (second, 200, 12),
            (third, 300, 13),
        ],
    );
    assert_eq!(settle(&f, &b, 1, &receipt), Ok(3));

    let events = receipt_events(&env);
    assert_eq!(events.len(), 1);
    let counts: (u32, u32) = <(u32, u32)>::try_from_val(&env, &events[0].1).unwrap();
    assert_eq!(counts, (1, 3));
}

#[test]
fn test_receipt_event_does_not_expose_receipt_or_payroll_data() {
    let env = Env::default();
    let f = setup(&env, 1_000);
    let receipt_bytes = [0x56u8; 32];
    let receipt = BytesN::from_array(&env, &receipt_bytes);
    let amount: i128 = 777;

    settle(
        &f,
        &batch(&env, &[(f.employee.clone(), amount, 1)]),
        1,
        &receipt,
    )
    .unwrap();

    let recorded = env.events().all();
    assert!(!recorded.events().is_empty());
    for event in recorded.events() {
        let xdr::ContractEventBody::V0(body) = &event.body;
        let leaks_receipt = body
            .topics
            .iter()
            .any(|t| scval_contains_bytes(t, &receipt_bytes))
            || scval_contains_bytes(&body.data, &receipt_bytes);
        assert!(!leaks_receipt, "an event exposed the settlement receipt ID");
    }

    let expected = Symbol::new(&env, RECEIPT_EVENT);
    for event in recorded.events() {
        let xdr::ContractEventBody::V0(body) = &event.body;
        let first = body
            .topics
            .first()
            .and_then(|t| Symbol::try_from_val(&env, &Val::try_from_val(&env, t).ok()?).ok());
        if first.as_ref() == Some(&expected) {
            assert!(!scval_contains_i128(&body.data, amount));
            for topic in body.topics.iter() {
                assert!(!matches!(topic, xdr::ScVal::Address(_)));
            }
            assert!(!matches!(body.data, xdr::ScVal::Address(_)));
        }
    }
}

#[test]
fn test_replay_emits_no_receipt_event() {
    let env = Env::default();
    let f = setup(&env, 1_000);
    let receipt = BytesN::from_array(&env, &[0x57; 32]);

    settle(
        &f,
        &batch(&env, &[(f.employee.clone(), 400, 1)]),
        1,
        &receipt,
    )
    .unwrap();
    assert_eq!(receipt_events(&env).len(), 1);

    let replay = settle(
        &f,
        &batch(&env, &[(f.employee.clone(), 400, 2)]),
        1,
        &receipt,
    );
    assert_eq!(replay, Err(PaymentError::SettlementReceiptAlreadyUsed));
    assert!(receipt_events(&env).is_empty());
}

#[test]
fn test_failed_batch_emits_no_receipt_event() {
    let env = Env::default();
    let f = setup(&env, 1_000);
    let receipt = BytesN::from_array(&env, &[0x58; 32]);

    let failed = settle(
        &f,
        &batch(&env, &[(f.employee.clone(), 5_000, 1)]),
        1,
        &receipt,
    );
    assert!(failed.is_err());
    assert!(receipt_events(&env).is_empty());
    assert!(!f.executor.is_settlement_receipt_used(&receipt));
    assert_eq!(f.executor.validate_settlement_receipt(&receipt), ());

    assert_eq!(
        settle(
            &f,
            &batch(&env, &[(f.employee.clone(), 500, 1)]),
            1,
            &receipt
        ),
        Ok(1)
    );
    assert_eq!(receipt_events(&env).len(), 1);
}

#[test]
fn test_batch_at_size_limit_consumes_receipt() {
    let env = Env::default();
    let mut f = setup(&env, 10_000);
    let second = Address::generate(&env);
    enroll(&env, &mut f, &second, 2);
    f.executor.set_max_batch_size(&f.company_id, &2);
    let receipt = BytesN::from_array(&env, &[0x59; 32]);

    let b = batch(&env, &[(f.employee.clone(), 100, 21), (second, 100, 22)]);
    assert_eq!(settle(&f, &b, 1, &receipt), Ok(2));
    assert_eq!(receipt_events(&env).len(), 1);
    assert!(f.executor.is_settlement_receipt_used(&receipt));
}

#[test]
fn test_batch_over_size_limit_keeps_receipt_unused() {
    let env = Env::default();
    let mut f = setup(&env, 10_000);
    let second = Address::generate(&env);
    enroll(&env, &mut f, &second, 2);
    f.executor.set_max_batch_size(&f.company_id, &1);
    let receipt = BytesN::from_array(&env, &[0x5A; 32]);

    let b = batch(&env, &[(f.employee.clone(), 100, 31), (second, 100, 32)]);
    assert_eq!(
        settle(&f, &b, 1, &receipt),
        Err(PaymentError::BatchTooLarge)
    );
    assert!(receipt_events(&env).is_empty());
    assert!(!f.executor.is_settlement_receipt_used(&receipt));
}
