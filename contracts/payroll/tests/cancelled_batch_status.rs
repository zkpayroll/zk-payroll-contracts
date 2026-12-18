//! Cancelled batch read status helper tests (#404).

#![cfg(test)]

use ::token::{Token, TokenClient};
use payroll::{Payroll, PayrollCancellationReasonCode, PayrollClient, PayrollRunState};
use proof_verifier::{ProofVerifier, ProofVerifierClient, VerificationKey};
use salary_commitment::{SalaryCommitmentContract, SalaryCommitmentContractClient};
use soroban_sdk::testutils::Address as _;
use soroban_sdk::{Address, BytesN, Env, Symbol, Vec};

fn mock_proof(env: &Env) -> BytesN<256> {
    BytesN::from_array(env, &[0u8; 256])
}

fn test_nonce(env: &Env, seed: u8) -> BytesN<32> {
    let mut arr = [0u8; 32];
    arr[0] = seed;
    BytesN::from_array(env, &arr)
}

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
                BytesN::from_array(env, &[0u8; 64]),
            ],
        ),
    }
}

fn setup_payroll(env: &Env) -> (PayrollClient<'_>, Address, Address, Address, Address) {
    env.mock_all_auths();

    let verifier_id = env.register(ProofVerifier, ());
    let verifier_client = ProofVerifierClient::new(env, &verifier_id);
    let verifier_admin = Address::generate(env);
    verifier_client.init_verifier_admin(&verifier_admin);
    verifier_client.initialize_verifier(&mock_vk(env));

    let commitment_id = env.register(SalaryCommitmentContract, ());
    let commitment_client = SalaryCommitmentContractClient::new(env, &commitment_id);
    let commitment_admin = Address::generate(env);
    commitment_client.init_commitment_admin(&commitment_admin);

    let token_id = env.register(Token, ());
    let token_client = TokenClient::new(env, &token_id);

    let payroll_id = env.register(Payroll, ());
    let payroll_client = PayrollClient::new(env, &payroll_id);

    let treasury = Address::generate(env);
    let admin = Address::generate(env);
    let treasury_owner = Address::generate(env);
    token_client.mint(&treasury, &1_000_000i128);

    payroll_client.initialize(
        &admin,
        &token_id,
        &verifier_id,
        &commitment_id,
        &treasury,
        &treasury_owner,
    );

    commitment_client.set_payroll_operator(&payroll_id);

    let employee = Address::generate(env);
    commitment_client.store_commitment(&employee, &BytesN::from_array(env, &[1u8; 32]));

    (payroll_client, admin, treasury, treasury_owner, employee)
}

fn single_payment_batch(
    env: &Env,
    employee: &Address,
    amount: i128,
) -> (Vec<BytesN<256>>, Vec<i128>, Vec<Address>) {
    let mut proofs = Vec::new(env);
    proofs.push_back(mock_proof(env));
    let mut amounts = Vec::new(env);
    amounts.push_back(amount);
    let mut employees = Vec::new(env);
    employees.push_back(employee.clone());
    (proofs, amounts, employees)
}

#[test]
fn test_cancelled_batch_status_returns_metadata() {
    let env = Env::default();
    let (payroll, admin, _treasury, _treasury_owner, employee) = setup_payroll(&env);

    assert_eq!(payroll.get_cancelled_batch_status(&999), None);

    let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 50_000);
    let nonce = test_nonce(&env, 40);
    let run_id = payroll.prepare_payroll_run(&proofs, &amounts, &employees, &50_000, &nonce, &None);

    assert_eq!(payroll.get_cancelled_batch_status(&run_id), None);

    let reason = Symbol::new(&env, "payroll_recalc");
    payroll.cancel_payroll_run(&admin, &run_id, &reason);

    let status = payroll
        .get_cancelled_batch_status(&run_id)
        .expect("Status expected");
    assert_eq!(status.run_id, run_id);
    assert_eq!(status.cancelled_by, admin);
    assert_eq!(status.reason, reason);
    assert_eq!(status.employee_count, 1);
    assert_eq!(status.total_amount, 50_000);
    assert!(status.is_cancelled);
}

#[test]
fn test_structured_cancellation_reason_and_execution_state_are_queryable() {
    let env = Env::default();
    let (payroll, admin, _treasury, _treasury_owner, employee) = setup_payroll(&env);

    assert_eq!(payroll.get_payroll_execution_state(&999), None);

    let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 50_000);
    let nonce = test_nonce(&env, 41);
    let run_id = payroll.prepare_payroll_run(&proofs, &amounts, &employees, &50_000, &nonce, &None);

    assert_eq!(
        payroll.get_payroll_execution_state(&run_id),
        Some(PayrollRunState::Submitted)
    );
    payroll.cancel_payroll_run_with_code(
        &admin,
        &run_id,
        &PayrollCancellationReasonCode::DataCorrection,
    );

    assert_eq!(
        payroll.get_cancelled_batch_reason_code(&run_id),
        Some(PayrollCancellationReasonCode::DataCorrection)
    );
    assert_eq!(
        payroll.get_payroll_execution_state(&run_id),
        Some(PayrollRunState::Cancelled)
    );
    let status = payroll.get_cancelled_batch_status(&run_id).unwrap();
    assert_eq!(status.reason, Symbol::new(&env, "data_correction"));
}
