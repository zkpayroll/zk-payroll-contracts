#![cfg(test)]

use payroll::{Payroll, PayrollClient, PayrollMetadataPreimage};
use soroban_sdk::xdr::ToXdr;
use soroban_sdk::{Bytes, BytesN, Env, Symbol};

fn metadata(env: &Env) -> PayrollMetadataPreimage {
    PayrollMetadataPreimage {
        schema_version: 1,
        period: Symbol::new(env, "2026_q4"),
        company_id: BytesN::from_array(env, &[0x11; 32]),
        employee_batch_hash: BytesN::from_array(env, &[0x22; 32]),
        commitment_root: BytesN::from_array(env, &[0x33; 32]),
    }
}

#[test]
fn metadata_hash_is_deterministic_and_domain_separated() {
    let env = Env::default();
    let contract_id = env.register(Payroll, ());
    let client = PayrollClient::new(&env, &contract_id);
    let input = metadata(&env);

    let first = client.compute_payroll_metadata_hash(&input);
    let repeated = client.compute_payroll_metadata_hash(&input);
    assert_eq!(first, repeated);

    let mut expected_preimage = Bytes::from_slice(&env, b"zk-payroll-metadata-v1");
    expected_preimage.append(&input.to_xdr(&env));
    let expected: BytesN<32> = env.crypto().sha256(&expected_preimage).into();
    assert_eq!(first, expected);

    let mut changed_input = input;
    changed_input.schema_version += 1;
    assert_ne!(
        first,
        client.compute_payroll_metadata_hash(&changed_input)
    );
}
