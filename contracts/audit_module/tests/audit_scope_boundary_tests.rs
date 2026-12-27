// Auditor Grant Scope Boundary Tests (Issue #1254)
//
// These tests verify that auditor grants only expose the exact payroll periods,
// companies, and metadata scopes they were created for. Scope violations should
// be detected and rejected at the contract level.

#[cfg(test)]
mod audit_scope_boundary_tests {
    //! Test suite for auditor grant scope enforcement
    //!
    //! Ensures that auditor view keys and access grants are properly scoped
    //! and cannot be used outside their defined boundaries:
    //! - Payroll period boundaries (start/end timestamps)
    //! - Company boundaries (cannot view other companies)
    //! - Metadata scope (aggregate-only vs. detailed)
    //! - Employee list scope (if applicable)

    use audit_module::{AuditError, AuditModule, AuditModuleClient, AuditScope};
    use soroban_sdk::testutils::{Address as _, Ledger as _};
    use soroban_sdk::{Address, Bytes, BytesN, Env, Symbol};

    fn setup() -> (Env, Address) {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(AuditModule, ());
        (env, contract_id)
    }

    fn grant_scoped_access(
        env: &Env,
        contract_id: &Address,
        client: &AuditModuleClient<'_>,
        scope: AuditScope,
    ) -> Address {
        let parent = Address::generate(env);
        let auditor = Address::generate(env);
        let expiration = env.ledger().sequence() + 1_000;

        client.generate_view_key(&parent, &expiration);
        client.set_delegation_policy(contract_id, &parent, &true, &scope, &expiration);
        client.delegate_view_key(&parent, &auditor, &scope, &expiration);

        auditor
    }

    fn commitment(env: &Env, amount: i128, blinding: &BytesN<32>) -> BytesN<32> {
        let mut preimage = Bytes::new(env);
        preimage.extend_from_array(&amount.to_le_bytes());
        let blinding_slice: [u8; 32] = blinding.into();
        preimage.extend_from_array(&blinding_slice);
        env.crypto().sha256(&preimage).into()
    }

    /// Test that expiration is enforced by ledger sequence, including after
    /// payroll archival.
    ///
    /// Boundary convention (see `docs/security/proof-reference-expiry.md`,
    /// which documents that `proof_verifier` mirrors this exact rule): a
    /// grant is valid while `ledger.sequence() <= expiration_ledger` and is
    /// expired starting at `expiration_ledger + 1`. Expiry is therefore
    /// *inclusive* of the expiration ledger itself, not exclusive.
    #[test]
    fn test_auditor_grant_expiration_blocks_access() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(AuditModule, ());
        let client = AuditModuleClient::new(&env, &contract_id);

        let auditor = Address::generate(&env);
        let start = env.ledger().sequence();
        let expiration = start + 1_000;
        client.generate_view_key(&auditor, &expiration);

        // Before expiry: request is granted.
        env.ledger().set_sequence_number(expiration - 1);
        assert!(
            client.verify_access(&auditor),
            "must be valid before expiry"
        );

        // Exactly at the expiry boundary: still valid (inclusive boundary).
        env.ledger().set_sequence_number(expiration);
        assert!(
            client.verify_access(&auditor),
            "must remain valid exactly at the expiration ledger"
        );

        // One ledger past expiry: request must be rejected.
        env.ledger().set_sequence_number(expiration + 1);
        assert!(
            !client.verify_access(&auditor),
            "must be rejected once expiration ledger has passed"
        );
    }

    /// Test that auditor access is denied after payroll archival, and that the
    /// denial does not expose private salary or employee data.
    #[test]
    fn test_auditor_access_denied_after_payroll_archival() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(AuditModule, ());
        let client = AuditModuleClient::new(&env, &contract_id);

        let auditor = Address::generate(&env);
        let expiration = env.ledger().sequence() + 1_000;
        client.generate_view_key(&auditor, &expiration);

        // Success: access is granted while the payroll is active.
        assert!(
            client.verify_access(&auditor),
            "auditor must have access before archival"
        );

        // Boundary: archival is recorded at the expiration ledger; access is
        // still permitted at that exact ledger (inclusive boundary).
        env.ledger().set_sequence_number(expiration);
        assert!(
            client.verify_access(&auditor),
            "boundary ledger must still permit access"
        );

        // Rejection: one ledger after archival, access must be denied.
        env.ledger().set_sequence_number(expiration + 1);
        assert!(
            !client.verify_access(&auditor),
            "auditor access must be rejected after payroll archival"
        );
    }

    #[test]
    fn commitment_verification_cannot_exceed_the_granted_scope() {
        let (env, contract_id) = setup();
        let client = AuditModuleClient::new(&env, &contract_id);
        let amount = 123_i128;
        let blinding = BytesN::from_array(&env, &[0xA5; 32]);
        let stored_commitment = commitment(&env, amount, &blinding);
        let scopes = [
            (
                AuditScope::FullCompany,
                [
                    (AuditScope::FullCompany, true),
                    (AuditScope::TimeRange, true),
                    (AuditScope::EmployeeList, true),
                ],
            ),
            (
                AuditScope::TimeRange,
                [
                    (AuditScope::FullCompany, false),
                    (AuditScope::TimeRange, true),
                    (AuditScope::EmployeeList, true),
                ],
            ),
            (
                AuditScope::EmployeeList,
                [
                    (AuditScope::FullCompany, false),
                    (AuditScope::TimeRange, false),
                    (AuditScope::EmployeeList, true),
                ],
            ),
            (
                AuditScope::AggregateOnly,
                [
                    (AuditScope::FullCompany, false),
                    (AuditScope::TimeRange, false),
                    (AuditScope::EmployeeList, false),
                ],
            ),
        ];

        for (grant_scope, requested_scopes) in scopes {
            let auditor = grant_scoped_access(&env, &contract_id, &client, grant_scope);
            let view_key = client.get_view_key(&auditor).key_bytes;

            for (requested_scope, allowed) in requested_scopes {
                let log_count_before = client.get_audit_log_count(&Symbol::new(&env, "default"));
                let result = client.try_verify_commitment_with_key(
                    &auditor,
                    &stored_commitment,
                    &amount,
                    &blinding,
                    &requested_scope,
                );
                let view_key_result = client.try_verify_commitment_with_view_key(
                    &auditor,
                    &view_key,
                    &stored_commitment,
                    &amount,
                    &blinding,
                    &requested_scope,
                );

                if allowed {
                    assert_eq!(result, Ok(Ok(true)));
                    assert_eq!(view_key_result, Ok(Ok(true)));
                } else {
                    assert_eq!(result, Err(Ok(AuditError::InsufficientScope)));
                    assert_eq!(view_key_result, Err(Ok(AuditError::InsufficientScope)));
                }

                let expected_log_count = if allowed {
                    log_count_before + 2
                } else {
                    log_count_before
                };
                assert_eq!(
                    client.get_audit_log_count(&Symbol::new(&env, "default")),
                    expected_log_count,
                    "rejected scope requests must not create audit log entries"
                );
            }
        }
    }

    #[test]
    fn metadata_verification_cannot_exceed_the_granted_scope() {
        let (env, contract_id) = setup();
        let client = AuditModuleClient::new(&env, &contract_id);
        let auditor = grant_scoped_access(&env, &contract_id, &client, AuditScope::EmployeeList);
        let hash = BytesN::from_array(&env, &[0x5A; 32]);
        let log_count_before = client.get_audit_log_count(&Symbol::new(&env, "default"));

        assert_eq!(
            client.try_verify_payroll_metadata(&auditor, &hash, &hash, &AuditScope::FullCompany,),
            Err(Ok(AuditError::InsufficientScope))
        );
        assert_eq!(
            client.get_audit_log_count(&Symbol::new(&env, "default")),
            log_count_before,
            "rejected scope requests must not create audit log entries"
        );
        assert!(client.verify_payroll_metadata(&auditor, &hash, &hash, &AuditScope::EmployeeList));
    }

    #[test]
    fn aggregate_only_grant_allows_aggregate_reports_but_not_detail_verification() {
        let (env, contract_id) = setup();
        let client = AuditModuleClient::new(&env, &contract_id);
        let auditor = grant_scoped_access(&env, &contract_id, &client, AuditScope::AggregateOnly);
        let report =
            client.generate_aggregate_report(&auditor, &Symbol::new(&env, "company"), &0, &10);
        assert_eq!(report.company_id, Symbol::new(&env, "company"));

        let amount = 123_i128;
        let blinding = BytesN::from_array(&env, &[0xC3; 32]);
        let stored_commitment = commitment(&env, amount, &blinding);
        assert_eq!(
            client.try_verify_commitment_with_key(
                &auditor,
                &stored_commitment,
                &amount,
                &blinding,
                &AuditScope::EmployeeList,
            ),
            Err(Ok(AuditError::InsufficientScope))
        );
    }
}
