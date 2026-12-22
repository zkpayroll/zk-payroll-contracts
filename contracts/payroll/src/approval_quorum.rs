//! Payroll approval quorum validation (#697)
//!
//! Enforces threshold and quorum validation for multi-signature payroll run approvals
//! before execution.

use soroban_sdk::{contracttype, Address, Env, Vec};

/// Error codes for payroll approval quorum validation.
#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum ApprovalQuorumError {
    /// Quorum requirement must be greater than zero.
    InvalidQuorumConfig = 1,
    /// Required approvals exceed the total count of eligible approvers.
    QuorumExceedsApprovers = 2,
    /// Approver is not in the authorized approvers roster.
    UnauthorizedApprover = 3,
    /// Approver has already approved this payroll draft/run.
    DuplicateApproval = 4,
    /// The number of approvals collected has not met the required quorum.
    QuorumNotMet = 5,
    /// The approval submission has expired.
    ApprovalExpired = 6,
    /// The approval proposal is already fully finalized/executed.
    AlreadyExecuted = 7,
    /// The approval references a payroll draft revision that has been superseded.
    SupersededDraftRevision = 8,
}

/// Configuration for payroll approval quorum.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PayrollQuorumConfig {
    /// Minimum number of distinct approver signatures required (e.g. 2 for 2-of-3)
    pub threshold: u32,
    /// List of addresses authorized to approve payroll runs
    pub approvers: Vec<Address>,
    /// Optional expiration window in seconds from creation (0 = no expiry)
    pub expiration_window_secs: u64,
}

/// Lifecycle state of a payroll approval request, derived from a
/// [`PayrollApprovalRecord`] and its [`PayrollQuorumConfig`] (#1080).
///
/// This is a pure, read-only view: it introduces no new storage and changes
/// no existing behavior. It exists so a client (dashboard, SDK) can query a
/// single, explicit state instead of separately inspecting `is_ready`,
/// `executed`, and the expiration window on every read.
#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum ApprovalRequestState {
    /// Collecting approvals; quorum has not yet been met.
    Pending = 0,
    /// Quorum has been met but the run has not been executed yet.
    QuorumMet = 1,
    /// The approval window expired before quorum was met. Terminal: a new
    /// approval record must be initialized to try again.
    Expired = 2,
    /// Execution has completed. Terminal.
    Executed = 3,
}

/// Derive the current [`ApprovalRequestState`] of `record` under `config` at
/// ledger time `now`.
///
/// Precedence (checked in this order):
/// 1. `Executed` — once executed, a record's state never changes again,
///    regardless of expiry.
/// 2. `Expired` — only possible when `config.expiration_window_secs > 0`;
///    quorum having been met does not prevent expiry from being reported
///    once the window has passed without execution.
/// 3. `QuorumMet` — `confirmed_approvers.len() >= config.threshold`.
/// 4. `Pending` — the default, initial state.
pub fn approval_request_state(
    env: &Env,
    record: &PayrollApprovalRecord,
    config: &PayrollQuorumConfig,
) -> ApprovalRequestState {
    if record.executed {
        return ApprovalRequestState::Executed;
    }

    if config.expiration_window_secs > 0 {
        let now = env.ledger().timestamp();
        if now > record.created_at + config.expiration_window_secs {
            return ApprovalRequestState::Expired;
        }
    }

    if record.confirmed_approvers.len() >= config.threshold {
        ApprovalRequestState::QuorumMet
    } else {
        ApprovalRequestState::Pending
    }
}

/// Tracks approvals collected for a specific payroll run.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PayrollApprovalRecord {
    /// Unique identifier of the payroll run / draft
    pub payroll_run_id: u64,
    /// List of approver addresses that have approved so far
    pub confirmed_approvers: Vec<Address>,
    /// Unix timestamp when the approval record was initiated
    pub created_at: u64,
    /// Whether the quorum has been met and execution authorized
    pub is_ready: bool,
    /// Whether execution has completed
    pub executed: bool,
    /// Revision of the payroll draft this approval record is bound to.
    pub draft_revision: u32,
}

/// Validates that a quorum configuration is well-formed.
pub fn validate_quorum_config(config: &PayrollQuorumConfig) -> Result<(), ApprovalQuorumError> {
    if config.threshold == 0 {
        return Err(ApprovalQuorumError::InvalidQuorumConfig);
    }
    if config.threshold > config.approvers.len() {
        return Err(ApprovalQuorumError::QuorumExceedsApprovers);
    }
    Ok(())
}

/// Initializes an approval record for a payroll run.
pub fn initialize_approval_record(env: &Env, payroll_run_id: u64) -> PayrollApprovalRecord {
    PayrollApprovalRecord {
        payroll_run_id,
        confirmed_approvers: Vec::new(env),
        created_at: env.ledger().timestamp(),
        is_ready: false,
        executed: false,
        draft_revision: 0,
    }
}

/// Initializes an approval record bound to a specific payroll draft revision.
pub fn initialize_approval_record_for_revision(
    env: &Env,
    payroll_run_id: u64,
    draft_revision: u32,
) -> PayrollApprovalRecord {
    let mut record = initialize_approval_record(env, payroll_run_id);
    record.draft_revision = draft_revision;
    record
}

/// Adds an approval to the record and validates quorum compliance.
///
/// `current_draft_revision` is the revision of the payroll draft currently in
/// effect. If it differs from the revision the record is bound to, the draft
/// has been superseded and the approval is rejected. The error carries no
/// salary, employee, or proof data.
pub fn add_approval(
    env: &Env,
    record: &mut PayrollApprovalRecord,
    config: &PayrollQuorumConfig,
    approver: Address,
    current_draft_revision: u32,
) -> Result<bool, ApprovalQuorumError> {
    validate_quorum_config(config)?;

    if record.executed {
        return Err(ApprovalQuorumError::AlreadyExecuted);
    }

    if record.draft_revision != current_draft_revision {
        return Err(ApprovalQuorumError::SupersededDraftRevision);
    }

    if config.expiration_window_secs > 0 {
        let now = env.ledger().timestamp();
        if now > record.created_at + config.expiration_window_secs {
            return Err(ApprovalQuorumError::ApprovalExpired);
        }
    }

    // Check approver authorization
    let mut is_authorized = false;
    for authorized in config.approvers.iter() {
        if authorized == approver {
            is_authorized = true;
            break;
        }
    }
    if !is_authorized {
        return Err(ApprovalQuorumError::UnauthorizedApprover);
    }

    // Check duplicate
    for existing in record.confirmed_approvers.iter() {
        if existing == approver {
            return Err(ApprovalQuorumError::DuplicateApproval);
        }
    }

    record.confirmed_approvers.push_back(approver);
    record.is_ready = record.confirmed_approvers.len() >= config.threshold;

    Ok(record.is_ready)
}

/// Validates that the approval record currently satisfies the quorum requirements.
pub fn validate_quorum_met(
    record: &PayrollApprovalRecord,
    config: &PayrollQuorumConfig,
) -> Result<(), ApprovalQuorumError> {
    validate_quorum_config(config)?;

    if record.confirmed_approvers.len() < config.threshold {
        return Err(ApprovalQuorumError::QuorumNotMet);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::{
        testutils::{Address as _, Ledger},
        Address, Env, Vec,
    };

    #[test]
    fn test_valid_quorum_config_and_progression() {
        let env = Env::default();
        let approver1 = Address::generate(&env);
        let approver2 = Address::generate(&env);
        let approver3 = Address::generate(&env);

        let mut approvers = Vec::new(&env);
        approvers.push_back(approver1.clone());
        approvers.push_back(approver2.clone());
        approvers.push_back(approver3.clone());

        let config = PayrollQuorumConfig {
            threshold: 2,
            approvers,
            expiration_window_secs: 3600,
        };

        assert!(validate_quorum_config(&config).is_ok());

        let mut record = initialize_approval_record(&env, 101);
        assert!(!record.is_ready);

        // First approval
        let is_ready = add_approval(&env, &mut record, &config, approver1.clone(), 0).unwrap();
        assert!(!is_ready);
        assert!(!record.is_ready);
        assert_eq!(
            validate_quorum_met(&record, &config),
            Err(ApprovalQuorumError::QuorumNotMet)
        );

        // Second approval satisfies quorum
        let is_ready_now = add_approval(&env, &mut record, &config, approver2.clone(), 0).unwrap();
        assert!(is_ready_now);
        assert!(record.is_ready);
        assert!(validate_quorum_met(&record, &config).is_ok());
    }

    #[test]
    fn test_rejects_unauthorized_and_duplicate_approvals() {
        let env = Env::default();
        let approver1 = Address::generate(&env);
        let stranger = Address::generate(&env);

        let mut approvers = Vec::new(&env);
        approvers.push_back(approver1.clone());

        let config = PayrollQuorumConfig {
            threshold: 1,
            approvers,
            expiration_window_secs: 0,
        };

        let mut record = initialize_approval_record(&env, 102);

        // Stranger fails
        assert_eq!(
            add_approval(&env, &mut record, &config, stranger, 0),
            Err(ApprovalQuorumError::UnauthorizedApprover)
        );

        // Authorized succeeds
        assert!(add_approval(&env, &mut record, &config, approver1.clone(), 0).is_ok());

        // Duplicate fails
        assert_eq!(
            add_approval(&env, &mut record, &config, approver1, 0),
            Err(ApprovalQuorumError::DuplicateApproval)
        );
    }

    #[test]
    fn test_expired_approval_window_fails() {
        let env = Env::default();
        let approver1 = Address::generate(&env);
        let mut approvers = Vec::new(&env);
        approvers.push_back(approver1.clone());

        let config = PayrollQuorumConfig {
            threshold: 1,
            approvers,
            expiration_window_secs: 60,
        };

        let mut record = initialize_approval_record(&env, 103);
        env.ledger().set_timestamp(env.ledger().timestamp() + 100);

        assert_eq!(
            add_approval(&env, &mut record, &config, approver1, 0),
            Err(ApprovalQuorumError::ApprovalExpired)
        );
    }

    #[test]
    fn test_rejects_superseded_draft_revision() {
        let env = Env::default();
        let approver1 = Address::generate(&env);
        let mut approvers = Vec::new(&env);
        approvers.push_back(approver1.clone());

        let config = PayrollQuorumConfig {
            threshold: 1,
            approvers,
            expiration_window_secs: 0,
        };

        let mut record = initialize_approval_record_for_revision(&env, 104, 3);
        assert_eq!(record.draft_revision, 3);

        // Current revision matches: approval accepted.
        assert!(add_approval(&env, &mut record, &config, approver1.clone(), 3).is_ok());

        // Draft superseded by a newer revision: approval rejected.
        let mut stale = initialize_approval_record_for_revision(&env, 104, 3);
        assert_eq!(
            add_approval(&env, &mut stale, &config, approver1.clone(), 4),
            Err(ApprovalQuorumError::SupersededDraftRevision)
        );
        assert_eq!(stale.confirmed_approvers.len(), 0);
        assert!(!stale.is_ready);

        // Boundary: revision 0 record rejects a bumped revision of 1.
        let mut zero = initialize_approval_record(&env, 105);
        assert_eq!(
            add_approval(&env, &mut zero, &config, approver1, 1),
            Err(ApprovalQuorumError::SupersededDraftRevision)
        );
    }

    // ── ApprovalRequestState (#1080) ────────────────────────────────────

    #[test]
    fn test_state_starts_pending() {
        let env = Env::default();
        let approver1 = Address::generate(&env);
        let mut approvers = Vec::new(&env);
        approvers.push_back(approver1);

        let config = PayrollQuorumConfig {
            threshold: 1,
            approvers,
            expiration_window_secs: 0,
        };
        let record = initialize_approval_record(&env, 200);

        assert_eq!(
            approval_request_state(&env, &record, &config),
            ApprovalRequestState::Pending
        );
    }

    #[test]
    fn test_state_becomes_quorum_met() {
        let env = Env::default();
        let approver1 = Address::generate(&env);
        let mut approvers = Vec::new(&env);
        approvers.push_back(approver1.clone());

        let config = PayrollQuorumConfig {
            threshold: 1,
            approvers,
            expiration_window_secs: 0,
        };
        let mut record = initialize_approval_record(&env, 201);
        add_approval(&env, &mut record, &config, approver1, 0).unwrap();

        assert_eq!(
            approval_request_state(&env, &record, &config),
            ApprovalRequestState::QuorumMet
        );
    }

    #[test]
    fn test_state_executed_takes_priority_over_expiry() {
        let env = Env::default();
        let approver1 = Address::generate(&env);
        let mut approvers = Vec::new(&env);
        approvers.push_back(approver1.clone());

        let config = PayrollQuorumConfig {
            threshold: 1,
            approvers,
            expiration_window_secs: 60,
        };
        let mut record = initialize_approval_record(&env, 202);
        add_approval(&env, &mut record, &config, approver1, 0).unwrap();
        record.executed = true;

        env.ledger().with_mut(|li| li.timestamp += 3600);

        assert_eq!(
            approval_request_state(&env, &record, &config),
            ApprovalRequestState::Executed
        );
    }

    #[test]
    fn test_state_expires_without_quorum() {
        let env = Env::default();
        let approver1 = Address::generate(&env);
        let approver2 = Address::generate(&env);
        let mut approvers = Vec::new(&env);
        approvers.push_back(approver1.clone());
        approvers.push_back(approver2);

        let config = PayrollQuorumConfig {
            threshold: 2,
            approvers,
            expiration_window_secs: 60,
        };
        let mut record = initialize_approval_record(&env, 203);
        add_approval(&env, &mut record, &config, approver1, 0).unwrap();

        env.ledger().with_mut(|li| li.timestamp += 61);

        assert_eq!(
            approval_request_state(&env, &record, &config),
            ApprovalRequestState::Expired
        );
    }

    #[test]
    fn test_state_expires_even_after_quorum_met_if_never_executed() {
        let env = Env::default();
        let approver1 = Address::generate(&env);
        let mut approvers = Vec::new(&env);
        approvers.push_back(approver1.clone());

        let config = PayrollQuorumConfig {
            threshold: 1,
            approvers,
            expiration_window_secs: 60,
        };
        let mut record = initialize_approval_record(&env, 204);
        add_approval(&env, &mut record, &config, approver1, 0).unwrap();
        assert!(record.is_ready);

        env.ledger().with_mut(|li| li.timestamp += 61);

        assert_eq!(
            approval_request_state(&env, &record, &config),
            ApprovalRequestState::Expired
        );
    }

    #[test]
    fn test_state_no_expiry_configured_never_expires() {
        let env = Env::default();
        let approver1 = Address::generate(&env);
        let mut approvers = Vec::new(&env);
        approvers.push_back(approver1);

        let config = PayrollQuorumConfig {
            threshold: 1,
            approvers,
            expiration_window_secs: 0,
        };
        let record = initialize_approval_record(&env, 205);

        env.ledger().with_mut(|li| li.timestamp += 1_000_000);

        assert_eq!(
            approval_request_state(&env, &record, &config),
            ApprovalRequestState::Pending
        );
    }
}
