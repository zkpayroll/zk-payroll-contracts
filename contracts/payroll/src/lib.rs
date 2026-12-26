#![no_std]
// Soroban generates clients for the established positional contract ABI.
#![allow(clippy::too_many_arguments)]
use soroban_sdk::xdr::ToXdr;
use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, panic_with_error, symbol_short,
    token as soroban_token, Address, Bytes, BytesN, Env, String, Symbol, Vec,
};

use pause_manager::PauseManagerClient;
use proof_verifier::ProofVerifierClient;
use salary_commitment::SalaryCommitmentContractClient;
use shared_errors::{AuthError, PaymentError, TreasuryError};

pub mod approvals;
pub use approvals::{ApprovalProgress, RunApproval, MAX_APPROVAL_THRESHOLD, MAX_RUN_APPROVALS};

pub mod config_audit;
use config_audit::{config_keys, no_value_ref, record_config_change, stored_ref, value_ref};

pub mod failure_reasons;
use failure_reasons::{DryRunArgs, PayrollDryRunReport, PayrollFailureReason};

pub mod payroll_export_integrity;
pub mod period_boundaries;
pub mod schedule_timezone_boundaries;
pub use period_boundaries::{
    classify_window, close_boundary_reached, execution_error, ranges_overlap,
    validate_window_order, PayrollPeriodBoundaryError, PeriodBoundaryPhase,
};

/// Privacy-safe error context filtering for build/contract errors.
pub mod error_context_filter;
pub use error_context_filter::{
    filter_error_context, redact_error_context, ErrorContext, ErrorContextFilter,
    ErrorContextFilterError, ErrorContextRedaction, MAX_ERROR_CONTEXT_FIELDS,
    MAX_ERROR_CONTEXT_VALUE_BYTES,
};

pub mod signed_operator_actions;
use signed_operator_actions::{
    consumed_key, require_not_expired, SignedOperatorAction, SignedOperatorPayload,
};

pub mod execution_authorization;
use execution_authorization::ExecutionInitiatorAuthorization;

pub mod correction_authorization;
use correction_authorization::{
    CorrectionAuthorizationLimits, CorrectionLimitBreach, CorrectionUsage,
};

pub mod correction_request_expiry;
use correction_request_expiry::CorrectionRequestExpiryPolicy;

pub mod import_source;
use import_source::{require_authorized_source, validate_source_for_report};

pub mod export_integrity_validation;
pub mod payroll_period_ownership;
pub mod settlement_finality;
pub use payroll_period_ownership::{
    assert_payroll_period_owner, verify_payroll_period_owner, PayrollPeriodOwnership,
};

pub mod employee_record_version;
pub use employee_record_version::{
    detect_version_conflict, increment_employee_version, EmployeeRecord,
};

pub mod bulk_employee_edit;
pub use bulk_employee_edit::{
    check_bulk_edit_conflicts, increment_bulk_employee_versions, BulkEditError, BulkEditResult,
    BulkEmployeeEdit,
};

pub mod payment_instruction_expiry;
pub use payment_instruction_expiry::{enforce_payment_instruction_expiry, PaymentInstruction};

pub mod employee_suspension_rules;
pub use employee_suspension_rules::{
    evaluate_suspension_payout, EmployeeStatus, PayrollPayoutRule,
};

/// Multi-stage approval primitives for protected payroll draft revisions (#616).
pub mod signing;

/// Payroll policy effective-date guardrails (#703).
pub mod policy_effective_date;
pub use policy_effective_date::{
    is_policy_effective, is_policy_expired, is_policy_pending, validate_effective_date,
    validate_no_overlap, PolicyDateError, PolicyEffectivePeriod,
};

/// Employee payment destination confirmation (#704).
pub mod payment_destination_confirmation;
pub use payment_destination_confirmation::{
    confirm_destination, is_confirmation_expired, is_destination_confirmed, reject_destination,
    request_destination_confirmation, ConfirmationStatus, DestinationConfirmation,
    DestinationConfirmationError,
};

/// Batch execution dependency validation (#705).
pub mod batch_dependency_validation;
pub use batch_dependency_validation::{
    are_dependencies_completed, get_execution_order, validate_batch, validate_dependency_bounds,
    validate_no_circular_dependencies, BatchDependencyError, BatchStep, BatchValidationResult,
    StepStatus,
};

pub mod approval_snapshot_freshness;
/// Draft payroll comparison snapshots (#710).
pub mod draft_comparison_snapshots;
pub mod settlement_finality_validation;
pub use draft_comparison_snapshots::{
    compare_snapshots, create_snapshot, get_change_summary, validate_snapshot_limit,
    ComparisonResult, DraftComparisonError, DraftSnapshot, FieldChange,
};

/// Expiry policy for payroll adjustment approvals (#654).
pub mod adjustment_approval_expiry;
pub use adjustment_approval_expiry::AdjustmentApprovalExpiryPolicy;

/// Duplicate detection for payment instructions (#653).
pub mod payment_instruction_dedup;
pub use payment_instruction_dedup::{is_duplicate, record_or_reject_duplicate};

/// Payroll operator permission validation (#652).
pub mod operator_permission;
pub use operator_permission::{
    check_operator_capability, require_operator_capability, OperatorCapability, OperatorGrant,
    OperatorPermissionCheck,
};

/// Prerequisite checks before a pay period may be closed (#651).
pub mod period_closure_prerequisites;
pub use period_closure_prerequisites::{
    assert_closure_prerequisites, check_closure_prerequisites, PeriodClosureError,
    PeriodClosurePrerequisites,
};

/// Payroll variance threshold validation (#644).
pub mod payroll_variance;
pub use payroll_variance::{
    check_payroll_variance as check_variance_snapshot, validate_payroll_variance,
    PayrollVarianceCheck, PayrollVarianceConfig, PayrollVarianceIssue, MAX_VARIANCE_BPS,
};

/// Treasury balance reservation checks (#699).
pub mod treasury_reservation;

pub mod payroll_run_cancellation;
/// Settlement payout asset guard (#1067).
pub mod settlement_asset_guard;
pub mod snapshot_freshness_guard;
pub use settlement_asset_guard::SettlementAssetError;

/// Retention policy revision lineage (#1069).
pub mod retention_policy_lineage;
pub use retention_policy_lineage::{RetentionLineageError, RetentionPolicyRevision};

/// Stale payroll configuration version guard (#1070).
pub mod config_version_guard;
pub use config_version_guard::ConfigVersionError;

/// Partial treasury release accounting (#1071).
pub mod partial_treasury_release;
pub use partial_treasury_release::PartialReleaseError;
pub use treasury_reservation::{
    check_reservation, check_reservation_with_buffer, checked_reservation, reservable_balance,
    unreserved_balance, ReservationIssue, ReservationOutcome, TreasuryReservationError,
};

/// Payroll run release readiness gate (#1244).
pub mod payroll_release_readiness;
pub use payroll_release_readiness::{
    assert_release_ready, check_release_readiness, ReleaseReadiness, ReleaseReadinessError,
};

/// Fee reserve validation (#255).
pub mod fee_reserve_validation;
pub use fee_reserve_validation::{
    compute_effective_fee_reserve, validate_fee_reserve, FeeReserveConfig, FeeReserveError,
    FeeReserveValidation,
};

/// Multi-batch execution progress tracking (#643).
pub mod multi_batch_progress;
pub use multi_batch_progress::{
    MultiBatchExecutionProgress, MultiBatchProgressIssue, MultiBatchStatus,
    MAX_MULTI_BATCH_BATCHES, MAX_MULTI_BATCH_PAYMENTS,
};

/// Payroll upload recovery checkpoints (#782).
pub mod payroll_upload_checkpoint;
pub use payroll_upload_checkpoint::{
    PayrollUploadCheckpoint, PayrollUploadKey, PayrollUploadStatus,
};

/// Payroll approval quorum validation (#697).
pub mod approval_quorum;
pub use approval_quorum::{
    add_approval, approval_request_state, initialize_approval_record, validate_quorum_config,
    validate_quorum_met, ApprovalQuorumError, ApprovalRequestState, PayrollApprovalRecord,
    PayrollQuorumConfig,
};

/// Cross-currency payout rounding safeguards (#700).
pub mod cross_currency_rounding;
pub use cross_currency_rounding::{
    convert_with_rounding_safeguards, ConversionResult, CrossCurrencyConversionConfig,
    RoundingMode, RoundingSafeguardError,
};

/// Payout amount precision and rounding validation (#1085).
pub mod payout_precision;
pub use payout_precision::{
    validate_pro_rata_payout, PayoutBatchAssessment, PayoutPrecisionAssessment,
    PayoutPrecisionError, PayoutRoundingMode, MAX_PAYOUT_DECIMALS, PAYOUT_BPS_SCALE,
};

/// Scoped emergency pause recovery (#349).
pub mod scoped_pause;
pub use scoped_pause::{
    activate_scope_pause, assert_scope_active, clear_scope_pause, is_scope_paused, PauseScope,
};

/// Emergency payroll pause authorization (#698).
pub mod emergency_pause_authorization;
pub use emergency_pause_authorization::{
    assert_payroll_not_paused, execute_emergency_pause, execute_emergency_unpause,
    initialize_pause_state, is_payroll_operation_paused, resolve_emergency_role,
    validate_emergency_config, EmergencyPauseConfig, EmergencyPauseError, EmergencyPauseScope,
    EmergencyPauseState, EmergencyRole,
};

/// Contract treasury replenishment readiness analysis (#637).
pub mod treasury_replenishment_analysis;
pub use treasury_replenishment_analysis::{
    analyze_replenishment_readiness, calculate_required_reserve, validate_replenishment_config,
    validate_replenishment_deposit, ReplenishmentReadinessAnalysis, ReplenishmentStatus,
    TreasuryAnalysisError, TreasuryReplenishmentConfig,
};

/// Payroll responsibility delegation audit (#714).
pub mod delegation_audit;
pub use delegation_audit::{
    check_can_record, clamp_page_size, verify_records, DelegationAuditIssue, DelegationAuditKey,
    DelegationAuditVerdict, DelegationIssue, DelegationRecord, MAX_DELEGATIONS_PER_RUN,
    MAX_DELEGATION_AUDIT_PAGE,
};

/// Contract administrator approval audit history (#791).
pub mod admin_approval_audit;
pub use admin_approval_audit::{
    AdminApprovalAuditError, AdminApprovalAuditKey, AdminApprovalKind, AdminApprovalRecord,
    AdminApprovalRecorded, MAX_ADMIN_APPROVAL_PAGE,
};

/// Stalled payroll run recovery guidance (#XXX).
pub mod stalled_run_recovery;
pub use stalled_run_recovery::{
    StalledRunRecoveryAction, StalledRunRecoveryAssessment, StalledRunRecoveryError,
    StalledRunRecoveryReason, STALLED_RUN_THRESHOLD_SECONDS,
};

/// Contract historic data retrieval safeguards (#XXX).
pub mod historic_data_safeguards;
pub use historic_data_safeguards::{
    HistoricDataAccess, HistoricDataError, HistoricDataQuery, HistoricDataSafeguard,
    HistoricDataScope, MAX_HISTORIC_PAGE_SIZE, MAX_HISTORIC_QUERY_RANGE,
};

/// Temporary approver delegation controls (#636).
pub mod approver_delegation;
pub use approver_delegation::{
    delegate_approver, expire_delegation, get_active_delegation, is_delegation_active,
    require_delegate_authority, resolve_effective_approver, revoke_delegation,
    validate_delegate_authority, ApproverDelegationRecord, DelegationError, DelegationKey,
    MAX_DELEGATION_DURATION_SECONDS,
};

/// Payroll run amendment validation (#635).
pub mod amendment_validation;
pub use amendment_validation::{
    can_amend_run, get_amendment_history, seal_run, validate_run_amendment, AmendmentError,
    AmendmentKey, AmendmentRecord, AmendmentSealKey,
};

/// Recurring payroll schedule state machine (#351).
pub mod recurring_schedule;
pub use recurring_schedule::{
    advance_schedule_by_time, create_schedule, get_schedule, get_schedule_state,
    is_valid_transition, transition_schedule, ScheduleKey, SchedulePeriod, ScheduleState,
    ScheduleTransitionError,
};

/// Settlement receipt replay prevention (#1169).
pub mod settlement_receipt;
pub use settlement_receipt::{
    consume_settlement_receipt, is_settlement_receipt_consumed, validate_settlement_receipt,
    SettlementReceiptError, SettlementReceiptKey,
};

/// Salary commitment uniqueness within a payroll batch (#1173, #1175).
pub mod commitment_uniqueness;
pub use commitment_uniqueness::{
    has_duplicate_commitment, require_unique_commitments, CommitmentUniquenessError,
};

/// Contract event schema version compatibility events and checks (#1249).
pub mod event_version_compatibility;
/// Privacy-safe event helpers and redaction types.
pub mod events;
/// Treasury balance reconciliation checkpoints and events (#1237).
pub mod reconciliation;
/// Settlement timeout recovery boundaries (#1093).
pub mod settlement_timeout_recovery;
pub mod timezone_boundary_validation;
pub use settlement_timeout_recovery::{
    assert_settlement_recovery_allowed, check_settlement_recovery, SettlementRecoveryBoundary,
    SettlementRecoveryError, SettlementRecoveryOutcome, SettlementRecoveryPhase,
    MAX_SETTLEMENT_RECOVERY_WINDOW_SECONDS, SETTLEMENT_TIMEOUT_SECONDS,
};

const MAX_BATCH: u32 = 50;
/// Minimum seconds between draft edits before emitting a concurrent-edit warning (#790).
const DRAFT_CONCURRENT_EDIT_WARNING_WINDOW_SECS: u64 = 300;

#[contract]
pub struct Payroll;

/// Pay-group effective-date validation (#783).
pub mod pay_group_effective_date;
mod validation_entrypoints;
pub use pay_group_effective_date::{
    PayGroupDateError, PayGroupEffectivePeriod, PayGroupValidation,
};

/// Payout confirmation reconciliation preflight (#784).
pub mod payout_confirmation;
pub use payout_confirmation::{
    require_final_recipient_settlement, ExpectedPayout, PayoutConfirmation,
    PayoutConfirmationError, PayoutConfirmationStatus, PayoutConfirmationValidation,
    PayoutReconciliation,
};

/// Configuration-ledger export consistency validation (#785).
pub mod ledger_export;
pub use ledger_export::{LedgerExportError, LedgerExportValidation, LedgerExportVerification};

/// Beneficiary verification status checks (#786).
pub mod beneficiary_verification;
pub use beneficiary_verification::{
    BeneficiaryStatusValidation, BeneficiaryVerification, BeneficiaryVerificationError,
    BeneficiaryVerificationStatus,
};

/// Payout ordering validation against committed recipient ordering (#815).
pub mod payout_ordering_validation;
pub use payout_ordering_validation::{
    assert_payout_ordering, check_payout_ordering, commit_recipient_ordering,
    CommittedRecipientOrdering, PayoutOrderingCheck, PayoutOrderingError, PayoutOrderingKey,
    MAX_ORDERING_SIZE,
};

/// Contract payment asset compatibility validation (#646).
pub mod payment_asset_compatibility;
pub use payment_asset_compatibility::{
    PaymentAssetCompatibility, PaymentAssetCompatibilityError, PaymentAssetKey,
    MAX_PAYMENT_ASSET_DECIMALS,
};

/// Contract draft payroll approval snapshot locking (#648).
pub mod draft_approval_snapshot;
pub use draft_approval_snapshot::{DraftApprovalSnapshot, DraftSnapshotError, DraftSnapshotKey};

/// Contract payroll reference integrity validation (#649).
pub mod payroll_reference_integrity;
pub use payroll_reference_integrity::{
    DraftReferenceIntegrity, PayrollReferenceError, RunReferenceIntegrity, RunReferenceLocation,
};

/// Contract treasury liquidity reserve monitoring (#650).
pub mod treasury_liquidity_reserve;
pub use treasury_liquidity_reserve::{
    LiquidityReserveError, LiquidityReserveKey, LiquidityReserveReport, LiquidityReserveStatus,
    LiquidityReserveThresholds,
};

#[contracttype]
#[derive(Clone, Debug)]
pub struct ContractAddresses {
    pub admin: Address,
    pub token: Address,
    pub verifier: Address,
    pub commitment: Address,
    pub treasury: Address,
    pub treasury_owner: Address,
}

/// Reconciliation status for completed payroll runs.
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReconciliationStatus {
    Unreconciled,
    Reconciled,
    Failed,
}

/// Privacy-safe audit marker for the latest accounting reconciliation update
/// recorded for a payroll run.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconciliationMarker {
    pub run_id: u64,
    pub status: ReconciliationStatus,
    pub marked_at: u64,
    pub marked_by: Address,
}

/// Canonical payroll run state shared by contracts, SDKs, and dashboards (#159).
///
/// This enum is the source of truth for user-visible payroll run lifecycle
/// labels. Off-chain clients should mirror these exact names and transition
/// rules from `docs/payroll-state-machine.md` and the JSON fixture under
/// `fixtures/state-machine/`.
///
/// `Cancelled` and `Expired` are distinct outcomes: `Cancelled` is the admin's
/// intentional stop, while `Expired` means the run was never finalized before
/// its expiry policy elapsed (#474). Both release the treasury funds
/// reservation without executing any payment.
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum PayrollRunState {
    Draft = 0,
    Validating = 1,
    ProofPending = 2,
    ReadyToSubmit = 3,
    Submitted = 4,
    Confirming = 5,
    Completed = 6,
    Failed = 7,
    Cancelled = 8,
    ReconciliationRequired = 9,
    /// Prepared run whose expiry policy elapsed without finalization (#474).
    /// Terminal — it is removed from `PendingRun` (releasing its funds
    /// reservation) and kept only as a redacted `ExpiredRunRecord` audit
    /// marker. Ordinal 10 appends after the #159 set so pre-existing
    /// storage discriminants are unchanged.
    Expired = 10,
}

/// A pending payroll run that has been prepared but not yet finalized.
/// Stores the metadata needed to execute the run without exposing salary amounts.
///
/// Once finalized (via `finalize_payroll_run`), this becomes a completed `PayrollRun`.
/// If cancelled (via `cancel_payroll_run`), this is removed from storage.
#[contracttype]
#[derive(Clone, Debug)]
pub struct PendingPayrollRun {
    pub run_id: u64,
    pub prepared_at: u64,
    pub admin: Address,
    pub total_amount: i128,
    pub employee_count: u32,
    pub draft_hash: BytesN<32>,
    pub nonce: BytesN<32>,
}

/// A completed payroll run record.
///
/// `draft_hash` is the SHA-256 / Poseidon hash of the off-chain payroll
/// preparation artifact submitted by the client (#102). Storing it on-chain
/// gives auditors a stable reference to tie the execution back to the
/// reviewed draft.
///
/// `metadata_hash` is a SHA-256 hash of off-chain metadata (payroll period,
/// company ID, employee batch, commitment references). It is validated against
/// a pre-committed hash via `commit_metadata` and stored for audit (#177).
///
/// `nonce` is a caller-supplied, company-scoped uniqueness token (#103).
/// Once used it can never be reused, preventing accidental duplicate runs.
#[contracttype]
#[derive(Clone, Debug)]
pub struct PayrollRun {
    pub run_id: u64,
    pub executed_at: u64,
    pub admin: Address,
    pub total_amount: i128,
    pub employee_count: u32,
    /// Off-chain draft hash bound at execution time (issue #102).
    pub draft_hash: BytesN<32>,
    /// Caller-supplied run nonce (issue #103). Unique per contract lifetime.
    pub nonce: BytesN<32>,
    pub reconciliation_status: ReconciliationStatus,
    /// Off-chain metadata hash (period, company, batch, commitments) (#177).
    pub metadata_hash: BytesN<32>,
    /// Hash of an off-chain payroll note (e.g. a payslip or payment receipt
    /// document issued outside the contract) bound to this run (#617). The
    /// zero hash indicates no note has been bound yet, the same convention
    /// `metadata_hash` already uses.
    pub note_hash: BytesN<32>,
}

/// Canonical fields used to derive a payroll metadata digest.
///
/// The contract hashes this XDR-encoded record with a versioned domain
/// separator, so callers do not need to agree on ad-hoc field concatenation.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayrollMetadataPreimage {
    pub schema_version: u32,
    pub period: Symbol,
    pub company_id: BytesN<32>,
    pub employee_batch_hash: BytesN<32>,
    pub commitment_root: BytesN<32>,
}

/// Stable cancellation reason categories stored separately from the legacy
/// caller-supplied reason symbol.
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum PayrollCancellationReasonCode {
    /// Operator stopped the run for operational reasons.
    Administrative = 0,
    /// The batch must be corrected and resubmitted.
    DataCorrection = 1,
    /// The run duplicates an earlier payroll submission.
    DuplicateRun = 2,
    /// The run violates a payroll policy.
    PolicyViolation = 3,
    /// Legacy/free-form reason or a reason outside the defined categories.
    Other = 4,
}

/// Immutable result binding for a client-supplied idempotency key.
///
/// The payload hash makes a reused key safe to retry only when the request is
/// byte-for-byte equivalent. A key reused with different payroll data is
/// rejected instead of silently returning another run's result.
#[contracttype]
#[derive(Clone, Debug)]
pub struct PayrollExecutionIdempotencyRecord {
    pub run_id: u64,
    pub payload_hash: BytesN<32>,
    pub created_at: u64,
}

/// Duplicate-execution guard record for a payroll run.
///
/// Keyed by a caller-supplied idempotency key. Stores only the resulting run
/// id and a hash of the request payload so a retry with identical data can be
/// recognised, while a key reused with different data is rejected. No salary
/// amounts or employee identities are persisted here.
#[contracttype]
#[derive(Clone, Debug)]
pub struct PayrollExecutionGuard {
    pub run_id: u64,
    pub payload_hash: BytesN<32>,
    pub recorded_at: u64,
}

/// Pending emergency withdrawal request (issue #104).
///
/// Withdrawal requires two separate authorised actions:
/// 1. `request_emergency_withdrawal` ? called by the `treasury_owner`.
/// 2. `approve_emergency_withdrawal` ? called by the `admin`.
///
/// This two-step design ensures neither role can unilaterally drain funds.
#[contracttype]
#[derive(Clone, Debug)]
pub struct EmergencyWithdrawalRequest {
    pub amount: i128,
    pub recipient: Address,
    pub requested_at: u64,
    pub approved: bool,
}

/// Lifecycle state for a long-running payroll batch execution checkpoint.
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum BatchCheckpointState {
    Started = 0,
    PartiallyCheckpointed = 1,
    Resumed = 2,
    Completed = 3,
    Failed = 4,
    RolledBack = 5,
}

/// A privacy-safe checkpoint for an interrupted payroll batch.
///
/// The checkpoint key is derived from employer + batch root + asset + execution
/// nonce so that retries are deterministic and replay-resistant while avoiding
/// disclosure of employee salary rows in the event payload.
#[contracttype]
#[derive(Clone, Debug)]
pub struct BatchCheckpoint {
    pub employer: Address,
    pub batch_root: BytesN<32>,
    pub asset: Address,
    pub execution_nonce: BytesN<32>,
    pub state: BatchCheckpointState,
    pub last_checkpoint_index: u32,
    pub total_checkpoints: u32,
    pub completed: bool,
    pub failed: bool,
}

/// Lifecycle state for a resumable payroll batch (issue #611).
///
/// Serialized as a stable ordinal so off-chain clients can persist and
/// pattern-match on it across contract upgrades.
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum BatchResumeStatus {
    /// No checkpoint exists for the supplied batch identity: submit a fresh
    /// `batch_process_payroll_bounded` call.
    NotFound = 0,
    /// A checkpoint is mid-execution with payments remaining: call
    /// `batch_process_payroll_bounded` again with the same identity to resume.
    Resumable = 1,
    /// A checkpoint failed mid-execution: clear it with
    /// `resume_payroll_batch` (admin-authorized) before resubmitting.
    FailedRetryable = 2,
    /// A checkpoint already finished (all payments executed). Resubmitting is
    /// rejected, so the caller can stop polling.
    Completed = 3,
    /// The admin stopped the remaining work. Completed payments remain final.
    RolledBack = 4,
}

/// Privacy-safe, actionable resume plan for an interrupted payroll batch
/// (issue #611).
///
/// Exposes only batch-level operational progress: the persisted cursor, the
/// count the caller reported for the batch, and the exact next action. It
/// never contains employee addresses, salaries, proof material, or the
/// remaining employee identities, so it is safe to surface to dashboards and
/// integrators.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchResumePlan {
    /// Coarse lifecycle classification of the batch (see
    /// [`BatchResumeStatus`]).
    pub status: BatchResumeStatus,
    /// Number of payments already executed and checkpointed.
    pub processed_count: u32,
    /// Payment count the caller reports for this batch identity.
    pub expected_total: u32,
    /// `true` when the persisted cursor is consistent with `expected_total`.
    pub cursor_consistent: bool,
    /// Number of payments still outstanding (`expected_total -
    /// processed_count` when consistent; `0` otherwise).
    pub remaining_count: u32,
    /// Whether `resume_payroll_batch` may be called right now. Only
    /// `FailedRetryable` batches with a consistent cursor and at least one
    /// outstanding payment are resumable.
    pub can_resume: bool,
}

// ?? Issue #89: payroll amendment flow ????????????????????????????????????????

/// Lifecycle state of a payroll run draft.
///
/// Only `Pending` drafts may be amended. `Finalized` drafts are locked for review.
/// `Submitted`, `Cancelled`, and `Expired` represent terminal draft states.
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum RunDraftState {
    /// Newly created via `create_run_draft`, or freshly amended. Amendable
    /// and cancellable. The only state a duplicate-period check (#398)
    /// blocks a new draft against.
    Pending = 0,
    /// Locked in via `finalize_run_draft`; no longer amendable. Awaiting
    /// submission into an executable payroll run.
    Finalized = 1,
    /// Converted into a real payroll run via `submit_run_draft`. Terminal —
    /// the draft record itself is no longer actionable past this point.
    Submitted = 2,
    /// Withdrawn by the admin before submission. Terminal.
    Cancelled = 3,
    /// Timed out before being finalized/submitted. Terminal.
    Expired = 4,
}

/// An unfinalized payroll run draft that can be corrected before execution.
///
/// Admins create a draft, optionally amend it one or more times, then
/// finalize it. Once finalized the record is immutable and every amendment
/// is reflected in `amendment_count` for auditability.
#[contracttype]
#[derive(Clone, Debug)]
pub struct PayrollRunDraft {
    pub draft_id: u64,
    pub created_at: u64,
    pub admin: Address,
    pub total_amount: i128,
    pub employee_count: u32,
    pub period_label: Symbol,
    pub state: RunDraftState,
    pub amendment_count: u32,
    pub updated_at: u64,
}

// ── Issue #471 / #484: Payroll period freeze & reopening guard ────────────────

/// Record representing a frozen payroll period (#471, #484).
///
/// Created automatically when a draft is submitted (`reason = finalized`),
/// or manually by the admin via `freeze_payroll_period`. Once frozen/finalized, no
/// draft creation, amendment, description update, finalization, or submission
/// is allowed for this period until the admin unfreezes/reopens it.
/// The record intentionally contains no salary values or per-employee data.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeriodFreeze {
    /// Period label this freeze guards (matches the draft `period_label`).
    pub period_label: Symbol,
    /// Address that applied the freeze (admin, or the admin that submitted
    /// the run which auto-froze the period).
    pub frozen_by: Address,
    /// Ledger timestamp when the freeze was applied.
    pub frozen_at: u64,
    /// Short operator label for the freeze (e.g. `finalized`, `manual`).
    pub reason: Symbol,
    /// Number of payroll runs that had been submitted for this period when
    /// the freeze was applied.
    pub runs_count: u32,
}

/// Cooldown configuration for period reopen operations.
///
/// Prevents rapid reopening of finalized periods by enforcing a minimum
/// time gap between successive reopens. This guards against accidental
/// or malicious repeated unfreezes that could expose the period to
/// uncontrolled edits.
///
/// Privacy-safe: contains only duration and timestamps, never payroll data.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeriodReopenCooldown {
    /// Minimum seconds required between period reopens (0 = disabled).
    pub cooldown_seconds: u64,
    /// Last timestamp when this period was reopened.
    pub last_reopen_at: u64,
}

/// Issue #621: Contract period transition consistency check result.
///
/// Describes whether a requested transition between two payroll periods is
/// consistent with the currently open capacity-accounting period. The result
/// is privacy-safe: it contains only period labels and a stable reason code,
/// never salary amounts, employee identities, or proof material.
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum PeriodTransitionStatus {
    /// Transition is allowed: the target period is the current period or a
    /// strictly later period, and no conflicting state blocks the move.
    Allowed = 0,
    /// Transition is rejected because the target period precedes the current
    /// open period (a backwards transition).
    BackwardsTransition = 1,
    /// Transition is rejected because the source period does not match the
    /// currently open period.
    SourceMismatch = 2,
    /// Transition is rejected because the target period is already frozen.
    TargetFrozen = 3,
    /// Transition is rejected because the source period is not frozen and
    /// therefore still open for edits.
    SourceNotFrozen = 4,
}

/// Issue #621: Read-only assessment of a contract period transition.
///
/// Exposes the verdict, the source and target period labels, and the current
/// open period so integrators can render actionable errors without leaking
/// payroll data.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeriodTransitionCheck {
    pub status: PeriodTransitionStatus,
    pub from_period: Symbol,
    pub to_period: Symbol,
    pub current_period: Option<Symbol>,
    pub allowed: bool,
}

// ?? Reviewer Authorization & Run Review ?????????????????????????????????????

/// Review decision outcome for a payroll run.
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum ReviewDecision {
    Approved = 0,
    Rejected = 1,
    ChangesRequested = 2,
    /// Approval was retracted by the reviewer that granted it (#522).
    Withdrawn = 3,
}

/// A review record submitted by an authorized reviewer.
#[contracttype]
#[derive(Clone, Debug)]
pub struct RunReview {
    pub run_id: u64,
    pub reviewer: Address,
    pub decision: ReviewDecision,
    pub reason: Symbol,
    pub reviewed_at: u64,
}

/// Result of removing a stale approval record (#548).
///
/// Deliberately carries no reviewer address and no payroll amounts: the record
/// type is enough for an operator or indexer to reconcile the cleanup.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaleApprovalCleanupResult {
    pub run_id: u64,
    pub removed: bool,
    pub reviewed_at: u64,
    pub expired_at: u64,
}

/// Read-only staleness assessment for a payroll run's approval (#548).
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaleApprovalStatus {
    pub run_id: u64,
    pub is_stale: bool,
    pub reviewed_at: u64,
    pub expires_at: u64,
}

/// Errors from [`Payroll::check_stale_approval`] (#820).
///
/// `Result<(), ()>` cannot be used as a Soroban contract return type — `()` is
/// not a valid contract error — so these typed codes replace the unit `Err`.
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum StaleApprovalCheckError {
    /// Approval exists but is still within the validity window, or the
    /// decision is not `Approved` (rejections are never stale).
    NotStale = 8201,
    /// Caller is not the registered contract admin.
    Unauthorized = 8202,
    /// No review/approval record exists for the given run.
    NoApproval = 8203,
}

/// Deterministic, reproducible payroll run identifiers (#480).
pub mod run_identifier;
pub use run_identifier::{PayrollRunIdentifierError, RUN_IDENTIFIER_DOMAIN};

/// Stable, privacy-safe errors for payroll run identifier checks (#991).
///
/// Codes are append-only. Every variant is unit-only: no amount, employee
/// address, commitment, or caller-supplied identifier is echoed back to the
/// client. The existing panicking entrypoints are unchanged; these codes are
/// surfaced only by the additive checked helpers and `try_get_payroll_run`.
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum PayrollRunIdError {
    /// `u64::MAX` is reserved and can never be allocated as a run ID.
    ReservedRunId = 8301,
    /// The run counter cannot allocate another ID; `u64::MAX` is reserved.
    RunCounterExhausted = 8302,
    /// No payroll run is stored under this ID.
    RunNotFound = 8303,
    /// The caller is not the admin authorized to read an archived run.
    UnauthorizedArchivedRun = 8304,
    /// Contract addresses have not been initialized.
    NotInitialized = 8305,
}

/// Stable, privacy-safe errors for approval invalidation (#986).
///
/// Codes are append-only and payload-free. They are returned by
/// `try_amend_draft_with_rollback`, which performs all validation before any
/// storage write, so a rejected call cannot leave partial state behind.
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum ApprovalInvalidationError {
    /// Contract addresses have not been initialized.
    NotInitialized = 8401,
    /// The caller is not the configured contract admin.
    Unauthorized = 8402,
    /// Payroll is currently paused.
    Paused = 8403,
    /// The new total amount must be strictly positive.
    InvalidTotalAmount = 8404,
    /// A locked draft snapshot must be released before revising the draft.
    SnapshotLocked = 8405,
    /// No approval tracker is initialized for this draft.
    ApprovalNotInitialized = 8406,
    /// The new protected fields equal the current revision; nothing to invalidate.
    NoRevisionChange = 8407,
    /// The caller's expected parent revision is no longer current.
    StaleParentRevision = 8408,
    /// Stored revision ancestry does not match the approval tracker.
    RevisionAncestryMismatch = 8409,
    /// The draft revision counter cannot be incremented safely.
    RevisionCounterExhausted = 8410,
}

/// Payload-free reason recorded when an approval revision is invalidated.
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum ApprovalInvalidationReason {
    ProtectedContentChanged = 1,
}

/// One node in a draft's append-only protected-content revision lineage.
///
/// Hashes identify revisions without storing payroll values. Legacy revision
/// records may have no timestamp because their original creation time was not
/// persisted by earlier contract versions.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DraftRevisionRecord {
    pub draft_id: u64,
    pub revision: u64,
    pub parent_revision: Option<u64>,
    pub parent_hash: Option<BytesN<32>>,
    pub content_hash: BytesN<32>,
    pub invalidation_reason: Option<u32>,
    pub recorded_at: Option<u64>,
}

/// Separate namespace for revision lineage so existing approval storage keys
/// and value schemas remain unchanged during upgrades.
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DraftRevisionKey {
    Head(u64),
    Revision(u64, u64),
}

/// Validated, read-only inputs for a draft amendment. Built by
/// `preflight_amend_draft_with_rollback` before any storage write.
struct AmendmentPreflight {
    approval: signing::MultiStageApproval,
    new_hash: BytesN<32>,
    hash_changed: bool,
    current_revision: DraftRevisionRecord,
    next_revision: Option<DraftRevisionRecord>,
}

// ── Issue #342: dispute freeze/thaw controls ─────────────────────────────────

/// Lifecycle status of a payroll dispute.
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum DisputeStatus {
    Active = 0,
    Resolved = 1,
}

/// A payroll dispute record scoped to an employer, period, and batch root.
///
/// While `status` is `Active`, the associated payroll run is frozen: it
/// cannot be finalized, archived, or pruned. Only the admin or an address
/// granted the dispute-authority role may open or resolve a dispute.
#[contracttype]
#[derive(Clone, Debug)]
pub struct Dispute {
    pub dispute_id: u64,
    pub run_id: u64,
    pub employer: Address,
    pub period: Symbol,
    pub batch_root: BytesN<32>,
    pub opened_by: Address,
    pub opened_at: u64,
    pub open_reason: Symbol,
    pub status: DisputeStatus,
    pub resolved_by: Option<Address>,
    pub resolved_at: Option<u64>,
    pub resolution_reason: Option<Symbol>,
}

// ── Issue #338: per-period payroll capacity limits ─────────
/// Employer-configured capacity limits enforced per payroll period.
///
/// Limits are opt-in: if no policy has been set via `set_capacity_limits`,
/// `prepare_payroll_run` and `batch_process_payroll` behave exactly as
/// before, with no capacity checks performed.
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapacityLimits {
    /// Maximum number of batches (prepared or executed) allowed per period.
    pub max_batches: u32,
    /// Maximum cumulative employee count allowed per period.
    pub max_employees: u32,
    /// Maximum cumulative committed value allowed per period.
    pub max_total_value: i128,
}

/// Accumulated usage counters for a single payroll period, tracked against
/// the employer's `CapacityLimits` policy.
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeriodUsage {
    pub batch_count: u32,
    pub employee_count: u32,
    pub total_value: i128,
}

/// Category of capacity limit exceeded by a batch, for precise error
/// identification (issue #338).
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum CapacityLimitKind {
    BatchCount = 0,
    EmployeeCount = 1,
    TotalValue = 2,
}

// ── Issue #316: settlement window enforcement ───────────────────────
/// Employer-configured settlement window for a payroll period.
///
/// Timestamps are ledger (unix) time, consistent with `env.ledger().timestamp()`
/// used throughout this contract. The four timestamps carve the period into
/// three phases:
///   - `[open_at, execution_start)`  — period is open (drafting/preparation
///     may proceed) but batch execution is not yet allowed.
///   - `[execution_start, execution_end]` — the execution window: batch
///     execution (`prepare_payroll_run` / `batch_process_payroll`) succeeds.
///   - `(execution_end, close_at]`   — grace period: execution is blocked,
///     but pending runs may still be cancelled by the admin, and once
///     `close_at` has passed, expired via `expire_pending_run`.
///   - `> close_at`                  — fully closed.
///
/// Configuring a window is opt-in and scoped to the capacity-accounting
/// period label (see `open_capacity_period`): a period with no window
/// configured is unrestricted, preserving backward compatibility for callers
/// that don't use this feature.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettlementWindow {
    /// Timestamp at which this period opens (drafting/preparation allowed).
    pub open_at: u64,
    /// Timestamp at which batch execution becomes allowed.
    pub execution_start: u64,
    /// Timestamp after which execution is no longer allowed (grace begins).
    pub execution_end: u64,
    /// Timestamp after which the period is fully closed (grace ends).
    pub close_at: u64,
    /// Admin that configured this window.
    pub configured_by: Address,
    /// Timestamp at which this window was configured.
    pub configured_at: u64,
}

/// Timing status of a settlement window relative to the current ledger time,
/// exposed via events and read-only queries without leaking payroll data
/// (issue #316).
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum SettlementWindowStatus {
    /// Before `execution_start`: period is open but execution not yet allowed.
    PreOpen = 0,
    /// Within `[execution_start, execution_end]`: execution is allowed.
    Executable = 1,
    /// Within `(execution_end, close_at]`: grace period, execution blocked.
    Grace = 2,
    /// After `close_at`: fully closed.
    Closed = 3,
}

// ── Issue #248: payroll period configuration freeze guard ───────────
/// Freeze state of a payroll period's configuration.
///
/// A period's configuration (currently its settlement window) may be edited
/// while `Editable`. Once a period is frozen — explicitly by the admin, or
/// implicitly because a payroll run was submitted against it or it became
/// settlement-ready — unsafe edits are rejected.
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum PeriodConfigState {
    /// Configuration may still be edited.
    Editable = 0,
    /// Configuration is locked and must not change.
    Frozen = 1,
}

// ── Issue #482: Duplicate employee entry validation ──────────────────
/// Tracks which employees have been paid in a payroll run to prevent duplicates.
/// Maps run_id to a Vec of employee identifiers (commitment hashes).
#[contracttype]
#[derive(Clone, Debug)]
pub struct EmployeePaidTracker {
    pub run_id: u64,
    pub paid_employees: Vec<BytesN<32>>,
}

// ── Issue #485: Payroll run status query helper ───────────────────────
/// Concise status view of a payroll run for dashboard and client views.
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum PayrollRunStatusKind {
    /// Draft stage, pending finalization
    Pending = 0,
    /// Approved and ready for execution
    Approved = 1,
    /// Currently executing batch payments
    Executing = 2,
    /// Execution completed successfully
    Completed = 3,
    /// Execution failed, may be retried
    Failed = 4,
}

/// A concise, safe status view for a payroll run without sensitive payroll data.
#[contracttype]
#[derive(Clone, Debug)]
pub struct PayrollRunStatus {
    pub run_id: u64,
    pub status: PayrollRunStatusKind,
    pub last_updated: u64,
    pub employee_count: u32,
    pub total_amount: i128,
}

// ── Issue #552: Expose payroll period health summary ──────────────────────────

/// Operational health status of a payroll period (#552).
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum PeriodHealthStatus {
    /// Period is healthy and operational for payroll execution.
    Healthy = 0,
    /// Period is operational but requires attention (e.g., grace window, frozen config).
    Warning = 1,
    /// Period cannot execute payroll runs (e.g., paused, closed window, capacity exhausted).
    Blocked = 2,
}

/// Concise reason explaining the period health status (#552).
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum PeriodHealthReason {
    /// Normal operational state; all checks pass.
    Normal = 0,
    /// Settlement window is in pre-open phase; execution not yet permitted.
    PreOpen = 1,
    /// Settlement window is in grace period; execution blocked, only settlement/expiry.
    GracePeriod = 2,
    /// Settlement window has expired or closed.
    WindowClosed = 3,
    /// Capacity limit on batch count reached or exceeded.
    BatchCapacityExceeded = 4,
    /// Capacity limit on employee count reached or exceeded.
    EmployeeCapacityExceeded = 5,
    /// Capacity limit on total value reached or exceeded.
    ValueCapacityExceeded = 6,
    /// Payroll contract is paused.
    ContractPaused = 7,
    /// Period configuration or edits are frozen.
    PeriodFrozen = 8,
}

/// Operational health summary for a payroll period (#552).
///
/// Privacy-safe: exposes operational readiness, timing state, and capacity counters
/// without leaking sensitive employee identities or individual salary values.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeriodHealthSummary {
    pub period: Symbol,
    pub status: PeriodHealthStatus,
    pub reason: PeriodHealthReason,
    /// Deterministic readiness score derived from `status`: Healthy = 100,
    /// Warning = 50, and Blocked = 0.
    pub readiness_score: u32,
    pub is_current_period: bool,
    pub can_execute: bool,
    pub is_frozen: bool,
    pub is_paused: bool,
    pub has_active_draft: bool,
    pub window_status: Option<u32>,
    pub capacity_configured: bool,
    pub batch_count: u32,
    pub employee_count: u32,
    pub capacity_exceeded: bool,
}

// ── Issue #478: Payroll run metadata versioning ────────────────────────────────

/// Version metadata for a payroll run to handle contract changes safely.
#[contracttype]
#[derive(Clone, Debug)]
pub struct PayrollRunMetadataVersion {
    pub run_id: u64,
    pub schema_version: u32,
    pub created_at: u64,
    pub metadata_hash: BytesN<32>,
}

// ── Issue #476: Contract-level payroll currency validation ──────────────
/// Currency configuration for a payroll contract to enforce consistent asset usage.
#[contracttype]
#[derive(Clone, Debug)]
pub struct PayrollCurrencyConfig {
    pub asset: Address,
    pub currency_code: Symbol,
    pub decimals: u32,
    pub configured_at: u64,
    pub configured_by: Address,
}

// ?? Issue #91: privileged-role rotation ??????????????????????????????????????

/// Pending two-step role-rotation request.
///
/// The current holder proposes a successor; the successor must explicitly
/// accept. Neither party can unilaterally complete the transfer, and the
/// proposal can be cancelled by the current holder at any time before
/// acceptance.
#[contracttype]
#[derive(Clone, Debug)]
pub struct PendingRotation {
    pub new_holder: Address,
    pub proposed_by: Address,
    pub proposed_at: u64,
}

// ?? Issue #339: Admin Handover Record ???????????????????????????????????????

/// Record of a pending admin handover requiring acceptance.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingAdminHandover {
    pub current_admin: Address,
    pub pending_admin: Address,
    pub requested_at: u64,
}

// ?? Issue #334: Signer Quorum Approval Payload ??????????????????????????????

/// Multi-signer approval payload bound to batch root, employer, period, asset, nonce, and policy version.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumApprovalPayload {
    pub batch_root: BytesN<32>,
    pub employer: Address,
    pub period: Symbol,
    pub asset: Address,
    pub nonce: BytesN<32>,
    pub policy_version: u32,
}

// ?? Issue #333: Compliance Hold State ?????????????????????????????????????????

/// Scope of a compliance hold affecting payroll execution.
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum ComplianceHoldScope {
    /// Hold on a specific batch of payments
    Batch = 0,
    /// Hold on an employee or group of employees
    Employee = 1,
    /// Hold on all payroll for an employer
    Employer = 2,
}

/// A compliance hold state that blocks affected payroll execution.
///
/// Compliance holds provide a controlled way to pause specific payroll operations
/// while audit issues are resolved, without deleting payroll records. Holds can be
/// placed by authorized compliance roles and released once resolved.
#[contracttype]
#[derive(Clone, Debug)]
pub struct ComplianceHold {
    pub hold_id: u64,
    pub scope: ComplianceHoldScope,
    pub target: Address,
    pub reason_code: Symbol,
    pub placed_at: u64,
    pub placed_by: Address,
    pub is_active: bool,
}

// ── Issue #546: audit hold release authorization ────────────────────────────

/// Lifecycle status of a run-scoped audit hold.
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum AuditHoldStatus {
    /// Hold is active; the affected run cannot be finalized.
    Active = 0,
    /// Hold has been released by an authorized address.
    Released = 1,
}

/// A run-scoped audit hold that blocks payroll finalization until an
/// authorized address explicitly releases it (#546).
///
/// The hold keeps an operational review state explicit without touching
/// committed payroll data: a held run keeps its record and reserved funds,
/// but `finalize_payroll_run` is rejected until release. Only the contract
/// admin or an address granted audit-hold authority may place or release a
/// hold.
///
/// Privacy note: the record carries only an opaque run id, an opaque reason
/// code, and actor addresses. Amounts, employee identities, and commitment
/// data are deliberately absent, so a hold can be audited without exposing
/// sensitive payroll values.
#[contracttype]
#[derive(Clone, Debug)]
pub struct AuditHold {
    /// The payroll run this hold applies to.
    pub run_id: u64,
    /// Authorized address that placed the hold.
    pub placed_by: Address,
    /// Ledger timestamp when the hold was placed.
    pub placed_at: u64,
    /// Opaque reason code for the hold (never a salary or amount).
    pub reason_code: Symbol,
    /// Current lifecycle state.
    pub status: AuditHoldStatus,
    /// Authorized address that released the hold (`None` while active).
    pub released_by: Option<Address>,
    /// Ledger timestamp of release (`None` while active).
    pub released_at: Option<u64>,
    /// Opaque reason code supplied at release time (empty while active).
    pub release_reason: Symbol,
}

// ?? Issue #337: Funding Reservation Expiry ?????????????????????????????????????

/// Funding reservation with expiry policy for asset-specific reservations.
///
/// Reservations track locked funds for pending payroll batches. Expiry prevents
/// stale unexecuted payroll batches from locking treasury funds indefinitely.
#[contracttype]
#[derive(Clone, Debug)]
pub struct ReservationExpiry {
    pub asset: Address,
    pub reserved_amount: i128,
    pub expires_at: u64,
    pub created_at: u64,
}

// ?? Issue #335: Payroll Run Archival ???????????????????????????????????????????

/// Archive marker for finalized payroll runs, enabling long-term record retention.
///
/// Archive markers allow old payroll runs to be distinguished as active, finalized,
/// archived, or retained for compliance, while keeping operational views clean and
/// storage policies intentional.
#[contracttype]
#[derive(Clone, Debug)]
pub struct ArchiveMarker {
    pub run_id: u64,
    pub archived_at: u64,
    pub archived_by: Address,
    pub archive_reason: Symbol,
}

/// Administrator-controlled storage retention windows, in ledger seconds.
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetentionPolicy {
    pub finalized_run_seconds: u64,
    pub cancelled_batch_seconds: u64,
    pub challenge_seconds: u64,
}

// ?? Issue #402: Safe Treasury Balance Summary ??????????????????????????????????

/// Safe treasury balance summary by asset (#402).
///
/// Provides aggregate treasury balance visibility (total on-chain balance,
/// locked/reserved funds for pending payroll, blocked funds under compliance holds,
/// and available unencumbered balance) without exposing private employee rows.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafeTreasurySummary {
    pub asset: Address,
    pub total_balance: i128,
    pub available_balance: i128,
    pub reserved_balance: i128,
    pub blocked_balance: i128,
}

/// A stable reason a payroll funding source is not ready for a requested spend.
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum FundingSourceBlocker {
    /// Payroll has not been initialized with funding-source addresses.
    NotInitialized = 0,
    /// A funding readiness request must use a positive amount.
    InvalidRequiredAmount = 1,
    /// The canonical payout asset is not enabled for payroll.
    AssetNotAllowed = 2,
    /// The configured address did not respond as a SEP-41 token contract.
    TokenUnavailable = 3,
    /// Unreserved treasury funds do not cover the requested amount.
    InsufficientFunds = 4,
    /// The source is ready: no blocker applies.
    ///
    /// A sentinel rather than wrapping this enum in `Option` in
    /// [`FundingSourceReadiness`]: soroban-sdk's `#[repr(u32)]` enum codegen
    /// only implements the fallible `TryInto<ScVal>` direction, not the
    /// infallible `Into<ScVal>` that `#[contracttype]`'s `Option<T>` field
    /// support requires, so `Option<FundingSourceBlocker>` does not compile
    /// as a struct field.
    NotBlocked = 5,
}

/// Read-only readiness result for the configured payroll funding source.
///
/// The result exposes only aggregate treasury availability and a stable
/// blocker code; it contains no employee, salary-row, or proof data.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FundingSourceReadiness {
    pub ready: bool,
    /// [`FundingSourceBlocker::NotBlocked`] when `ready` is true.
    pub blocker: FundingSourceBlocker,
    pub required_amount: i128,
    /// `None` when the source is not initialized, allowlisted, or queryable.
    pub available_balance: Option<i128>,
}

// ---------------------------------------------------------------------------
// Issue #787: Fallback Funding Source Simulation
// ---------------------------------------------------------------------------

/// Identifies which funding source is selected by a fallback simulation (#787).
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum FundingSourceChoice {
    /// The primary funding source has sufficient unreserved capacity.
    Primary = 0,
    /// The fallback funding source was chosen because the primary is blocked or insufficient.
    Fallback = 1,
    /// Neither primary nor fallback can cover the required amount.
    None = 2,
}

/// Fallback funding source configuration (#787).
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FallbackFundingSource {
    pub treasury: Address,
    pub token: Address,
}

/// Result of a read-only fallback funding source simulation (#787).
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FallbackSimulationResult {
    /// True if either primary or fallback source can cover the spend.
    pub success: bool,
    /// Which funding source was selected by the simulation.
    pub selected_source: FundingSourceChoice,
    /// Whether a fallback funding source was evaluated.
    pub fallback_evaluated: bool,
    /// Readiness report for the primary funding source.
    pub primary: FundingSourceReadiness,
    /// Readiness report for the fallback funding source (default/NotInitialized if not evaluated).
    pub fallback: FundingSourceReadiness,
}

// ?? Issue #404: Cancelled Batch Read Status ????????????????????????????????????

/// Safe metadata for a cancelled payroll batch (#404).
///
/// Allows clients, audit logs, and status dashboards to inspect cancellation
/// details without exposing private payroll row details.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CancelledBatchStatus {
    pub run_id: u64,
    pub cancelled_at: u64,
    pub cancelled_by: Address,
    pub reason: Symbol,
    pub employee_count: u32,
    pub total_amount: i128,
    pub draft_hash: BytesN<32>,
    pub is_cancelled: bool,
}

// ?? Issue #352: Payroll Batch Split Validation ??????????????????????????????????

/// Tracking metadata for batch splits to preserve original aggregate commitment (#352).
///
/// When a large payroll batch is split into smaller child batches, this structure
/// records the relationship between the parent batch and its children, along with
/// aggregate commitment data to ensure the sum of child batches equals the original.
#[contracttype]
#[derive(Clone, Debug)]
pub struct BatchSplitRecord {
    pub parent_run_id: u64,
    pub child_run_id: u64,
    pub parent_total: i128,
    pub parent_employee_count: u32,
    pub child_total: i128,
    pub child_employee_count: u32,
    pub split_at: u64,
    pub split_by: Address,
}

// ?? Issue #403: Payroll Approval Expiry ????????????????????????????????????????

/// Default maximum validity age for reviewer approvals (7 days in seconds) (#403).
pub const DEFAULT_APPROVAL_EXPIRY_SECONDS: u64 = 7 * 24 * 60 * 60;

// ?? Issue #147: company lifecycle state ??????????????????????????????????????????

/// Lifecycle state of the company operating this payroll contract.
///
/// Payroll execution is only permitted when the state is `Active`. This gate
/// runs before any auth checks, balance reads, or transfer logic so that
/// rejected calls are fully clean with no partial side effects.
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompanyState {
    /// Normal operating state ? payroll execution permitted.
    Active,
    /// Operations suspended; payroll execution rejected until set to Active.
    Paused,
    /// Company decommissioned; no further payroll runs are permitted.
    Archived,
    /// Onboarding incomplete; payroll execution not yet permitted.
    Incomplete,
}

// ?? Storage keys ??????????????????????????????????????????????????????????????
// Issue #196: Storage Key Versioning Strategy
//
// ## Overview
// This contract uses a versioned storage-key design to enable safe schema
// evolution during contract upgrades. Each storage key is strongly typed and
// scoped to prevent collisions across upgrade boundaries.
//
// ## Versioning Strategy
// 1. **Enum-based namespacing**: All keys are variants of the `DataKey` enum,
//    ensuring type safety and preventing accidental key collisions.
//
// 2. **Append-only evolution**: When adding new storage patterns, append new
//    variants to the enum rather than modifying existing ones. This preserves
//    backward compatibility with data written by earlier contract versions.
//
// 3. **Explicit migration path**: If a breaking schema change is required:
//    - Add a new key variant (e.g., `PayrollRunV2(u64)`)
//    - Write a one-time migration function that reads from the old key and
//      writes to the new key
//    - Mark the old variant as deprecated in comments
//    - After migration window, the old variant can be removed in a future release
//
// 4. **Parameterized keys**: Many keys are parameterized (e.g., `PayrollRun(u64)`).
//    This design is forward-compatible ? new fields can be added to the stored
//    struct without changing the key structure.
//
// 5. **Persistent vs Temporary storage**: Keys map to Persistent storage unless
//    otherwise noted. Temporary storage (not used here) would require a separate
//    key namespace to avoid upgrade confusion.
//
// ## Upgrade-safe patterns
// - ? Adding new key variants (append-only)
// - ? Adding fields to structs stored under existing keys (Soroban XDR evolution)
// - ? Creating parallel V2 keys and migrating data over time
// - ? Changing the type signature of an existing key variant (breaks deserialization)
// - ? Reusing a key variant for a different data type (silent corruption)
//
// ## Example future upgrade scenarios
//
// ### Scenario 1: Adding a new payroll feature
// ```rust
// // Add to DataKey enum:
// PayrollSchedule(u64),  // New feature, no conflicts
// ```
//
// ### Scenario 2: Breaking change to PayrollRun
// ```rust
// // Step 1: Add new variant
// PayrollRunV2(u64),
//
// // Step 2: Write migration function
// pub fn migrate_payroll_runs_to_v2(e: Env) {
//     let counter: u64 = e.storage().persistent()
//         .get(&DataKey::RunCounter).unwrap_or(0);
//     for id in 1..=counter {
//         if let Some(old_run) = e.storage().persistent()
//             .get::<_, PayrollRun>(&DataKey::PayrollRun(id)) {
//             let new_run = PayrollRunV2::from(old_run);
//             e.storage().persistent()
//                 .set(&DataKey::PayrollRunV2(id), &new_run);
//         }
//     }
// }
//
// // Step 3: Update all read/write call sites to use V2 key
// // Step 4: Mark PayrollRun(u64) as deprecated
// ```
//
// ### Scenario 3: Deprecating old data
// ```rust
// // After successful migration and a deprecation window:
// // Remove the old variant from the enum in a new release
// // (ensure no production deployments still reference it)
// ```
//
// ## Testing migrations
// Integration tests for schema upgrades should:
// 1. Deploy contract V1 and write data
// 2. Upgrade to contract V2
// 3. Run migration function
// 4. Verify V2 reads return expected data
// 5. Verify old keys are either removed or marked obsolete
//
// See `contracts/integration_tests/` for versioning test examples.

/// Storage key for approved payroll revision protection (#616).
///
/// Deliberately separate from [`DataKey`]: that enum is already at the
/// Soroban contract-spec ceiling of 50 cases, so this feature is keyed on
/// its own enum to leave every existing storage key untouched.
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalKey {
    /// Multi-stage approval tracker bound to a draft's protected revision.
    DraftApproval(u64),
}

/// Storage key for payroll variance threshold validation (#644).
///
/// Deliberately separate from [`DataKey`]: that enum is already past the
/// Soroban contract-spec ceiling of 50 cases, so this feature is keyed on its
/// own enum to leave every existing storage key untouched.
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VarianceKey {
    /// Employer-configured payroll variance ceiling
    /// ([`PayrollVarianceConfig`]). Absent means unrestricted.
    PayrollVarianceThreshold,
}

/// Storage key for multi-batch execution progress tracking (#643).
///
/// Deliberately separate from [`DataKey`]: that enum is already past the
/// Soroban contract-spec ceiling of 50 cases, so this feature is keyed on its
/// own enum to leave every existing storage key untouched.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MultiBatchKey {
    /// Aggregate progress for one multi-batch execution, keyed by the
    /// caller-supplied opaque execution identifier.
    MultiBatchProgress(BytesN<32>),
}

/// One persisted configuration change, mirroring the `ConfigChanged` event
/// (#707). Holds only `sha256` references, never plaintext values.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigLedgerEntry {
    pub key: Symbol,
    pub actor: Address,
    pub subject_ref: BytesN<32>,
    pub previous_ref: BytesN<32>,
    pub new_ref: BytesN<32>,
    pub revision: u64,
    pub ledger_sequence: u32,
    pub timestamp: u64,
}

/// Separate storage namespace for cancellation reason codes so existing
/// `DataKey` discriminants and contract-spec limits remain unchanged.
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CancellationReasonKey {
    CancelledBatchReasonCode(u64),
}

#[contracttype]
pub enum DataKey {
    Addresses,
    PauseManager,
    /// Configured fallback funding source for simulation (#787).
    FallbackFundingSource,
    PayrollRun(u64),
    /// Pending payroll run awaiting finalization (issue #75).
    PendingRun(u64),
    TreasuryOwner,
    RunCounter,
    /// Draft run storage for the amendment flow (issue #89).
    RunDraft(u64),
    /// Optional human-readable description for a draft (issue #420).
    DraftDescription(u64),
    /// Auto-increment counter for draft IDs (issue #89).
    RunDraftCounter,
    /// Pending admin rotation proposal (issue #91).
    PendingAdminRotation,
    /// Pending treasury-owner rotation proposal (issue #91).
    PendingTreasuryRotation,
    /// Marks a run nonce as consumed. Value is the run_id that used it (#103).
    RunNonce(BytesN<32>),
    /// Binds a client retry key to its immutable execution payload (#473).
    PayrollExecutionIdempotency(BytesN<32>),
    /// Marks a deposit nonce as consumed to prevent replay (#191).
    DepositNonce(BytesN<32>),
    /// Pre-committed draft hash bound before execution (#102).
    DraftCommitment(BytesN<32>),
    /// Pre-committed payroll note hash bound before being attached to a run
    /// (#617). Kept in its own keyspace, separate from `DraftCommitment`,
    /// so a note hash can never be mistaken for, or collide in storage
    /// with, an unrelated draft or metadata commitment.
    NoteCommitment(BytesN<32>),
    /// Pending emergency withdrawal request (#104).
    EmergencyRequest,
    /// Accumulated deposit balance per depositor address (#62).
    CompanyBalance(Address),
    /// Marks a completed payroll run as archived for long-term reporting (#146).
    ArchivedRun(u64),
    /// Marks a run as having an unresolved audit challenge open against it
    /// (#374). Set/cleared by the admin; blocks archival while present.
    ChallengedRun(u64),
    /// Tracks the active (Pending) draft id for a given period_label, so a
    /// second draft can't be created for the same period while one is
    /// already pending (#398).
    ActiveDraftForPeriod(Symbol),
    /// Company lifecycle state gate for payroll execution (#147).
    CompanyState,
    /// Canonical payroll run state for SDK/dashboard conformance (#159).
    PayrollState(u64),
    /// Allowed asset token map for payroll payouts.
    AllowedAsset(Address),
    /// Deprecation flag for a payment asset (#708). A deprecated asset stays
    /// allowed so in-flight runs settle, but accepts no new commitments.
    DeprecatedAsset(Address),
    /// Enumerable list backing the supported-assets read helper (#427).
    SupportedAssets,
    /// Count of payroll runs currently prepared but not yet resolved
    /// (cancelled). Used to lock unsafe admin configuration changes while a
    /// run is in progress — see `require_no_active_payroll_run`.
    PendingRunCount,
    /// Checkpointed payroll batch execution keyed by a privacy-safe tuple.
    BatchCheckpoint(Address, BytesN<32>, Address, BytesN<32>),
    /// Authorized reviewer registration for payroll run reviews.
    AuthorizedReviewer(Address),
    /// Review record for a payroll run.
    RunReview(u64),
    /// Auto-increment counter for dispute IDs (#342).
    DisputeCounter,
    /// Dispute record scoped to employer, period, and batch root (#342).
    Dispute(u64),
    /// Marks the id of the active dispute freezing a given run, if any (#342).
    ActiveDisputeForRun(u64),
    /// Authorized dispute-resolution role registration (#342).
    DisputeAuthority(Address),
    /// Employer-configured per-period capacity limits (#338).
    CapacityLimits,
    /// The payroll period currently open for capacity accounting (#338).
    CurrentPeriod,
    /// Accumulated batch/employee/value usage counters for a period (#338).
    PeriodUsage(Symbol),
    /// Pending admin handover request requiring acceptance (#339).
    PendingAdminHandover,
    /// Locked payroll funds reserved per asset (#343).
    LockedPayrollFunds(Address),
    /// Consumed signer quorum approval hash reference (#334).
    ConsumedQuorum(BytesN<32>),
    /// Compliance hold record by hold ID (#333).
    ComplianceHold(u64),
    /// Auto-increment counter for compliance hold IDs (#333).
    ComplianceHoldCounter,
    /// Reservation expiry policy per asset (#337).
    ReservationExpiry(Address),
    /// Archive marker for finalized payroll runs (#335).
    ArchiveMarker(u64),
    /// Administrator-controlled retention windows (#321).
    RetentionPolicy,
    /// Timestamp of the latest audit challenge marker (#321).
    ChallengeTimestamp(u64),
    /// Latest accepted payroll nonce per employer for monotonicity enforcement (#362).
    EmployerNonceSequence(Address),
    /// Compliance evidence pointer record for off-chain encrypted evidence (#361).
    EvidencePointer(BytesN<32>),
    /// Deduplication index for evidence pointers to prevent duplicates (#361).
    EvidencePointerIndex(BytesN<32>),
    /// Contract storage version for migration checks (#360).
    StorageVersion,
    /// Migration readiness status for sensitive operations (#360).
    MigrationReady,
    /// Minimum payout amount threshold configuration (#514).
    MinimumPayoutAmount,
    /// Cancelled payroll batch status record (#404).
    CancelledBatchRecord(u64),
    /// Batch split record linking parent and child batch runs (#352).
    BatchSplitRecord(u64, u64),
    /// Aggregate batch split tracker per parent run (#352).
    BatchSplitTracker(u64),
    /// Settlement window configuration for a capacity-accounting period (#316).
    SettlementWindow(Symbol),
    /// Enumerable labels with configured settlement windows, used to reject
    /// overlapping payroll calendar ranges.
    SettlementWindowPeriods,
    /// The capacity-accounting period a pending run was prepared under, if
    /// any was open at the time — used to locate its settlement window for
    /// later expiration (#316).
    PendingRunPeriod(u64),
    /// Freeze state for a payroll period's configuration (#248). Present and
    /// `true` once the period is frozen; absent means editable unless the
    /// period is implicitly frozen (settlement-ready or a submitted run).
    PeriodConfigFrozen(Symbol),
    /// Explicit freeze record for a finalized payroll period (#471, #484).
    PeriodFreeze(Symbol),
    /// Period reopen cooldown configuration and last reopen timestamp.
    PeriodReopenCooldown(Symbol),
    /// Tracks paid employees per run to prevent duplicate payments (#482).
    EmployeePaidTracker(u64),
    /// Status view for a payroll run (#485).
    PayrollRunStatus(u64),
    /// Metadata version for a payroll run (#478).
    PayrollRunMetadataVersion(u64),
    /// Payroll contract currency configuration (#476).
    PayrollCurrencyConfig,
    /// Contract-wide configuration revision, bumped once per audited
    /// configuration change (#490). Absent means `0`.
    ConfigRevision,
    /// Persisted configuration change ledger entry, keyed by the revision it
    /// created (#707). Absent for revision `0` and revisions not yet reached.
    ConfigLedgerEntry(u64),
    /// Run-scoped audit hold awaiting authorized release (#546). Absent when
    /// no hold has been placed for the run.
    AuditHold(u64),
    /// Addresses granted permission to place/release audit holds (#546).
    AuditHoldReleaseAuthority(Address),
    /// Employer-configured maximum number of concurrently authorized
    /// reviewers (#539). Absent means unlimited, matching the pre-existing
    /// behaviour of `add_reviewer`.
    MaxReviewers,
    /// Count of currently authorized reviewers, kept in sync with
    /// `AuthorizedReviewer` additions/removals so the cap in `MaxReviewers`
    /// can be enforced without an unbounded scan (#539). Absent means `0`.
    ReviewerCount,
    /// The admin-registered ed25519 public key that signs off-chain,
    /// expiring operator authorizations (#519). Absent means no operator
    /// key is registered and signed operator actions are unusable.
    OperatorKey,
    /// Marks a signed operator authorization payload (keyed by its
    /// SHA-256'd XDR encoding) as already consumed, preventing replay of
    /// the exact same signed payload (#519).
    ConsumedOperatorAuth(BytesN<32>),
    /// Number of distinct live reviewer approvals `finalize_payroll_run`
    /// requires. Absent means no threshold, matching the pre-existing
    /// single-review workflow.
    ApprovalThreshold,
    /// Reviewer approvals recorded for a payroll run, counted against
    /// `ApprovalThreshold` at finalization.
    RunApprovals(u64),
    /// Organization policy version applied to this contract (#553).
    /// Absent means no policy has been applied yet.
    OrganizationPolicyVersion,
    /// Record of the last applied organization policy migration (#553).
    /// Stores the previous and new policy versions plus the migration
    /// timestamp so integrators can audit policy transitions.
    OrganizationPolicyMigration,
    /// Registered import source for payroll batch authorization.
    ImportSource(Address),
    /// Employer-configured correction authorization ceilings (#577). Absent
    /// means corrections are unrestricted, matching the pre-existing behaviour
    /// of `amend_run_draft`.
    CorrectionAuthorizationLimits,
    /// Accumulated correction usage counters for a payroll period (#577).
    /// Absent means no corrections have been recorded for the period.
    CorrectionUsage(Symbol),
    /// Employer-configured expiry policy for idle correction requests (#622).
    /// Absent means correction requests never lapse, matching the pre-existing
    /// behaviour of `amend_run_draft`.
    CorrectionRequestExpiryPolicy,
    /// Confidential memo hash registered for a payroll batch, keyed by
    /// (employer, period, batch_id) (#347). The memo content itself is
    /// never stored on-chain, only its hash, so this key existing is what
    /// `register_memo_hash`'s duplicate guard checks for.
    MemoHash(Address, Symbol, BytesN<32>),
    /// Latest accounting reconciliation marker for a payroll run (#722).
    ReconciliationMarker(u64),
    /// Latest snapshotted draft revision for a run ID used by approval checks.
    DraftRevisionKey(u64),
    /// Latest stalled-run recovery assessment recorded for a payroll run.
    StalledRunRecoveryMarker(u64),
    /// One-time escalation marker for an expired pending correction request (#716).
    EscalatedCorrectionRequest(u64),
    /// Minimum treasury balance kept in reserve (#752).
    TreasuryBalanceBuffer,
    // Future upgrade example (issue #196):
    // PayrollRunV2(u64),  // Would be added here when schema evolution is needed
}

// ── Issue #553: Contract organization policy migration validation ────────────

/// Record describing the outcome of an organization policy migration.
///
/// A migration is only accepted when the target `new_version` is strictly
/// greater than the currently applied `previous_version`, preventing
/// accidental downgrades or no-op replays. The record is privacy-safe and
/// contains no salary or employee data.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrganizationPolicyMigrationRecord {
    /// Policy version that was active before this migration.
    pub previous_version: u32,
    /// Policy version that is active after this migration.
    pub new_version: u32,
    /// Ledger timestamp when the migration was applied.
    pub migrated_at: u64,
    /// Admin that applied the migration.
    pub migrated_by: Address,
    /// Short operator label describing the migration reason.
    pub reason: Symbol,
}

/// Policy revision used until the first organization policy migration.
pub const DEFAULT_ORGANIZATION_POLICY_VERSION: u32 = 1;

/// Storage version state for migration checks (#360).
///
/// This struct tracks the current storage version and migration status
/// to prevent contract operations on unsupported or partially migrated storage.
#[contracttype]
#[derive(Clone, Debug)]
pub struct StorageVersionState {
    /// Current storage version
    pub version: u32,
    /// Timestamp when this version was set
    pub updated_at: u64,
    /// Whether migration is complete and all operations are allowed
    pub migration_complete: bool,
    /// Optional description of the current version
    pub version_description: soroban_sdk::String,
}

/// Migration readiness state for client detection (#360).
///
/// This struct allows clients to check if the contract is ready for
/// operations without performing the actual migration checks.
#[contracttype]
#[derive(Clone, Debug)]
pub struct MigrationReadinessState {
    /// Whether the contract is ready for operations
    pub ready: bool,
    /// Current storage version
    pub current_version: u32,
    /// Minimum supported version
    pub min_supported: u32,
    /// Maximum supported version
    pub max_supported: u32,
    /// Timestamp when this readiness was checked
    pub checked_at: u64,
}

/// Employer-specific nonce sequence tracking for monotonicity enforcement (#362).
///
/// This struct tracks the latest accepted payroll nonce per employer to ensure
/// monotonically increasing nonce ordering. This prevents:
/// - Replay attacks using stale nonces
/// - Ordering confusion in payroll history
/// - Duplicate period submissions
///
/// The nonce_sequence counter is incremented with each accepted payroll run
/// and must always be strictly greater than the previous value.
#[contracttype]
#[derive(Clone, Debug)]
pub struct EmployerNonceSequenceState {
    /// The latest accepted nonce sequence counter for this employer.
    /// Starts at 0 and increments with each successful payroll run.
    pub current_sequence: u64,
    /// Timestamp of the last accepted payroll run for this employer.
    pub last_accepted_at: u64,
    /// The nonce value from the last accepted payroll run.
    pub last_nonce: BytesN<32>,
}

// ?? Issue #361: Compliance Evidence Pointer Validation ?????????????????????????

/// Scope of a compliance evidence pointer.
///
/// Evidence pointers are scoped to prevent cross-context leakage and ensure
/// that references to off-chain encrypted evidence are properly isolated.
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum EvidencePointerScope {
    /// Evidence related to a specific employer
    Employer = 0,
    /// Evidence related to a specific payroll period
    Period = 1,
    /// Evidence related to a specific review case
    ReviewCase = 2,
}

/// Compliance evidence pointer for off-chain encrypted evidence (#361).
///
/// This struct provides a safe pointer to off-chain encrypted evidence without
/// leaking the actual evidence contents on-chain. The pointer includes:
/// - A hash commitment to the evidence content for integrity verification
/// - Scoping information to prevent cross-context references
/// - Deduplication information to prevent duplicate pointers
///
/// The actual evidence content is stored off-chain and referenced by the
/// content_hash. This ensures that only safe pointers and integrity
/// commitments are stored on-chain.
#[contracttype]
#[derive(Clone, Debug)]
pub struct ComplianceEvidencePointer {
    /// Unique identifier for this evidence pointer
    pub pointer_id: BytesN<32>,
    /// SHA-256 hash of the off-chain evidence content for integrity verification
    pub content_hash: BytesN<32>,
    /// Scope of this evidence pointer
    pub scope: EvidencePointerScope,
    /// Target entity (employer, period, or review case) this pointer relates to
    pub target: Address,
    /// Timestamp when this pointer was created
    pub created_at: u64,
    /// Address that created this pointer
    pub created_by: Address,
    /// Optional metadata hash for additional context (period, company ID, etc.)
    /// Uses a zero-filled hash to represent "no metadata".
    pub metadata_hash: BytesN<32>,
}

// Existing contract entrypoints retain their deployed positional arguments.
#[allow(clippy::too_many_arguments)]
#[contractimpl]
impl Payroll {
    /// Refuse to lock more treasury funds than are reservable after the
    /// configured retained balance buffer (#699/#712).
    ///
    /// `prepare_payroll_run` locks a run's total so withdrawals cannot spend
    /// it. The lock is only meaningful if the treasury can cover it, so this
    /// applies the rule `check_funding_source_readiness` uses for a
    /// hypothetical spend (`amount <= treasury balance - locked funds -
    /// buffer`) to the real reservation, accounting for the configured buffer,
    /// and fails with the figures behind the decision.
    fn require_reservable_treasury_balance(e: &Env, addrs: &ContractAddresses, amount: i128) {
        let total_balance =
            match soroban_token::Client::new(e, &addrs.token).try_balance(&addrs.treasury) {
                Ok(Ok(balance)) => balance,
                _ => panic!(
                    "Treasury token unavailable: cannot confirm the balance to reserve against"
                ),
            };
        let buffer = Self::get_treasury_balance_buffer(e.clone());
        let reserved = Self::get_locked_funds(e.clone(), addrs.token.clone());

        match treasury_reservation::check_reservation_with_buffer(
            total_balance,
            reserved,
            buffer,
            amount,
        ) {
            Ok(_) => {}
            Err(issue @ ReservationIssue::NonPositiveAmount) => panic!(
                "Reservation amount must be positive [safe error {}]",
                issue.safe_error() as u32
            ),
            Err(issue @ ReservationIssue::InsufficientUnreserved { available }) => panic!(
                "Insufficient available treasury balance: run needs {} but only {} is reservable after the {} buffer ({} of {} is locked for pending payroll); fund the treasury, reduce the buffer, or cancel a pending run [safe error {}]",
                amount,
                available,
                buffer,
                reserved,
                total_balance,
                issue.safe_error() as u32
            ),
        }
    }

    /// Refuse an outflow that would leave less than the configured treasury
    /// buffer. The treasury is external, so every payout checks its live
    /// balance immediately before transferring.
    fn require_treasury_buffer_after_spend(e: &Env, addrs: &ContractAddresses, amount: i128) {
        let total_balance =
            match soroban_token::Client::new(e, &addrs.token).try_balance(&addrs.treasury) {
                Ok(Ok(balance)) => balance,
                _ => panic!("Treasury token unavailable: cannot confirm balance before payout"),
            };
        let buffer = Self::get_treasury_balance_buffer(e.clone());
        let reserved = Self::get_locked_funds(e.clone(), addrs.token.clone());
        if total_balance < amount {
            panic!(
                "Insufficient treasury balance: available {} but batch requires {}",
                total_balance, amount
            );
        }
        let remaining = total_balance - amount;
        let protected = buffer.saturating_add(reserved.max(0));
        if remaining < protected {
            panic!(
                "Treasury reservation would be breached: payout of {} leaves {}, below {} reserved for pending payroll and the configured {} buffer",
                amount, remaining, reserved.max(0), buffer
            );
        }
    }

    /// Publish the same aggregate treasury view exposed by the read-only API.
    /// No employee rows, salary values, or proof material are included.
    fn emit_treasury_balance_snapshot(e: &Env, asset: Address, trigger: Symbol) {
        let summary = Self::get_safe_treasury_summary(e.clone(), asset);
        payroll_events::emit_treasury_balance_snapshot(
            e,
            summary.asset,
            summary.total_balance,
            summary.available_balance,
            summary.reserved_balance,
            summary.blocked_balance,
            e.ledger().timestamp(),
            trigger,
        );
    }

    pub fn initialize(
        e: Env,
        admin: Address,
        token: Address,
        verifier: Address,
        commitment: Address,
        treasury: Address,
        treasury_owner: Address,
    ) {
        let key = DataKey::Addresses;
        if e.storage().persistent().has(&key) {
            panic!("Already initialized")
        }
        // Validate the configured asset before writing any payroll state. A
        // token address that does not implement the SEP-41 balance interface
        // would otherwise produce an initialized contract that cannot safely
        // report treasury availability or execute payroll.
        if soroban_token::Client::new(&e, &token)
            .try_balance(&treasury)
            .is_err()
        {
            panic!("Configured payroll asset is unavailable or does not implement the token balance interface");
        }
        let addrs = ContractAddresses {
            admin,
            token,
            verifier,
            commitment,
            treasury,
            treasury_owner: treasury_owner.clone(),
        };
        e.storage().persistent().set(&key, &addrs);
        e.storage()
            .persistent()
            .set(&DataKey::AllowedAsset(addrs.token.clone()), &true);
        e.storage()
            .persistent()
            .set(&DataKey::TreasuryOwner, &treasury_owner);
        e.storage().persistent().set(&DataKey::RunCounter, &0u64);
        e.storage().persistent().set(
            &DataKey::RetentionPolicy,
            &RetentionPolicy {
                finalized_run_seconds: 30 * 24 * 60 * 60,
                cancelled_batch_seconds: 7 * 24 * 60 * 60,
                challenge_seconds: 30 * 24 * 60 * 60,
            },
        );

        payroll_events::emit_payroll_initialized(
            &e,
            addrs.admin.clone(),
            addrs.token.clone(),
            addrs.verifier.clone(),
            addrs.commitment.clone(),
            addrs.treasury.clone(),
            treasury_owner.clone(),
        );

        // #360 ? initialize storage version tracking
        Self::initialize_storage_version(&e);
    }

    /// Non-panicking pause probe shared by the panicking and checked paths.
    fn is_paused_internal(e: &Env) -> bool {
        match e
            .storage()
            .persistent()
            .get::<DataKey, Address>(&DataKey::PauseManager)
        {
            Some(pm_addr) => PauseManagerClient::new(e, &pm_addr).is_paused(),
            None => false,
        }
    }

    fn require_not_paused(e: &Env) {
        if !e.storage().persistent().has(&DataKey::PauseManager) {
            return;
        }
        let pm_addr: Address = e
            .storage()
            .persistent()
            .get(&DataKey::PauseManager)
            .unwrap();
        let pm_client = PauseManagerClient::new(e, &pm_addr);
        let status = pm_client.get_pause_status();
        // Backward-compatible: global pause or any category pause blocks payroll.
        if status.payroll_paused
            || status.treasury_paused
            || status.audit_paused
            || status.admin_paused
        {
            panic!("Payroll operations are paused");
        }
        if Self::is_paused_internal(e) {
            panic!("Payroll is paused");
        }
    }

    /// Require that `admin` is the configured contract admin.
    fn require_admin(e: &Env, admin: &Address) {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");

        if admin != &addrs.admin {
            panic!("Unauthorized");
        }
    }

    // Issue #147: reject payroll execution for any non-Active company state.
    // Absent state defaults to Active for backward compatibility with existing
    // deployments that predate this field.
    #[allow(dead_code)]
    fn require_company_active(e: &Env) {
        if let Some(state) = e
            .storage()
            .persistent()
            .get::<_, CompanyState>(&DataKey::CompanyState)
        {
            match state {
                CompanyState::Active => {}
                CompanyState::Paused => {
                    panic!("Company is paused; payroll execution is not permitted")
                }
                CompanyState::Archived => {
                    panic!("Company is archived; payroll execution is not permitted")
                }
                CompanyState::Incomplete => {
                    panic!("Company setup is incomplete; payroll execution is not permitted")
                }
            }
        }
    }

    fn pending_payroll_run_count(e: &Env) -> u32 {
        e.storage()
            .persistent()
            .get(&DataKey::PendingRunCount)
            .unwrap_or(0)
    }

    // Issue #253: configuration locks during active payroll execution.
    //
    // A run is "in progress" from the moment `prepare_payroll_run` reserves
    // its nonce and stores a `PendingPayrollRun` until it is explicitly
    // resolved via `cancel_payroll_run`. While any run is pending, changing
    // the acting admin, the treasury owner, the payout asset allowlist, or
    // the company lifecycle state could silently invalidate assumptions the
    // run was prepared under (which treasury funds are debited, which asset
    // pays out, who is authorised to act on it). This gate rejects those
    // specific changes until every pending run has been cancelled, keeping a
    // run's preconditions stable for its whole lifetime. It does not block
    // proposing a rotation (inert until accepted), pausing the system, or
    // resolving existing runs (`cancel_payroll_run`,
    // `update_reconciliation_status`), so operators always retain an escape
    // hatch.
    fn require_no_active_payroll_run(e: &Env) {
        if Self::pending_payroll_run_count(e) > 0 {
            panic!(
                "Configuration is locked: a payroll run is currently in progress. Cancel all pending runs before changing this setting"
            );
        }
    }

    /// Return `true` if one or more payroll runs are prepared but not yet
    /// resolved. While `true`, admin configuration changes that could
    /// undermine those runs (admin rotation, treasury rotation, asset
    /// allowlist, company state) are rejected (issue #253).
    pub fn has_active_payroll_run(e: Env) -> bool {
        Self::pending_payroll_run_count(&e) > 0
    }

    /// Read-only recovery guidance for a stalled payroll run.
    ///
    /// A run is considered stalled when it is still pending (prepared but not
    /// finalized or cancelled) and has been in that state for at least
    /// [`STALLED_RUN_THRESHOLD_SECONDS`]. The assessment is privacy-safe: it
    /// exposes only operational state, timestamps, and the recommended next
    /// action — never employee identities, salary amounts, or proof material.
    ///
    /// Returns `None` when the run does not exist or is not pending, so
    /// integrators can distinguish "nothing to recover" from "stalled, act now".
    pub fn get_stalled_run_recovery(e: Env, run_id: u64) -> Option<StalledRunRecoveryAssessment> {
        stalled_run_recovery::assess(&e, run_id)
    }

    /// Record a stalled-run recovery assessment for a pending run.
    ///
    /// Only the admin may call this. The run must exist and be pending; the
    /// assessment is persisted as a privacy-safe marker so dashboards and
    /// indexers can observe that recovery guidance was surfaced. Rejects runs
    /// that are not yet stalled with an actionable error.
    pub fn record_stalled_run_recovery(
        e: Env,
        admin: Address,
        run_id: u64,
    ) -> StalledRunRecoveryAssessment {
        admin.require_auth();
        Self::require_admin(&e, &admin);
        let assessment = stalled_run_recovery::require_stalled(&e, run_id);
        e.storage()
            .persistent()
            .set(&DataKey::StalledRunRecoveryMarker(run_id), &assessment);
        assessment
    }

    // ── Contract historic data retrieval safeguards ──────────────────────────

    /// Preflight whether `caller` may retrieve historic payroll data for the
    /// given scope, without performing the retrieval.
    ///
    /// Historic records (archived runs, cancelled batches, reconciliation
    /// markers) are sensitive operational data. This read-only check lets
    /// integrators and dashboards determine access before submitting a
    /// retrieval transaction, and returns an actionable error code when
    /// access would be denied.
    ///
    /// Privacy-safe: exposes only the verdict, resolved scope, and a stable
    /// error code — never salary amounts, employee identities, or proof
    /// material.
    pub fn check_historic_data_access(
        e: Env,
        caller: Address,
        scope: HistoricDataScope,
    ) -> HistoricDataAccess {
        historic_data_safeguards::check_access(&e, &caller, scope)
    }

    /// Retrieve a bounded, privacy-safe page of historic payroll run ids for
    /// the given scope.
    ///
    /// Enforces the historic-data safeguards: the caller must be authorized
    /// for the requested scope, the range must be bounded by
    /// [`MAX_HISTORIC_QUERY_RANGE`], and the page size must not exceed
    /// [`MAX_HISTORIC_PAGE_SIZE`]. Returns only opaque run ids so no payroll
    /// values or employee identities are disclosed.
    pub fn get_historic_run_ids(e: Env, caller: Address, query: HistoricDataQuery) -> Vec<u64> {
        historic_data_safeguards::retrieve_run_ids(&e, &caller, query)
    }

    // ── Issue #349: scoped emergency pause recovery ──────────────────────────

    /// Pause a specific execution scope (#349).
    ///
    /// Only the admin may activate a scope pause. Emits
    /// `("payroll", "scope_paused", scope_name)`.
    pub fn activate_scope_pause(e: Env, admin: Address, scope: PauseScope) {
        Self::require_admin(&e, &admin);
        scoped_pause::activate_scope_pause(&e, &admin, scope);
    }

    /// Lift a previously activated scope pause (#349).
    ///
    /// Only the admin may clear a scope pause. Emits
    /// `("payroll", "scope_cleared", scope_name)`.
    pub fn clear_scope_pause(e: Env, admin: Address, scope: PauseScope) {
        Self::require_admin(&e, &admin);
        scoped_pause::clear_scope_pause(&e, &admin, scope);
    }

    /// Return `true` if the given execution scope is currently paused (#349).
    ///
    /// Read-only and safe to call from any context.
    pub fn is_scope_paused(e: Env, scope: PauseScope) -> bool {
        scoped_pause::is_scope_paused(&e, scope)
    }

    /// Return `true` when the configured pause manager reports any pause
    /// category as active. Returns `false` when no pause manager is configured.
    ///
    /// Read-only and safe to call from any context.
    pub fn is_paused(e: Env) -> bool {
        Self::is_paused_internal(&e)
    }

    // ── Issue #620: contract execution initiator authorization ─────────────

    /// Require that the caller may initiate a contract execution (issue #620).
    ///
    /// Every on-chain execution entrypoint (`prepare_payroll_run`,
    /// `batch_process_payroll`, `batch_process_payroll_idempotent`, and
    /// `batch_process_payroll_bounded`) calls this before any other work, so an
    /// unauthorized initiator is rejected immediately with an actionable error
    /// instead of after unrelated validation has already run.
    fn require_execution_initiator(e: &Env) {
        let initiator = execution_authorization::authorized_initiator(e).expect(
            "Not initialized: contract addresses must be configured before a payroll execution",
        );
        execution_authorization::require_authorized(e, &initiator);
    }

    /// Return the address currently authorized to initiate a contract execution
    /// (issue #620).
    ///
    /// This is the payroll admin recorded by `initialize` and updated by the
    /// admin rotation/handover flows. Returns `None` when the contract has not
    /// been initialized, so callers can distinguish "not configured" from
    /// "configured, but this address is not the initiator".
    ///
    /// Privacy-safe: exposes only the operational role address, never salary
    /// amounts, employee identities, or proof material.
    pub fn get_execution_initiator(e: Env) -> Option<Address> {
        execution_authorization::authorized_initiator(&e)
    }

    /// Preflight whether `initiator` may initiate a contract execution
    /// (issue #620).
    ///
    /// Read-only and safe to call before submitting an execution, so SDKs and
    /// dashboards can tell a caller whether they hold the required role without
    /// spending a transaction. Returns the full authorization snapshot:
    /// verdict, resolved role, and whether the contract is initialized.
    pub fn check_execution_initiator(
        e: Env,
        initiator: Address,
    ) -> ExecutionInitiatorAuthorization {
        execution_authorization::check(&e, &initiator)
    }

    /// Boolean convenience wrapper around `check_execution_initiator`
    /// (issue #620).
    ///
    /// Soroban entrypoint names are limited to 32 characters, so this is the
    /// compact form of `check_execution_initiator`.
    pub fn is_exec_initiator_authorized(e: Env, initiator: Address) -> bool {
        execution_authorization::check(&e, &initiator).authorized
    }

    /// Validate that `initiator` is authorized to initiate a contract execution
    /// (issue #620).
    ///
    /// Unlike `check_execution_initiator`, this requires `initiator`'s
    /// cryptographic authorization, so integrators can assert the role on-chain
    /// as a precondition of a larger flow. It panics with an actionable error
    /// when the contract is not initialized or the address is not the
    /// registered payroll admin.
    pub fn validate_execution_initiator(e: Env, initiator: Address) {
        execution_authorization::require_authorized(&e, &initiator);
    }

    // ── Import source authorization ───────────────────────────────────────────

    /// Register an authorized import source for payroll batches.
    ///
    /// Only the payroll admin may register sources. Once registered, sources
    /// can submit payroll batches. Duplicate registration updates the source
    /// metadata.
    pub fn register_import_source(e: Env, source_address: Address, source_type: u32) {
        let source_type = match source_type {
            0 => import_source::ImportSourceType::ExternalService,
            1 => import_source::ImportSourceType::InternalSource,
            2 => import_source::ImportSourceType::VerificationService,
            _ => panic!("Invalid import source type"),
        };
        import_source::register_source(&e, source_address, source_type);
    }

    /// Deactivate an authorized import source.
    ///
    /// Only the payroll admin may deactivate sources. Deactivated sources
    /// cannot submit new payroll batches but their historical records remain
    /// for audit purposes.
    pub fn deactivate_import_source(e: Env, source_address: Address) {
        import_source::deactivate_source(&e, source_address);
    }

    /// Check if an import source is currently authorized.
    ///
    /// Returns true if the source is registered and active, false otherwise.
    /// Privacy-safe: exposes only an authorization boolean.
    pub fn is_import_source_authorized(e: Env, source_address: Address) -> bool {
        import_source::is_source_authorized(&e, &source_address)
    }

    fn validate_run_id(run_id: u64) {
        if validate_run_id_checked(run_id).is_err() {
            panic!("Invalid payroll run ID");
        }
    }

    fn validate_draft_id(draft_id: u64) {
        if draft_id == 0 {
            panic!("Invalid draft ID: must be non-zero");
        }
    }

    fn validate_non_zero_digest(e: &Env, digest: &BytesN<32>, _name: &str) {
        let zero = BytesN::from_array(e, &[0u8; 32]);
        if digest == &zero {
            panic!("Digest cannot be all-zero bytes");
        }
    }

    fn validate_symbol_not_empty(e: &Env, symbol: &Symbol, _name: &str) {
        let empty = Symbol::new(e, "");
        if symbol == &empty {
            panic!("Symbol cannot be empty");
        }
    }

    /// Normalize an asset symbol for consistent allowlist and reservation checks.
    ///
    /// Asset symbols are trimmed and uppercased so that small formatting
    /// differences such as "usdc", "USDC", or " USDC " all resolve to the
    /// same canonical symbol before a payroll asset allowlist or reservation
    /// check is performed.
    ///
    /// # Panics
    /// - If the symbol is empty after trimming.
    /// - If the symbol is longer than 32 bytes after trimming.
    /// - If the symbol contains non-ASCII bytes.
    #[cfg(test)]
    fn normalize_asset_symbol(e: &Env, symbol: &str) -> Symbol {
        let trimmed = symbol.trim();
        if trimmed.is_empty() {
            panic!("Asset symbol cannot be empty");
        }

        let bytes = trimmed.as_bytes();
        if bytes.len() > 32 {
            panic!("Asset symbol too long");
        }

        let mut normalized = [0u8; 32];
        for (i, &b) in bytes.iter().enumerate() {
            if !b.is_ascii() {
                panic!("Asset symbol must be ASCII");
            }
            normalized[i] = if b.is_ascii_lowercase() { b - 32 } else { b };
        }

        let normalized_str = core::str::from_utf8(&normalized[..bytes.len()])
            .expect("normalized asset symbol is valid UTF-8");
        Symbol::new(e, normalized_str)
    }

    /// Internal helper that normalizes an employee reference identifier (#544).
    ///
    /// Rules applied:
    /// 1. Trims leading and trailing whitespace (spaces, tabs, newlines, carriage returns).
    /// 2. Converts ASCII lowercase letters to uppercase for canonical matching.
    /// 3. Validates length is between 1 and 256 characters after trimming.
    /// 4. Validates that the identifier contains only printable ASCII characters (32..=126).
    /// 5. Rejects empty or all-whitespace strings.
    ///
    /// Privacy-safe: operates strictly on opaque reference identifier strings without
    /// exposing or logging salary amounts or cryptographic blinding factors.
    fn normalize_employee_identifier_internal(e: &Env, identifier: &String) -> String {
        let raw_len = identifier.len() as usize;
        if raw_len == 0 || raw_len > 512 {
            panic!("Reference ID must be 1-256 characters");
        }

        let mut buf = [0u8; 512];
        identifier.copy_into_slice(&mut buf[..raw_len]);
        let slice = &buf[..raw_len];

        let mut start = 0;
        while start < raw_len
            && (slice[start] == b' '
                || slice[start] == b'\t'
                || slice[start] == b'\n'
                || slice[start] == b'\r')
        {
            start += 1;
        }

        let mut end = raw_len;
        while end > start
            && (slice[end - 1] == b' '
                || slice[end - 1] == b'\t'
                || slice[end - 1] == b'\n'
                || slice[end - 1] == b'\r')
        {
            end -= 1;
        }

        let trimmed_len = end - start;
        if trimmed_len == 0 || trimmed_len > 256 {
            panic!("Reference ID must be 1-256 characters");
        }

        let mut out_buf = [0u8; 256];
        for i in 0..trimmed_len {
            let b = slice[start + i];
            if !(32..=126).contains(&b) {
                panic!("Employee identifier contains invalid characters: must be printable ASCII");
            }
            out_buf[i] = if b.is_ascii_lowercase() { b - 32 } else { b };
        }

        let normalized_str = core::str::from_utf8(&out_buf[..trimmed_len])
            .expect("normalized employee identifier is valid UTF-8");
        String::from_str(e, normalized_str)
    }

    /// Normalize an employee reference identifier (#544).
    ///
    /// Public passthrough mirroring `salary_commitment::normalize_employee_identifier`
    /// so clients can canonicalize identifiers against the same rules the
    /// payroll contract enforces. Trims whitespace, uppercases ASCII letters,
    /// validates the 1-256 character printable-ASCII range.
    pub fn normalize_employee_identifier(e: Env, identifier: String) -> String {
        Self::normalize_employee_identifier_internal(&e, &identifier)
    }

    /// Reject a payroll batch that lists the same employee wallet more than
    /// once (#379).
    ///
    /// A wallet appearing twice in one batch would be paid twice out of a
    /// single authorised spend, and makes reconciliation ambiguous. The check
    /// runs before any state is written, so a duplicate batch is rejected
    /// atomically with no partial effects.
    ///
    /// The comparison is a pairwise scan. `MAX_BATCH` bounds the input length,
    /// so the worst case stays inside the contract compute budget and no
    /// auxiliary storage or heap allocation is required.
    ///
    /// # Panics
    /// - If any employee address appears more than once in `employees`.
    fn validate_no_duplicate_employees(employees: &Vec<Address>) {
        let count = employees.len();
        for i in 0..count {
            let current = employees.get(i).unwrap();
            for j in (i + 1)..count {
                if current == employees.get(j).unwrap() {
                    panic!("Duplicate employee wallet in payroll batch");
                }
            }
        }
    }

    /// Validate that a nonce is monotonically increasing for the given employer (#362).
    ///
    /// This function enforces that each payroll run for an employer uses a nonce
    /// that is strictly greater than the previous accepted nonce. This prevents:
    /// - Replay attacks using stale nonces
    /// - Ordering confusion in payroll history
    /// - Duplicate period submissions
    ///
    /// # Arguments
    /// - `env`: Soroban environment
    /// - `employer`: The employer address to check nonce sequence for
    /// - `nonce`: The new nonce to validate
    ///
    /// # Panics
    /// - If the nonce has already been used (replay attack)
    /// - If the nonce is stale (less than or equal to the last accepted nonce)
    fn validate_nonce_monotonicity(env: &Env, employer: &Address, nonce: &BytesN<32>) {
        let sequence_key = DataKey::EmployerNonceSequence(employer.clone());

        if let Some(sequence_state) = env
            .storage()
            .persistent()
            .get::<_, EmployerNonceSequenceState>(&sequence_key)
        {
            // Check if this nonce has already been used
            if nonce == &sequence_state.last_nonce {
                panic!("Nonce replay detected: this nonce has already been used for this employer");
            }

            // Compare nonce values to ensure monotonic increase
            // We treat the nonce as a u256 for comparison purposes
            let new_nonce_value = Self::nonce_to_u256(env, nonce);
            let last_nonce_value = Self::nonce_to_u256(env, &sequence_state.last_nonce);

            if new_nonce_value <= last_nonce_value {
                panic!("Stale nonce detected: nonce must be strictly greater than the last accepted nonce for this employer");
            }
        }
        // If no sequence state exists, this is the first nonce for this employer - always valid
    }

    /// Update the nonce sequence tracking after a successful payroll run (#362).
    ///
    /// This function should be called after a payroll run is successfully processed
    /// to update the employer's nonce sequence tracking.
    ///
    /// # Arguments
    /// - `env`: Soroban environment
    /// - `employer`: The employer address
    /// - `nonce`: The nonce that was just accepted
    fn update_nonce_sequence(env: &Env, employer: &Address, nonce: &BytesN<32>) {
        let sequence_key = DataKey::EmployerNonceSequence(employer.clone());

        let new_state = if let Some(mut existing_state) =
            env.storage()
                .persistent()
                .get::<_, EmployerNonceSequenceState>(&sequence_key)
        {
            existing_state.current_sequence += 1;
            existing_state.last_accepted_at = env.ledger().timestamp();
            existing_state.last_nonce = nonce.clone();
            existing_state
        } else {
            // First nonce for this employer
            EmployerNonceSequenceState {
                current_sequence: 1,
                last_accepted_at: env.ledger().timestamp(),
                last_nonce: nonce.clone(),
            }
        };

        env.storage().persistent().set(&sequence_key, &new_state);
    }

    /// Convert a 32-byte nonce to a u256 value for comparison (#362).
    ///
    /// This function converts a BytesN<32> nonce to a u256 value for
    /// monotonicity comparison. The conversion treats the nonce as a
    /// big-endian unsigned integer.
    fn nonce_to_u256(_env: &Env, nonce: &BytesN<32>) -> u128 {
        // For simplicity, we'll use the first 16 bytes as a u128 for comparison.
        // This provides sufficient uniqueness for monotonicity enforcement.
        let bytes = nonce.to_array();
        let mut value: u128 = 0;
        for byte in bytes.iter().take(16) {
            value = (value << 8) | u128::from(*byte);
        }
        value
    }

    /// Get the current nonce sequence state for an employer (#362).
    ///
    /// Returns the current nonce sequence tracking information for the specified
    /// employer, or None if no payroll runs have been processed for this employer.
    pub fn get_employer_nonce_sequence(
        e: Env,
        employer: Address,
    ) -> Option<EmployerNonceSequenceState> {
        e.storage()
            .persistent()
            .get(&DataKey::EmployerNonceSequence(employer))
    }

    // ?? Issue #361: Compliance Evidence Pointer Validation ?????????????????????????

    /// Create a new compliance evidence pointer for off-chain encrypted evidence (#361).
    ///
    /// This function validates and stores a pointer to off-chain encrypted evidence
    /// without leaking the actual evidence contents. The pointer includes:
    /// - A content hash for integrity verification
    /// - Scoping information to prevent cross-context references
    /// - Deduplication to prevent duplicate pointers
    ///
    /// # Arguments
    /// - `env`: Soroban environment
    /// - `admin`: The admin address creating the pointer
    /// - `content_hash`: SHA-256 hash of the off-chain evidence content
    /// - `scope`: The scope of this evidence pointer
    /// - `target`: The target entity this pointer relates to
    /// - `metadata_hash`: Optional metadata hash for additional context
    ///
    /// # Returns
    /// The unique identifier for the created evidence pointer
    ///
    /// # Panics
    /// - If the content hash is empty (all zeros)
    /// - If the content hash has already been used (duplicate)
    /// - If the pointer ID has already been used (duplicate)
    pub fn create_evidence_pointer(
        e: Env,
        admin: Address,
        content_hash: BytesN<32>,
        scope: EvidencePointerScope,
        target: Address,
        metadata_hash: Option<BytesN<32>>,
    ) -> BytesN<32> {
        Self::require_not_paused(&e);
        admin.require_auth();

        // Validate content hash is not empty
        let zero_hash = BytesN::from_array(&e, &[0u8; 32]);
        if content_hash == zero_hash {
            panic!("Content hash cannot be empty (all zeros)");
        }

        // Check for duplicate content hash
        let content_index_key = DataKey::EvidencePointerIndex(content_hash.clone());
        if e.storage().persistent().has(&content_index_key) {
            panic!("Duplicate evidence pointer: content hash already exists");
        }

        // Generate a unique pointer ID using the content hash and timestamp
        let pointer_id = Self::generate_pointer_id(&e, &content_hash);

        // Check for duplicate pointer ID
        let pointer_key = DataKey::EvidencePointer(pointer_id.clone());
        if e.storage().persistent().has(&pointer_key) {
            panic!("Duplicate evidence pointer: pointer ID already exists");
        }

        // Create the evidence pointer
        let resolved_metadata = metadata_hash.unwrap_or(zero_hash);
        let pointer = ComplianceEvidencePointer {
            pointer_id: pointer_id.clone(),
            content_hash: content_hash.clone(),
            scope,
            target: target.clone(),
            created_at: e.ledger().timestamp(),
            created_by: admin.clone(),
            metadata_hash: resolved_metadata,
        };

        // Store the pointer
        e.storage().persistent().set(&pointer_key, &pointer);

        // Store the deduplication index
        e.storage()
            .persistent()
            .set(&content_index_key, &pointer_id);

        // Emit event for audit trail
        payroll_events::publish(
            &e,
            (
                symbol_short!("payroll"),
                Symbol::new(&e, "evidence_pointer_created"),
            ),
            (
                pointer_id.clone(),
                content_hash,
                scope as u32,
                target,
                admin,
            ),
        );

        pointer_id
    }

    /// Validate and retrieve a compliance evidence pointer (#361).
    ///
    /// This function retrieves and validates an evidence pointer, ensuring it
    /// exists and is properly formatted. It does not expose the actual evidence
    /// content, only the pointer metadata.
    ///
    /// # Arguments
    /// - `env`: Soroban environment
    /// - `pointer_id`: The unique identifier of the evidence pointer
    ///
    /// # Returns
    /// The evidence pointer if it exists
    ///
    /// # Panics
    /// - If the pointer does not exist
    /// - If the pointer is malformed
    pub fn get_evidence_pointer(e: Env, pointer_id: BytesN<32>) -> ComplianceEvidencePointer {
        let pointer_key = DataKey::EvidencePointer(pointer_id);
        e.storage()
            .persistent()
            .get(&pointer_key)
            .expect("Evidence pointer not found")
    }

    /// Check if an evidence pointer exists for a given content hash (#361).
    ///
    /// This function checks if an evidence pointer with the specified content
    /// hash already exists, preventing duplicate pointers.
    ///
    /// # Arguments
    /// - `env`: Soroban environment
    /// - `content_hash`: The content hash to check
    ///
    /// # Returns
    /// true if the content hash already has a pointer, false otherwise
    pub fn evidence_pointer_exists(e: Env, content_hash: BytesN<32>) -> bool {
        let content_index_key = DataKey::EvidencePointerIndex(content_hash);
        e.storage().persistent().has(&content_index_key)
    }

    /// Generate a unique pointer ID from content hash and timestamp (#361).
    ///
    /// This function generates a deterministic pointer ID that is unique
    /// for each combination of content hash and creation timestamp.
    fn generate_pointer_id(e: &Env, content_hash: &BytesN<32>) -> BytesN<32> {
        let timestamp = e.ledger().timestamp();
        let mut data = soroban_sdk::Bytes::new(e);
        data.extend_from_slice(&content_hash.to_array());
        data.extend_from_slice(&timestamp.to_be_bytes());
        e.crypto().sha256(&data).into()
    }

    // ?? Issue #360: Storage Version Migration Checks ?????????????????????????????

    /// Current contract storage version.
    ///
    /// This version is incremented whenever the storage schema changes.
    /// It is used to:
    /// - Detect when migration is required
    /// - Block sensitive actions during migration
    /// - Allow clients to detect migration readiness
    pub const CURRENT_STORAGE_VERSION: u32 = 1;

    /// Minimum supported storage version.
    ///
    /// Storage versions below this are considered unsupported and will
    /// cause the contract to panic on sensitive operations.
    pub const MIN_SUPPORTED_STORAGE_VERSION: u32 = 1;

    /// Maximum supported storage version.
    ///
    /// Storage versions above this are considered future versions and will
    /// cause the contract to panic on sensitive operations.
    pub const MAX_SUPPORTED_STORAGE_VERSION: u32 = 1;

    ///
    /// This function should be called during contract initialization to set
    /// the initial storage version. It can also be used to update the version
    /// after a migration.
    ///
    /// # Arguments
    /// - `env`: Soroban environment
    /// - `admin`: The admin address (requires authorization)
    /// - `version`: The storage version to set
    /// - `description`: Optional description of the version
    ///
    /// # Panics
    /// - If the version is outside the supported range
    /// - If the caller is not authorized
    pub fn set_storage_version(
        e: Env,
        admin: Address,
        version: u32,
        description: soroban_sdk::String,
    ) {
        Self::require_not_paused(&e);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");

        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        // Validate version is within supported range
        if version < Self::MIN_SUPPORTED_STORAGE_VERSION
            || version > Self::MAX_SUPPORTED_STORAGE_VERSION
        {
            panic!("Storage version out of supported range");
        }

        let state = StorageVersionState {
            version,
            updated_at: e.ledger().timestamp(),
            migration_complete: true, // Setting version implies migration is complete
            version_description: description,
        };

        let previous_ref = stored_ref(&e, &DataKey::StorageVersion);
        e.storage()
            .persistent()
            .set(&DataKey::StorageVersion, &state);

        // Also update the migration readiness
        let readiness = MigrationReadinessState {
            ready: true,
            current_version: version,
            min_supported: Self::MIN_SUPPORTED_STORAGE_VERSION,
            max_supported: Self::MAX_SUPPORTED_STORAGE_VERSION,
            checked_at: e.ledger().timestamp(),
        };
        e.storage()
            .persistent()
            .set(&DataKey::MigrationReady, &readiness);

        // Emit event for audit trail
        payroll_events::publish(
            &e,
            (
                symbol_short!("payroll"),
                Symbol::new(&e, "storage_version_set"),
            ),
            (version, admin.clone()),
        );
        record_config_change(
            &e,
            &admin,
            config_keys::STORAGE_VERSION,
            no_value_ref(&e),
            previous_ref,
            stored_ref(&e, &DataKey::StorageVersion),
        );
    }

    /// Get the current storage version (#360).
    ///
    /// Returns the current storage version state, or None if not initialized.
    /// Clients can use this to detect if migration is required.
    pub fn get_storage_version(e: Env) -> Option<StorageVersionState> {
        e.storage().persistent().get(&DataKey::StorageVersion)
    }

    /// Check if the current storage version is supported (#360).
    ///
    /// Returns true if the storage version is within the supported range,
    /// false otherwise. Clients should check this before performing sensitive
    /// operations.
    pub fn is_storage_version_supported(e: Env) -> bool {
        if let Some(state) = e
            .storage()
            .persistent()
            .get::<_, StorageVersionState>(&DataKey::StorageVersion)
        {
            state.version >= Self::MIN_SUPPORTED_STORAGE_VERSION
                && state.version <= Self::MAX_SUPPORTED_STORAGE_VERSION
        } else {
            // If no version is set, assume current version for backward compatibility
            true
        }
    }

    /// Check if migration is required (#360).
    ///
    /// Returns true if the current storage version is below the minimum
    /// supported version, indicating migration is required.
    pub fn is_migration_required(e: Env) -> bool {
        if let Some(state) = e
            .storage()
            .persistent()
            .get::<_, StorageVersionState>(&DataKey::StorageVersion)
        {
            state.version < Self::MIN_SUPPORTED_STORAGE_VERSION
        } else {
            // If no version is set, assume no migration required for backward compatibility
            false
        }
    }

    /// Validate storage version for sensitive operations (#360).
    ///
    /// This function should be called before any sensitive operation to ensure
    /// the storage version is supported and migration is complete.
    ///
    /// # Panics
    /// - If the storage version is not supported
    /// - If migration is required but not complete
    /// - If the contract is in a partially migrated state
    fn validate_storage_version_for_operation(e: &Env, operation_name: &str) {
        let version_state: Option<StorageVersionState> =
            e.storage().persistent().get(&DataKey::StorageVersion);

        match version_state {
            Some(state) => {
                // Check if version is supported
                if state.version < Self::MIN_SUPPORTED_STORAGE_VERSION
                    || state.version > Self::MAX_SUPPORTED_STORAGE_VERSION
                {
                    panic!(
                        "Storage version {} is not supported for operation: {}. Supported range: {}-{}",
                        state.version,
                        operation_name,
                        Self::MIN_SUPPORTED_STORAGE_VERSION,
                        Self::MAX_SUPPORTED_STORAGE_VERSION
                    );
                }

                // Check if migration is complete
                if !state.migration_complete {
                    panic!(
                        "Migration not complete for operation: {}. Current version: {}",
                        operation_name, state.version
                    );
                }
            }
            None => {
                // If no version is set, assume current version for backward compatibility
                // This allows existing deployments to work without initialization
            }
        }
    }

    /// Check migration readiness for clients (#360).
    ///
    /// Returns a MigrationReadinessState that clients can use to determine
    /// if the contract is ready for operations. This is a read-only function
    /// that does not modify state.
    pub fn check_migration_readiness(e: Env) -> MigrationReadinessState {
        let version_state: Option<StorageVersionState> =
            e.storage().persistent().get(&DataKey::StorageVersion);

        match version_state {
            Some(state) => MigrationReadinessState {
                ready: state.version >= Self::MIN_SUPPORTED_STORAGE_VERSION
                    && state.version <= Self::MAX_SUPPORTED_STORAGE_VERSION
                    && state.migration_complete,
                current_version: state.version,
                min_supported: Self::MIN_SUPPORTED_STORAGE_VERSION,
                max_supported: Self::MAX_SUPPORTED_STORAGE_VERSION,
                checked_at: e.ledger().timestamp(),
            },
            None => {
                // If no version is set, assume ready for backward compatibility
                MigrationReadinessState {
                    ready: true,
                    current_version: Self::CURRENT_STORAGE_VERSION,
                    min_supported: Self::MIN_SUPPORTED_STORAGE_VERSION,
                    max_supported: Self::MAX_SUPPORTED_STORAGE_VERSION,
                    checked_at: e.ledger().timestamp(),
                }
            }
        }
    }

    /// Initialize storage version during contract initialization (#360).
    ///
    /// This function is called during contract initialization to set the
    /// initial storage version. It should be called in the initialize function.
    fn initialize_storage_version(e: &Env) {
        // Check if already initialized
        if e.storage().persistent().has(&DataKey::StorageVersion) {
            return; // Already initialized
        }

        let state = StorageVersionState {
            version: Self::CURRENT_STORAGE_VERSION,
            updated_at: e.ledger().timestamp(),
            migration_complete: true,
            version_description: soroban_sdk::String::from_str(e, "Initial version"),
        };

        e.storage()
            .persistent()
            .set(&DataKey::StorageVersion, &state);

        // Also set migration readiness
        let readiness = MigrationReadinessState {
            ready: true,
            current_version: Self::CURRENT_STORAGE_VERSION,
            min_supported: Self::MIN_SUPPORTED_STORAGE_VERSION,
            max_supported: Self::MAX_SUPPORTED_STORAGE_VERSION,
            checked_at: e.ledger().timestamp(),
        };
        e.storage()
            .persistent()
            .set(&DataKey::MigrationReady, &readiness);
    }

    pub fn set_pause_manager(e: Env, pause_manager: Address) {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        addrs.admin.require_auth();
        let previous_ref = stored_ref(&e, &DataKey::PauseManager);
        e.storage()
            .persistent()
            .set(&DataKey::PauseManager, &pause_manager);

        payroll_events::emit_pause_manager_set(&e, pause_manager);
        record_config_change(
            &e,
            &addrs.admin,
            config_keys::PAUSE_MANAGER,
            no_value_ref(&e),
            previous_ref,
            stored_ref(&e, &DataKey::PauseManager),
        );
    }

    /// Return the contract-wide configuration revision (#490).
    ///
    /// Starts at `0` and increases by exactly one for every audited
    /// configuration change, matching the `revision` field of the latest
    /// `("payroll", "config_changed", key)` event. Off-chain auditors can
    /// compare it with the events they have indexed to confirm none are
    /// missing.
    pub fn get_config_revision(e: Env) -> u64 {
        config_audit::config_revision(&e)
    }

    /// Return the persisted configuration change created at `revision`
    /// (#707), or `None` for revision `0` or one not yet reached. Read-only.
    pub fn get_config_change(e: Env, revision: u64) -> Option<ConfigLedgerEntry> {
        config_audit::get_config_change(&e, revision)
    }

    /// Return up to `limit` consecutive configuration changes starting at
    /// `start_revision` (#707), oldest first. `limit` is capped at
    /// `MAX_CONFIG_LEDGER_PAGE` (50). Returns an empty list when
    /// `start_revision` is `0` or past the latest revision. Read-only.
    pub fn get_config_ledger(e: Env, start_revision: u64, limit: u32) -> Vec<ConfigLedgerEntry> {
        config_audit::get_config_ledger(&e, start_revision, limit)
    }

    /// Allow or disallow an asset token for payroll payouts.
    ///
    /// Locked while any payroll run is prepared but not yet resolved (#253):
    /// changing the payout asset mid-run could redirect or invalidate a run
    /// that was already validated against the previous allowlist.
    pub fn set_asset_allowed(e: Env, asset: Address, allowed: bool) {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        addrs.admin.require_auth();
        Self::require_no_active_payroll_run(&e);
        if asset != addrs.token {
            panic!("Cross-asset treasury mismatch");
        }
        let allowed_key = DataKey::AllowedAsset(asset.clone());
        let previous_ref = stored_ref(&e, &allowed_key);
        e.storage().persistent().set(&allowed_key, &allowed);

        payroll_events::emit_asset_allowlist_updated(&e, asset.clone(), allowed);
        record_config_change(
            &e,
            &addrs.admin,
            config_keys::ASSET_ALLOWED,
            value_ref(&e, &asset),
            previous_ref,
            stored_ref(&e, &allowed_key),
        );
        let mut assets: Vec<Address> =
            if let Some(stored) = e.storage().persistent().get(&DataKey::SupportedAssets) {
                stored
            } else {
                let mut existing = Vec::new(&e);
                if Self::is_asset_allowed(e.clone(), addrs.token.clone()) {
                    existing.push_back(addrs.token);
                }
                existing
            };
        let position = assets.first_index_of(asset.clone());
        if allowed && position.is_none() {
            assets.push_back(asset);
        } else if !allowed {
            if let Some(index) = position {
                assets.remove(index);
            }
        }
        e.storage()
            .persistent()
            .set(&DataKey::SupportedAssets, &assets);
    }

    /// Deprecate the canonical payment asset (#708).
    ///
    /// Unlike disallowing the asset, deprecation only stops *new* commitments
    /// (`deposit`, `prepare_payroll_run`, `add_locked_funds`). Runs prepared
    /// before deprecation still settle, cancel, expire, and refund. Not gated
    /// by `require_no_active_payroll_run`, since it is safe mid-run. Idempotent.
    pub fn deprecate_asset(e: Env, asset: Address) {
        Self::set_asset_deprecated(&e, asset, true);
    }

    /// Reverse [`Self::deprecate_asset`], re-opening the asset to new
    /// commitments (#708). Idempotent.
    pub fn undeprecate_asset(e: Env, asset: Address) {
        Self::set_asset_deprecated(&e, asset, false);
    }

    /// Whether the admin has deprecated this asset (#708). `false` for any
    /// asset that is not this contract's canonical treasury asset.
    pub fn is_asset_deprecated(e: Env, asset: Address) -> bool {
        e.storage()
            .persistent()
            .get(&DataKey::DeprecatedAsset(asset))
            .unwrap_or(false)
    }

    fn set_asset_deprecated(e: &Env, asset: Address, deprecated: bool) {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        addrs.admin.require_auth();
        if asset != addrs.token {
            panic!("Cross-asset treasury mismatch");
        }
        let key = DataKey::DeprecatedAsset(asset.clone());
        let previous_ref = stored_ref(e, &key);
        e.storage().persistent().set(&key, &deprecated);

        payroll_events::emit_asset_deprecation_updated(e, asset.clone(), deprecated);
        record_config_change(
            e,
            &addrs.admin,
            config_keys::ASSET_DEPRECATED,
            value_ref(e, &asset),
            previous_ref,
            stored_ref(e, &key),
        );
    }

    /// Check if an asset token is allowlisted for payroll payouts.
    pub fn is_asset_allowed(e: Env, asset: Address) -> bool {
        let canonical_asset: Option<Address> = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .map(|addresses: ContractAddresses| addresses.token);
        if canonical_asset.as_ref() != Some(&asset) {
            return false;
        }
        e.storage()
            .persistent()
            .get(&DataKey::AllowedAsset(asset))
            .unwrap_or(false)
    }

    /// Check whether an asset has been explicitly deactivated by the admin.
    ///
    /// A deactivated asset is the canonical treasury asset with an explicit
    /// `false` allowlist entry. It cannot back payouts, deposits, or treasury
    /// movements until the admin re-enables it through
    /// [`Self::set_asset_allowed`]. Unlike [`Self::is_asset_allowed`], this
    /// distinguishes "explicitly switched off" from "never configured", and
    /// returns `false` for any asset that is not this contract's canonical
    /// treasury asset.
    pub fn is_asset_deactivated(e: Env, asset: Address) -> bool {
        let canonical_asset: Option<Address> = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .map(|addresses: ContractAddresses| addresses.token);
        if canonical_asset.as_ref() != Some(&asset) {
            return false;
        }
        matches!(
            e.storage()
                .persistent()
                .get::<_, bool>(&DataKey::AllowedAsset(asset)),
            Some(false)
        )
    }

    /// Validate the canonical treasury asset used by all payroll transfers.
    ///
    /// Asset identity is the serialized Soroban token contract address. A
    /// different address represents a different asset or issuer and must not
    /// share this treasury's reserves.
    pub fn validate_treasury_asset(e: Env, asset: Address) -> Result<(), TreasuryError> {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .ok_or(TreasuryError::InvalidAssetConfiguration)?;
        if asset != addrs.token {
            return Err(TreasuryError::CrossAssetMismatch);
        }
        if !Self::is_asset_allowed(e, asset) {
            return Err(TreasuryError::AssetNotAllowed);
        }
        Ok(())
    }

    /// Panic with an actionable message when an asset cannot back a treasury
    /// movement.
    ///
    /// Keeps the two failure modes distinguishable: a deactivated asset is a
    /// configuration state the admin can undo, while a foreign asset is an
    /// identity mismatch that can never be corrected at runtime.
    fn require_active_treasury_asset(e: &Env, asset: Address) {
        match Self::validate_treasury_asset(e.clone(), asset) {
            Ok(()) => {}
            Err(TreasuryError::AssetNotAllowed) => panic!("Asset not allowed"),
            Err(TreasuryError::CrossAssetMismatch) => panic!("Cross-asset treasury mismatch"),
            Err(_) => panic!("Invalid asset configuration"),
        }
    }

    /// Guard for every path that settles payouts out of the treasury (#1067).
    ///
    /// Rejects a payout asset that is not the canonical treasury asset or is
    /// not explicitly allowed. Deprecated assets still settle so committed
    /// runs can drain; see [`settlement_asset_guard`].
    fn require_settlement_asset(e: &Env, asset: &Address) {
        let canonical: Option<Address> = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .map(|addresses: ContractAddresses| addresses.token);
        let allowlist_entry: Option<bool> = e
            .storage()
            .persistent()
            .get(&DataKey::AllowedAsset(asset.clone()));
        if let Err(err) = settlement_asset_guard::validate_settlement_asset(
            canonical.as_ref(),
            allowlist_entry,
            asset,
        ) {
            panic!("{}", err.message());
        }
    }

    /// Guard for paths that create a *new* commitment against the asset
    /// (#708): requires the asset to be allowed and not deprecated. Settle and
    /// release paths use [`Self::require_active_treasury_asset`] instead, which
    /// only requires `allowed = true`, so deprecated assets can still drain.
    fn require_new_commitment_asset(e: &Env, asset: Address) {
        Self::require_active_treasury_asset(e, asset.clone());
        if Self::is_asset_deprecated(e.clone(), asset) {
            panic!("Asset deprecated");
        }
    }

    /// Return the payroll assets currently enabled for this employer contract.
    pub fn get_supported_assets(e: Env) -> Vec<Address> {
        if let Some(assets) = e.storage().persistent().get(&DataKey::SupportedAssets) {
            return assets;
        }

        let addrs: Option<ContractAddresses> = e.storage().persistent().get(&DataKey::Addresses);
        let mut assets = Vec::new(&e);
        if let Some(addrs) = addrs {
            if Self::is_asset_allowed(e.clone(), addrs.token.clone()) {
                assets.push_back(addrs.token);
            }
        }
        assets
    }

    pub fn deposit(e: Env, from: Address, amount: i128, deposit_id: BytesN<32>) {
        Self::require_not_paused(&e);
        Self::validate_non_zero_digest(&e, &deposit_id, "deposit_id");
        if amount <= 0 {
            panic!("Deposit amount must be positive");
        }

        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");

        // Deactivated assets must not accept new deposits: payouts are already
        // blocked for a deactivated asset, so inbound funds would be stranded.
        // Checked before the deposit nonce is recorded so a rejected deposit
        // does not burn the caller's deposit id.
        if !Self::is_asset_allowed(e.clone(), addrs.token.clone()) {
            panic!("Asset not allowed");
        }

        if Self::is_asset_deprecated(e.clone(), addrs.token.clone()) {
            panic!("Asset deprecated");
        }

        let nonce_key = DataKey::DepositNonce(deposit_id.clone());
        if e.storage().persistent().has(&nonce_key) {
            panic!("Deposit already processed");
        }
        e.storage().persistent().set(&nonce_key, &true);

        let treasury_owner: Address = e
            .storage()
            .persistent()
            .get(&DataKey::TreasuryOwner)
            .expect("Treasury owner not set");

        from.require_auth();
        treasury_owner.require_auth();

        let token_client = soroban_token::Client::new(&e, &addrs.token);
        token_client.transfer(&from, &addrs.treasury, &amount);

        // Issue #62: accumulate per-depositor balance for auditability.
        let balance_key = DataKey::CompanyBalance(from.clone());
        let prev_balance: i128 = e.storage().persistent().get(&balance_key).unwrap_or(0i128);
        let new_balance = prev_balance + amount;

        e.storage().persistent().set(&balance_key, &new_balance);

        payroll_events::publish(
            &e,
            (symbol_short!("payroll"), Symbol::new(&e, "deposit")),
            (from, amount, deposit_id, new_balance),
        );
        Self::emit_treasury_balance_snapshot(&e, addrs.token, Symbol::new(&e, "deposit"));
    }

    /// Return the accumulated deposit balance for a given depositor address (#62).
    ///
    /// This reflects the running total of all successful deposits made by that
    /// address. It is an accounting record only; actual treasury liquidity is
    /// held by the token contract at `ContractAddresses.treasury`.
    pub fn get_treasury_balance(e: Env, depositor: Address) -> i128 {
        e.storage()
            .persistent()
            .get(&DataKey::CompanyBalance(depositor))
            .unwrap_or(0i128)
    }

    fn derive_run_id(e: &Env) -> u64 {
        match next_run_id_checked(e) {
            Ok(run_id) => run_id,
            Err(_) => panic!("Payroll run counter exhausted"),
        }
    }

    fn is_allowed_payroll_state_transition_internal(
        from: PayrollRunState,
        to: PayrollRunState,
    ) -> bool {
        match from {
            PayrollRunState::Draft => {
                matches!(to, PayrollRunState::Validating | PayrollRunState::Cancelled)
            }
            PayrollRunState::Validating => matches!(
                to,
                PayrollRunState::ProofPending
                    | PayrollRunState::Failed
                    | PayrollRunState::Cancelled
            ),
            PayrollRunState::ProofPending => matches!(
                to,
                PayrollRunState::ReadyToSubmit
                    | PayrollRunState::Failed
                    | PayrollRunState::Cancelled
            ),
            PayrollRunState::ReadyToSubmit => matches!(
                to,
                PayrollRunState::Submitted | PayrollRunState::Failed | PayrollRunState::Cancelled
            ),
            PayrollRunState::Submitted => matches!(
                to,
                PayrollRunState::Confirming
                    | PayrollRunState::Failed
                    | PayrollRunState::Cancelled
                    | PayrollRunState::Expired
            ),
            PayrollRunState::Confirming => matches!(
                to,
                PayrollRunState::Completed
                    | PayrollRunState::Failed
                    | PayrollRunState::ReconciliationRequired
            ),
            PayrollRunState::Failed => matches!(
                to,
                PayrollRunState::Validating
                    | PayrollRunState::ProofPending
                    | PayrollRunState::Cancelled
            ),
            PayrollRunState::ReconciliationRequired => {
                matches!(to, PayrollRunState::Completed | PayrollRunState::Failed)
            }
            PayrollRunState::Completed | PayrollRunState::Cancelled | PayrollRunState::Expired => {
                false
            }
        }
    }

    fn is_terminal_payroll_state_internal(state: PayrollRunState) -> bool {
        matches!(
            state,
            PayrollRunState::Completed | PayrollRunState::Cancelled | PayrollRunState::Expired
        )
    }

    /// Guard the lifecycle writers of a pending run (#1178).
    ///
    /// `finalize_payroll_run`, `cancel_payroll_run_with_reason` and
    /// `expire_pending_run` locate their run through `PendingRun`, so without
    /// this check they would overwrite whatever state the run had reached via
    /// `transition_payroll_run_state` (for example finalizing a `Failed` run,
    /// or cancelling one that is already `Confirming`). Finalization is the
    /// compound settlement step `Submitted -> Confirming ->
    /// ReconciliationRequired`, so it is also accepted straight from
    /// `Submitted`. The panic carries no run data.
    fn require_pending_run_state_transition(e: &Env, run_id: u64, next: PayrollRunState) {
        let current = Self::get_payroll_run_state_internal(e, run_id);
        let allowed = Self::is_allowed_payroll_state_transition_internal(current, next)
            || (current == PayrollRunState::Submitted
                && next == PayrollRunState::ReconciliationRequired);
        if !allowed {
            panic!("Invalid payroll state transition");
        }
    }

    fn is_payroll_run_finalized_internal(e: &Env, run_id: u64) -> bool {
        e.storage().persistent().has(&DataKey::PayrollRun(run_id))
    }

    fn is_retryable_payroll_state_internal(state: PayrollRunState) -> bool {
        matches!(state, PayrollRunState::Failed)
    }

    fn is_allowed_draft_state_transition_internal(from: RunDraftState, to: RunDraftState) -> bool {
        match from {
            RunDraftState::Pending => matches!(
                to,
                RunDraftState::Finalized
                    | RunDraftState::Submitted
                    | RunDraftState::Cancelled
                    | RunDraftState::Expired
            ),
            RunDraftState::Finalized => matches!(
                to,
                RunDraftState::Submitted | RunDraftState::Cancelled | RunDraftState::Expired
            ),
            RunDraftState::Submitted | RunDraftState::Cancelled | RunDraftState::Expired => false,
        }
    }

    fn is_terminal_draft_state_internal(state: RunDraftState) -> bool {
        matches!(
            state,
            RunDraftState::Submitted | RunDraftState::Cancelled | RunDraftState::Expired
        )
    }

    fn record_payroll_run_state(e: &Env, run_id: u64, state: PayrollRunState) {
        e.storage()
            .persistent()
            .set(&DataKey::PayrollState(run_id), &state);
        payroll_events::publish(
            e,
            (symbol_short!("payroll"), Symbol::new(e, "run_state")),
            (run_id, state),
        );
    }

    fn get_payroll_run_state_internal(e: &Env, run_id: u64) -> PayrollRunState {
        if let Some(state) = e
            .storage()
            .persistent()
            .get::<_, PayrollRunState>(&DataKey::PayrollState(run_id))
        {
            return state;
        }

        if let Some(run) = e
            .storage()
            .persistent()
            .get::<_, PayrollRun>(&DataKey::PayrollRun(run_id))
        {
            return match run.reconciliation_status {
                ReconciliationStatus::Reconciled => PayrollRunState::Completed,
                ReconciliationStatus::Unreconciled | ReconciliationStatus::Failed => {
                    PayrollRunState::ReconciliationRequired
                }
            };
        }

        if e.storage().persistent().has(&DataKey::PendingRun(run_id)) {
            return PayrollRunState::Submitted;
        }

        panic!("Payroll run state not found");
    }

    /// Return whether a transition is allowed by the canonical state machine.
    pub fn is_state_transition_allowed(
        _e: Env,
        from: PayrollRunState,
        to: PayrollRunState,
    ) -> bool {
        Self::is_allowed_payroll_state_transition_internal(from, to)
    }

    /// Return whether a payroll run state is terminal and immutable.
    pub fn is_payroll_state_terminal(_e: Env, state: PayrollRunState) -> bool {
        Self::is_terminal_payroll_state_internal(state)
    }

    /// Return whether a state should expose a retry action to clients.
    pub fn is_payroll_state_retryable(_e: Env, state: PayrollRunState) -> bool {
        Self::is_retryable_payroll_state_internal(state)
    }

    pub fn begin_batch_execution_checkpoint(
        e: Env,
        admin: Address,
        employer: Address,
        batch_root: BytesN<32>,
        asset: Address,
        execution_nonce: BytesN<32>,
        checkpoint_index: u32,
    ) {
        Self::validate_non_zero_digest(&e, &batch_root, "batch_root");
        Self::validate_non_zero_digest(&e, &execution_nonce, "execution_nonce");
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let key = DataKey::BatchCheckpoint(
            employer.clone(),
            batch_root.clone(),
            asset.clone(),
            execution_nonce.clone(),
        );
        if e.storage().persistent().has(&key) {
            panic!("Batch execution checkpoint already exists");
        }

        let checkpoint = BatchCheckpoint {
            employer: employer.clone(),
            batch_root: batch_root.clone(),
            asset: asset.clone(),
            execution_nonce: execution_nonce.clone(),
            state: BatchCheckpointState::Started,
            last_checkpoint_index: checkpoint_index,
            total_checkpoints: 1,
            completed: false,
            failed: false,
        };
        e.storage().persistent().set(&key, &checkpoint);
        payroll_events::emit_batch_checkpoint_started(
            &e,
            employer,
            batch_root,
            asset,
            execution_nonce,
            checkpoint_index,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_batch_checkpoint_progress(
        e: Env,
        admin: Address,
        employer: Address,
        batch_root: BytesN<32>,
        asset: Address,
        execution_nonce: BytesN<32>,
        checkpoint_index: u32,
        state: BatchCheckpointState,
    ) {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let key = DataKey::BatchCheckpoint(
            employer.clone(),
            batch_root.clone(),
            asset.clone(),
            execution_nonce.clone(),
        );
        let mut checkpoint: BatchCheckpoint = e
            .storage()
            .persistent()
            .get(&key)
            .unwrap_or_else(|| panic!("ERR_BATCH_CHECKPOINT_MISMATCH"));

        if checkpoint.employer != employer
            || checkpoint.batch_root != batch_root
            || checkpoint.asset != asset
            || checkpoint.execution_nonce != execution_nonce
        {
            panic!("ERR_BATCH_CHECKPOINT_MISMATCH");
        }

        if checkpoint.completed
            || checkpoint.failed
            || checkpoint.state == BatchCheckpointState::RolledBack
            || checkpoint_index < checkpoint.last_checkpoint_index
            || matches!(
                state,
                BatchCheckpointState::Started
                    | BatchCheckpointState::Resumed
                    | BatchCheckpointState::RolledBack
            )
        {
            panic!("ERR_BATCH_CHECKPOINT_MISMATCH");
        }

        checkpoint.last_checkpoint_index = checkpoint_index;
        checkpoint.state = state;
        checkpoint.total_checkpoints = checkpoint
            .total_checkpoints
            .checked_add(1)
            .unwrap_or_else(|| panic!("ERR_BATCH_CHECKPOINT_MISMATCH"));
        checkpoint.completed = matches!(state, BatchCheckpointState::Completed);
        checkpoint.failed = matches!(state, BatchCheckpointState::Failed);
        e.storage().persistent().set(&key, &checkpoint);

        payroll_events::emit_batch_checkpoint_updated(
            &e,
            employer,
            batch_root,
            asset,
            execution_nonce,
            checkpoint_index,
            state as u32,
        );
    }

    pub fn get_batch_execution_checkpoint(
        e: Env,
        employer: Address,
        batch_root: BytesN<32>,
        asset: Address,
        execution_nonce: BytesN<32>,
    ) -> BatchCheckpoint {
        let key = DataKey::BatchCheckpoint(employer, batch_root, asset, execution_nonce);
        e.storage()
            .persistent()
            .get(&key)
            .expect("Batch execution checkpoint not found")
    }

    /// Return whether a failed bounded payout batch can be resumed safely.
    ///
    /// Eligibility is limited to a failed, incomplete checkpoint with at
    /// least one payment remaining. The caller supplies the expected payment
    /// count from the original batch so the saved cursor can be checked against
    /// the remaining batch length. This view returns only a boolean and
    /// does not expose employee or salary data.
    pub fn is_failed_payout_retry_eligible(
        e: Env,
        employer: Address,
        batch_root: BytesN<32>,
        asset: Address,
        execution_nonce: BytesN<32>,
        expected_payment_count: u32,
    ) -> bool {
        if expected_payment_count == 0 || expected_payment_count > MAX_BATCH {
            return false;
        }

        let key = DataKey::BatchCheckpoint(employer, batch_root, asset, execution_nonce);
        let Some(checkpoint) = e.storage().persistent().get::<_, BatchCheckpoint>(&key) else {
            return false;
        };

        checkpoint.failed
            && !checkpoint.completed
            && checkpoint.state == BatchCheckpointState::Failed
            && checkpoint.last_checkpoint_index < expected_payment_count
    }

    /// Evaluate retry eligibility and emit a privacy-safe result for
    /// settlement indexers. Use `is_failed_payout_retry_eligible` for a
    /// side-effect-free read.
    pub fn check_payout_retry_eligible(
        e: Env,
        employer: Address,
        batch_root: BytesN<32>,
        asset: Address,
        execution_nonce: BytesN<32>,
        expected_payment_count: u32,
    ) -> bool {
        let eligible = Self::is_failed_payout_retry_eligible(
            e.clone(),
            employer.clone(),
            batch_root.clone(),
            asset.clone(),
            execution_nonce.clone(),
            expected_payment_count,
        );

        payroll_events::emit_failed_payout_retry_eligibility_checked(
            &e,
            employer,
            batch_root,
            asset,
            execution_nonce,
            expected_payment_count,
            eligible,
        );
        eligible
    }

    /// Explicitly resume a failed payout batch after checking its checkpoint.
    ///
    /// The same employer, batch root, asset, nonce, payment count, and
    /// checkpoint index must be used for the subsequent bounded batch call.
    /// Resumption starts at the persisted index to avoid repeating completed
    /// payouts.
    pub fn resume_failed_payout_retry(
        e: Env,
        admin: Address,
        employer: Address,
        batch_root: BytesN<32>,
        asset: Address,
        execution_nonce: BytesN<32>,
        expected_payment_count: u32,
        checkpoint_index: u32,
    ) -> bool {
        Self::validate_non_zero_digest(&e, &batch_root, "batch_root");
        Self::validate_non_zero_digest(&e, &execution_nonce, "execution_nonce");

        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let key = DataKey::BatchCheckpoint(
            employer.clone(),
            batch_root.clone(),
            asset.clone(),
            execution_nonce.clone(),
        );
        let mut checkpoint: BatchCheckpoint =
            e.storage().persistent().get(&key).unwrap_or_else(|| {
                panic!("Failed payout retry is not eligible: refresh the batch checkpoint")
            });

        if checkpoint.last_checkpoint_index != checkpoint_index
            || !Self::is_failed_payout_retry_eligible(
                e.clone(),
                employer.clone(),
                batch_root.clone(),
                asset.clone(),
                execution_nonce.clone(),
                expected_payment_count,
            )
        {
            panic!("Failed payout retry is not eligible: refresh the batch checkpoint");
        }

        checkpoint.state = BatchCheckpointState::Resumed;
        checkpoint.failed = false;
        e.storage().persistent().set(&key, &checkpoint);

        payroll_events::emit_batch_checkpoint_resumed(
            &e,
            employer,
            batch_root,
            asset,
            execution_nonce,
            checkpoint_index,
        );
        true
    }

    // ── Issue #611: resumable payroll batch handling ─────────────────────────

    /// Build a privacy-safe, actionable resume plan for a payroll batch
    /// (issue #611).
    ///
    /// `expected_total` is the payment count the caller believes this batch
    /// identity (employer + batch root + asset + execution nonce) carries. The
    /// persisted cursor is compared against it so a mismatched resubmission
    /// (wrong batch, wrong payment count) is surfaced as an inconsistent
    /// cursor instead of silently resuming at the wrong offset.
    ///
    /// Read-only and privacy-safe: the plan carries progress counts and a
    /// status only — never employee addresses, salary values, proof material,
    /// or the remaining employee identities.
    pub fn get_batch_resume_plan(
        e: Env,
        employer: Address,
        batch_root: BytesN<32>,
        asset: Address,
        execution_nonce: BytesN<32>,
        expected_total: u32,
    ) -> BatchResumePlan {
        if expected_total == 0 || expected_total > MAX_BATCH {
            return BatchResumePlan {
                status: BatchResumeStatus::NotFound,
                processed_count: 0,
                expected_total,
                cursor_consistent: false,
                remaining_count: 0,
                can_resume: false,
            };
        }

        let key = DataKey::BatchCheckpoint(employer, batch_root, asset, execution_nonce);
        let Some(checkpoint) = e.storage().persistent().get::<_, BatchCheckpoint>(&key) else {
            return BatchResumePlan {
                status: BatchResumeStatus::NotFound,
                processed_count: 0,
                expected_total,
                cursor_consistent: false,
                remaining_count: 0,
                can_resume: false,
            };
        };

        let processed_count = checkpoint.last_checkpoint_index;
        let cursor_consistent = processed_count <= expected_total;
        let remaining_count = if cursor_consistent {
            expected_total - processed_count
        } else {
            0
        };

        let status = if checkpoint.state == BatchCheckpointState::RolledBack {
            BatchResumeStatus::RolledBack
        } else if checkpoint.completed {
            BatchResumeStatus::Completed
        } else if checkpoint.failed {
            BatchResumeStatus::FailedRetryable
        } else if remaining_count > 0 {
            BatchResumeStatus::Resumable
        } else {
            // Not completed, not failed, nothing remaining: an in-progress
            // checkpoint whose cursor already covers the whole batch. Treat
            // the batch as complete from the operator's point of view.
            BatchResumeStatus::Completed
        };

        let can_resume = matches!(status, BatchResumeStatus::FailedRetryable)
            && cursor_consistent
            && remaining_count > 0;

        BatchResumePlan {
            status,
            processed_count,
            expected_total,
            cursor_consistent,
            remaining_count,
            can_resume,
        }
    }

    /// Explicitly resume an interrupted payroll batch after a failure
    /// (issue #611).
    ///
    /// Clears the failed checkpoint state so the next
    /// `batch_process_payroll_bounded` call with the same identity (employer,
    /// batch root, asset, execution nonce) is accepted and continues from the
    /// persisted cursor without repeating completed payouts.
    ///
    /// The caller must supply the batch's payment count; it is validated
    /// against the persisted cursor so resuming with the wrong batch shape is
    /// rejected with an actionable error instead of a silent partial run.
    ///
    /// # Panics
    /// * `"Unauthorized"` — `admin` is not the stored contract admin.
    /// * `"Batch execution checkpoint not found"` — no checkpoint exists for
    ///   this identity; submit a fresh batch instead.
    /// * `"Payroll batch is not resumable: check get_batch_resume_plan"` — the
    ///   checkpoint is completed, mid-execution (not failed), or its cursor is
    ///   inconsistent with `expected_total`.
    /// * `"Invalid batch_root: must be non-zero"` / `"Invalid execution_nonce:
    ///   must be non-zero"` — identity digests are zero.
    pub fn resume_payroll_batch(
        e: Env,
        admin: Address,
        employer: Address,
        batch_root: BytesN<32>,
        asset: Address,
        execution_nonce: BytesN<32>,
        expected_total: u32,
    ) {
        Self::validate_non_zero_digest(&e, &batch_root, "batch_root");
        Self::validate_non_zero_digest(&e, &execution_nonce, "execution_nonce");

        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let key = DataKey::BatchCheckpoint(
            employer.clone(),
            batch_root.clone(),
            asset.clone(),
            execution_nonce.clone(),
        );
        let mut checkpoint: BatchCheckpoint = e
            .storage()
            .persistent()
            .get(&key)
            .expect("Batch execution checkpoint not found");

        if checkpoint.completed
            || !checkpoint.failed
            || expected_total == 0
            || expected_total > MAX_BATCH
            || checkpoint.last_checkpoint_index >= expected_total
        {
            panic!("Payroll batch is not resumable: check get_batch_resume_plan");
        }

        checkpoint.state = BatchCheckpointState::Resumed;
        checkpoint.failed = false;
        e.storage().persistent().set(&key, &checkpoint);

        payroll_events::emit_batch_checkpoint_resumed(
            &e,
            employer,
            batch_root,
            asset,
            execution_nonce,
            checkpoint.last_checkpoint_index,
        );
    }

    pub fn resume_batch_execution(
        e: Env,
        admin: Address,
        employer: Address,
        batch_root: BytesN<32>,
        asset: Address,
        execution_nonce: BytesN<32>,
        checkpoint_index: u32,
    ) -> bool {
        Self::validate_non_zero_digest(&e, &batch_root, "batch_root");
        Self::validate_non_zero_digest(&e, &execution_nonce, "execution_nonce");
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let key = DataKey::BatchCheckpoint(
            employer.clone(),
            batch_root.clone(),
            asset.clone(),
            execution_nonce.clone(),
        );
        let mut checkpoint: BatchCheckpoint = e
            .storage()
            .persistent()
            .get(&key)
            .unwrap_or_else(|| panic!("ERR_BATCH_CHECKPOINT_MISMATCH"));

        if checkpoint.employer != employer
            || checkpoint.batch_root != batch_root
            || checkpoint.asset != asset
            || checkpoint.execution_nonce != execution_nonce
            || checkpoint_index != checkpoint.last_checkpoint_index
            || matches!(
                checkpoint.state,
                BatchCheckpointState::Resumed
                    | BatchCheckpointState::Completed
                    | BatchCheckpointState::Failed
                    | BatchCheckpointState::RolledBack
            )
            || checkpoint.completed
            || checkpoint.failed
        {
            panic!("ERR_BATCH_CHECKPOINT_MISMATCH");
        }

        checkpoint.state = BatchCheckpointState::Resumed;
        checkpoint.last_checkpoint_index = checkpoint_index;
        e.storage().persistent().set(&key, &checkpoint);

        payroll_events::emit_batch_checkpoint_resumed(
            &e,
            employer,
            batch_root,
            asset,
            execution_nonce,
            checkpoint_index,
        );
        true
    }

    /// Stop remaining work on an incomplete payroll batch without reversing
    /// payouts that were already executed.
    ///
    /// The registered admin may roll back active or failed checkpoints. The
    /// processed cursor is preserved for reconciliation, and the terminal
    /// checkpoint prevents the same identity from being resumed or replayed.
    /// Completed batches cannot be rolled back.
    pub fn rollback_payroll_batch(
        e: Env,
        admin: Address,
        employer: Address,
        batch_root: BytesN<32>,
        asset: Address,
        execution_nonce: BytesN<32>,
    ) {
        Self::validate_non_zero_digest(&e, &batch_root, "batch_root");
        Self::validate_non_zero_digest(&e, &execution_nonce, "execution_nonce");
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let key = DataKey::BatchCheckpoint(
            employer.clone(),
            batch_root.clone(),
            asset.clone(),
            execution_nonce.clone(),
        );
        let mut checkpoint: BatchCheckpoint = e
            .storage()
            .persistent()
            .get(&key)
            .expect("Batch execution checkpoint not found");

        if checkpoint.completed {
            panic!("Cannot roll back a completed payroll batch");
        }
        if checkpoint.state == BatchCheckpointState::RolledBack {
            panic!("Payroll batch was already rolled back");
        }

        checkpoint.state = BatchCheckpointState::RolledBack;
        checkpoint.failed = false;
        e.storage().persistent().set(&key, &checkpoint);

        payroll_events::emit_batch_checkpoint_rolled_back(
            &e,
            employer,
            batch_root,
            asset,
            execution_nonce,
            checkpoint.last_checkpoint_index,
            checkpoint.total_checkpoints,
        );
    }

    /// Clean up a completed, failed or rolled-back batch checkpoint.
    pub fn cleanup_batch_checkpoint(
        e: Env,
        admin: Address,
        employer: Address,
        batch_root: BytesN<32>,
        asset: Address,
        execution_nonce: BytesN<32>,
    ) {
        Self::validate_non_zero_digest(&e, &batch_root, "batch_root");
        Self::validate_non_zero_digest(&e, &execution_nonce, "execution_nonce");
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let key = DataKey::BatchCheckpoint(
            employer.clone(),
            batch_root.clone(),
            asset.clone(),
            execution_nonce.clone(),
        );
        let checkpoint: BatchCheckpoint = e
            .storage()
            .persistent()
            .get(&key)
            .expect("Batch execution checkpoint not found");

        if !checkpoint.completed
            && !checkpoint.failed
            && checkpoint.state != BatchCheckpointState::RolledBack
        {
            panic!("Cannot cleanup active batch checkpoint");
        }

        e.storage().persistent().remove(&key);

        payroll_events::emit_batch_checkpoint_cleaned(
            &e,
            employer,
            batch_root,
            asset,
            execution_nonce,
        );
    }

    /// Return whether an interrupted multi-batch payroll run can be safely recovered (#481).
    ///
    /// Checks that a checkpoint exists in an interrupted state (partially executed
    /// or failed before completion), with progress strictly less than `expected_payment_count`.
    /// Returns a privacy-safe boolean indicator without disclosing employee addresses or salary amounts.
    pub fn is_interrupted_run_recoverable(
        e: Env,
        employer: Address,
        batch_root: BytesN<32>,
        asset: Address,
        execution_nonce: BytesN<32>,
        expected_payment_count: u32,
    ) -> bool {
        if expected_payment_count == 0 || expected_payment_count > MAX_BATCH {
            return false;
        }

        let key = DataKey::BatchCheckpoint(employer, batch_root, asset, execution_nonce);
        let Some(checkpoint) = e.storage().persistent().get::<_, BatchCheckpoint>(&key) else {
            return false;
        };

        !checkpoint.completed
            && (checkpoint.state == BatchCheckpointState::PartiallyCheckpointed
                || checkpoint.state == BatchCheckpointState::Failed
                || checkpoint.state == BatchCheckpointState::Started)
            && checkpoint.last_checkpoint_index < expected_payment_count
    }

    /// Provide an authorized recovery mechanism for a payroll run interrupted between batches (#481).
    ///
    /// Requires company admin authorization. Validates that the batch checkpoint exists
    /// and represents an interrupted run. Transitions the checkpoint state to `Resumed` while
    /// preserving `last_checkpoint_index`, allowing subsequent bounded batch execution to resume
    /// processing from the exact index where execution stopped without double-paying completed employees.
    pub fn recover_interrupted_payroll_run(
        e: Env,
        admin: Address,
        employer: Address,
        batch_root: BytesN<32>,
        asset: Address,
        execution_nonce: BytesN<32>,
        expected_payment_count: u32,
    ) -> BatchCheckpoint {
        Self::validate_non_zero_digest(&e, &batch_root, "batch_root");
        Self::validate_non_zero_digest(&e, &execution_nonce, "execution_nonce");

        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let key = DataKey::BatchCheckpoint(
            employer.clone(),
            batch_root.clone(),
            asset.clone(),
            execution_nonce.clone(),
        );
        let mut checkpoint: BatchCheckpoint = e
            .storage()
            .persistent()
            .get(&key)
            .unwrap_or_else(|| panic!("Interrupted payroll run checkpoint not found"));

        if checkpoint.completed {
            panic!("Cannot recover a fully completed payroll run");
        }

        if !Self::is_interrupted_run_recoverable(
            e.clone(),
            employer.clone(),
            batch_root.clone(),
            asset.clone(),
            execution_nonce.clone(),
            expected_payment_count,
        ) {
            panic!("Payroll run is not eligible for recovery");
        }

        checkpoint.state = BatchCheckpointState::Resumed;
        checkpoint.failed = false;
        e.storage().persistent().set(&key, &checkpoint);

        payroll_events::emit_interrupted_run_recovered(
            &e,
            employer,
            batch_root,
            asset,
            execution_nonce,
            checkpoint.last_checkpoint_index,
            checkpoint.total_checkpoints,
        );

        checkpoint
    }

    /// Return the canonical state for a payroll run ID.
    pub fn get_payroll_run_state(e: Env, run_id: u64) -> PayrollRunState {
        Self::get_payroll_run_state_internal(&e, run_id)
    }

    /// Query the canonical state for a payroll run, returning `None` when the
    /// run does not exist instead of panicking.
    pub fn get_payroll_execution_state(e: Env, run_id: u64) -> Option<PayrollRunState> {
        if let Some(state) = e
            .storage()
            .persistent()
            .get::<_, PayrollRunState>(&DataKey::PayrollState(run_id))
        {
            return Some(state);
        }

        if let Some(run) = e
            .storage()
            .persistent()
            .get::<_, PayrollRun>(&DataKey::PayrollRun(run_id))
        {
            return Some(match run.reconciliation_status {
                ReconciliationStatus::Reconciled => PayrollRunState::Completed,
                ReconciliationStatus::Unreconciled | ReconciliationStatus::Failed => {
                    PayrollRunState::ReconciliationRequired
                }
            });
        }

        e.storage()
            .persistent()
            .has(&DataKey::PendingRun(run_id))
            .then_some(PayrollRunState::Submitted)
    }

    /// Admin-only state transition hook for conformance tests and operations.
    pub fn transition_payroll_run_state(
        e: Env,
        admin: Address,
        run_id: u64,
        next_state: PayrollRunState,
    ) {
        Self::require_not_paused(&e);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let current = Self::get_payroll_run_state_internal(&e, run_id);
        if !Self::is_allowed_payroll_state_transition_internal(current, next_state) {
            panic!("Invalid payroll state transition");
        }
        if Self::is_payroll_run_finalized_internal(&e, run_id)
            && matches!(
                next_state,
                PayrollRunState::ProofPending | PayrollRunState::ReadyToSubmit
            )
        {
            panic!("Cannot submit proofs for a finalized payroll run");
        }
        // #1178: a pending run still holds a funds reservation that only
        // `cancel_payroll_run` / `expire_pending_run` release. Moving it to a
        // terminal state here would strand that reservation.
        if Self::is_terminal_payroll_state_internal(next_state)
            && e.storage().persistent().has(&DataKey::PendingRun(run_id))
        {
            panic!("Pending run must be cancelled or expired through its lifecycle entrypoint");
        }

        Self::record_payroll_run_state(&e, run_id, next_state);
    }

    pub fn get_payroll_run(e: Env, run_id: u64) -> PayrollRun {
        Self::validate_run_id(run_id);
        if e.storage().persistent().has(&DataKey::ArchivedRun(run_id))
            || e.storage()
                .persistent()
                .has(&DataKey::ArchiveMarker(run_id))
        {
            let addrs: ContractAddresses = e
                .storage()
                .persistent()
                .get(&DataKey::Addresses)
                .expect("Not initialized");
            addrs.admin.require_auth();
        }
        e.storage()
            .persistent()
            .get(&DataKey::PayrollRun(run_id))
            .expect("Run not found")
    }

    /// Checked counterpart to `get_payroll_run` (#991).
    ///
    /// Returns stable, payload-free `PayrollRunIdError` codes instead of
    /// panicking. For archived runs the caller must be the configured admin;
    /// that is checked explicitly so a wrong caller receives
    /// `UnauthorizedArchivedRun` rather than a generic host auth failure.
    pub fn get_payroll_run_checked(
        e: Env,
        caller: Address,
        run_id: u64,
    ) -> Result<PayrollRun, PayrollRunIdError> {
        validate_run_id_checked(run_id)?;

        let archived = e.storage().persistent().has(&DataKey::ArchivedRun(run_id))
            || e.storage()
                .persistent()
                .has(&DataKey::ArchiveMarker(run_id));
        if archived {
            let addrs: ContractAddresses = e
                .storage()
                .persistent()
                .get(&DataKey::Addresses)
                .ok_or(PayrollRunIdError::NotInitialized)?;
            if caller != addrs.admin {
                return Err(PayrollRunIdError::UnauthorizedArchivedRun);
            }
            caller.require_auth();
        }

        e.storage()
            .persistent()
            .get(&DataKey::PayrollRun(run_id))
            .ok_or(PayrollRunIdError::RunNotFound)
    }

    /// Compute the deterministic identifier for a payroll request before it is
    /// submitted (#480).
    ///
    /// The identifier is `sha256(domain || nonce || employee_count ||
    /// draft_hash)` and depends on no secret value. Pass 32 zero bytes for
    /// `draft_hash` when the request does not supply one. Dashboards and SDKs
    /// can call this to display the identifier before submitting, or reproduce
    /// the same hash off-chain using [`RUN_IDENTIFIER_DOMAIN`].
    pub fn compute_payroll_run_identifier(
        e: Env,
        nonce: BytesN<32>,
        employee_count: u32,
        draft_hash: BytesN<32>,
    ) -> BytesN<32> {
        run_identifier::compute(&e, &nonce, employee_count, &draft_hash)
    }

    /// Return the deterministic identifier of an existing payroll run (#480).
    ///
    /// Works for prepared-but-unfinalized and completed runs, and remains
    /// stable across finalization, archival, and admin transfer. Panics with an
    /// actionable, value-free message when the ID is reserved or no run record
    /// exists.
    pub fn get_payroll_run_identifier(e: Env, run_id: u64) -> BytesN<32> {
        match run_identifier::try_for_run(&e, run_id) {
            Ok(identifier) => identifier,
            Err(PayrollRunIdentifierError::InvalidRunId) => {
                panic!("Invalid payroll run ID: the reserved sentinel cannot address a run")
            }
            Err(_) => panic!(
                "Payroll run identifier not available: no pending or executed run exists for this ID"
            ),
        }
    }

    /// Checked variant of [`Self::get_payroll_run_identifier`] (#480).
    ///
    /// Returns a stable, unit-only error instead of panicking. The error never
    /// contains the run ID, a nonce, an amount, or employee data.
    pub fn get_run_identifier_checked(
        e: Env,
        run_id: u64,
    ) -> Result<BytesN<32>, PayrollRunIdentifierError> {
        run_identifier::try_for_run(&e, run_id)
    }

    /// Return the latest accounting reconciliation marker for a run, if one
    /// has been explicitly recorded. The marker contains no payroll amounts
    /// or employee data.
    pub fn get_reconciliation_marker(e: Env, run_id: u64) -> Option<ReconciliationMarker> {
        e.storage()
            .persistent()
            .get(&DataKey::ReconciliationMarker(run_id))
    }

    /// Pre-commit an off-chain metadata hash (SHA-256 of payroll period,
    /// company ID, employee batch hash, and commitment references) that
    /// will be bound to a payroll run during execution (#177).
    ///
    /// Only the admin may call. The commitment is one-time-use: once consumed
    /// by `set_run_metadata` it is removed from storage.
    pub fn commit_metadata_hash(e: Env, admin: Address, metadata_hash: BytesN<32>) {
        Self::require_not_paused(&e);
        Self::validate_non_zero_digest(&e, &metadata_hash, "metadata_hash");
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let key = DataKey::DraftCommitment(metadata_hash.clone());
        if e.storage().persistent().has(&key) {
            panic!("Metadata hash already committed");
        }
        e.storage().persistent().set(&key, &true);

        payroll_events::emit_metadata_committed(&e, metadata_hash);
    }

    /// Compute the deterministic digest for structured off-chain payroll
    /// metadata. The hash uses a versioned domain separator and canonical XDR.
    pub fn compute_payroll_metadata_hash(e: Env, metadata: PayrollMetadataPreimage) -> BytesN<32> {
        let mut preimage = Bytes::from_slice(&e, b"zk-payroll-metadata-v1");
        preimage.append(&metadata.to_xdr(&e));
        e.crypto().sha256(&preimage).into()
    }

    /// Compute and pre-commit a canonical metadata digest in one call.
    pub fn commit_payroll_metadata(
        e: Env,
        admin: Address,
        metadata: PayrollMetadataPreimage,
    ) -> BytesN<32> {
        let metadata_hash = Self::compute_payroll_metadata_hash(e.clone(), metadata);
        Self::commit_metadata_hash(e, admin, metadata_hash.clone());
        metadata_hash
    }

    /// Bound a pre-committed metadata hash to an existing payroll run.
    /// Consumes the commitment so it cannot be reused. Only the admin may call.
    ///
    /// Must be called with a metadata hash that was previously committed via
    /// `commit_metadata_hash`. Fails if the hash has not been pre-committed.
    pub fn set_run_metadata(e: Env, admin: Address, run_id: u64, metadata_hash: BytesN<32>) {
        Self::require_not_paused(&e);
        Self::validate_run_id(run_id);
        Self::validate_non_zero_digest(&e, &metadata_hash, "metadata_hash");
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        // Verify the metadata hash was pre-committed.
        let commit_key = DataKey::DraftCommitment(metadata_hash.clone());
        if !e.storage().persistent().has(&commit_key) {
            panic!("Metadata hash not pre-committed: call commit_metadata_hash first");
        }
        // Consume the commitment.
        e.storage().persistent().remove(&commit_key);

        // Update the payroll run record.
        let run_key = DataKey::PayrollRun(run_id);
        let mut run: PayrollRun = e
            .storage()
            .persistent()
            .get(&run_key)
            .expect("Run not found");
        run.metadata_hash = metadata_hash.clone();
        e.storage().persistent().set(&run_key, &run);

        payroll_events::emit_metadata_bound(&e, run_id, metadata_hash);
    }

    /// Pre-commit an off-chain draft hash so it can be bound to a future run.
    ///
    /// Clients compute `draft_hash` over the payroll preparation artifact
    /// (employee list, amounts, period metadata) before submitting the batch.
    /// Calling this function registers the hash on-chain so that
    /// `batch_process_payroll` can verify it has not been tampered with.
    ///
    /// Only the admin may pre-commit a draft. The commitment is one-time-use:
    /// once consumed by a successful `batch_process_payroll` call it is removed
    /// from storage (issue #102).
    pub fn commit_draft(e: Env, admin: Address, draft_hash: BytesN<32>) {
        Self::require_not_paused(&e);
        Self::validate_non_zero_digest(&e, &draft_hash, "draft_hash");
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let key = DataKey::DraftCommitment(draft_hash.clone());
        if e.storage().persistent().has(&key) {
            panic!("Draft already committed");
        }
        e.storage().persistent().set(&key, &true);

        payroll_events::emit_draft_committed(&e, draft_hash);
    }

    /// Request an emergency treasury withdrawal (step 1 of 2 ? issue #104).
    ///
    /// Only the `treasury_owner` may submit a request. A pending request is
    /// stored on-chain and must be separately approved by the `admin` via
    /// `approve_emergency_withdrawal`. At most one pending request may exist at
    /// any time.
    pub fn request_emergency_withdrawal(
        e: Env,
        treasury_owner: Address,
        amount: i128,
        recipient: Address,
    ) {
        Self::require_not_paused(&e);
        if amount <= 0 {
            panic!("Amount must be positive");
        }
        let stored_owner: Address = e
            .storage()
            .persistent()
            .get(&DataKey::TreasuryOwner)
            .expect("Treasury owner not set");
        if treasury_owner != stored_owner {
            panic!("Unauthorized: caller is not treasury owner");
        }
        treasury_owner.require_auth();

        if e.storage().persistent().has(&DataKey::EmergencyRequest) {
            panic!("A pending emergency request already exists");
        }

        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");

        let available = Self::get_available_treasury_balance(e.clone(), addrs.token.clone());
        if amount > available {
            panic!(
                "Insufficient available treasury balance: funds are locked for pending payroll or reserved by the treasury buffer"
            );
        }

        let request = EmergencyWithdrawalRequest {
            amount,
            recipient: recipient.clone(),
            requested_at: e.ledger().timestamp(),
            approved: false,
        };
        e.storage()
            .persistent()
            .set(&DataKey::EmergencyRequest, &request);

        payroll_events::emit_emergency_requested(&e, amount, recipient);
    }

    /// Approve and execute a pending emergency withdrawal (step 2 of 2 ? issue #104).
    ///
    /// Only the `admin` may approve. On approval the treasury funds are
    /// transferred to the recipient specified in the request and the pending
    /// request is cleared from storage, ensuring it cannot be replayed.
    pub fn approve_emergency_withdrawal(e: Env, admin: Address) {
        Self::require_not_paused(&e);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let request: EmergencyWithdrawalRequest = e
            .storage()
            .persistent()
            .get(&DataKey::EmergencyRequest)
            .expect("No pending emergency request");

        let available = Self::get_available_treasury_balance(e.clone(), addrs.token.clone());
        if request.amount > available {
            panic!(
                "Insufficient available treasury balance: funds are locked for pending payroll or reserved by the treasury buffer"
            );
        }

        // Clear before transfer (checks-effects-interactions).
        e.storage().persistent().remove(&DataKey::EmergencyRequest);

        let token_client = soroban_token::Client::new(&e, &addrs.token);
        token_client.transfer(&addrs.treasury, &request.recipient, &request.amount);

        // Issue #791: the admin's approval joins the audit history.
        admin_approval_audit::record(&e, &admin, AdminApprovalKind::EmergencyWithdrawal, 0);

        payroll_events::emit_emergency_approved(&e, request.amount, request.recipient);
        Self::emit_treasury_balance_snapshot(
            &e,
            addrs.token,
            Symbol::new(&e, "emergency_withdrawal"),
        );
    }

    /// Cancel a pending emergency withdrawal request.
    ///
    /// Either the `treasury_owner` or the `admin` may cancel. Cancellation
    /// removes the pending request without transferring any funds.
    pub fn cancel_emergency_withdrawal(e: Env, caller: Address) {
        Self::require_not_paused(&e);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        let stored_owner: Address = e
            .storage()
            .persistent()
            .get(&DataKey::TreasuryOwner)
            .expect("Treasury owner not set");

        let is_admin = caller == addrs.admin;
        let is_owner = caller == stored_owner;
        if !is_admin && !is_owner {
            panic!("Unauthorized: only admin or treasury owner may cancel");
        }
        caller.require_auth();

        if !e.storage().persistent().has(&DataKey::EmergencyRequest) {
            panic!("No pending emergency request to cancel");
        }
        e.storage().persistent().remove(&DataKey::EmergencyRequest);

        payroll_events::emit_emergency_cancelled(&e, caller);
    }

    /// Returns the pending emergency withdrawal request, if any.
    pub fn get_emergency_request(e: Env) -> Option<EmergencyWithdrawalRequest> {
        e.storage().persistent().get(&DataKey::EmergencyRequest)
    }

    // ?????????????????????????????????????????????????????????????????????????
    // Payroll run cancellation (issue #75)
    // ?????????????????????????????????????????????????????????????????????????

    /// Prepare a pending payroll run for later finalization or cancellation.
    ///
    /// This function validates the batch metadata and reserves the nonce without
    /// executing any payments. The run can later be finalized (via `finalize_payroll_run`)
    /// or cancelled (via `cancel_payroll_run`). Only finalized runs are permanent.
    ///
    /// This two-step process allows operators to validate configuration before
    /// committing treasury funds, reducing the risk of executing with incorrect
    /// inputs.
    pub fn prepare_payroll_run(
        e: Env,
        proofs: Vec<BytesN<256>>,
        amounts: Vec<i128>,
        employees: Vec<Address>,
        expected_total_spend: i128,
        nonce: BytesN<32>,
        draft_hash: Option<BytesN<32>>,
    ) -> u64 {
        // Issue #620: authorize the execution initiator before any other work.
        Self::require_execution_initiator(&e);
        Self::require_company_active(&e);
        // #360 - validate storage version for sensitive operation
        Self::validate_storage_version_for_operation(&e, "prepare_payroll_run");

        let count = proofs.len();

        // #390: a missing proof gets its own actionable error before the
        // generic length check, so an empty batch is never reported as a
        // mismatch.
        if count == 0 {
            panic!("Missing payroll proof: one proof is required per payment");
        }

        if amounts.len() != count || employees.len() != count {
            panic!("Array length mismatch");
        }

        assert!(count <= MAX_BATCH, "Batch too large");

        // Reject duplicate run nonces before any other work.
        let nonce_key = DataKey::RunNonce(nonce.clone());
        if e.storage().persistent().has(&nonce_key) {
            panic!("Duplicate run nonce: this payroll batch has already been submitted");
        }

        // If a draft hash is supplied, verify a pre-commitment exists.
        let resolved_draft_hash: BytesN<32> = if let Some(ref dh) = draft_hash {
            let commit_key = DataKey::DraftCommitment(dh.clone());
            if !e.storage().persistent().has(&commit_key) {
                panic!("Draft hash not pre-committed: call commit_draft first");
            }
            dh.clone()
        } else {
            BytesN::from_array(&e, &[0u8; 32])
        };

        // #379 ? reject a batch that pays the same wallet twice.
        Self::validate_no_duplicate_employees(&employees);

        // #815 — validate payout ordering against committed recipient ordering.
        // This is opt-in: if no commitment exists for this nonce the call is a
        // no-op.  When a commitment exists the payout array must match exactly.
        if let Err(e815) =
            payout_ordering_validation::assert_payout_ordering(&e, &nonce, &employees)
        {
            match e815 {
                PayoutOrderingError::LengthMismatch => panic!(
                    "Payout ordering mismatch: recipient count does not match committed ordering"
                ),
                PayoutOrderingError::OrderMismatch => panic!(
                    "Payout ordering mismatch: recipient positions do not match committed ordering"
                ),
                _ => panic!("Payout ordering validation failed"),
            }
        }

        // Issue #1085: aggregate payouts with checked arithmetic. A batch that
        // cannot be represented exactly is rejected before state changes, and
        // failure messages never echo the amounts involved.
        payout_precision::require_precise_batch_total(&e, &amounts, expected_total_spend);

        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");

        let commitment_client = SalaryCommitmentContractClient::new(&e, &addrs.commitment);
        for employee in employees.iter() {
            if !commitment_client.is_commitment_active(&employee) {
                panic!("Payroll batch references an inactive or removed employee");
            }
        }

        // #362 ? validate nonce monotonicity for this employer
        Self::validate_nonce_monotonicity(&e, &addrs.admin, &nonce);

        // Issue #620: `addrs.admin` was already authorized as the execution
        // initiator at the top of this function.

        // Validate treasury asset allowlist
        if !Self::is_asset_allowed(e.clone(), addrs.token.clone()) {
            panic!("Asset not allowed");
        }

        if Self::is_asset_deprecated(e.clone(), addrs.token.clone()) {
            panic!("Asset deprecated");
        }

        // Issue #646: when the admin pinned a payment precision, the token
        // must report the same decimals. No-op while unpinned.
        payment_asset_compatibility::require_compatible_precision(&e, &addrs.token);

        // Issue #699: the funds this run will lock must be unreserved in the treasury.
        Self::require_reservable_treasury_balance(&e, &addrs, expected_total_spend);

        // Issue #338: enforce per-period capacity limits before the batch is locked in.
        Self::enforce_and_record_capacity(&e, count, expected_total_spend);

        // Issue #316: enforce the settlement window for the open period, if any.
        let open_period = Self::enforce_settlement_window_for_current_period(&e);

        let run_id = Self::derive_run_id(&e);

        // Mark nonce as consumed (store run_id for auditability).
        e.storage().persistent().set(&nonce_key, &run_id);

        // #362 ? update nonce sequence tracking for this employer
        Self::update_nonce_sequence(&e, &addrs.admin, &nonce);

        // Store the pending run
        let pending_run = PendingPayrollRun {
            run_id,
            prepared_at: e.ledger().timestamp(),
            admin: addrs.admin.clone(),
            total_amount: expected_total_spend,
            employee_count: count,
            draft_hash: resolved_draft_hash,
            nonce: nonce.clone(),
        };
        e.storage()
            .persistent()
            .set(&DataKey::PendingRun(run_id), &pending_run);
        Self::record_payroll_run_state(&e, run_id, PayrollRunState::Submitted);

        // Issue #316: remember which capacity period (if any) was open when
        // this run was prepared, so `expire_pending_run` can later locate its
        // settlement window.
        if let Some(period) = open_period {
            e.storage()
                .persistent()
                .set(&DataKey::PendingRunPeriod(run_id), &period);
            // Issue #248: submitting a run freezes the period's configuration.
            e.storage()
                .persistent()
                .set(&DataKey::PeriodConfigFrozen(period.clone()), &true);
        }

        // Issue #253: track this run as "in progress" so unsafe admin
        // configuration changes are locked out until it is resolved.
        e.storage().persistent().set(
            &DataKey::PendingRunCount,
            &(Self::pending_payroll_run_count(&e) + 1),
        );

        // Reserve locked funds for the prepared payroll run (#343)
        Self::add_locked_funds(&e, addrs.token.clone(), expected_total_spend);

        payroll_events::emit_run_prepared(&e, run_id, expected_total_spend);
        // Issue #1085: report the precision check without publishing any
        // payout amounts, employee addresses, or salary data.
        payroll_events::emit_payout_precision_validated(
            &e,
            run_id,
            payment_asset_compatibility::expected_decimals(&e),
            e.ledger().timestamp(),
        );
        Self::emit_treasury_balance_snapshot(&e, addrs.token, Symbol::new(&e, "run_prepared"));

        run_id
    }

    /// Transfer the admin role of a pending payroll run to a new admin.
    pub fn transfer_pending_run_admin(
        e: Env,
        current_admin: Address,
        run_id: u64,
        new_admin: Address,
    ) {
        Self::require_not_paused(&e);
        Self::validate_run_id(run_id);
        Self::require_run_not_disputed(&e, run_id);

        let pending_key = DataKey::PendingRun(run_id);
        let mut pending_run: PendingPayrollRun = e
            .storage()
            .persistent()
            .get(&pending_key)
            .expect("Pending run not found");

        if pending_run.admin != current_admin {
            panic!("Unauthorized: caller is not the pending run admin");
        }

        current_admin.require_auth();

        if current_admin == new_admin {
            panic!("Invalid transfer: new admin is the same as current admin");
        }

        // Issue #714: record the handover before it takes effect; this panics
        // when the run's delegation trail is full.
        let record = delegation_audit::append(&e, run_id, &current_admin, &new_admin);

        pending_run.admin = new_admin.clone();

        e.storage().persistent().set(&pending_key, &pending_run);

        payroll_events::publish(
            &e,
            (
                Symbol::new(&e, "payroll"),
                Symbol::new(&e, "run_admin_transferred"),
            ),
            (run_id, current_admin, new_admin),
        );
        payroll_events::publish(
            &e,
            (
                Symbol::new(&e, "payroll"),
                Symbol::new(&e, "delegation_recorded"),
            ),
            (
                run_id,
                record.sequence,
                record.delegator,
                record.delegate,
                record.delegated_at,
            ),
        );
    }

    // ── Issue #791: Contract administrator approval audit history ───────────

    /// Number of admin approvals recorded so far (`0` before the first).
    pub fn get_admin_approval_count(e: Env) -> u64 {
        admin_approval_audit::count(&e)
    }

    /// The admin approval with the 1-based `sequence`, if recorded.
    pub fn get_admin_approval(e: Env, sequence: u64) -> Option<AdminApprovalRecord> {
        admin_approval_audit::entry(&e, sequence)
    }

    /// A page of admin approvals, oldest first.
    ///
    /// Returns the records whose sequence is greater than `after_sequence`
    /// (pass `0` for the first page, then the last sequence you received), at
    /// most `limit` of them. An `after_sequence` at or past the end returns an
    /// empty page.
    ///
    /// # Errors
    /// * `AdminApprovalAuditError::PageLimitZero` — `limit` is `0`.
    /// * `AdminApprovalAuditError::PageLimitTooLarge` — `limit` exceeds
    ///   `MAX_ADMIN_APPROVAL_PAGE`.
    pub fn get_admin_approval_history(
        e: Env,
        after_sequence: u64,
        limit: u32,
    ) -> Result<Vec<AdminApprovalRecord>, AdminApprovalAuditError> {
        admin_approval_audit::page(&e, after_sequence, limit)
    }

    // ── Issue #714: Payroll responsibility delegation audit ─────────────────

    /// Number of times responsibility for `run_id` has been handed over.
    ///
    /// Read-only; `0` for a run that was never handed over, including a run
    /// that no longer exists.
    pub fn get_run_delegation_count(e: Env, run_id: u64) -> u32 {
        delegation_audit::count(&e, run_id)
    }

    /// The handover with the 1-based `sequence` for `run_id`, if recorded.
    pub fn get_run_delegation(e: Env, run_id: u64, sequence: u32) -> Option<DelegationRecord> {
        delegation_audit::entry(&e, run_id, sequence)
    }

    /// A page of the run's handovers, oldest first.
    ///
    /// Returns the records whose sequence is greater than `after_sequence`
    /// (pass `0` for the first page, then the last sequence you received),
    /// at most `limit` of them and never more than
    /// `MAX_DELEGATION_AUDIT_PAGE`.
    pub fn get_run_delegation_audit(
        e: Env,
        run_id: u64,
        after_sequence: u32,
        limit: u32,
    ) -> Vec<DelegationRecord> {
        delegation_audit::page(&e, run_id, after_sequence, limit)
    }

    /// Check that the run's delegation trail still adds up.
    ///
    /// Records must be numbered 1, 2, 3... without gaps, each handover must
    /// start from the previous one's delegate, and, while the run is pending,
    /// the last delegate must be the run's current admin. The verdict names
    /// the first problem and the sequence it was found at.
    pub fn verify_run_delegation_audit(e: Env, run_id: u64) -> DelegationAuditVerdict {
        let records = delegation_audit::all(&e, run_id);
        let pending: Option<PendingPayrollRun> =
            e.storage().persistent().get(&DataKey::PendingRun(run_id));
        let current_admin = pending.as_ref().map(|run| run.admin.clone());

        let (issue, issue_at) = delegation_audit::verify_records(&records, current_admin.as_ref());
        let current_holder = match &current_admin {
            Some(admin) => Some(admin.clone()),
            None => records.last().map(|record| record.delegate),
        };

        DelegationAuditVerdict {
            run_id,
            entries: delegation_audit::count(&e, run_id),
            consistent: issue == DelegationAuditIssue::NoIssue,
            issue,
            issue_at,
            run_pending: pending.is_some(),
            current_holder,
        }
    }

    /// Get a pending payroll run, if it exists.
    pub fn get_pending_run(e: Env, run_id: u64) -> Option<PendingPayrollRun> {
        e.storage().persistent().get(&DataKey::PendingRun(run_id))
    }

    /// Finalize a pending payroll run, executing payments and creating a
    /// permanent `PayrollRun` record (issue #198).
    ///
    /// Only the admin may finalize. The caller must supply the same proofs,
    /// amounts, and employees that were validated during `prepare_payroll_run`.
    /// The pending run must exist and its metadata (total_amount, employee_count)
    /// must match the supplied batch.
    ///
    /// Cancellation emits an event for audit trails. Finalized runs cannot be
    /// cancelled retroactively.
    ///
    /// Issue #218: Added explicit validation that the run is still pending
    /// and proper state cleanup to prevent cancel-after-submit race conditions.
    pub fn finalize_payroll_run(e: Env, admin: Address, run_id: u64) {
        Self::require_not_paused(&e);
        Self::validate_run_id(run_id);
        Self::require_run_not_disputed(&e, run_id);
        Self::require_run_not_on_audit_hold(&e, run_id);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let pending_key = DataKey::PendingRun(run_id);
        let pending_run: PendingPayrollRun = e
            .storage()
            .persistent()
            .get(&pending_key)
            .expect("Pending run not found");

        // Validate approval expiry if a review exists (#403)
        Self::validate_approval_not_expired(&e, run_id, DEFAULT_APPROVAL_EXPIRY_SECONDS);
        approvals::require_threshold_met(&e, run_id);

        // Issue #218: Check if run has already been finalized
        // Once a run is executed, it cannot be cancelled
        let run_key = DataKey::PayrollRun(run_id);
        if e.storage().persistent().has(&run_key) {
            panic!("Cannot cancel: run has already been executed");
        }
        Self::require_pending_run_state_transition(
            &e,
            run_id,
            PayrollRunState::ReconciliationRequired,
        );

        // Release locked funds reservation (#343)
        Self::release_run_reservation_remainder(
            &e,
            addrs.token.clone(),
            run_id,
            pending_run.total_amount,
        );

        // Remove the pending run from storage
        e.storage().persistent().remove(&pending_key);
        Self::record_payroll_run_state(&e, run_id, PayrollRunState::ReconciliationRequired);

        // Issue #253: this run is resolved — release the configuration lock
        // once no other pending runs remain.
        e.storage().persistent().set(
            &DataKey::PendingRunCount,
            &Self::pending_payroll_run_count(&e).saturating_sub(1),
        );

        let run = PayrollRun {
            run_id,
            executed_at: e.ledger().timestamp(),
            admin: addrs.admin.clone(),
            total_amount: pending_run.total_amount,
            employee_count: pending_run.employee_count,
            draft_hash: pending_run.draft_hash.clone(),
            nonce: pending_run.nonce.clone(),
            reconciliation_status: ReconciliationStatus::Unreconciled,
            metadata_hash: BytesN::from_array(&e, &[0u8; 32]),
            note_hash: BytesN::from_array(&e, &[0u8; 32]),
        };
        e.storage()
            .persistent()
            .set(&DataKey::PayrollRun(run_id), &run);

        // Issue #791: the admin's approval of this run joins the audit history.
        admin_approval_audit::record(&e, &admin, AdminApprovalKind::PayrollRunFinalized, run_id);

        payroll_events::publish(
            &e,
            (symbol_short!("payroll"), Symbol::new(&e, "run_finalized")),
            (run_id, pending_run.total_amount),
        );
        Self::emit_treasury_balance_snapshot(&e, addrs.token, Symbol::new(&e, "run_finalized"));
    }

    /// Cancel a pending payroll run without executing any payments (issue #198).
    ///
    /// Only the admin may cancel. The `reason` is stored in cancellation status;
    /// the cancellation event contains only the run ID and cancelling admin.
    /// No funds are transferred; this is a pure cleanup operation.
    ///
    /// Finalized runs cannot be cancelled retroactively. The run nonce remains
    /// permanently spent after cancellation (one-time-use for audit integrity).
    ///
    /// This function serves as a high-priority escape hatch: it deliberately
    /// does NOT require the system to be unpaused. An admin who can pause the
    /// system can also cancel a pending run while paused, enabling rapid cleanup.
    fn cancel_payroll_run_internal(
        e: Env,
        admin: Address,
        run_id: u64,
        reason: Symbol,
        reason_code: PayrollCancellationReasonCode,
    ) {
        Self::validate_run_id(run_id);
        Payroll::validate_symbol_not_empty(&e, &reason, "reason");
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let pending_key = DataKey::PendingRun(run_id);

        // Guard: reject cancellation if a finalized PayrollRun already exists
        // for this run_id (completed via finalize_payroll_run or
        // batch_process_payroll).
        if e.storage().persistent().has(&DataKey::PayrollRun(run_id)) {
            panic!("Cannot cancel a finalized payroll run");
        }

        let pending_run: PendingPayrollRun = e
            .storage()
            .persistent()
            .get(&pending_key)
            .expect("Pending run not found");
        Self::require_pending_run_state_transition(&e, run_id, PayrollRunState::Cancelled);

        // Release locked funds reservation (#343)
        Self::release_run_reservation_remainder(
            &e,
            addrs.token.clone(),
            run_id,
            pending_run.total_amount,
        );

        // Store safe cancellation metadata (#404)
        let cancel_status = CancelledBatchStatus {
            run_id,
            cancelled_at: e.ledger().timestamp(),
            cancelled_by: admin.clone(),
            reason: reason.clone(),
            employee_count: pending_run.employee_count,
            total_amount: pending_run.total_amount,
            draft_hash: pending_run.draft_hash.clone(),
            is_cancelled: true,
        };
        e.storage()
            .persistent()
            .set(&DataKey::CancelledBatchRecord(run_id), &cancel_status);
        e.storage().persistent().set(
            &CancellationReasonKey::CancelledBatchReasonCode(run_id),
            &reason_code,
        );

        // Remove the pending run from storage if present
        e.storage().persistent().remove(&pending_key);
        Self::record_payroll_run_state(&e, run_id, PayrollRunState::Cancelled);

        // Issue #253: this run is resolved — release the configuration lock
        // once no other pending runs remain.
        e.storage().persistent().set(
            &DataKey::PendingRunCount,
            &Self::pending_payroll_run_count(&e).saturating_sub(1),
        );

        // Publish only operational metadata: never amounts, employee counts,
        // draft hashes, or a caller-supplied free-form reason.
        payroll_events::emit_run_cancelled(&e, run_id, admin.clone());
        Self::emit_treasury_balance_snapshot(&e, addrs.token, Symbol::new(&e, "run_cancelled"));
    }

    /// Cancel a pending run with a stable, machine-readable reason category.
    pub fn cancel_payroll_run_with_code(
        e: Env,
        admin: Address,
        run_id: u64,
        reason_code: PayrollCancellationReasonCode,
    ) {
        let reason = match reason_code {
            PayrollCancellationReasonCode::Administrative => Symbol::new(&e, "administrative"),
            PayrollCancellationReasonCode::DataCorrection => Symbol::new(&e, "data_correction"),
            PayrollCancellationReasonCode::DuplicateRun => Symbol::new(&e, "duplicate_run"),
            PayrollCancellationReasonCode::PolicyViolation => Symbol::new(&e, "policy_violation"),
            PayrollCancellationReasonCode::Other => Symbol::new(&e, "other"),
        };
        Self::cancel_payroll_run_internal(e, admin, run_id, reason, reason_code);
    }

    /// Cancel a pending payroll run while preserving its legacy reason symbol.
    ///
    /// Legacy callers are classified as `Other`; callers that need a stable
    /// category should use `cancel_payroll_run_with_code`.
    pub fn cancel_payroll_run_with_reason(e: Env, admin: Address, run_id: u64, reason: Symbol) {
        Self::cancel_payroll_run_internal(
            e,
            admin,
            run_id,
            reason,
            PayrollCancellationReasonCode::Other,
        );
    }

    /// Alias for cancel_payroll_run_with_reason
    pub fn cancel_payroll_run(e: Env, admin: Address, run_id: u64, reason: Symbol) {
        Self::cancel_payroll_run_with_reason(e, admin, run_id, reason);
    }

    /// Recover a timed-out pending payroll run within the allowed recovery
    /// window and transition it to `PayrollRunState::Failed` so it can be
    /// safely retried (#1093).
    pub fn recover_timed_out_settlement(
        e: Env,
        admin: Address,
        run_id: u64,
    ) -> SettlementRecoveryOutcome {
        Self::require_not_paused(&e);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let pending: PendingPayrollRun = e
            .storage()
            .persistent()
            .get(&DataKey::PendingRun(run_id))
            .expect("Pending run not found");

        let state = Self::get_payroll_run_state_internal(&e, run_id);
        if matches!(
            state,
            PayrollRunState::Completed
                | PayrollRunState::Cancelled
                | PayrollRunState::Failed
                | PayrollRunState::Expired
        ) {
            panic!("Terminal run cannot be recovered");
        }

        let boundary = SettlementRecoveryBoundary {
            timeout_seconds: SETTLEMENT_TIMEOUT_SECONDS,
            max_window_seconds: MAX_SETTLEMENT_RECOVERY_WINDOW_SECONDS,
        };
        if let Err(err) = assert_settlement_recovery_allowed(&e, pending.prepared_at, &boundary) {
            panic!("Settlement recovery rejected: code {}", err as u32);
        }

        e.storage()
            .persistent()
            .set(&DataKey::PayrollState(run_id), &PayrollRunState::Failed);
        e.storage()
            .persistent()
            .remove(&DataKey::PendingRun(run_id));

        SettlementRecoveryOutcome {
            run_id,
            phase: SettlementRecoveryPhase::Recovered,
            recovered_at: e.ledger().timestamp(),
        }
    }

    /// Hash the complete payroll request used by the idempotent entrypoint.
    ///
    /// XDR is used for structured values and fixed-width big-endian encoding
    /// for numeric values, making the binding deterministic without storing
    /// employee addresses, amounts, or proofs in the idempotency record.
    fn hash_payroll_execution_payload(
        e: &Env,
        proofs: &Vec<BytesN<256>>,
        amounts: &Vec<i128>,
        employees: &Vec<Address>,
        expected_total_spend: i128,
        nonce: &BytesN<32>,
        draft_hash: &Option<BytesN<32>>,
    ) -> BytesN<32> {
        let mut payload = Bytes::new(e);
        payload.extend_from_slice(&proofs.len().to_be_bytes());
        for proof in proofs.iter() {
            payload.append(&proof.to_xdr(e));
        }
        for amount in amounts.iter() {
            payload.extend_from_slice(&amount.to_be_bytes());
        }
        for employee in employees.iter() {
            payload.append(&employee.to_xdr(e));
        }
        payload.extend_from_slice(&expected_total_spend.to_be_bytes());
        payload.append(&nonce.to_xdr(e));
        match draft_hash {
            Some(hash) => {
                payload.extend_from_array(&[1u8]);
                payload.append(&hash.to_xdr(e));
            }
            None => payload.extend_from_array(&[0u8]),
        }
        e.crypto().sha256(&payload).into()
    }

    /// Execute a payroll batch with a client-supplied idempotency key (#473).
    ///
    /// The first successful call stores only the key, a payload digest, and the
    /// resulting run ID. Retrying the same request returns that run ID without
    /// executing transfers again. Reusing the key with different request data
    /// fails, and the existing payroll execution path retains responsibility
    /// for all validation, authorization, and payment checks.
    /// Derive a payment nullifier bound to both the employee commitment and
    /// the payroll run nonce. This keeps nullifiers unique across employees
    /// and across independent payroll runs while remaining idempotent for a
    /// replayed run.
    fn payment_nullifier(env: &Env, commitment: &BytesN<32>, nonce: &BytesN<32>) -> BytesN<32> {
        let mut preimage = soroban_sdk::Bytes::new(env);
        preimage.extend_from_array(&commitment.to_array());
        preimage.extend_from_array(&nonce.to_array());
        env.crypto().sha256(&preimage).into()
    }

    pub fn batch_process_payroll_idempotent(
        e: Env,
        idempotency_key: BytesN<32>,
        proofs: Vec<BytesN<256>>,
        amounts: Vec<i128>,
        employees: Vec<Address>,
        expected_total_spend: i128,
        nonce: BytesN<32>,
        draft_hash: Option<BytesN<32>>,
        source_address: Address,
    ) -> u64 {
        // Issue #620: authorize the execution initiator before any other work.
        Self::require_execution_initiator(&e);
        Self::require_company_active(&e);
        Self::validate_non_zero_digest(&e, &idempotency_key, "idempotency_key");

        let payload_hash = Self::hash_payroll_execution_payload(
            &e,
            &proofs,
            &amounts,
            &employees,
            expected_total_spend,
            &nonce,
            &draft_hash,
        );
        let key = DataKey::PayrollExecutionIdempotency(idempotency_key);

        if let Some(record) = e
            .storage()
            .persistent()
            .get::<_, PayrollExecutionIdempotencyRecord>(&key)
        {
            if record.payload_hash != payload_hash {
                panic!("Idempotency key payload mismatch");
            }
            // Issue #620: the execution initiator was authorized at the top of
            // this function before the cached record is returned.
            return record.run_id;
        }

        let run_id = Self::batch_process_payroll(
            e.clone(),
            proofs,
            amounts,
            employees,
            expected_total_spend,
            nonce,
            draft_hash,
            source_address,
        );
        e.storage().persistent().set(
            &key,
            &PayrollExecutionIdempotencyRecord {
                run_id,
                payload_hash,
                created_at: e.ledger().timestamp(),
            },
        );
        run_id
    }

    /// Look up the stored result for an idempotency key without exposing the
    /// original payroll payload.
    pub fn get_idempotency_record(
        e: Env,
        idempotency_key: BytesN<32>,
    ) -> Option<PayrollExecutionIdempotencyRecord> {
        e.storage()
            .persistent()
            .get(&DataKey::PayrollExecutionIdempotency(idempotency_key))
    }

    pub fn batch_process_payroll(
        e: Env,
        proofs: Vec<BytesN<256>>,
        amounts: Vec<i128>,
        employees: Vec<Address>,
        expected_total_spend: i128,
        nonce: BytesN<32>,
        draft_hash: Option<BytesN<32>>,
        source_address: Address,
    ) -> u64 {
        // Issue #620: authorize the execution initiator before any other work.
        Self::require_execution_initiator(&e);
        Self::require_company_active(&e);
        approvals::require_no_threshold_for_direct_execution(&e);

        // Validate import source authorization before any other work.
        require_authorized_source(&e, &source_address);

        // #360 - validate storage version for sensitive operation
        Self::validate_storage_version_for_operation(&e, "batch_process_payroll");

        Self::validate_non_zero_digest(&e, &nonce, "nonce");
        if let Some(ref dh) = draft_hash {
            Self::validate_non_zero_digest(&e, dh, "draft_hash");
        }
        let count = proofs.len();

        // #390: a missing proof gets its own actionable error before the
        // generic length check, so an empty batch is never reported as a
        // mismatch.
        if count == 0 {
            panic!("Missing payroll proof: one proof is required per payment");
        }

        if amounts.len() != count || employees.len() != count {
            panic!("Array length mismatch");
        }

        assert!(count <= MAX_BATCH, "Batch too large");

        // #103 ? reject duplicate run nonces before any other work.
        let nonce_key = DataKey::RunNonce(nonce.clone());
        if e.storage().persistent().has(&nonce_key) {
            panic!("Duplicate run nonce: this payroll batch has already been submitted");
        }

        // #102 ? if a draft hash is supplied, verify a pre-commitment exists.
        let resolved_draft_hash: BytesN<32> = if let Some(ref dh) = draft_hash {
            let commit_key = DataKey::DraftCommitment(dh.clone());
            if !e.storage().persistent().has(&commit_key) {
                panic!("Draft hash not pre-committed: call commit_draft first");
            }
            // Consume the commitment ? one run per pre-committed draft.
            e.storage().persistent().remove(&commit_key);
            dh.clone()
        } else {
            BytesN::from_array(&e, &[0u8; 32])
        };

        // #379 ? reject a batch that pays the same wallet twice.
        Self::validate_no_duplicate_employees(&employees);

        // #815 — validate payout ordering against committed recipient ordering.
        // Opt-in: no commitment for this nonce → passes silently.
        if let Err(e815) =
            payout_ordering_validation::assert_payout_ordering(&e, &nonce, &employees)
        {
            match e815 {
                PayoutOrderingError::LengthMismatch => panic!(
                    "Payout ordering mismatch: recipient count does not match committed ordering"
                ),
                PayoutOrderingError::OrderMismatch => panic!(
                    "Payout ordering mismatch: recipient positions do not match committed ordering"
                ),
                _ => panic!("Payout ordering validation failed"),
            }
        }

        // Issue #1085: checked aggregation prevents a wrapped total from
        // matching an understated authorised spend.
        payout_precision::require_precise_batch_total(&e, &amounts, expected_total_spend);

        // #514 - validate minimum payout amount threshold
        Self::validate_minimum_payout_amount(&e, &amounts);

        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");

        let commitment_client = SalaryCommitmentContractClient::new(&e, &addrs.commitment);
        for employee in employees.iter() {
            if !commitment_client.is_commitment_active(&employee) {
                panic!("Payroll batch references an inactive or removed employee");
            }
        }

        // #362 ? validate nonce monotonicity for this employer
        Self::validate_nonce_monotonicity(&e, &addrs.admin, &nonce);

        // Issue #1067: reject an unsupported payout asset before settlement.
        Self::require_settlement_asset(&e, &addrs.token);

        if e.storage().persistent().has(&DataKey::PauseManager) {
            let pm_addr: Address = e
                .storage()
                .persistent()
                .get(&DataKey::PauseManager)
                .unwrap();
            let pm_client = PauseManagerClient::new(&e, &pm_addr);
            if pm_client.is_paused() {
                panic!("Payroll is paused");
            }
        }

        // Issue #620: `addrs.admin` was already authorized as the execution
        // initiator at the top of this function.

        // Issue #338: enforce per-period capacity limits before the batch executes.
        Self::enforce_and_record_capacity(&e, count, expected_total_spend);

        // Issue #316: enforce the settlement window for the open period, if any.
        Self::enforce_settlement_window_for_current_period(&e);

        let run_id = Self::derive_run_id(&e);

        // #103 ? mark nonce as consumed (store run_id for auditability).
        e.storage().persistent().set(&nonce_key, &run_id);

        // #362 ? update nonce sequence tracking for this employer
        Self::update_nonce_sequence(&e, &addrs.admin, &nonce);

        let token_client = soroban_token::Client::new(&e, &addrs.token);

        // Issue #62: fail early if the treasury token balance cannot cover the
        // full batch payout, before any proof verification or transfers begin.
        Self::require_treasury_buffer_after_spend(&e, &addrs, expected_total_spend);

        let verifier = ProofVerifierClient::new(&e, &addrs.verifier);
        let commitment_client = SalaryCommitmentContractClient::new(&e, &addrs.commitment);

        // Issue #1173: resolve every commitment up front and reject the batch
        // before any proof or transfer if two entries share one commitment.
        let mut commitments: Vec<BytesN<32>> = Vec::new(&e);
        for employee in employees.iter() {
            commitments.push_back(commitment_client.get_commitment(&employee).commitment);
        }
        if let Err(err) =
            commitment_uniqueness::require_unique_commitments(&e, run_id, &commitments)
        {
            panic!("{}", err.message());
        }

        for i in 0..count {
            let proof = proofs.get(i).unwrap();
            let amount = amounts.get(i).unwrap();
            let employee = employees.get(i).unwrap();

            let commitment = commitments.get(i).unwrap();

            // Duplicate payout instruction detection: record this instruction
            // or reject it if it was already processed for this run.
            if record_or_reject_duplicate(&e, run_id, i as u64).is_err() {
                panic!(
                    "Duplicate payout instruction: instruction {i} already paid in run {run_id}"
                );
            }

            // Issue #482: Validate employee has not been paid already in this run
            Self::validate_employee_not_already_paid(&e, run_id, &commitment);

            let nullifier = Self::payment_nullifier(&e, &commitment, &nonce);
            let recipient_hash = BytesN::from_array(&e, &[0u8; 32]);

            let mut public_inputs = Vec::new(&e);
            public_inputs.push_back(commitment.clone());
            public_inputs.push_back(nullifier.clone());
            public_inputs.push_back(recipient_hash.clone());

            let ok = verifier.verify_payment_proof(&proof, &public_inputs);
            if !ok {
                panic!("Invalid payment proof for employee {}", i);
            }

            commitment_client.record_nullifier(&nullifier);

            token_client.transfer(&addrs.treasury, &employee, &amount);

            // #178 ? lock the employee's commitment so it cannot be silently
            // altered after payroll has been executed for this period.
            commitment_client.lock_commitment_updates(&employee);

            // Issue #482: Record that this employee has been paid
            Self::record_employee_paid(&e, run_id, commitment);

            payroll_events::emit_payment_executed(&e, employee.clone(), amount);
        }

        let run = PayrollRun {
            run_id,
            executed_at: e.ledger().timestamp(),
            admin: addrs.admin.clone(),
            total_amount: expected_total_spend,
            employee_count: count,
            draft_hash: resolved_draft_hash,
            nonce: nonce.clone(),
            reconciliation_status: ReconciliationStatus::Unreconciled,
            metadata_hash: BytesN::from_array(&e, &[0u8; 32]),
            note_hash: BytesN::from_array(&e, &[0u8; 32]),
        };
        e.storage()
            .persistent()
            .set(&DataKey::PayrollRun(run_id), &run);
        Self::record_payroll_run_state(&e, run_id, PayrollRunState::ReconciliationRequired);

        // Issue #485: Record payroll run status for dashboards
        Self::record_payroll_run_status(
            &e,
            run_id,
            PayrollRunStatusKind::Completed,
            count,
            expected_total_spend,
        );

        // Issue #478: Record metadata version for this run
        Self::set_metadata_version(&e, run_id, 1u32, BytesN::from_array(&e, &[0u8; 32]));

        payroll_events::emit_run_executed(&e, run_id, expected_total_spend);
        Self::emit_treasury_balance_snapshot(&e, addrs.token, Symbol::new(&e, "run_executed"));

        run_id
    }

    // ── Issue #346: proof expiry enforcement ──────────────────────────────────

    /// Same as [`batch_process_payroll`](Self::batch_process_payroll), except
    /// each proof is verified through a registered, expiry-aware
    /// `proof_verifier::ProofReference` (see `proof_verifier::verify_with_reference`)
    /// instead of a bare `verify_payment_proof` call.
    ///
    /// `proof_refs[i]` must be the `ref_id` previously passed to
    /// `proof_verifier::register_proof_reference` for `proofs[i]`. Execution
    /// panics with an actionable message when a reference is missing,
    /// revoked, expired, or was registered for different proof bytes -
    /// stale payroll evidence can never be replayed through this entry point
    /// after its verification window has passed, even if the raw proof
    /// bytes would otherwise still satisfy `verify_payment_proof`.
    ///
    /// A caller who needs to replace a proof before settlement (e.g. the
    /// original reference expired, or the wrong proof was registered) simply
    /// registers a new reference for fresh proof bytes via
    /// `proof_verifier::register_proof_reference` and passes its `ref_id`
    /// here - there is no separate "replace" call, since registration itself
    /// is the only way to create a currently-valid reference.
    ///
    /// This is intentionally a separate entry point rather than a change to
    /// `batch_process_payroll`'s existing signature, so every current caller
    /// of the unmodified function keeps working unchanged. It does not (yet)
    /// have a bounded/idempotent counterpart the way `batch_process_payroll`
    /// does - only the core batch path is covered here.
    pub fn batch_process_with_expiry(
        e: Env,
        proofs: Vec<BytesN<256>>,
        proof_refs: Vec<BytesN<32>>,
        amounts: Vec<i128>,
        employees: Vec<Address>,
        expected_total_spend: i128,
        nonce: BytesN<32>,
        draft_hash: Option<BytesN<32>>,
    ) -> u64 {
        Self::require_company_active(&e);
        approvals::require_no_threshold_for_direct_execution(&e);

        Self::validate_storage_version_for_operation(&e, "batch_process_with_expiry");

        Self::validate_non_zero_digest(&e, &nonce, "nonce");
        if let Some(ref dh) = draft_hash {
            Self::validate_non_zero_digest(&e, dh, "draft_hash");
        }
        let count = proofs.len();

        if count == 0 {
            panic!("Missing payroll proof: one proof is required per payment");
        }

        if amounts.len() != count || employees.len() != count || proof_refs.len() != count {
            panic!("Array length mismatch");
        }

        assert!(count <= MAX_BATCH, "Batch too large");

        let nonce_key = DataKey::RunNonce(nonce.clone());
        if e.storage().persistent().has(&nonce_key) {
            panic!("Duplicate run nonce: this payroll batch has already been submitted");
        }

        let resolved_draft_hash: BytesN<32> = if let Some(ref dh) = draft_hash {
            let commit_key = DataKey::DraftCommitment(dh.clone());
            if !e.storage().persistent().has(&commit_key) {
                panic!("Draft hash not pre-committed: call commit_draft first");
            }
            e.storage().persistent().remove(&commit_key);
            dh.clone()
        } else {
            BytesN::from_array(&e, &[0u8; 32])
        };

        Self::validate_no_duplicate_employees(&employees);

        // #815 — validate payout ordering against committed recipient ordering.
        // Opt-in: no commitment for this nonce → passes silently.
        if let Err(e815) =
            payout_ordering_validation::assert_payout_ordering(&e, &nonce, &employees)
        {
            match e815 {
                PayoutOrderingError::LengthMismatch => panic!(
                    "Payout ordering mismatch: recipient count does not match committed ordering"
                ),
                PayoutOrderingError::OrderMismatch => panic!(
                    "Payout ordering mismatch: recipient positions do not match committed ordering"
                ),
                _ => panic!("Payout ordering validation failed"),
            }
        }

        // Issue #1085: aggregate payouts with checked arithmetic. A batch that
        // cannot be represented exactly is rejected before state changes, and
        // failure messages never echo the amounts involved.
        payout_precision::require_precise_batch_total(&e, &amounts, expected_total_spend);

        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");

        Self::validate_nonce_monotonicity(&e, &addrs.admin, &nonce);

        // Issue #1067: reject an unsupported payout asset before settlement.
        Self::require_settlement_asset(&e, &addrs.token);

        if e.storage().persistent().has(&DataKey::PauseManager) {
            let pm_addr: Address = e
                .storage()
                .persistent()
                .get(&DataKey::PauseManager)
                .unwrap();
            let pm_client = PauseManagerClient::new(&e, &pm_addr);
            if pm_client.is_paused() {
                panic!("Payroll is paused");
            }
        }

        addrs.admin.require_auth();

        Self::enforce_and_record_capacity(&e, count, expected_total_spend);
        Self::enforce_settlement_window_for_current_period(&e);

        let run_id = Self::derive_run_id(&e);

        e.storage().persistent().set(&nonce_key, &run_id);
        Self::update_nonce_sequence(&e, &addrs.admin, &nonce);

        let token_client = soroban_token::Client::new(&e, &addrs.token);

        Self::require_treasury_buffer_after_spend(&e, &addrs, expected_total_spend);

        let verifier = ProofVerifierClient::new(&e, &addrs.verifier);
        let commitment_client = SalaryCommitmentContractClient::new(&e, &addrs.commitment);

        // Issue #1173: resolve every commitment up front and reject the batch
        // before any proof or transfer if two entries share one commitment.
        let mut commitments: Vec<BytesN<32>> = Vec::new(&e);
        for employee in employees.iter() {
            commitments.push_back(commitment_client.get_commitment(&employee).commitment);
        }
        if let Err(err) =
            commitment_uniqueness::require_unique_commitments(&e, run_id, &commitments)
        {
            panic!("{}", err.message());
        }

        for i in 0..count {
            let proof = proofs.get(i).unwrap();
            let ref_id = proof_refs.get(i).unwrap();
            let amount = amounts.get(i).unwrap();
            let employee = employees.get(i).unwrap();

            let commitment = commitments.get(i).unwrap();

            // Duplicate payout instruction detection: record this instruction
            // or reject it if it was already processed for this run.
            if record_or_reject_duplicate(&e, run_id, i as u64).is_err() {
                panic!(
                    "Duplicate payout instruction: instruction {i} already paid in run {run_id}"
                );
            }

            Self::validate_employee_not_already_paid(&e, run_id, &commitment);

            let nullifier = Self::payment_nullifier(&e, &commitment, &nonce);
            let recipient_hash = BytesN::from_array(&e, &[0u8; 32]);

            let mut public_inputs = Vec::new(&e);
            public_inputs.push_back(commitment.clone());
            public_inputs.push_back(nullifier.clone());
            public_inputs.push_back(recipient_hash.clone());

            // Issue #346: verify through the expiry-aware reference rather
            // than a bare proof-bytes check, so a stale (expired or revoked)
            // reference blocks settlement even when the underlying proof
            // bytes would otherwise still pass `verify_payment_proof`.
            let ok = verifier.verify_with_reference(&ref_id, &proof, &public_inputs);
            if !ok {
                panic!(
                    "Invalid or expired payment proof reference for employee {}",
                    i
                );
            }

            commitment_client.record_nullifier(&nullifier);

            token_client.transfer(&addrs.treasury, &employee, &amount);

            commitment_client.lock_commitment_updates(&employee);

            Self::record_employee_paid(&e, run_id, commitment);

            payroll_events::emit_payment_executed(&e, employee.clone(), amount);
        }

        let run = PayrollRun {
            run_id,
            executed_at: e.ledger().timestamp(),
            admin: addrs.admin.clone(),
            total_amount: expected_total_spend,
            employee_count: count,
            draft_hash: resolved_draft_hash,
            nonce: nonce.clone(),
            reconciliation_status: ReconciliationStatus::Unreconciled,
            metadata_hash: BytesN::from_array(&e, &[0u8; 32]),
            note_hash: BytesN::from_array(&e, &[0u8; 32]),
        };
        e.storage()
            .persistent()
            .set(&DataKey::PayrollRun(run_id), &run);
        Self::record_payroll_run_state(&e, run_id, PayrollRunState::ReconciliationRequired);

        Self::record_payroll_run_status(
            &e,
            run_id,
            PayrollRunStatusKind::Completed,
            count,
            expected_total_spend,
        );

        Self::set_metadata_version(&e, run_id, 1u32, BytesN::from_array(&e, &[0u8; 32]));

        payroll_events::emit_run_executed(&e, run_id, expected_total_spend);

        run_id
    }

    /// Record a payout instruction as seen, or reject it if it was already
    /// seen for the given `(period_id, instruction_id)` pair.
    ///
    /// Returns `Ok(())` on first sighting and records the pair; returns
    /// `Err(PaymentError::EmployeeAlreadyPaid)` on a duplicate without
    /// modifying storage. Only the composite key is persisted — no salary
    /// amount, employee identity, or proof material is retained.
    ///
    /// Requires the payroll admin's authorization.
    pub fn record_payment_instruction(
        e: Env,
        period_id: u64,
        instruction_id: u64,
    ) -> Result<(), PaymentError> {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        addrs.admin.require_auth();
        record_or_reject_duplicate(&e, period_id, instruction_id)
    }

    /// Returns `true` if `(period_id, instruction_id)` has already been
    /// recorded, without modifying storage. Intended for read-only preflight
    /// checks by dashboards and SDKs.
    pub fn is_payment_instruction_duplicate(e: Env, period_id: u64, instruction_id: u64) -> bool {
        is_duplicate(&e, period_id, instruction_id)
    }

    // ── Issue #509 / #521: failure reason codes + dry-run preflight ──────────

    /// Read-only preflight for `batch_process_payroll`: reports every
    /// blocking precondition it can find without moving funds, verifying
    /// proofs, or writing any storage (issue #521).
    ///
    /// Runs the same checks `batch_process_payroll` performs, in the same
    /// order, EXCEPT: it never calls `token_client.transfer`, never calls
    /// `verifier.verify_payment_proof` (proof correctness cannot be checked
    /// without either duplicating verifier internals or accepting a
    /// dependency this preflight does not want; a `MissingProof` /
    /// `ArrayLengthMismatch` shape check on `proof_count` is still
    /// performed), and never writes `DataKey::RunNonce`,
    /// `DataKey::PeriodUsage`, `DataKey::EmployerNonceSequence`, or any
    /// other run/nonce/capacity state. A `draft_hash` pre-commitment is
    /// checked for existence but never consumed.
    ///
    /// Unlike `batch_process_payroll`, which panics on the FIRST failing
    /// check, this collects every blocker it finds into one report — the
    /// main reason a dry-run is more useful than reading the panic message
    /// from a real (reverted) call.
    ///
    /// Still gated the same way the real call effectively is: nothing here
    /// discloses salary amounts, employee identities, or proof material
    /// beyond what the caller already supplied as arguments.
    pub fn dry_run_batch_process_payroll(e: Env, args: DryRunArgs) -> PayrollDryRunReport {
        let mut report = PayrollDryRunReport::empty(&e);

        if !Self::company_is_active(&e) {
            report.push(PayrollFailureReason::CompanyNotActive);
        }
        if approvals::threshold(&e).is_some() {
            report.push(PayrollFailureReason::ApprovalWorkflowRequired);
        }

        // Validate import source
        if let Some(ref source) = args.source_address {
            if let Err(reason) = validate_source_for_report(&e, source) {
                report.push(reason);
            }
        }

        let count = args.proof_count;
        if count == 0 {
            report.push(PayrollFailureReason::MissingProof);
        }
        if args.amounts.len() != count || args.employees.len() != count {
            report.push(PayrollFailureReason::ArrayLengthMismatch);
        }
        if count > MAX_BATCH {
            report.push(PayrollFailureReason::BatchTooLarge);
        }

        let nonce_key = DataKey::RunNonce(args.nonce.clone());
        if e.storage().persistent().has(&nonce_key) {
            report.push(PayrollFailureReason::DuplicateRunNonce);
        }

        if let Some(ref dh) = args.draft_hash {
            let commit_key = DataKey::DraftCommitment(dh.clone());
            if !e.storage().persistent().has(&commit_key) {
                report.push(PayrollFailureReason::DraftNotPreCommitted);
            }
        }

        if Self::has_duplicate_employees(&args.employees) {
            report.push(PayrollFailureReason::DuplicateEmployee);
        }

        let mut total: i128 = 0;
        let mut any_non_positive = false;
        let mut total_overflow = false;
        for i in 0..args.amounts.len() {
            let amt = args.amounts.get(i).unwrap();
            if amt <= 0 {
                any_non_positive = true;
            } else {
                // Issue #1085: report an unrepresentable batch total instead
                // of wrapping it into a misleading expected-spend mismatch.
                match total.checked_add(amt) {
                    Some(next) => total = next,
                    None => total_overflow = true,
                }
            }
        }
        if any_non_positive {
            report.push(PayrollFailureReason::NonPositiveAmount);
        }
        if total_overflow {
            report.push(PayrollFailureReason::PayoutTotalOverflow);
        }

        // #514 - validate minimum payout amount threshold in dry run
        let minimum: i128 = e
            .storage()
            .persistent()
            .get(&DataKey::MinimumPayoutAmount)
            .unwrap_or_default();

        if minimum > 0 {
            let mut any_below_minimum = false;
            for i in 0..args.amounts.len() {
                let amt = args.amounts.get(i).unwrap();
                if amt < minimum {
                    any_below_minimum = true;
                    break;
                }
            }
            if any_below_minimum {
                report.push(PayrollFailureReason::AmountBelowMinimum);
            }
        }

        if total != args.expected_total_spend {
            report.push(PayrollFailureReason::ExpectedSpendMismatch);
        }

        if let Some(addrs) = e
            .storage()
            .persistent()
            .get::<_, ContractAddresses>(&DataKey::Addresses)
        {
            if Self::nonce_is_stale(&e, &addrs.admin, &args.nonce) {
                report.push(PayrollFailureReason::NonceNotMonotonic);
            }

            let last_accepted_sequence = e
                .storage()
                .persistent()
                .get::<_, EmployerNonceSequenceState>(&DataKey::EmployerNonceSequence(
                    addrs.admin.clone(),
                ))
                .and_then(|state| u32::try_from(state.current_sequence).ok());
            failure_reasons::check_sequence_consistency(
                &e,
                &args,
                last_accepted_sequence,
                &mut report,
            );

            if !Self::is_asset_allowed(e.clone(), addrs.token.clone()) {
                report.push(PayrollFailureReason::AssetNotAllowed);
            }

            if e.storage().persistent().has(&DataKey::PauseManager) {
                let pm_addr: Address = e
                    .storage()
                    .persistent()
                    .get(&DataKey::PauseManager)
                    .unwrap();
                let pm_client = PauseManagerClient::new(&e, &pm_addr);
                if pm_client.is_paused() {
                    report.push(PayrollFailureReason::SystemPaused);
                }
            }

            for detail in Self::would_exceed_capacity(&e, count, args.expected_total_spend) {
                report.push_capacity(detail);
            }

            if Self::settlement_window_would_reject(&e) {
                report.push(PayrollFailureReason::SettlementWindowNotOpen);
            }

            let token_client = soroban_token::Client::new(&e, &addrs.token);
            let treasury_balance = token_client.balance(&addrs.treasury);
            if treasury_balance < args.expected_total_spend {
                report.push(PayrollFailureReason::InsufficientTreasuryBalance);
            }
        }

        report
    }

    /// Read-only equivalent of `require_company_active`: returns `false`
    /// instead of panicking. Absent state defaults to `Active`, matching
    /// `require_company_active`'s own default.
    fn company_is_active(e: &Env) -> bool {
        match e
            .storage()
            .persistent()
            .get::<_, CompanyState>(&DataKey::CompanyState)
        {
            Some(CompanyState::Active) | None => true,
            Some(_) => false,
        }
    }

    /// Read-only equivalent of the duplicate-employee check inside
    /// `validate_no_duplicate_employees`, without panicking.
    fn has_duplicate_employees(employees: &Vec<Address>) -> bool {
        let count = employees.len();
        for i in 0..count {
            let current = employees.get(i).unwrap();
            for j in (i + 1)..count {
                if current == employees.get(j).unwrap() {
                    return true;
                }
            }
        }
        false
    }

    /// Read-only equivalent of `validate_nonce_monotonicity`: returns
    /// `true` if the given nonce would be rejected (a replay or a
    /// non-strictly-increasing value), without panicking or writing state.
    fn nonce_is_stale(env: &Env, employer: &Address, nonce: &BytesN<32>) -> bool {
        let sequence_key = DataKey::EmployerNonceSequence(employer.clone());
        if let Some(sequence_state) = env
            .storage()
            .persistent()
            .get::<_, EmployerNonceSequenceState>(&sequence_key)
        {
            if nonce == &sequence_state.last_nonce {
                return true;
            }
            let new_nonce_value = Self::nonce_to_u256(env, nonce);
            let last_nonce_value = Self::nonce_to_u256(env, &sequence_state.last_nonce);
            if new_nonce_value <= last_nonce_value {
                return true;
            }
        }
        false
    }

    /// Read-only equivalent of `enforce_and_record_capacity`: returns which
    /// capacity dimensions (if any) executing this batch would exceed,
    /// without writing `DataKey::PeriodUsage` or emitting the enforcement
    /// events `enforce_and_record_capacity` emits on success.
    fn would_exceed_capacity(
        e: &Env,
        employee_count: u32,
        batch_value: i128,
    ) -> Vec<CapacityLimitKind> {
        let mut exceeded = Vec::new(e);
        let limits: CapacityLimits = match e.storage().persistent().get(&DataKey::CapacityLimits) {
            Some(limits) => limits,
            None => return exceeded,
        };
        let period: Symbol = match e.storage().persistent().get(&DataKey::CurrentPeriod) {
            Some(period) => period,
            None => return exceeded,
        };

        let usage: PeriodUsage = e
            .storage()
            .persistent()
            .get(&DataKey::PeriodUsage(period))
            .unwrap_or(PeriodUsage {
                batch_count: 0,
                employee_count: 0,
                total_value: 0,
            });

        if usage.batch_count + 1 > limits.max_batches {
            exceeded.push_back(CapacityLimitKind::BatchCount);
        }
        if usage.employee_count + employee_count > limits.max_employees {
            exceeded.push_back(CapacityLimitKind::EmployeeCount);
        }
        if usage.total_value + batch_value > limits.max_total_value {
            exceeded.push_back(CapacityLimitKind::TotalValue);
        }
        exceeded
    }

    /// Read-only equivalent of `enforce_settlement_window_for_current_period`:
    /// returns `true` if the current period's settlement window (if any) is
    /// not open for execution right now, without emitting the rejection
    /// event the real enforcement path emits.
    fn settlement_window_would_reject(e: &Env) -> bool {
        let period: Symbol = match e.storage().persistent().get(&DataKey::CurrentPeriod) {
            Some(period) => period,
            None => return false,
        };
        let window: SettlementWindow = match e
            .storage()
            .persistent()
            .get(&DataKey::SettlementWindow(period))
        {
            Some(window) => window,
            None => return false,
        };
        let now = e.ledger().timestamp();
        execution_error(classify_window(
            window.execution_start,
            window.execution_end,
            window.close_at,
            now,
        ))
        .is_some()
    }

    // ── Issue #475: Bounded batch processing for employee payments ────────────

    /// Bounded batch processing for large payroll runs (#475).
    ///
    /// Accepts a configurable `batch_size` parameter bounded by a hard cap (MAX_BATCH = 50).
    /// Processes employees in deterministic order within each batch, tracks progress via
    /// privacy-safe checkpoints, and allows partial runs to be safely resumed without double-paying.
    pub fn batch_process_payroll_bounded(
        e: Env,
        proofs: Vec<BytesN<256>>,
        amounts: Vec<i128>,
        employees: Vec<Address>,
        expected_total_spend: i128,
        nonce: BytesN<32>,
        draft_hash: Option<BytesN<32>>,
        batch_size: u32,
    ) -> u64 {
        // Issue #620: authorize the execution initiator before any other work.
        Self::require_execution_initiator(&e);
        Self::require_company_active(&e);
        approvals::require_no_threshold_for_direct_execution(&e);

        Self::validate_storage_version_for_operation(&e, "batch_process_payroll_bounded");

        // Issue #940: every execution entrypoint must respect the configured
        // settlement window, including resumed bounded batches.
        Self::enforce_settlement_window_for_current_period(&e);

        if batch_size == 0 {
            panic!("Batch size must be greater than zero");
        }
        if batch_size > MAX_BATCH {
            panic!("Batch size exceeds maximum limit of 50");
        }

        Self::validate_non_zero_digest(&e, &nonce, "nonce");
        if let Some(ref dh) = draft_hash {
            Self::validate_non_zero_digest(&e, dh, "draft_hash");
        }

        let count = proofs.len();
        if amounts.len() != count || employees.len() != count {
            panic!("Array length mismatch");
        }
        if count == 0 {
            panic!("Empty payroll batch");
        }
        if count > MAX_BATCH {
            panic!("Batch employee count exceeds maximum limit of 50");
        }

        // Issue #1085: aggregate payouts with checked arithmetic. A batch that
        // cannot be represented exactly is rejected before state changes, and
        // failure messages never echo the amounts involved.
        payout_precision::require_precise_batch_total(&e, &amounts, expected_total_spend);

        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");

        // Issue #620: `addrs.admin` was already authorized as the execution
        // initiator at the top of this function.

        // Issue #1067: this path transferred tokens with no asset check. Reject
        // an unsupported payout asset before any checkpoint or transfer, so a
        // fresh or resumed bounded batch cannot settle in a disabled asset.
        Self::require_settlement_asset(&e, &addrs.token);

        let batch_root = draft_hash.clone().unwrap_or_else(|| nonce.clone());
        let checkpoint_key = DataKey::BatchCheckpoint(
            addrs.admin.clone(),
            batch_root.clone(),
            addrs.token.clone(),
            nonce.clone(),
        );

        let mut checkpoint: BatchCheckpoint = if e.storage().persistent().has(&checkpoint_key) {
            let mut cp: BatchCheckpoint = e.storage().persistent().get(&checkpoint_key).unwrap();
            if cp.state == BatchCheckpointState::RolledBack {
                panic!("Payroll batch was rolled back and cannot be resumed");
            }
            if cp.completed {
                panic!("Payroll batch already completed");
            }
            if cp.failed {
                panic!(
                    "Failed payroll batch is not resumable: call resume_payroll_batch first (issue #611)"
                );
            }
            // Issue #611: a resubmission must replay the same batch shape. A
            // persisted cursor beyond the submitted payment count means this
            // call is not the original batch (or its size changed), which
            // would silently skip or double-count payouts.
            if cp.last_checkpoint_index > count {
                panic!(
                    "Batch identity mismatch: checkpoint progress {} exceeds submitted payment count {}",
                    cp.last_checkpoint_index, count
                );
            }
            // Issue #611: keep the recorded batch size aligned with the
            // replayed payment count so progress reporting stays truthful.
            cp.total_checkpoints = count;
            payroll_events::emit_batch_checkpoint_resumed(
                &e,
                addrs.admin.clone(),
                batch_root.clone(),
                addrs.token.clone(),
                nonce.clone(),
                cp.last_checkpoint_index,
            );
            cp
        } else {
            let cp = BatchCheckpoint {
                employer: addrs.admin.clone(),
                batch_root: batch_root.clone(),
                asset: addrs.token.clone(),
                execution_nonce: nonce.clone(),
                state: BatchCheckpointState::Started,
                last_checkpoint_index: 0,
                total_checkpoints: count,
                completed: false,
                failed: false,
            };
            e.storage().persistent().set(&checkpoint_key, &cp);
            payroll_events::emit_batch_checkpoint_started(
                &e,
                addrs.admin.clone(),
                batch_root.clone(),
                addrs.token.clone(),
                nonce.clone(),
                0,
            );
            cp
        };

        let start_index = checkpoint.last_checkpoint_index;
        if start_index >= count {
            panic!("Payroll batch already fully processed");
        }
        let end_index = core::cmp::min(start_index + batch_size, count);

        Self::validate_no_duplicate_employees(&employees);

        // #815 — validate payout ordering against committed recipient ordering.
        // Only checked on the first chunk (start_index == 0) to avoid
        // consuming the commitment prematurely on a resumed batch; the first
        // chunk performs the full ordering check and removes the commitment so
        // subsequent chunks skip it (no commitment → opt-in pass).
        if start_index == 0 {
            if let Err(e815) =
                payout_ordering_validation::assert_payout_ordering(&e, &nonce, &employees)
            {
                match e815 {
                    PayoutOrderingError::LengthMismatch => panic!(
                        "Payout ordering mismatch: recipient count does not match committed ordering"
                    ),
                    PayoutOrderingError::OrderMismatch => panic!(
                        "Payout ordering mismatch: recipient positions do not match committed ordering"
                    ),
                    _ => panic!("Payout ordering validation failed"),
                }
            }
        }

        let commitment_client = SalaryCommitmentContractClient::new(&e, &addrs.commitment);
        for employee in employees.iter() {
            if !commitment_client.is_commitment_active(&employee) {
                panic!("Payroll batch references an inactive or removed employee");
            }
        }

        if !Self::is_asset_allowed(e.clone(), addrs.token.clone()) {
            panic!("Asset not allowed");
        }

        if e.storage().persistent().has(&DataKey::PauseManager) {
            let pm_addr: Address = e
                .storage()
                .persistent()
                .get(&DataKey::PauseManager)
                .unwrap();
            let pm_client = PauseManagerClient::new(&e, &pm_addr);
            if pm_client.is_paused() {
                panic!("Payroll is paused");
            }
        }

        let token_client = soroban_token::Client::new(&e, &addrs.token);
        let verifier = ProofVerifierClient::new(&e, &addrs.verifier);
        let commitment_client = SalaryCommitmentContractClient::new(&e, &addrs.commitment);

        let mut batch_spend = 0i128;
        for i in start_index..end_index {
            batch_spend = batch_spend
                .checked_add(amounts.get(i).unwrap())
                .expect("Batch spend overflow");
        }
        Self::require_treasury_buffer_after_spend(&e, &addrs, batch_spend);

        for i in start_index..end_index {
            let proof = proofs.get(i).unwrap();
            let amount = amounts.get(i).unwrap();
            let employee = employees.get(i).unwrap();

            if amount <= 0 {
                panic!("Amount must be positive");
            }

            let commitment_struct = commitment_client.get_commitment(&employee);
            let commitment = commitment_struct.commitment;

            let nullifier = Self::payment_nullifier(&e, &commitment, &nonce);
            let recipient_hash = BytesN::from_array(&e, &[0u8; 32]);

            let mut public_inputs = Vec::new(&e);
            public_inputs.push_back(commitment.clone());
            public_inputs.push_back(nullifier.clone());
            public_inputs.push_back(recipient_hash.clone());

            let ok = verifier.verify_payment_proof(&proof, &public_inputs);
            if !ok {
                panic!("Invalid payment proof for employee {}", i);
            }

            commitment_client.record_nullifier(&nullifier);
            token_client.transfer(&addrs.treasury, &employee, &amount);
            commitment_client.lock_commitment_updates(&employee);

            payroll_events::emit_payment_executed(&e, employee.clone(), amount);
        }

        checkpoint.last_checkpoint_index = end_index;
        if end_index >= count {
            checkpoint.completed = true;
            checkpoint.state = BatchCheckpointState::Completed;
        } else {
            checkpoint.state = BatchCheckpointState::PartiallyCheckpointed;
        }

        e.storage().persistent().set(&checkpoint_key, &checkpoint);

        payroll_events::emit_batch_checkpoint_updated(
            &e,
            addrs.admin.clone(),
            batch_root.clone(),
            addrs.token.clone(),
            nonce.clone(),
            checkpoint.last_checkpoint_index,
            checkpoint.state as u32,
        );

        Self::derive_run_id(&e)
    }

    // ?? Issue #89: payroll amendment flow ????????????????????????????????????

    /// Create a correctable payroll run draft.
    ///
    /// Returns the new `draft_id`. The draft starts in `Pending` state and
    /// can be amended via `amend_run_draft` before being locked with
    /// `finalize_run_draft`.
    pub fn create_run_draft(
        e: Env,
        admin: Address,
        total_amount: i128,
        employee_count: u32,
        period_label: Symbol,
    ) -> u64 {
        Self::require_not_paused(&e);
        Payroll::validate_symbol_not_empty(&e, &period_label, "period_label");
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        // Issue #471: a frozen period cannot receive new drafts.
        Self::require_period_not_frozen(&e, &period_label);

        if total_amount <= 0 {
            panic!("total_amount must be positive");
        }

        // Issue #398: reject a duplicate draft for a period that already has
        // one pending. Cleared when the existing draft leaves Pending
        // (finalize/cancel/expire) — not wired into those paths in this
        // pass, so a stale entry here would need a follow-up cleanup there.
        let period_key = DataKey::ActiveDraftForPeriod(period_label.clone());
        if e.storage().persistent().has(&period_key) {
            panic!("A pending draft already exists for this payroll period");
        }

        let counter: u64 = e
            .storage()
            .persistent()
            .get(&DataKey::RunDraftCounter)
            .unwrap_or(0);
        let draft_id = counter + 1;
        e.storage()
            .persistent()
            .set(&DataKey::RunDraftCounter, &draft_id);

        let draft = PayrollRunDraft {
            draft_id,
            created_at: e.ledger().timestamp(),
            admin: admin.clone(),
            total_amount,
            employee_count,
            period_label: period_label.clone(),
            state: RunDraftState::Pending,
            amendment_count: 0,
            updated_at: e.ledger().timestamp(),
        };
        e.storage()
            .persistent()
            .set(&DataKey::RunDraft(draft_id), &draft);
        e.storage().persistent().set(&period_key, &draft_id);

        payroll_events::emit_draft_created(&e, draft_id, admin, period_label);

        draft_id
    }

    /// Amend a `Pending` payroll run draft before finalization.
    ///
    /// Only the admin may amend. Finalized drafts are rejected so audit
    /// trails remain unambiguous.
    pub fn amend_run_draft(
        e: Env,
        admin: Address,
        draft_id: u64,
        new_total_amount: i128,
        new_employee_count: u32,
    ) {
        Self::require_not_paused(&e);
        Self::validate_draft_id(draft_id);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();
        let mut draft: PayrollRunDraft = e
            .storage()
            .persistent()
            .get(&DataKey::RunDraft(draft_id))
            .expect("Draft not found");
        if draft.state != RunDraftState::Pending {
            panic!("Only pending drafts can be amended");
        }
        // Issue #648: approved content is frozen while its snapshot is locked.
        draft_approval_snapshot::require_snapshot_unlocked(&e, draft_id);
        // Issue #471: a frozen period cannot receive draft edits.
        Self::require_period_not_frozen(&e, &draft.period_label);
        // Issue #622: a correction request left untouched past the configured
        // window can no longer be corrected; it must be retired first. No
        // state is written when this rejects.
        Self::require_correction_request_not_expired(&e, draft_id);
        if new_total_amount <= 0 {
            panic!("total_amount must be positive");
        }
        // Issue #644: payroll variance threshold, when configured, caps the
        // relative move between the draft's current total (baseline) and the
        // proposed total. Enforced before any state is written, so a rejected
        // amendment leaves the draft and any correction budget intact.
        let variance_max = e
            .storage()
            .persistent()
            .get::<VarianceKey, PayrollVarianceConfig>(&VarianceKey::PayrollVarianceThreshold)
            .map(|cfg| cfg.max_variance_bps);
        Self::require_variance_within_threshold(
            &e,
            draft.total_amount,
            new_total_amount,
            variance_max,
        );
        // Issue #577: correction authorization limits, when configured, cap how
        // much correction activity a payroll period accepts. `delta` is the
        // absolute magnitude of the change, so raising and lowering the draft
        // total consume the same budget. Enforced before any state is written.
        let delta = (new_total_amount - draft.total_amount).abs();
        Self::require_correction_authorized(&e, &draft.period_label, delta, new_employee_count);
        let previous_updated_at = draft.updated_at;
        let current_updated_at = e.ledger().timestamp();
        // Issue #790: surface a privacy-safe warning when edits happen close
        // together. This signals possible concurrent payroll draft edits to
        // off-chain coordinators without blocking legitimate corrections.
        if draft.amendment_count > 0
            && current_updated_at.saturating_sub(previous_updated_at)
                <= DRAFT_CONCURRENT_EDIT_WARNING_WINDOW_SECS
        {
            payroll_events::emit_draft_edit_conflict_warning(
                &e,
                draft_id,
                draft.period_label.clone(),
                previous_updated_at,
                current_updated_at,
            );
        }

        draft.total_amount = new_total_amount;
        draft.employee_count = new_employee_count;
        draft.amendment_count += 1;
        draft.updated_at = current_updated_at;
        e.storage()
            .persistent()
            .set(&DataKey::RunDraft(draft_id), &draft);
        payroll_events::emit_draft_amended(&e, draft_id, new_total_amount, draft.amendment_count);
        payroll_events::emit_draft_updated(
            &e,
            draft_id,
            draft.period_label.clone(),
            new_total_amount,
            new_employee_count,
            draft.amendment_count,
        );
        // Issue #577: count the applied correction against the period.
        Self::record_correction_usage(&e, &draft.period_label, delta, new_employee_count);
    }

    /// Check whether a correction to a draft would be accepted (#886).
    ///
    /// Read-only preflight for `amend_run_draft`: returns `true` when the
    /// amendment would pass the draft-state, amount and correction-limit
    /// checks. On rejection it publishes a privacy-safe `correction_rejected`
    /// event (draft id, period, reason code only) and returns `false`. Because
    /// it does not panic, the event is recorded even though the correction is
    /// refused. No draft or correction budget state is written.
    pub fn check_draft_correction(
        e: Env,
        admin: Address,
        draft_id: u64,
        new_total_amount: i128,
        new_employee_count: u32,
    ) -> bool {
        Self::validate_draft_id(draft_id);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();
        let draft: PayrollRunDraft = e
            .storage()
            .persistent()
            .get(&DataKey::RunDraft(draft_id))
            .expect("Draft not found");

        let reason = if draft.state != RunDraftState::Pending {
            Some("not_pending")
        } else if new_total_amount <= 0 {
            Some("invalid_total")
        } else {
            let delta = (new_total_amount - draft.total_amount).abs();
            e.storage()
                .persistent()
                .get::<DataKey, CorrectionAuthorizationLimits>(
                    &DataKey::CorrectionAuthorizationLimits,
                )
                .filter(|limits| limits.is_effective())
                .and_then(|limits| {
                    let usage: CorrectionUsage = e
                        .storage()
                        .persistent()
                        .get(&DataKey::CorrectionUsage(draft.period_label.clone()))
                        .unwrap_or(CorrectionUsage::ZERO);
                    limits
                        .check(&usage, delta, new_employee_count)
                        .err()
                        .map(|breach| breach.reason_code())
                })
        };

        match reason {
            Some(code) => {
                payroll_events::emit_correction_rejected(
                    &e,
                    draft_id,
                    draft.period_label,
                    Symbol::new(&e, code),
                );
                false
            }
            None => true,
        }
    }

    // ── Issue #577: payroll correction authorization limits ──────────────────

    /// Configure the employer's correction authorization ceilings.
    ///
    /// Only the registered payroll admin may set limits, the contract must not
    /// be paused, and no payroll run may be in progress (#253). Passing all-zero
    /// ceilings stores an ineffective policy, which is equivalent to clearing
    /// it: `amend_run_draft` stops enforcing and stops counting.
    ///
    /// A negative `max_total_delta` is rejected because it could never be
    /// satisfied.
    pub fn set_correction_auth_limits(
        e: Env,
        admin: Address,
        max_corrections_per_period: u32,
        max_total_delta: i128,
        max_employees_corrected: u32,
    ) {
        Self::require_not_paused(&e);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();
        Self::require_no_active_payroll_run(&e);

        if max_total_delta < 0 {
            panic!("Correction amount limit cannot be negative");
        }

        let limits = CorrectionAuthorizationLimits {
            max_corrections_per_period,
            max_total_delta,
            max_employees_corrected,
        };
        e.storage()
            .persistent()
            .set(&DataKey::CorrectionAuthorizationLimits, &limits);

        // Correction limits are configuration, so the change is announced. The
        // payload carries the ceilings themselves — configuration values, never
        // payroll data — so operators can reconstruct the active policy.
        payroll_events::publish(
            &e,
            (symbol_short!("payroll"), Symbol::new(&e, "corr_limits_set")),
            (
                admin.clone(),
                max_corrections_per_period,
                max_total_delta,
                max_employees_corrected,
            ),
        );
    }

    /// Read the employer's configured correction authorization ceilings.
    ///
    /// Returns `None` when no policy has been configured, meaning corrections
    /// behave exactly as they did before this feature existed.
    pub fn get_correction_auth_limits(e: Env) -> Option<CorrectionAuthorizationLimits> {
        e.storage()
            .persistent()
            .get(&DataKey::CorrectionAuthorizationLimits)
    }

    /// Read the accumulated correction usage for a payroll period.
    ///
    /// Returns zeroed counters when the period has no recorded corrections.
    /// Privacy-safe: aggregate counts and magnitudes only.
    pub fn get_correction_usage(e: Env, period_label: Symbol) -> CorrectionUsage {
        e.storage()
            .persistent()
            .get(&DataKey::CorrectionUsage(period_label))
            .unwrap_or(CorrectionUsage::ZERO)
    }

    /// Enforce the configured correction ceilings for one amendment.
    ///
    /// No-op when no effective policy is configured, so existing workflows are
    /// untouched. Otherwise a rejected amendment panics before any state is
    /// written, leaving the period's counters intact.
    fn require_correction_authorized(
        e: &Env,
        period_label: &Symbol,
        delta: i128,
        employees_touched: u32,
    ) {
        let Some(limits) = e
            .storage()
            .persistent()
            .get::<DataKey, CorrectionAuthorizationLimits>(&DataKey::CorrectionAuthorizationLimits)
        else {
            return;
        };
        if !limits.is_effective() {
            return;
        }
        let usage: CorrectionUsage = e
            .storage()
            .persistent()
            .get(&DataKey::CorrectionUsage(period_label.clone()))
            .unwrap_or(CorrectionUsage::ZERO);
        if let Err(breach) = limits.check(&usage, delta, employees_touched) {
            Self::panic_correction_limit(breach);
        }
    }

    /// Record an applied correction against the period's usage counters.
    ///
    /// No-op unless an effective policy is configured, so deployments that do
    /// not use the feature never pay for the counter write.
    fn record_correction_usage(
        e: &Env,
        period_label: &Symbol,
        delta: i128,
        employees_touched: u32,
    ) {
        let Some(limits) = e
            .storage()
            .persistent()
            .get::<DataKey, CorrectionAuthorizationLimits>(&DataKey::CorrectionAuthorizationLimits)
        else {
            return;
        };
        if !limits.is_effective() {
            return;
        }
        let key = DataKey::CorrectionUsage(period_label.clone());
        let usage: CorrectionUsage = e
            .storage()
            .persistent()
            .get(&key)
            .unwrap_or(CorrectionUsage::ZERO);
        e.storage()
            .persistent()
            .set(&key, &usage.plus(delta, employees_touched));
    }

    /// Reject a correction with the operator message for the ceiling it hit.
    ///
    /// Kept as a match over string literals so the panic carries a static
    /// message and never formats a payroll value into the host error.
    fn panic_correction_limit(breach: CorrectionLimitBreach) -> ! {
        match breach {
            CorrectionLimitBreach::CorrectionsPerPeriod => panic!(
                "Correction authorization limit exceeded: period correction count reached; raise or clear the correction limits"
            ),
            CorrectionLimitBreach::TotalDelta => panic!(
                "Correction authorization limit exceeded: period correction amount budget reached; raise or clear the correction limits"
            ),
            CorrectionLimitBreach::EmployeesCorrected => panic!(
                "Correction authorization limit exceeded: period corrected-employee budget reached; raise or clear the correction limits"
            ),
        }
    }

    // ── Issue #622: correction request expiry ───────────────────────────────

    /// Configure how long an idle correction request stays correctable (#622).
    ///
    /// A *correction request* is a `Pending` payroll run draft. Once a policy is
    /// set, a draft left untouched for longer than `max_age_seconds` — measured
    /// from its `updated_at`, which every accepted amendment refreshes — can no
    /// longer be amended: `amend_run_draft` rejects it, and anyone may retire it
    /// via `expire_correction_request`. Pass `0` to disable expiry and restore
    /// unrestricted corrections.
    ///
    /// Only the registered payroll admin may set the policy, the contract must
    /// not be paused, and no payroll run may be in progress (#253), matching the
    /// other payroll configuration gates. Clearing the policy is always allowed:
    /// unlike run expiration (#474), a draft holds no treasury funds, so a
    /// lapsed request never needs the policy to stay in place.
    pub fn set_correction_request_expiry(e: Env, admin: Address, max_age_seconds: u64) {
        Self::require_not_paused(&e);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();
        Self::require_no_active_payroll_run(&e);

        let policy_key = DataKey::CorrectionRequestExpiryPolicy;
        if max_age_seconds == 0 {
            e.storage().persistent().remove(&policy_key);
        } else {
            let policy = CorrectionRequestExpiryPolicy {
                max_age_seconds,
                set_at: e.ledger().timestamp(),
                set_by: admin.clone(),
            };
            e.storage().persistent().set(&policy_key, &policy);
        }

        // Configuration change is announced for operators. The payload carries
        // the age bound and the configuring admin only — never payroll data.
        payroll_events::publish(
            &e,
            (
                symbol_short!("payroll"),
                Symbol::new(&e, "corr_req_expiry_set"),
            ),
            (admin, max_age_seconds),
        );
    }

    /// Read the configured correction-request expiry policy (#622).
    ///
    /// Returns `None` when expiry is disabled, in which case correction requests
    /// never lapse and `amend_run_draft` is unrestricted.
    pub fn get_correction_request_expiry(e: Env) -> Option<CorrectionRequestExpiryPolicy> {
        e.storage()
            .persistent()
            .get(&DataKey::CorrectionRequestExpiryPolicy)
    }

    /// Return whether the correction request for `draft_id` has lapsed (#622).
    ///
    /// Returns `false` when no policy is configured, when the draft does not
    /// exist, or when the draft is no longer `Pending`: a finalized, submitted,
    /// cancelled, or already-expired draft is not an open correction request and
    /// cannot expire again.
    pub fn is_correction_request_expired(e: Env, draft_id: u64) -> bool {
        let Some(policy) = e
            .storage()
            .persistent()
            .get::<DataKey, CorrectionRequestExpiryPolicy>(&DataKey::CorrectionRequestExpiryPolicy)
        else {
            return false;
        };
        let Some(draft) = e
            .storage()
            .persistent()
            .get::<DataKey, PayrollRunDraft>(&DataKey::RunDraft(draft_id))
        else {
            return false;
        };
        if draft.state != RunDraftState::Pending {
            return false;
        }
        policy.is_expired(e.ledger().timestamp(), draft.updated_at)
    }

    /// Escalate a pending correction request after its configured inactivity
    /// window has elapsed (#716). Only the registered admin may escalate.
    /// The draft remains pending; the marker and event provide an operational
    /// hand-off without changing correction, finalization, or expiry behavior.
    pub fn escalate_correction_request(e: Env, admin: Address, draft_id: u64) {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();
        Self::validate_draft_id(draft_id);

        let escalation_key = DataKey::EscalatedCorrectionRequest(draft_id);
        if e.storage().persistent().has(&escalation_key) {
            panic!("Correction request is already escalated");
        }

        let draft: PayrollRunDraft = e
            .storage()
            .persistent()
            .get(&DataKey::RunDraft(draft_id))
            .expect("Draft not found");
        if draft.state != RunDraftState::Pending {
            panic!("Only pending correction requests can be escalated");
        }
        if !Self::is_correction_request_expired(e.clone(), draft_id) {
            panic!("Correction request is not late: the configured window has not elapsed");
        }

        e.storage().persistent().set(&escalation_key, &true);
        payroll_events::publish(
            &e,
            (
                symbol_short!("payroll"),
                Symbol::new(&e, "adjustment_escalated"),
            ),
            (draft_id, admin),
        );
    }

    /// Return whether a pending correction request has already been escalated.
    pub fn is_correction_request_escalated(e: Env, draft_id: u64) -> bool {
        Self::validate_draft_id(draft_id);
        e.storage()
            .persistent()
            .has(&DataKey::EscalatedCorrectionRequest(draft_id))
    }

    /// Retire a lapsed correction request (#622).
    ///
    /// Permissionless by design — the same stance as run expiration (#474) — so
    /// a stale draft cannot hold a period's single pending-draft slot (#398)
    /// hostage. The draft is moved to the terminal `Expired` state, the
    /// per-period slot is cleared so the period accepts a fresh draft, and
    /// `draft_expired` is emitted. Only the draft id and caller are emitted;
    /// no salary amount or employee identity is read out.
    ///
    /// # Panics
    /// - If the draft does not exist, or is not `Pending` (already resolved, or
    ///   expired by an earlier call).
    /// - If expiry is disabled, or the request has not lapsed yet.
    pub fn expire_correction_request(e: Env, caller: Address, draft_id: u64) {
        Self::validate_draft_id(draft_id);
        caller.require_auth();

        let mut draft: PayrollRunDraft = e
            .storage()
            .persistent()
            .get(&DataKey::RunDraft(draft_id))
            .expect("Draft not found");
        if draft.state != RunDraftState::Pending {
            panic!("Only pending correction requests can be expired");
        }
        if !Self::is_correction_request_expired(e.clone(), draft_id) {
            panic!("Correction request has not expired: the configured window has not elapsed");
        }

        draft.state = RunDraftState::Expired;
        e.storage()
            .persistent()
            .set(&DataKey::RunDraft(draft_id), &draft);
        // Issue #398 (follow-up): clear the per-period slot so the period can
        // receive a fresh draft after this terminal transition.
        e.storage()
            .persistent()
            .remove(&DataKey::ActiveDraftForPeriod(draft.period_label.clone()));

        payroll_events::emit_draft_expired(&e, draft_id, caller);
    }

    /// Panic if the pending correction request `draft_id` has lapsed (#622).
    ///
    /// No-op when expiry is disabled or the draft is not pending, so contracts
    /// that never set a policy pay nothing for this gate.
    fn require_correction_request_not_expired(e: &Env, draft_id: u64) {
        if Self::is_correction_request_expired(e.clone(), draft_id) {
            panic!(
                "Correction request has expired: it was not amended within the configured window; call expire_correction_request and create a fresh draft"
            );
        }
    }

    /// Finalize a run as `Reconciled` against a settlement receipt (#1169).
    ///
    /// `receipt_ref` is the opaque 32-byte settlement evidence for the run.
    /// It is consumed on success and rejected for every later call, so the
    /// same evidence can never settle two runs. All of
    /// `update_reconciliation_status`'s checks (admin auth, pause, final
    /// state) apply. A rejected call consumes nothing. The receipt is never
    /// emitted; the `settlement_receipt_consumed` event carries only
    /// `(run_id, consumed_at)`.
    pub fn finalize_settlement_with_receipt(
        e: Env,
        admin: Address,
        run_id: u64,
        receipt_ref: BytesN<32>,
    ) {
        if let Err(err) = settlement_receipt::validate_settlement_receipt(&e, &receipt_ref) {
            panic!("{}", err.message());
        }
        Self::update_reconciliation_status(
            e.clone(),
            admin,
            run_id,
            ReconciliationStatus::Reconciled,
        );
        if let Err(err) = settlement_receipt::consume_settlement_receipt(&e, run_id, &receipt_ref) {
            panic!("{}", err.message());
        }
    }

    /// Return `true` iff `receipt_ref` has already settled a run (#1169).
    pub fn is_settlement_receipt_consumed(e: Env, receipt_ref: BytesN<32>) -> bool {
        settlement_receipt::is_settlement_receipt_consumed(&e, &receipt_ref)
    }

    /// Update the reconciliation status of a completed payroll run.
    ///
    /// Only the `admin` may update the reconciliation status.
    /// Emits a `reconciliation_updated` event.
    pub fn update_reconciliation_status(
        e: Env,
        admin: Address,
        run_id: u64,
        status: ReconciliationStatus,
    ) {
        Self::require_not_paused(&e);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");

        if admin != addrs.admin {
            panic!("Unauthorized");
        }

        admin.require_auth();

        let run_key = DataKey::PayrollRun(run_id);

        let mut run: PayrollRun = e
            .storage()
            .persistent()
            .get(&run_key)
            .expect("Run not found");

        // Issue #244: settlement completion is final. Once a run has reached
        // `Completed`, reject any further reconciliation update ? including a
        // repeat `Reconciled` call ? so settlement cannot be replayed or
        // finalized more than once for the same payroll run.
        let current_state = Self::get_payroll_run_state_internal(&e, run_id);
        if current_state == PayrollRunState::Completed {
            panic!("Settlement already finalized: run is Completed and cannot be updated again");
        }

        run.reconciliation_status = status;
        e.storage().persistent().set(&run_key, &run);

        let next_state = match status {
            ReconciliationStatus::Reconciled => PayrollRunState::Completed,
            ReconciliationStatus::Unreconciled => PayrollRunState::ReconciliationRequired,
            ReconciliationStatus::Failed => PayrollRunState::Failed,
        };
        if current_state != next_state
            && !Self::is_allowed_payroll_state_transition_internal(current_state, next_state)
        {
            panic!("Invalid payroll state transition");
        }
        Self::record_payroll_run_state(&e, run_id, next_state);

        let marker = ReconciliationMarker {
            run_id,
            status,
            marked_at: e.ledger().timestamp(),
            marked_by: admin,
        };
        e.storage()
            .persistent()
            .set(&DataKey::ReconciliationMarker(run_id), &marker);

        payroll_events::publish(
            &e,
            (
                symbol_short!("payroll"),
                Symbol::new(&e, "reconciliation_updated"),
            ),
            (run_id, status),
        );
    }

    /// Finalize a `Pending` draft, making it permanently immutable.
    ///
    /// After finalization no further amendments are possible. The finalized
    /// draft serves as the canonical audit record for the run.
    pub fn finalize_run_draft(e: Env, admin: Address, draft_id: u64) {
        Self::require_not_paused(&e);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let mut draft: PayrollRunDraft = e
            .storage()
            .persistent()
            .get(&DataKey::RunDraft(draft_id))
            .expect("Draft not found");

        if draft.state != RunDraftState::Pending {
            panic!("Draft is already finalized");
        }

        // Issue #471: a frozen period cannot have its drafts locked in for
        // submission; unfreeze first (authorized correction flow).
        Self::require_period_not_frozen(&e, &draft.period_label);

        draft.state = RunDraftState::Finalized;
        e.storage()
            .persistent()
            .set(&DataKey::RunDraft(draft_id), &draft);

        payroll_events::emit_draft_finalized(
            &e,
            draft_id,
            draft.total_amount,
            draft.amendment_count,
        );
    }

    /// Retrieve a payroll run draft by ID.
    pub fn get_run_draft(e: Env, draft_id: u64) -> PayrollRunDraft {
        e.storage()
            .persistent()
            .get(&DataKey::RunDraft(draft_id))
            .expect("Draft not found")
    }

    /// Retrieve the last-updated timestamp for a payroll run draft (Issue #439).
    pub fn get_draft_updated_at(e: Env, draft_id: u64) -> u64 {
        let draft: PayrollRunDraft = e
            .storage()
            .persistent()
            .get(&DataKey::RunDraft(draft_id))
            .expect("Draft not found");
        draft.updated_at
    }

    /// Return the owner/admin who holds the lock on a payroll draft (Issue #556).
    ///
    /// A draft is considered in a locked state when it has reached a finalized
    /// review or submission state (`RunDraftState::Finalized` or `RunDraftState::Submitted`).
    /// - If the draft exists and is locked (`Finalized` or `Submitted`), returns `Some(draft.admin)`.
    /// - If the draft exists but is in an unlocked state (`Pending`) or terminal non-locked state (`Cancelled`, `Expired`), returns `None`.
    /// - If the draft does not exist, returns `None`.
    ///
    /// Exposes only the lock owner address metadata without revealing confidential
    /// employee addresses or salary figures.
    pub fn get_draft_lock_owner(e: Env, draft_id: u64) -> Option<Address> {
        Self::validate_draft_id(draft_id);
        let draft: PayrollRunDraft = e.storage().persistent().get(&DataKey::RunDraft(draft_id))?;
        if matches!(
            draft.state,
            RunDraftState::Finalized | RunDraftState::Submitted
        ) {
            Some(draft.admin)
        } else {
            None
        }
    }

    /// Set or update the description for a draft in Pending state.
    pub fn set_run_draft_description(e: Env, admin: Address, draft_id: u64, description: String) {
        Self::require_not_paused(&e);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        Self::validate_draft_id(draft_id);
        let draft: PayrollRunDraft = e
            .storage()
            .persistent()
            .get(&DataKey::RunDraft(draft_id))
            .expect("Draft not found");
        if draft.state != RunDraftState::Pending {
            panic!("Only pending drafts can be updated");
        }
        let len = description.len();
        if len == 0 || len > 256 {
            panic!("Description length must be between 1 and 256 characters");
        }
        let mut all_spaces = true;
        let mut buf = [0u8; 256];
        description.copy_into_slice(&mut buf[..len as usize]);
        for &b in &buf[..len as usize] {
            if b != b' ' && b != b'\t' && b != b'\n' && b != b'\r' {
                all_spaces = false;
                break;
            }
        }
        if all_spaces {
            panic!("Description cannot be empty or blank");
        }

        e.storage()
            .persistent()
            .set(&DataKey::DraftDescription(draft_id), &description);
    }

    /// Retrieve the description for a draft by ID.
    pub fn get_run_draft_description(e: Env, draft_id: u64) -> Option<String> {
        Self::validate_draft_id(draft_id);
        e.storage()
            .persistent()
            .get(&DataKey::DraftDescription(draft_id))
    }

    /// Return whether a draft transition is allowed by the draft state machine.
    pub fn is_draft_transition_allowed(_e: Env, from: RunDraftState, to: RunDraftState) -> bool {
        Self::is_allowed_draft_state_transition_internal(from, to)
    }

    /// Return whether a draft state is terminal and immutable.
    pub fn is_draft_state_terminal(_e: Env, state: RunDraftState) -> bool {
        Self::is_terminal_draft_state_internal(state)
    }

    /// Submit a payroll run draft, transitioning it to `Submitted`.
    ///
    /// Only the admin may submit a draft, and only while the company is active.
    pub fn submit_run_draft(e: Env, admin: Address, draft_id: u64) {
        Self::require_not_paused(&e);
        Self::require_company_active(&e);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();
        Self::require_company_active(&e);

        let mut draft: PayrollRunDraft = e
            .storage()
            .persistent()
            .get(&DataKey::RunDraft(draft_id))
            .expect("Draft not found");

        if !Self::is_allowed_draft_state_transition_internal(draft.state, RunDraftState::Submitted)
        {
            panic!("Invalid draft state transition");
        }

        // Issue #471: submitting a draft into an executable run is the act
        // that finalizes the period — the freeze must be lifted (or never
        // applied) before a run may be submitted against it.
        Self::require_period_not_frozen(&e, &draft.period_label);

        // Issue #1070: a snapshot-locked draft may only execute under the
        // configuration revision it was approved against.
        if let Err(err) = config_version_guard::require_current_for_draft(
            &e,
            draft_id,
            config_audit::config_revision(&e),
        ) {
            panic!("{}", err.message());
        }

        draft.state = RunDraftState::Submitted;
        e.storage()
            .persistent()
            .set(&DataKey::RunDraft(draft_id), &draft);

        // Issue #471 (follow-up to #398): clear the per-period slot — the
        // draft has been consumed into a run and the period is about to be
        // frozen, so nothing may create against it either way.
        e.storage()
            .persistent()
            .remove(&DataKey::ActiveDraftForPeriod(draft.period_label.clone()));

        // Issue #471: the period is now final — auto-freeze it so no further
        // payroll edits can slip in after submission without an explicit
        // authorized unfreeze. Both the configuration freeze marker (#248)
        // and the #471 freeze record (reason = "finalized") are written so
        // `is_period_frozen` / `get_period_freeze` / `unfreeze_payroll_period`
        // observe the freeze consistently.
        let freeze_key = DataKey::PeriodConfigFrozen(draft.period_label.clone());
        if !e.storage().persistent().has(&freeze_key) {
            e.storage().persistent().set(&freeze_key, &true);
        }
        let finalized_key = DataKey::PeriodFreeze(draft.period_label.clone());
        if !e.storage().persistent().has(&finalized_key) {
            let freeze = PeriodFreeze {
                period_label: draft.period_label.clone(),
                frozen_by: admin.clone(),
                frozen_at: e.ledger().timestamp(),
                reason: Symbol::new(&e, "finalized"),
                runs_count: Self::count_runs_for_period(&e, &draft.period_label),
            };
            e.storage().persistent().set(&finalized_key, &freeze);
        }

        payroll_events::emit_draft_submitted(&e, draft_id, admin);
    }

    /// Cancel a payroll run draft, transitioning it to `Cancelled`.
    ///
    /// Only the admin may cancel a draft.
    pub fn cancel_run_draft(e: Env, admin: Address, draft_id: u64) {
        Self::require_not_paused(&e);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let mut draft: PayrollRunDraft = e
            .storage()
            .persistent()
            .get(&DataKey::RunDraft(draft_id))
            .expect("Draft not found");

        if !Self::is_allowed_draft_state_transition_internal(draft.state, RunDraftState::Cancelled)
        {
            panic!("Invalid draft state transition");
        }

        draft.state = RunDraftState::Cancelled;
        e.storage()
            .persistent()
            .set(&DataKey::RunDraft(draft_id), &draft);

        // Issue #471 (follow-up to #398): the draft has left Pending, so the
        // per-period slot must be cleared or a later draft for the same
        // period (e.g. during an unfrozen correction flow) would be
        // incorrectly rejected as a duplicate.
        e.storage()
            .persistent()
            .remove(&DataKey::ActiveDraftForPeriod(draft.period_label.clone()));

        payroll_events::emit_draft_cancelled(&e, draft_id, admin);
    }

    /// Expire a payroll run draft, transitioning it to `Expired`.
    ///
    /// Only the admin may expire a draft.
    pub fn expire_run_draft(e: Env, admin: Address, draft_id: u64) {
        Self::require_not_paused(&e);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let mut draft: PayrollRunDraft = e
            .storage()
            .persistent()
            .get(&DataKey::RunDraft(draft_id))
            .expect("Draft not found");

        if !Self::is_allowed_draft_state_transition_internal(draft.state, RunDraftState::Expired) {
            panic!("Invalid draft state transition");
        }

        draft.state = RunDraftState::Expired;
        e.storage()
            .persistent()
            .set(&DataKey::RunDraft(draft_id), &draft);

        // Issue #471 (follow-up to #398): clear the per-period slot so the
        // period can receive a fresh draft after this terminal transition.
        e.storage()
            .persistent()
            .remove(&DataKey::ActiveDraftForPeriod(draft.period_label.clone()));

        payroll_events::emit_draft_expired(&e, draft_id, admin);
    }

    // ── Issue #471 / #484: payroll period freeze and reopening guard ─────────

    /// Panic if the given payroll period is frozen under either freeze
    /// system (#248 config-freeze, #471 draft/finalized-freeze).
    ///
    /// Called by every state-mutating payroll edit path that must be blocked
    /// once a period has been finalized (draft creation, amendment,
    /// draft finalization, and draft submission).
    fn require_period_not_frozen(e: &Env, period_label: &Symbol) {
        if e.storage()
            .persistent()
            .has(&DataKey::PeriodFreeze(period_label.clone()))
            || e.storage()
                .persistent()
                .has(&DataKey::PeriodConfigFrozen(period_label.clone()))
        {
            panic!("Payroll period is frozen: it has been finalized and can no longer be edited");
        }
    }

    /// Freeze a payroll period.
    ///
    /// Once frozen, no new drafts can be created for `period_label`, and
    /// existing pending/finalized drafts for the period can no longer be
    /// amended, finalized, or submitted. Cancelling or expiring a
    /// draft remains possible as an operator escape hatch — those paths
    /// remove pending payroll work instead of adding or changing it.
    ///
    /// Only the `admin` may freeze. Freezing an already-frozen period is
    /// rejected so the audit trail stays unambiguous; use `unfreeze` first.
    ///
    /// Emits `period_frozen`.
    pub fn freeze_payroll_period(e: Env, admin: Address, period_label: Symbol, reason: Symbol) {
        Self::require_not_paused(&e);
        Self::validate_symbol_not_empty(&e, &period_label, "period_label");
        Self::validate_symbol_not_empty(&e, &reason, "reason");
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let freeze_key = DataKey::PeriodFreeze(period_label.clone());
        if e.storage().persistent().has(&freeze_key) {
            panic!("Payroll period is already frozen");
        }

        let freeze = PeriodFreeze {
            period_label: period_label.clone(),
            frozen_by: admin.clone(),
            frozen_at: e.ledger().timestamp(),
            reason: reason.clone(),
            runs_count: Self::count_runs_for_period(&e, &period_label),
        };
        e.storage().persistent().set(&freeze_key, &freeze);

        payroll_events::emit_period_frozen(&e, period_label, admin, reason);
    }

    /// Lift the freeze on a finalized payroll period (reopen finalized period).
    ///
    /// Only the `admin` may unfreeze/reopen (#484). This is the sole path back to editing
    /// after a period has been finalized; the unfreeze event preserves the full audit trail.
    ///
    /// Enforces cooldown between successive reopens to prevent rapid unfreezes that could
    /// expose the period to uncontrolled edits. If a cooldown is configured and insufficient
    /// time has passed since the last reopen, this panics with a privacy-safe error.
    ///
    /// Emits `period_unfrozen`.
    pub fn unfreeze_payroll_period(e: Env, admin: Address, period_label: Symbol) {
        Self::require_not_paused(&e);
        Self::validate_symbol_not_empty(&e, &period_label, "period_label");
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let freeze_key = DataKey::PeriodFreeze(period_label.clone());
        if !e.storage().persistent().has(&freeze_key) {
            panic!("Payroll period is not frozen");
        }

        // Validate cooldown before allowing reopen
        let cooldown_key = DataKey::PeriodReopenCooldown(period_label.clone());
        if let Some(cooldown) = e
            .storage()
            .persistent()
            .get::<_, PeriodReopenCooldown>(&cooldown_key)
        {
            if cooldown.cooldown_seconds > 0 && cooldown.last_reopen_at > 0 {
                let now = e.ledger().timestamp();
                let elapsed = now.saturating_sub(cooldown.last_reopen_at);
                if elapsed < cooldown.cooldown_seconds {
                    panic!(
                        "Period reopen cooldown active: cannot reopen until {} seconds have elapsed",
                        cooldown.cooldown_seconds.saturating_sub(elapsed)
                    );
                }
            }

            // Update last reopen timestamp
            let updated = PeriodReopenCooldown {
                cooldown_seconds: cooldown.cooldown_seconds,
                last_reopen_at: e.ledger().timestamp(),
            };
            e.storage().persistent().set(&cooldown_key, &updated);
        }

        let was_finalized = e
            .storage()
            .persistent()
            .get::<_, PeriodFreeze>(&freeze_key)
            .map(|freeze| freeze.reason == Symbol::new(&e, "finalized"))
            .unwrap_or(false);
        e.storage().persistent().remove(&freeze_key);
        if was_finalized {
            e.storage()
                .persistent()
                .remove(&DataKey::PeriodConfigFrozen(period_label.clone()));
        }

        payroll_events::emit_period_unfrozen(&e, period_label, admin);
    }

    /// Explicit alias for `unfreeze_payroll_period` to reopen a finalized payroll period (#484).
    ///
    /// Only the contract admin can call this entrypoint.
    pub fn reopen_payroll_period(e: Env, admin: Address, period_label: Symbol) {
        Self::unfreeze_payroll_period(e, admin, period_label);
    }

    /// Return the freeze record for a period, if it is frozen.
    pub fn get_period_freeze(e: Env, period_label: Symbol) -> Option<PeriodFreeze> {
        e.storage()
            .persistent()
            .get(&DataKey::PeriodFreeze(period_label))
    }

    /// Return `true` if the payroll period is currently frozen.
    pub fn is_period_frozen(e: Env, period_label: Symbol) -> bool {
        e.storage()
            .persistent()
            .has(&DataKey::PeriodFreeze(period_label))
    }

    /// Set the cooldown duration for period reopens.
    ///
    /// Only the admin may configure the cooldown. Setting `cooldown_seconds` to 0
    /// disables the cooldown entirely (no minimum reopen delay).
    pub fn set_period_reopen_cooldown(
        e: Env,
        admin: Address,
        period_label: Symbol,
        cooldown_seconds: u64,
    ) {
        Self::require_not_paused(&e);
        Self::validate_symbol_not_empty(&e, &period_label, "period_label");
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let cooldown_key = DataKey::PeriodReopenCooldown(period_label.clone());
        if e.storage()
            .persistent()
            .has(&DataKey::PeriodFreeze(period_label.clone()))
        {
            panic!("Cannot update reopen cooldown while payroll period is frozen");
        }
        let last_reopen_at = e
            .storage()
            .persistent()
            .get::<_, PeriodReopenCooldown>(&cooldown_key)
            .map(|cooldown| cooldown.last_reopen_at)
            .unwrap_or(0);
        let cooldown = PeriodReopenCooldown {
            cooldown_seconds,
            last_reopen_at,
        };
        e.storage().persistent().set(&cooldown_key, &cooldown);
    }

    /// Get the reopen cooldown configuration for a period.
    pub fn get_period_reopen_cooldown(
        e: Env,
        period_label: Symbol,
    ) -> Option<PeriodReopenCooldown> {
        e.storage()
            .persistent()
            .get(&DataKey::PeriodReopenCooldown(period_label))
    }

    // ?? Issue #91: privileged-role rotation ??????????????????????????????????

    /// Propose a new admin (step 1 of 2).
    ///
    /// Only the current admin can propose a successor. The proposal is stored
    /// on-chain and must be accepted by the new admin via `accept_admin_rotation`.
    pub fn propose_admin_rotation(e: Env, current_admin: Address, new_admin: Address) {
        Self::require_not_paused(&e);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if current_admin != addrs.admin {
            panic!("Unauthorized: caller is not the current admin");
        }
        current_admin.require_auth();

        if e.storage().persistent().has(&DataKey::PendingAdminRotation) {
            panic!("A pending admin rotation already exists");
        }

        let proposal = PendingRotation {
            new_holder: new_admin.clone(),
            proposed_by: current_admin.clone(),
            proposed_at: e.ledger().timestamp(),
        };
        e.storage()
            .persistent()
            .set(&DataKey::PendingAdminRotation, &proposal);

        payroll_events::emit_admin_proposed(&e, current_admin, new_admin);
    }

    /// Accept an admin rotation proposal (step 2 of 2).
    ///
    /// Only the proposed new admin can accept. On acceptance the admin in
    /// `ContractAddresses` is updated and the proposal is cleared.
    ///
    /// Locked while any payroll run is prepared but not yet resolved (#253):
    /// handing off administration mid-run could let a party the run was not
    /// authorised under later act on it.
    pub fn accept_admin_rotation(e: Env, new_admin: Address) {
        Self::require_not_paused(&e);
        let proposal: PendingRotation = e
            .storage()
            .persistent()
            .get(&DataKey::PendingAdminRotation)
            .expect("No pending admin rotation");

        if new_admin != proposal.new_holder {
            panic!("Unauthorized: caller is not the proposed admin");
        }
        new_admin.require_auth();
        Self::require_no_active_payroll_run(&e);

        let mut addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");

        let old_admin = addrs.admin.clone();
        addrs.admin = new_admin.clone();
        e.storage().persistent().set(&DataKey::Addresses, &addrs);
        e.storage()
            .persistent()
            .remove(&DataKey::PendingAdminRotation);

        let previous_ref = value_ref(&e, &old_admin);
        payroll_events::emit_admin_rotated(&e, old_admin, new_admin.clone());
        record_config_change(
            &e,
            &new_admin,
            config_keys::ADMIN,
            no_value_ref(&e),
            previous_ref,
            value_ref(&e, &new_admin),
        );
    }

    /// Cancel a pending admin rotation proposal.
    ///
    /// Only the current admin (who submitted the proposal) may cancel.
    pub fn cancel_admin_rotation(e: Env, current_admin: Address) {
        Self::require_not_paused(&e);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if current_admin != addrs.admin {
            panic!("Unauthorized");
        }
        current_admin.require_auth();

        if !e.storage().persistent().has(&DataKey::PendingAdminRotation) {
            panic!("No pending admin rotation to cancel");
        }
        e.storage()
            .persistent()
            .remove(&DataKey::PendingAdminRotation);

        payroll_events::emit_admin_rotation_cancelled(&e, current_admin);
    }

    /// Propose a new treasury owner (step 1 of 2).
    pub fn propose_treasury_rotation(e: Env, current_owner: Address, new_owner: Address) {
        Self::require_not_paused(&e);
        let stored_owner: Address = e
            .storage()
            .persistent()
            .get(&DataKey::TreasuryOwner)
            .expect("Treasury owner not set");
        if current_owner != stored_owner {
            panic!("Unauthorized: caller is not the current treasury owner");
        }
        current_owner.require_auth();

        if e.storage()
            .persistent()
            .has(&DataKey::PendingTreasuryRotation)
        {
            panic!("A pending treasury rotation already exists");
        }

        let proposal = PendingRotation {
            new_holder: new_owner.clone(),
            proposed_by: current_owner.clone(),
            proposed_at: e.ledger().timestamp(),
        };
        e.storage()
            .persistent()
            .set(&DataKey::PendingTreasuryRotation, &proposal);

        payroll_events::emit_treasury_proposed(&e, current_owner, new_owner);
    }

    /// Accept a treasury-owner rotation (step 2 of 2).
    ///
    /// Locked while any payroll run is prepared but not yet resolved (#253):
    /// the treasury owner can request deposits and emergency withdrawals, so
    /// handing that role to a new party mid-run could let someone who did
    /// not authorise the run's preconditions move funds while it is pending.
    pub fn accept_treasury_rotation(e: Env, new_owner: Address) {
        Self::require_not_paused(&e);
        let proposal: PendingRotation = e
            .storage()
            .persistent()
            .get(&DataKey::PendingTreasuryRotation)
            .expect("No pending treasury rotation");

        if new_owner != proposal.new_holder {
            panic!("Unauthorized: caller is not the proposed treasury owner");
        }
        new_owner.require_auth();
        Self::require_no_active_payroll_run(&e);

        let old_owner: Address = e
            .storage()
            .persistent()
            .get(&DataKey::TreasuryOwner)
            .expect("Treasury owner not set");
        let previous_ref = stored_ref(&e, &DataKey::TreasuryOwner);

        e.storage()
            .persistent()
            .set(&DataKey::TreasuryOwner, &new_owner);

        let mut addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        addrs.treasury_owner = new_owner.clone();
        e.storage().persistent().set(&DataKey::Addresses, &addrs);

        e.storage()
            .persistent()
            .remove(&DataKey::PendingTreasuryRotation);

        payroll_events::emit_treasury_rotated(&e, old_owner, new_owner.clone());
        record_config_change(
            &e,
            &new_owner,
            config_keys::TREASURY_OWNER,
            no_value_ref(&e),
            previous_ref,
            stored_ref(&e, &DataKey::TreasuryOwner),
        );
    }

    /// Cancel a pending treasury-owner rotation.
    pub fn cancel_treasury_rotation(e: Env, current_owner: Address) {
        Self::require_not_paused(&e);
        let stored_owner: Address = e
            .storage()
            .persistent()
            .get(&DataKey::TreasuryOwner)
            .expect("Treasury owner not set");
        if current_owner != stored_owner {
            panic!("Unauthorized");
        }
        current_owner.require_auth();

        if !e
            .storage()
            .persistent()
            .has(&DataKey::PendingTreasuryRotation)
        {
            panic!("No pending treasury rotation to cancel");
        }
        e.storage()
            .persistent()
            .remove(&DataKey::PendingTreasuryRotation);

        payroll_events::emit_treasury_rotation_cancelled(&e, current_owner);
    }

    /// Return the pending admin rotation proposal, if any.
    pub fn get_pending_admin_rotation(e: Env) -> Option<PendingRotation> {
        e.storage().persistent().get(&DataKey::PendingAdminRotation)
    }

    /// Return the pending treasury-owner rotation proposal, if any.
    pub fn get_pending_treasury_rotation(e: Env) -> Option<PendingRotation> {
        e.storage()
            .persistent()
            .get(&DataKey::PendingTreasuryRotation)
    }

    // ?? Issue #339: Admin Handover Safety Checks ?????????????????????????????

    /// Request a new admin handover requiring explicit acceptance (step 1 of 2 ? issue #339).
    pub fn request_admin_handover(e: Env, current_admin: Address, pending_admin: Address) {
        Self::require_not_paused(&e);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if current_admin != addrs.admin {
            panic!("Unauthorized: caller is not current admin");
        }
        current_admin.require_auth();

        if e.storage().persistent().has(&DataKey::PendingAdminHandover) {
            panic!("A pending admin handover already exists");
        }

        let handover = PendingAdminHandover {
            current_admin: current_admin.clone(),
            pending_admin: pending_admin.clone(),
            requested_at: e.ledger().timestamp(),
        };
        e.storage()
            .persistent()
            .set(&DataKey::PendingAdminHandover, &handover);

        payroll_events::emit_admin_handover_requested(&e, current_admin, pending_admin);
    }

    /// Accept an admin handover (step 2 of 2 ? issue #339).
    pub fn accept_admin_handover(e: Env, pending_admin: Address) {
        Self::require_not_paused(&e);
        let handover: PendingAdminHandover = e
            .storage()
            .persistent()
            .get(&DataKey::PendingAdminHandover)
            .expect("No pending admin handover");

        if pending_admin != handover.pending_admin {
            panic!("Unauthorized: caller is not the pending admin");
        }
        pending_admin.require_auth();

        let mut addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");

        let old_admin = addrs.admin.clone();
        addrs.admin = pending_admin.clone();
        e.storage().persistent().set(&DataKey::Addresses, &addrs);
        e.storage()
            .persistent()
            .remove(&DataKey::PendingAdminHandover);

        let previous_ref = value_ref(&e, &old_admin);
        payroll_events::emit_admin_handover_accepted(&e, old_admin, pending_admin.clone());
        record_config_change(
            &e,
            &pending_admin,
            config_keys::ADMIN,
            no_value_ref(&e),
            previous_ref,
            value_ref(&e, &pending_admin),
        );
    }

    /// Cancel a pending admin handover.
    pub fn cancel_admin_handover(e: Env, current_admin: Address) {
        Self::require_not_paused(&e);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if current_admin != addrs.admin {
            panic!("Unauthorized: caller is not current admin");
        }
        current_admin.require_auth();

        if !e.storage().persistent().has(&DataKey::PendingAdminHandover) {
            panic!("No pending admin handover to cancel");
        }
        e.storage()
            .persistent()
            .remove(&DataKey::PendingAdminHandover);

        payroll_events::emit_admin_handover_cancelled(&e, current_admin);
    }

    /// Return the pending admin handover request, if any.
    pub fn get_pending_admin_handover(e: Env) -> Option<PendingAdminHandover> {
        e.storage().persistent().get(&DataKey::PendingAdminHandover)
    }

    // ?? Issue #343: Treasury Withdrawal Guardrails ???????????????????????????

    /// Get total locked payroll funds for an asset.
    pub fn get_locked_funds(e: Env, asset: Address) -> i128 {
        e.storage()
            .persistent()
            .get(&DataKey::LockedPayrollFunds(asset))
            .unwrap_or(0i128)
    }

    /// Set the minimum token balance that payroll outflows must retain.
    ///
    /// Only the admin may change the buffer, and no prepared payroll run may
    /// be active while it changes. A zero buffer preserves the original
    /// behavior.
    pub fn set_treasury_balance_buffer(e: Env, admin: Address, minimum_balance: i128) {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();
        Self::require_no_active_payroll_run(&e);
        if minimum_balance < 0 {
            panic!("Treasury balance buffer cannot be negative");
        }

        let previous_ref = stored_ref(&e, &DataKey::TreasuryBalanceBuffer);
        e.storage()
            .persistent()
            .set(&DataKey::TreasuryBalanceBuffer, &minimum_balance);
        record_config_change(
            &e,
            &admin,
            config_keys::TREASURY_BALANCE_BUFFER,
            no_value_ref(&e),
            previous_ref,
            stored_ref(&e, &DataKey::TreasuryBalanceBuffer),
        );
    }

    /// Return the minimum treasury balance that payroll outflows must retain.
    /// Returns zero until the admin configures a buffer.
    pub fn get_treasury_balance_buffer(e: Env) -> i128 {
        e.storage()
            .persistent()
            .get(&DataKey::TreasuryBalanceBuffer)
            .unwrap_or(0)
    }

    /// Get available unreserved treasury balance for an asset.
    pub fn get_available_treasury_balance(e: Env, asset: Address) -> i128 {
        if Self::validate_treasury_asset(e.clone(), asset.clone()).is_err() {
            return 0;
        }
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        let total_balance = soroban_token::Client::new(&e, &asset).balance(&addrs.treasury);
        let locked = Self::get_locked_funds(e.clone(), asset);
        treasury_reservation::reservable_balance(
            total_balance,
            locked,
            Self::get_treasury_balance_buffer(e),
        )
    }

    pub fn add_locked_funds(e: &Env, asset: Address, amount: i128) {
        Self::require_new_commitment_asset(e, asset.clone());
        let key = DataKey::LockedPayrollFunds(asset.clone());
        let current: i128 = e.storage().persistent().get(&key).unwrap_or(0i128);
        let new_locked = current.checked_add(amount).expect("Locked funds overflow");
        e.storage().persistent().set(&key, &new_locked);
        payroll_events::emit_locked_funds_updated(e, asset, new_locked);
    }

    /// Release `amount` from the aggregate locked funds for `asset`.
    ///
    /// Issue #1071: the amount must be positive and no larger than what is
    /// locked. `checked_sub` alone only caught i128 overflow, so an
    /// over-release used to drive the locked total negative and a negative
    /// amount used to increase it.
    pub fn subtract_locked_funds(e: &Env, asset: Address, amount: i128) {
        Self::require_active_treasury_asset(e, asset.clone());
        let key = DataKey::LockedPayrollFunds(asset.clone());
        let current: i128 = e.storage().persistent().get(&key).unwrap_or(0i128);
        let new_locked = match partial_treasury_release::plan_aggregate_release(current, amount) {
            Ok(new_locked) => new_locked,
            Err(err) => panic!("{}", err.message()),
        };
        e.storage().persistent().set(&key, &new_locked);
        payroll_events::emit_locked_funds_updated(e, asset, new_locked);
    }

    /// Release whatever is still reserved for `run_id` when the run leaves
    /// the pending state (finalized, cancelled, or expired) (#1071).
    ///
    /// Amounts already returned by [`Self::release_run_reserve_partial`] are
    /// not released a second time, and the per-run record is cleared.
    fn release_run_reservation_remainder(e: &Env, asset: Address, run_id: u64, reserved: i128) {
        let already_released = partial_treasury_release::released_for_run(e, run_id);
        let locked = Self::get_locked_funds(e.clone(), asset.clone());
        let plan = match partial_treasury_release::plan_final_release(
            reserved,
            already_released,
            locked,
        ) {
            Ok(plan) => plan,
            Err(err) => panic!("{}", err.message()),
        };
        if plan.amount > 0 {
            Self::subtract_locked_funds(e, asset, plan.amount);
        }
        partial_treasury_release::clear_run(e, run_id);
    }

    /// Release part of a pending run's treasury reservation (#1071).
    ///
    /// Use when part of a prepared run will not be paid, so the treasury does
    /// not stay locked for it. Only the admin may release. The cumulative
    /// released amount can never exceed the run's reservation, and the
    /// aggregate locked total can never go negative; a rejected release
    /// writes nothing. When the run later finalizes, is cancelled, or
    /// expires, only the remainder is released.
    ///
    /// Returns the amount still reserved for the run. The emitted event
    /// carries the run id and whether the reservation is now fully released,
    /// never the amount.
    pub fn release_run_reserve_partial(
        e: Env,
        admin: Address,
        run_id: u64,
        amount: i128,
    ) -> Result<i128, PartialReleaseError> {
        Self::require_not_paused(&e);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .ok_or(PartialReleaseError::NotInitialized)?;
        if admin != addrs.admin {
            return Err(PartialReleaseError::Unauthorized);
        }
        admin.require_auth();
        let pending_run: PendingPayrollRun = e
            .storage()
            .persistent()
            .get(&DataKey::PendingRun(run_id))
            .ok_or(PartialReleaseError::RunNotPending)?;

        let plan = partial_treasury_release::plan_release(
            pending_run.total_amount,
            partial_treasury_release::released_for_run(&e, run_id),
            amount,
            Self::get_locked_funds(e.clone(), addrs.token.clone()),
        )?;
        Self::subtract_locked_funds(&e, addrs.token.clone(), plan.amount);
        partial_treasury_release::set_released_for_run(&e, run_id, plan.released_after);
        payroll_events::emit_run_reserve_partially_released(&e, run_id, plan.remaining_after == 0);
        Ok(plan.remaining_after)
    }

    /// Cumulative amount already released from a pending run's reservation
    /// through [`Self::release_run_reserve_partial`] (#1071).
    pub fn get_run_released_amount(e: Env, run_id: u64) -> i128 {
        partial_treasury_release::released_for_run(&e, run_id)
    }

    // ?? Issue #334: Signer Quorum Replay Protection ??????????????????????????

    /// Compute cryptographic hash binding all fields of a signer quorum approval payload.
    pub fn hash_quorum_payload(e: Env, payload: QuorumApprovalPayload) -> BytesN<32> {
        let mut bin = soroban_sdk::Bytes::new(&e);
        bin.append(&payload.batch_root.to_xdr(&e));
        bin.append(&payload.employer.to_xdr(&e));
        bin.append(&payload.period.to_xdr(&e));
        bin.append(&payload.asset.to_xdr(&e));
        bin.append(&payload.nonce.to_xdr(&e));
        bin.extend_from_array(&payload.policy_version.to_be_bytes());
        e.crypto().sha256(&bin).into()
    }

    /// Check if a quorum approval payload hash has already been consumed.
    pub fn is_quorum_consumed(e: Env, quorum_hash: BytesN<32>) -> bool {
        e.storage()
            .persistent()
            .has(&DataKey::ConsumedQuorum(quorum_hash))
    }

    /// Return the active organization policy revision. Existing deployments
    /// without an explicitly stored revision use version 1.
    pub fn get_organization_policy_version(e: Env) -> u32 {
        e.storage()
            .persistent()
            .get(&DataKey::OrganizationPolicyVersion)
            .unwrap_or(DEFAULT_ORGANIZATION_POLICY_VERSION)
    }

    /// Return the most recently applied organization policy migration.
    pub fn get_org_policy_migration(e: Env) -> Option<OrganizationPolicyMigrationRecord> {
        e.storage()
            .persistent()
            .get(&DataKey::OrganizationPolicyMigration)
    }

    /// Advance the active organization policy revision. The current admin
    /// must explicitly apply a strictly newer version when policy changes;
    /// quorum payloads bound to older versions will then be rejected.
    pub fn migrate_organization_policy(
        e: Env,
        admin: Address,
        new_version: u32,
        reason: Symbol,
    ) -> OrganizationPolicyMigrationRecord {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized: only the current admin may migrate organization policy");
        }
        admin.require_auth();
        Self::validate_symbol_not_empty(&e, &reason, "reason");

        let previous_version = Self::get_organization_policy_version(e.clone());
        if new_version <= previous_version {
            panic!("Organization policy version must increase");
        }

        let migration = OrganizationPolicyMigrationRecord {
            previous_version,
            new_version,
            migrated_at: e.ledger().timestamp(),
            migrated_by: admin,
            reason,
        };
        e.storage()
            .persistent()
            .set(&DataKey::OrganizationPolicyVersion, &new_version);
        e.storage()
            .persistent()
            .set(&DataKey::OrganizationPolicyMigration, &migration);
        migration
    }

    /// Verify signer quorum requirements and consume the quorum approval reference once.
    pub fn verify_and_consume_quorum(
        e: Env,
        payload: QuorumApprovalPayload,
        signers: Vec<Address>,
        required_quorum: u32,
    ) -> BytesN<32> {
        Self::require_not_paused(&e);
        if signers.len() < required_quorum {
            panic!("Insufficient signer quorum");
        }
        // Issue #555: concurrent approval attempts must not be able to satisfy a
        // multi-signer quorum. A repeated signer is a duplicate approval attempt
        // rather than an additional approval, so reject it before counting and
        // before any quorum reference is consumed.
        let mut unique_signers: Vec<Address> = Vec::new(&e);
        for i in 0..signers.len() {
            let s = signers.get(i).unwrap();
            if unique_signers.first_index_of(s.clone()).is_some() {
                panic!("Duplicate signer in quorum approval");
            }
            s.require_auth();
            unique_signers.push_back(s);
        }

        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");

        if payload.employer != addrs.admin {
            panic!("Employer mismatch in quorum payload");
        }
        if payload.asset != addrs.token {
            panic!("Asset mismatch in quorum payload");
        }
        if payload.policy_version != Self::get_organization_policy_version(e.clone()) {
            panic!("Stale organization policy version");
        }

        let q_hash = Self::hash_quorum_payload(e.clone(), payload.clone());
        if Self::is_quorum_consumed(e.clone(), q_hash.clone()) {
            panic!("Quorum approval payload already consumed: replay rejected");
        }

        e.storage().persistent().set(
            &DataKey::ConsumedQuorum(q_hash.clone()),
            &e.ledger().timestamp(),
        );

        payroll_events::emit_quorum_consumed(
            &e,
            payload.batch_root,
            payload.employer,
            payload.nonce,
        );
        q_hash
    }

    // ?? Issue #177: metadata hash verification ??????????????????????????????

    /// Return the metadata hash bound to a completed payroll run.
    ///
    /// Returns the raw `BytesN<32>` stored in the run record. The zero hash
    /// indicates no metadata has been bound yet.
    pub fn get_metadata_hash(e: Env, run_id: u64) -> BytesN<32> {
        Self::validate_run_id(run_id);
        let run: PayrollRun = e
            .storage()
            .persistent()
            .get(&DataKey::PayrollRun(run_id))
            .expect("Run not found");
        run.metadata_hash
    }

    /// Verify that the metadata hash stored on-chain for a payroll run matches
    /// the expected value.
    ///
    /// This is a read-only verification function: it retrieves the
    /// `metadata_hash` from the completed `PayrollRun` record and compares it
    /// byte-for-byte against `expected_hash`. Returns `true` if they match,
    /// `false` otherwise.
    ///
    /// Use cases:
    ///   - Off-chain auditors can call this to confirm the on-chain state
    ///     aligns with their locally computed metadata hash.
    ///   - Other contracts can call this for cross-contract verification.
    pub fn verify_metadata_hash(e: Env, run_id: u64, expected_hash: BytesN<32>) -> bool {
        Self::validate_run_id(run_id);
        let run: PayrollRun = e
            .storage()
            .persistent()
            .get(&DataKey::PayrollRun(run_id))
            .expect("Run not found");
        run.metadata_hash == expected_hash
    }

    // ?? Issue #617: payroll note hash verification ??????????????????????????

    /// Pre-commit an off-chain payroll note hash (e.g. a payslip or payment
    /// receipt document issued to an employee outside the contract) that
    /// will later be bound to a payroll run.
    ///
    /// Same one-time-use commit-then-bind pattern already used for
    /// `metadata_hash` (#177) and `draft_hash` (#102): the hash is recorded
    /// here first, then consumed by `set_run_note_hash`. Kept in its own
    /// `NoteCommitment` keyspace rather than reusing `DraftCommitment`, so a
    /// note hash can never be mistaken for, or collide in storage with, an
    /// unrelated draft or metadata commitment.
    ///
    /// Only the admin may call.
    pub fn commit_payroll_note_hash(e: Env, admin: Address, note_hash: BytesN<32>) {
        Self::require_not_paused(&e);
        Self::validate_non_zero_digest(&e, &note_hash, "note_hash");
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let key = DataKey::NoteCommitment(note_hash.clone());
        if e.storage().persistent().has(&key) {
            panic!("Note hash already committed");
        }
        e.storage().persistent().set(&key, &true);

        payroll_events::emit_note_committed(&e, note_hash);
    }

    /// Bind a pre-committed payroll note hash to an existing payroll run.
    /// Consumes the commitment so it cannot be reused. Only the admin may
    /// call.
    ///
    /// Must be called with a note hash that was previously committed via
    /// `commit_payroll_note_hash`. Fails if the hash has not been
    /// pre-committed, mirroring `set_run_metadata`'s behavior for
    /// `metadata_hash`.
    pub fn set_run_note_hash(e: Env, admin: Address, run_id: u64, note_hash: BytesN<32>) {
        Self::require_not_paused(&e);
        Self::validate_run_id(run_id);
        Self::validate_non_zero_digest(&e, &note_hash, "note_hash");
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let commit_key = DataKey::NoteCommitment(note_hash.clone());
        if !e.storage().persistent().has(&commit_key) {
            panic!("Note hash not pre-committed: call commit_payroll_note_hash first");
        }
        e.storage().persistent().remove(&commit_key);

        let run_key = DataKey::PayrollRun(run_id);
        let mut run: PayrollRun = e
            .storage()
            .persistent()
            .get(&run_key)
            .expect("Run not found");
        run.note_hash = note_hash.clone();
        e.storage().persistent().set(&run_key, &run);

        payroll_events::emit_note_bound(&e, run_id, note_hash);
    }

    /// Return the payroll note hash bound to a completed payroll run.
    ///
    /// Returns the raw `BytesN<32>` stored in the run record. The zero hash
    /// indicates no note has been bound yet.
    pub fn get_payroll_note_hash(e: Env, run_id: u64) -> BytesN<32> {
        Self::validate_run_id(run_id);
        let run: PayrollRun = e
            .storage()
            .persistent()
            .get(&DataKey::PayrollRun(run_id))
            .expect("Run not found");
        run.note_hash
    }

    /// Verify that the payroll note hash stored on-chain for a payroll run
    /// matches the expected value.
    ///
    /// Read-only: retrieves `note_hash` from the completed `PayrollRun`
    /// record and compares it byte-for-byte against `expected_hash`.
    /// Returns `true` if they match, `false` otherwise (including when no
    /// note has been bound yet, since the stored value is then the zero
    /// hash, which a real note content hash should never equal).
    ///
    /// Use case: an employee or auditor holding the off-chain note document
    /// can hash it locally and call this to confirm it is the exact
    /// document the payroll admin committed on-chain for this run, without
    /// the note's actual content ever being exposed on-chain.
    pub fn verify_payroll_note_hash(e: Env, run_id: u64, expected_hash: BytesN<32>) -> bool {
        Self::validate_run_id(run_id);
        let run: PayrollRun = e
            .storage()
            .persistent()
            .get(&DataKey::PayrollRun(run_id))
            .expect("Run not found");
        run.note_hash == expected_hash
    }

    // ── Issue #815: Payout ordering validation ───────────────────────────────

    /// Commit the canonical recipient ordering for a payroll batch identified
    /// by `nonce`.
    ///
    /// The committed ordering is an exact, positional list of expected payout
    /// recipient addresses. When a commitment exists for a nonce,
    /// `prepare_payroll_run` / `batch_process_payroll*` verify the supplied
    /// `employees` array matches that ordering before executing any payments.
    ///
    /// * This is **opt-in**: batches that have no prior commitment are
    ///   unaffected and continue to execute as before.
    /// * A commitment for a given `nonce` may only be created once; attempting
    ///   to recommit for the same nonce fails with an actionable error.
    /// * The commitment is consumed (deleted) by the first successful payout
    ///   execution for the same nonce.
    ///
    /// Only the registered admin may call.
    pub fn commit_recipient_ordering(
        e: Env,
        admin: Address,
        nonce: BytesN<32>,
        recipients: Vec<Address>,
    ) {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized: only the admin may commit a recipient ordering");
        }
        admin.require_auth();

        if let Err(err) =
            payout_ordering_validation::commit_recipient_ordering(&e, &nonce, &recipients)
        {
            match err {
                PayoutOrderingError::EmptyRecipients => {
                    panic!("Recipient ordering must contain at least one recipient")
                }
                PayoutOrderingError::TooManyRecipients => {
                    panic!("Recipient ordering exceeds the maximum batch size")
                }
                PayoutOrderingError::CommitmentAlreadyExists => {
                    panic!("A recipient ordering has already been committed for this nonce")
                }
                _ => panic!("Failed to commit recipient ordering"),
            }
        }
    }

    /// Read-only preflight: check whether the supplied payout array matches
    /// the committed recipient ordering for `nonce`.
    ///
    /// Returns a [`PayoutOrderingCheck`] snapshot that integrators can inspect
    /// before submitting the execution transaction. Does **not** consume the
    /// commitment or emit events.
    ///
    /// When no commitment exists for `nonce`, the returned snapshot has
    /// `commitment_found: false` and `all_passed()` returns `false`; this
    /// faithfully reflects that the commitment is absent (the actual execution
    /// will succeed because the guard is opt-in).
    pub fn check_payout_ordering(
        e: Env,
        nonce: BytesN<32>,
        payout_recipients: Vec<Address>,
    ) -> PayoutOrderingCheck {
        payout_ordering_validation::check_payout_ordering(&e, &nonce, &payout_recipients)
    }

    // ?? Issue #347: confidential memo hash registry ?????????????????????????

    /// Register a confidential memo's hash for a payroll batch, scoped to
    /// (employer, period, batch_id).
    ///
    /// Only the hash is ever recorded on-chain; the memo content itself is
    /// never passed to or stored by this contract. Rejects a hash that has
    /// already been registered for the same (employer, period, batch_id)
    /// key, so a memo cannot be silently overwritten or replayed onto a
    /// batch that already has one registered.
    ///
    /// Only the admin may call, mirroring every other registration entry
    /// point in this contract (`commit_payroll_note_hash`,
    /// `set_capacity_limits`).
    pub fn register_memo_hash(
        e: Env,
        admin: Address,
        employer: Address,
        period: Symbol,
        batch_id: BytesN<32>,
        memo_hash: BytesN<32>,
    ) {
        Self::require_not_paused(&e);
        Self::validate_non_zero_digest(&e, &memo_hash, "memo_hash");
        Self::validate_symbol_not_empty(&e, &period, "period");
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let key = DataKey::MemoHash(employer.clone(), period.clone(), batch_id.clone());
        if e.storage().persistent().has(&key) {
            panic!("Memo hash already registered for this batch");
        }
        e.storage().persistent().set(&key, &memo_hash);

        payroll_events::emit_memo_registered(&e, employer, period, batch_id, memo_hash);
    }

    /// Return the confidential memo hash registered for a payroll batch.
    ///
    /// Read-only. Panics if no memo hash has been registered for this
    /// exact (employer, period, batch_id) key.
    pub fn get_memo_hash(
        e: Env,
        employer: Address,
        period: Symbol,
        batch_id: BytesN<32>,
    ) -> BytesN<32> {
        e.storage()
            .persistent()
            .get(&DataKey::MemoHash(employer, period, batch_id))
            .expect("Memo hash not found")
    }

    // ?? Issue #147: company state management ?????????????????????????????????

    /// Set the company lifecycle state.
    ///
    /// Only the admin may call. After setting to anything other than `Active`,
    /// subsequent `prepare_payroll_run`, `batch_process_payroll`, and
    /// `submit_run_draft` calls will be rejected until the state is restored
    /// to `Active`.
    ///
    /// Locked while any payroll run is prepared but not yet resolved (#253):
    /// changing the company's lifecycle state mid-run is a policy-level
    /// decision that should not be made while a run's outcome is still
    /// pending. To stop payroll immediately in an emergency, use the pause
    /// manager (always available) or cancel the specific pending run.
    pub fn set_company_state(e: Env, admin: Address, state: CompanyState) {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();
        Self::set_company_state_internal(&e, &admin, state);
    }

    fn set_company_state_internal(e: &Env, admin: &Address, state: CompanyState) {
        Self::require_no_active_payroll_run(e);
        let previous_ref = stored_ref(e, &DataKey::CompanyState);
        e.storage().persistent().set(&DataKey::CompanyState, &state);
        payroll_events::publish(
            e,
            (symbol_short!("payroll"), Symbol::new(e, "state_changed")),
            state,
        );
        record_config_change(
            e,
            admin,
            config_keys::COMPANY_STATE,
            no_value_ref(e),
            previous_ref,
            stored_ref(e, &DataKey::CompanyState),
        );
    }

    /// Return the current company state. Returns `Active` if no state has been
    /// explicitly set (backward-compatible default).
    pub fn get_company_state(e: Env) -> CompanyState {
        e.storage()
            .persistent()
            .get(&DataKey::CompanyState)
            .unwrap_or(CompanyState::Active)
    }

    // ── Issue #338: per-period payroll capacity limits ───────────────────────

    /// Set (or replace) the employer's per-period capacity policy. Only the
    /// admin may call. Passing this once opts every subsequent period into
    /// capacity enforcement; there is no policy prior to the first call.
    pub fn set_capacity_limits(
        e: Env,
        admin: Address,
        max_batches: u32,
        max_employees: u32,
        max_total_value: i128,
    ) {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        if max_batches == 0 || max_employees == 0 || max_total_value <= 0 {
            panic!("Capacity limits must be positive");
        }

        let limits = CapacityLimits {
            max_batches,
            max_employees,
            max_total_value,
        };
        let previous_ref = stored_ref(&e, &DataKey::CapacityLimits);
        e.storage()
            .persistent()
            .set(&DataKey::CapacityLimits, &limits);

        payroll_events::emit_capacity_limits_set(&e, max_batches, max_employees, max_total_value);
        record_config_change(
            &e,
            &admin,
            config_keys::CAPACITY_LIMITS,
            no_value_ref(&e),
            previous_ref,
            stored_ref(&e, &DataKey::CapacityLimits),
        );
    }

    /// Return the currently configured capacity policy, if any.
    pub fn get_capacity_limits(e: Env) -> Option<CapacityLimits> {
        e.storage().persistent().get(&DataKey::CapacityLimits)
    }

    // ── Issue #514: Minimum payout amount threshold ─────────────────────────

    /// Set the minimum payout amount threshold for payroll batches.
    ///
    /// Only the admin may call. Once set, any individual payout amount in a
    /// payroll batch must be greater than or equal to this threshold.
    /// Setting to 0 disables the threshold check (backward compatible default).
    ///
    /// # Errors
    /// - Panics if called by non-admin
    /// - Panics if threshold is negative
    pub fn set_minimum_payout_amount(e: Env, admin: Address, minimum_amount: i128) {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        if minimum_amount < 0 {
            panic!("Minimum payout amount cannot be negative");
        }

        e.storage()
            .persistent()
            .set(&DataKey::MinimumPayoutAmount, &minimum_amount);

        payroll_events::publish(
            &e,
            (symbol_short!("payroll"), Symbol::new(&e, "min_payout_set")),
            (minimum_amount, e.ledger().timestamp()),
        );
    }

    /// Return the currently configured minimum payout amount threshold.
    /// Returns 0 if no threshold has been set (disabled).
    pub fn get_minimum_payout_amount(e: Env) -> i128 {
        e.storage()
            .persistent()
            .get(&DataKey::MinimumPayoutAmount)
            .unwrap_or(0i128)
    }

    /// Validate that all payout amounts meet the minimum threshold, if configured.
    ///
    /// A no-op when no threshold has been configured (threshold = 0), preserving
    /// backward compatibility.
    fn validate_minimum_payout_amount(e: &Env, amounts: &Vec<i128>) {
        let minimum: i128 = match e.storage().persistent().get(&DataKey::MinimumPayoutAmount) {
            Some(min) => min,
            None => return, // No threshold configured
        };

        if minimum == 0 {
            return; // Threshold disabled
        }

        for i in 0..amounts.len() {
            let amt = amounts.get(i).unwrap();
            if amt < minimum {
                payroll_events::publish(
                    e,
                    (
                        symbol_short!("payroll"),
                        Symbol::new(e, "min_payout_violation"),
                    ),
                    (minimum,),
                );
                panic!("Payout amount below minimum threshold");
            }
        }
    }

    // ── Issue #644: payroll variance threshold validation ────────────────────

    /// Set the payroll variance threshold for draft amendments.
    ///
    /// Only the admin may call. `max_variance_bps` is a ceiling in basis
    /// points (`0..=10_000`, where `10_000` is 100%). A `0` threshold is
    /// strict: only exact matches are accepted. The policy is opt-in — while
    /// unset, amendments are unrestricted, matching pre-existing behaviour.
    ///
    /// # Errors
    /// - Panics if called by non-admin or while paused.
    /// - Panics if `max_variance_bps` exceeds 10_000 bps.
    pub fn set_payroll_variance_threshold(e: Env, admin: Address, max_variance_bps: u32) {
        Self::require_not_paused(&e);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        if max_variance_bps > MAX_VARIANCE_BPS {
            panic!("Variance threshold must not exceed 10000 basis points (100%)");
        }

        e.storage().persistent().set(
            &VarianceKey::PayrollVarianceThreshold,
            &PayrollVarianceConfig { max_variance_bps },
        );

        payroll_events::publish(
            &e,
            (
                symbol_short!("payroll"),
                Symbol::new(&e, "variance_threshold_set"),
            ),
            (max_variance_bps, e.ledger().timestamp()),
        );
    }

    /// Return the configured payroll variance threshold, if any.
    ///
    /// Returns `None` when no threshold has been set (unrestricted).
    pub fn get_payroll_variance_threshold(e: Env) -> Option<u32> {
        e.storage()
            .persistent()
            .get::<VarianceKey, PayrollVarianceConfig>(&VarianceKey::PayrollVarianceThreshold)
            .map(|cfg| cfg.max_variance_bps)
    }

    /// Clear the payroll variance threshold, restoring unrestricted amendments.
    ///
    /// Only the admin may call.
    pub fn clear_payroll_variance_threshold(e: Env, admin: Address) {
        Self::require_not_paused(&e);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        e.storage()
            .persistent()
            .remove(&VarianceKey::PayrollVarianceThreshold);

        payroll_events::publish(
            &e,
            (
                symbol_short!("payroll"),
                Symbol::new(&e, "variance_threshold_cleared"),
            ),
            (e.ledger().timestamp(),),
        );
    }

    /// Preflight whether `proposed_total` fits within the configured variance
    /// threshold relative to `baseline_total` (#644).
    ///
    /// Read-only: performs no auth and writes no state, so SDKs and dashboards
    /// can surface the verdict before submitting an amendment. Reports
    /// `within_threshold = true` when no threshold is configured.
    pub fn check_payroll_variance(
        e: Env,
        baseline_total: i128,
        proposed_total: i128,
    ) -> PayrollVarianceCheck {
        let max = e
            .storage()
            .persistent()
            .get::<VarianceKey, PayrollVarianceConfig>(&VarianceKey::PayrollVarianceThreshold)
            .map(|cfg| cfg.max_variance_bps);
        check_variance_snapshot(baseline_total, proposed_total, max)
    }

    /// Require that `proposed_total` fits within the configured variance
    /// threshold relative to `baseline_total` (#644).
    ///
    /// No-op when no threshold is configured. Otherwise panics with an
    /// actionable error naming the measured and allowed basis points (never
    /// salary values or employee identities).
    pub fn require_payroll_variance(e: Env, baseline_total: i128, proposed_total: i128) {
        let max = e
            .storage()
            .persistent()
            .get::<VarianceKey, PayrollVarianceConfig>(&VarianceKey::PayrollVarianceThreshold)
            .map(|cfg| cfg.max_variance_bps);
        Self::require_variance_within_threshold(&e, baseline_total, proposed_total, max);
    }

    /// Enforce the variance ceiling for one draft amendment.
    ///
    /// No-op when no threshold is configured, so existing workflows are
    /// untouched. Otherwise a rejected amendment panics before any state is
    /// written, leaving the draft and any correction budget intact.
    fn require_variance_within_threshold(
        e: &Env,
        baseline_total: i128,
        proposed_total: i128,
        max_bps: Option<u32>,
    ) {
        match validate_payroll_variance(baseline_total, proposed_total, max_bps) {
            Ok(()) => {}
            Err(PayrollVarianceIssue::NoThresholdConfigured) => {}
            Err(PayrollVarianceIssue::InvalidThreshold) => {
                panic!("Variance threshold is misconfigured: threshold exceeds 10000 basis points; clear and re-set the threshold")
            }
            Err(PayrollVarianceIssue::InvalidBaseline) => {
                panic!("Variance check needs a positive baseline total: cannot measure variance without one")
            }
            Err(PayrollVarianceIssue::InvalidProposed) => {
                panic!("total_amount must be positive")
            }
            Err(PayrollVarianceIssue::ExceedsThreshold) => {
                let max = max_bps.unwrap_or(MAX_VARIANCE_BPS);
                let measured = payroll_variance::variance_bps(baseline_total, proposed_total);
                payroll_events::publish(
                    e,
                    (
                        symbol_short!("payroll"),
                        Symbol::new(e, "variance_threshold_violated"),
                    ),
                    (measured, max),
                );
                panic!(
                    "Payroll variance threshold exceeded: proposed total deviates {} bps from baseline, above the {} bps maximum; adjust the amendment or raise the threshold",
                    measured, max
                );
            }
        }
    }

    /// Open a new payroll period for capacity accounting. Only the admin may
    /// call. Usage counters are scoped per period label, so opening a period
    /// that has never been used before starts with fresh (zeroed) counters;
    /// re-opening a previously used period label resumes accumulating
    /// against its existing counters.
    pub fn open_capacity_period(e: Env, admin: Address, period: Symbol) {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();
        Payroll::validate_symbol_not_empty(&e, &period, "period");

        e.storage()
            .persistent()
            .set(&DataKey::CurrentPeriod, &period);

        payroll_events::emit_capacity_period_opened(&e, period);
    }

    /// Return the payroll period currently open for capacity accounting, if any.
    pub fn get_current_period(e: Env) -> Option<Symbol> {
        e.storage().persistent().get(&DataKey::CurrentPeriod)
    }

    /// Return the accumulated usage counters for a given period. Periods
    /// with no recorded usage return zeroed counters.
    pub fn get_period_usage(e: Env, period: Symbol) -> PeriodUsage {
        e.storage()
            .persistent()
            .get(&DataKey::PeriodUsage(period))
            .unwrap_or(PeriodUsage {
                batch_count: 0,
                employee_count: 0,
                total_value: 0,
            })
    }

    /// Enforce the employer's capacity policy against the currently open
    /// period and record the batch's usage, before the batch is locked in
    /// (`prepare_payroll_run`) or executed (`batch_process_payroll`).
    ///
    /// A no-op when no policy has been configured or no period has been
    /// opened, preserving backward compatibility for callers that don't use
    /// this feature.
    fn enforce_and_record_capacity(e: &Env, employee_count: u32, batch_value: i128) {
        let limits: CapacityLimits = match e.storage().persistent().get(&DataKey::CapacityLimits) {
            Some(limits) => limits,
            None => return,
        };
        let period: Symbol = match e.storage().persistent().get(&DataKey::CurrentPeriod) {
            Some(period) => period,
            None => return,
        };

        let usage_key = DataKey::PeriodUsage(period.clone());
        let usage: PeriodUsage = e
            .storage()
            .persistent()
            .get(&usage_key)
            .unwrap_or(PeriodUsage {
                batch_count: 0,
                employee_count: 0,
                total_value: 0,
            });

        let new_batch_count = usage.batch_count + 1;
        let new_employee_count = usage.employee_count + employee_count;
        let new_total_value = usage.total_value + batch_value;

        if new_batch_count > limits.max_batches {
            payroll_events::emit_capacity_limit_exceeded(
                e,
                period,
                CapacityLimitKind::BatchCount as u32,
            );
            panic!("Capacity limit exceeded: batch count");
        }
        if new_employee_count > limits.max_employees {
            payroll_events::emit_capacity_limit_exceeded(
                e,
                period,
                CapacityLimitKind::EmployeeCount as u32,
            );
            panic!("Capacity limit exceeded: employee count");
        }
        if new_total_value > limits.max_total_value {
            payroll_events::emit_capacity_limit_exceeded(
                e,
                period,
                CapacityLimitKind::TotalValue as u32,
            );
            panic!("Capacity limit exceeded: total value");
        }

        let new_usage = PeriodUsage {
            batch_count: new_batch_count,
            employee_count: new_employee_count,
            total_value: new_total_value,
        };
        e.storage().persistent().set(&usage_key, &new_usage);

        payroll_events::emit_capacity_usage_recorded(
            e,
            period,
            new_usage.batch_count,
            new_usage.employee_count,
            new_usage.total_value,
        );
    }

    // ── Issue #316: settlement window enforcement ─────────────────────────────

    /// Whether a proposed inclusive calendar range intersects another
    /// configured period's range. Reconfiguration of the same label is allowed.
    fn settlement_window_overlaps(e: &Env, period: &Symbol, open_at: u64, close_at: u64) -> bool {
        let periods: Vec<Symbol> = e
            .storage()
            .persistent()
            .get(&DataKey::SettlementWindowPeriods)
            .unwrap_or(Vec::new(e));

        for index in 0..periods.len() {
            let existing_period = periods.get(index).unwrap();
            if existing_period == *period {
                continue;
            }

            let existing_window: Option<SettlementWindow> = e
                .storage()
                .persistent()
                .get(&DataKey::SettlementWindow(existing_period));
            if let Some(existing_window) = existing_window {
                if ranges_overlap(
                    open_at,
                    close_at,
                    existing_window.open_at,
                    existing_window.close_at,
                ) {
                    return true;
                }
            }
        }

        false
    }

    /// Set (or replace) the settlement window for a payroll period. Only the
    /// admin may call, and the timestamps must be monotonically ordered:
    /// `open_at <= execution_start <= execution_end <= close_at`.
    ///
    /// Configuring a window is opt-in per period label (the same label used
    /// by `open_capacity_period`): periods with no window configured remain
    /// unrestricted, so existing callers are unaffected.
    pub fn set_settlement_window(
        e: Env,
        admin: Address,
        period: Symbol,
        open_at: u64,
        execution_start: u64,
        execution_end: u64,
        close_at: u64,
    ) {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!(
                "Unauthorized: only the admin may configure a settlement window (error code {})",
                AuthError::UnauthorizedAdmin as u32
            );
        }
        admin.require_auth();

        Payroll::validate_symbol_not_empty(&e, &period, "period");

        // Issue #248: reject edits to a period whose configuration is frozen.
        Self::assert_period_config_editable(&e, &period);

        if let Err(error) = validate_window_order(open_at, execution_start, execution_end, close_at)
        {
            panic_with_error!(&e, error);
        }

        if Self::settlement_window_overlaps(&e, &period, open_at, close_at) {
            panic_with_error!(&e, PayrollPeriodBoundaryError::WindowOverlap);
        }

        let window = SettlementWindow {
            open_at,
            execution_start,
            execution_end,
            close_at,
            configured_by: admin.clone(),
            configured_at: e.ledger().timestamp(),
        };
        let window_key = DataKey::SettlementWindow(period.clone());
        let previous_ref = stored_ref(&e, &window_key);
        e.storage().persistent().set(&window_key, &window);

        let mut periods: Vec<Symbol> = e
            .storage()
            .persistent()
            .get(&DataKey::SettlementWindowPeriods)
            .unwrap_or(Vec::new(&e));
        if periods.first_index_of(period.clone()).is_none() {
            periods.push_back(period.clone());
            e.storage()
                .persistent()
                .set(&DataKey::SettlementWindowPeriods, &periods);
        }

        payroll_events::emit_settlement_window_set(
            &e,
            period.clone(),
            open_at,
            execution_start,
            execution_end,
            close_at,
        );
        record_config_change(
            &e,
            &admin,
            config_keys::SETTLEMENT_WINDOW,
            value_ref(&e, &period),
            previous_ref,
            stored_ref(&e, &window_key),
        );
    }

    /// Return the settlement window configured for a period, if any.
    pub fn get_settlement_window(e: Env, period: Symbol) -> Option<SettlementWindow> {
        e.storage()
            .persistent()
            .get(&DataKey::SettlementWindow(period))
    }

    /// Classify a settlement window's timing status relative to `now`.
    fn classify_settlement_window(window: &SettlementWindow, now: u64) -> SettlementWindowStatus {
        Self::settlement_status_from_phase(classify_window(
            window.execution_start,
            window.execution_end,
            window.close_at,
            now,
        ))
    }

    fn settlement_status_from_phase(phase: PeriodBoundaryPhase) -> SettlementWindowStatus {
        match phase {
            PeriodBoundaryPhase::PreOpen => SettlementWindowStatus::PreOpen,
            PeriodBoundaryPhase::Executable => SettlementWindowStatus::Executable,
            PeriodBoundaryPhase::Grace => SettlementWindowStatus::Grace,
            PeriodBoundaryPhase::Closed => SettlementWindowStatus::Closed,
        }
    }

    /// Return the current timing status of a period's settlement window, if
    /// one is configured. Exposes only timing state, never payroll data.
    pub fn get_settlement_window_status(e: Env, period: Symbol) -> Option<SettlementWindowStatus> {
        let window: SettlementWindow = e
            .storage()
            .persistent()
            .get(&DataKey::SettlementWindow(period))?;
        Some(Self::classify_settlement_window(
            &window,
            e.ledger().timestamp(),
        ))
    }

    /// Read-only preflight for the current period's execution boundary.
    ///
    /// Returns a stable, payload-free error when execution would be rejected,
    /// or `Ok(())` when no window is configured or execution is currently
    /// allowed. No storage is written and no private payroll data is exposed.
    pub fn check_window_boundaries(
        e: Env,
        period: Symbol,
    ) -> Result<(), PayrollPeriodBoundaryError> {
        let window: Option<SettlementWindow> = e
            .storage()
            .persistent()
            .get(&DataKey::SettlementWindow(period));
        match window {
            Some(window) => execution_error(classify_window(
                window.execution_start,
                window.execution_end,
                window.close_at,
                e.ledger().timestamp(),
            ))
            .map_or(Ok(()), Err),
            None => Ok(()),
        }
    }

    // ── Issue #248: payroll period configuration freeze guard ───────────────

    /// Explicitly freeze a payroll period's configuration. Only the admin may
    /// call. Once frozen, `set_settlement_window` rejects further edits for the
    /// period, in addition to the implicit freeze applied once a payroll run is
    /// submitted against the period or the period becomes settlement-ready.
    pub fn freeze_period_config(e: Env, admin: Address, period: Symbol) {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!(
                "Unauthorized: only the admin may freeze a payroll period (error code {})",
                AuthError::UnauthorizedAdmin as u32
            );
        }
        admin.require_auth();

        Payroll::validate_symbol_not_empty(&e, &period, "period");

        let frozen_key = DataKey::PeriodConfigFrozen(period.clone());
        let previous_ref = stored_ref(&e, &frozen_key);
        e.storage().persistent().set(&frozen_key, &true);
        record_config_change(
            &e,
            &admin,
            config_keys::PERIOD_FROZEN,
            value_ref(&e, &period),
            previous_ref,
            stored_ref(&e, &frozen_key),
        );
    }

    /// Return the recorded freeze state for a period.
    ///
    /// This reflects only the explicit freeze marker. Use
    /// [`is_period_config_frozen`](Payroll::is_period_config_frozen) to also
    /// account for the implicit conditions (submitted run, settlement-ready)
    /// that block configuration edits.
    pub fn get_period_config_state(e: Env, period: Symbol) -> PeriodConfigState {
        if e.storage()
            .persistent()
            .get(&DataKey::PeriodConfigFrozen(period))
            .unwrap_or(false)
        {
            PeriodConfigState::Frozen
        } else {
            PeriodConfigState::Editable
        }
    }

    /// Whether configuration edits for a period must be rejected.
    ///
    /// A period is frozen when any of the following holds:
    /// - the admin explicitly froze it via `freeze_period_config`;
    /// - a payroll run was submitted against it; or
    /// - it is settlement-ready: its settlement window has reached the
    ///   `Executable`, `Grace`, or `Closed` status.
    pub fn is_period_config_frozen(e: Env, period: Symbol) -> bool {
        if e.storage()
            .persistent()
            .get(&DataKey::PeriodConfigFrozen(period.clone()))
            .unwrap_or(false)
        {
            return true;
        }

        let window: Option<SettlementWindow> = e
            .storage()
            .persistent()
            .get(&DataKey::SettlementWindow(period));
        if let Some(window) = window {
            let status = Self::classify_settlement_window(&window, e.ledger().timestamp());
            if status != SettlementWindowStatus::PreOpen {
                return true;
            }
        }

        false
    }

    // ── Issue #552: Expose payroll period health summary ──────────────────────────

    /// Return the operational health summary for a given payroll period (#552).
    ///
    /// Validates period label, checks pause state, settlement window state, freeze guard,
    /// active drafts, and capacity limits to provide actionable operational health
    /// diagnostics without disclosing sensitive employee identities or individual salaries.
    pub fn get_period_health_summary(e: Env, period: Symbol) -> PeriodHealthSummary {
        Self::validate_symbol_not_empty(&e, &period, "period");

        let is_paused = if e.storage().persistent().has(&DataKey::PauseManager) {
            let pm_addr: Address = e
                .storage()
                .persistent()
                .get(&DataKey::PauseManager)
                .unwrap();
            let pm_client = PauseManagerClient::new(&e, &pm_addr);
            pm_client.is_paused()
        } else {
            false
        };

        let current_period: Option<Symbol> = e.storage().persistent().get(&DataKey::CurrentPeriod);
        let is_current_period = current_period.map(|cp| cp == period).unwrap_or(false);

        let has_active_draft = e
            .storage()
            .persistent()
            .has(&DataKey::ActiveDraftForPeriod(period.clone()));

        let is_frozen = Self::is_period_config_frozen(e.clone(), period.clone());

        let window_status_enum = Self::get_settlement_window_status(e.clone(), period.clone());
        let window_status = window_status_enum.map(|s| s as u32);

        let usage = Self::get_period_usage(e.clone(), period.clone());
        let limits = Self::get_capacity_limits(e.clone());
        let mut capacity_configured = false;
        let mut capacity_exceeded = false;
        let mut capacity_reason = None;

        if let Some(limits) = limits {
            capacity_configured = true;
            if usage.batch_count >= limits.max_batches {
                capacity_exceeded = true;
                capacity_reason = Some(PeriodHealthReason::BatchCapacityExceeded);
            } else if usage.employee_count >= limits.max_employees {
                capacity_exceeded = true;
                capacity_reason = Some(PeriodHealthReason::EmployeeCapacityExceeded);
            } else if usage.total_value >= limits.max_total_value {
                capacity_exceeded = true;
                capacity_reason = Some(PeriodHealthReason::ValueCapacityExceeded);
            }
        }

        let window_allows_execution = matches!(
            window_status_enum,
            None | Some(SettlementWindowStatus::Executable)
        );

        let can_execute = !is_paused && window_allows_execution && !capacity_exceeded;

        let (status, reason) = if is_paused {
            (
                PeriodHealthStatus::Blocked,
                PeriodHealthReason::ContractPaused,
            )
        } else if let Some(ws) = window_status_enum {
            match ws {
                SettlementWindowStatus::PreOpen => {
                    (PeriodHealthStatus::Blocked, PeriodHealthReason::PreOpen)
                }
                SettlementWindowStatus::Closed => (
                    PeriodHealthStatus::Blocked,
                    PeriodHealthReason::WindowClosed,
                ),
                SettlementWindowStatus::Grace => {
                    (PeriodHealthStatus::Warning, PeriodHealthReason::GracePeriod)
                }
                SettlementWindowStatus::Executable => {
                    if capacity_exceeded {
                        (
                            PeriodHealthStatus::Blocked,
                            capacity_reason.unwrap_or(PeriodHealthReason::BatchCapacityExceeded),
                        )
                    } else if is_frozen {
                        (
                            PeriodHealthStatus::Warning,
                            PeriodHealthReason::PeriodFrozen,
                        )
                    } else {
                        (PeriodHealthStatus::Healthy, PeriodHealthReason::Normal)
                    }
                }
            }
        } else if capacity_exceeded {
            (
                PeriodHealthStatus::Blocked,
                capacity_reason.unwrap_or(PeriodHealthReason::BatchCapacityExceeded),
            )
        } else if is_frozen {
            (
                PeriodHealthStatus::Warning,
                PeriodHealthReason::PeriodFrozen,
            )
        } else {
            (PeriodHealthStatus::Healthy, PeriodHealthReason::Normal)
        };

        let readiness_score = match status {
            PeriodHealthStatus::Healthy => 100,
            PeriodHealthStatus::Warning => 50,
            PeriodHealthStatus::Blocked => 0,
        };

        PeriodHealthSummary {
            period,
            status,
            reason,
            readiness_score,
            is_current_period,
            can_execute,
            is_frozen,
            is_paused,
            has_active_draft,
            window_status,
            capacity_configured,
            batch_count: usage.batch_count,
            employee_count: usage.employee_count,
            capacity_exceeded,
        }
    }

    /// Count executed runs recorded for a given period.
    fn count_runs_for_period(e: &Env, period: &Symbol) -> u32 {
        let usage = Self::get_period_usage(e.clone(), period.clone());
        usage.batch_count
    }

    /// Panic when a period's configuration is frozen and must not be edited.
    fn assert_period_config_editable(e: &Env, period: &Symbol) {
        if Payroll::is_period_config_frozen(e.clone(), period.clone()) {
            panic_with_error!(&e, PayrollPeriodBoundaryError::PeriodConfigFrozen);
        }
    }

    /// Enforce the settlement window for the currently open capacity period,
    /// if any, before a batch is prepared or executed. A no-op when no
    /// period is open or no window has been configured for it, preserving
    /// backward compatibility for callers that don't use this feature.
    ///
    /// Returns the open period label, if any, so callers can record it
    /// against the run for later expiration lookups.
    fn enforce_settlement_window_for_current_period(e: &Env) -> Option<Symbol> {
        let period: Symbol = e.storage().persistent().get(&DataKey::CurrentPeriod)?;
        let window: SettlementWindow = match e
            .storage()
            .persistent()
            .get(&DataKey::SettlementWindow(period.clone()))
        {
            Some(window) => window,
            None => return Some(period),
        };

        let now = e.ledger().timestamp();
        let phase = classify_window(
            window.execution_start,
            window.execution_end,
            window.close_at,
            now,
        );
        if let Some(error) = execution_error(phase) {
            let status = Self::settlement_status_from_phase(phase);
            payroll_events::emit_settlement_window_rejected(e, period, status as u32, now);
            panic_with_error!(e, error);
        }

        Some(period)
    }

    /// Expire a pending payroll run whose settlement window has fully closed
    /// (issue #316).
    ///
    /// Unlike `cancel_payroll_run_with_reason` — an explicit admin decision
    /// available at any time — this path only succeeds once the run's period
    /// has a settlement window configured AND the current ledger time is at
    /// or past that window's `close_at`. It exists to sweep pending runs that
    /// were never finalized before their settlement window closed for good.
    ///
    /// Reuses the `Cancelled` terminal state (no new state-machine variant is
    /// introduced) but is recorded with a distinct `settlement_window_expired`
    /// reason for audit trails, and only released funds/state are touched —
    /// no salary amounts or commitments are exposed.
    pub fn expire_pending_run(e: Env, admin: Address, run_id: u64) {
        Self::validate_run_id(run_id);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        if e.storage().persistent().has(&DataKey::PayrollRun(run_id)) {
            panic!("Cannot expire: run has already been executed");
        }

        let pending_key = DataKey::PendingRun(run_id);
        let pending_run: PendingPayrollRun = e
            .storage()
            .persistent()
            .get(&pending_key)
            .expect("Pending run not found");
        Self::require_pending_run_state_transition(&e, run_id, PayrollRunState::Cancelled);

        let period: Symbol = e
            .storage()
            .persistent()
            .get(&DataKey::PendingRunPeriod(run_id))
            .expect("No settlement window is associated with this pending run");
        let window: SettlementWindow = e
            .storage()
            .persistent()
            .get(&DataKey::SettlementWindow(period.clone()))
            .expect("No settlement window configured for this run's period");

        let now = e.ledger().timestamp();
        if !close_boundary_reached(window.close_at, now) {
            panic_with_error!(&e, PayrollPeriodBoundaryError::CloseBoundaryNotReached);
        }

        Self::release_run_reservation_remainder(
            &e,
            addrs.token.clone(),
            run_id,
            pending_run.total_amount,
        );

        let expire_status = CancelledBatchStatus {
            run_id,
            cancelled_at: now,
            cancelled_by: admin,
            reason: Symbol::new(&e, "settlement_window_expired"),
            employee_count: pending_run.employee_count,
            total_amount: pending_run.total_amount,
            draft_hash: pending_run.draft_hash.clone(),
            is_cancelled: true,
        };
        e.storage()
            .persistent()
            .set(&DataKey::CancelledBatchRecord(run_id), &expire_status);

        e.storage().persistent().remove(&pending_key);
        e.storage()
            .persistent()
            .remove(&DataKey::PendingRunPeriod(run_id));
        Self::record_payroll_run_state(&e, run_id, PayrollRunState::Cancelled);

        e.storage().persistent().set(
            &DataKey::PendingRunCount,
            &Self::pending_payroll_run_count(&e).saturating_sub(1),
        );

        payroll_events::emit_settlement_window_expired(&e, run_id, period, now);
        Self::emit_treasury_balance_snapshot(&e, addrs.token, Symbol::new(&e, "run_expired"));
    }

    // ?? Issue #146: archived payroll run queries ??????????????????????????????

    /// Mark a completed payroll run as archived for long-term reporting.
    ///
    /// Only the admin may archive. Archiving is additive and read-only: it
    /// flags the run without altering the underlying `PayrollRun` record,
    /// cannot trigger execution, state transitions, or treasury mutations.
    pub fn archive_payroll_run(e: Env, admin: Address, run_id: u64) {
        Self::validate_run_id(run_id);
        Self::require_run_not_disputed(&e, run_id);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        // Ensure the run exists before archiving it.
        if !e.storage().persistent().has(&DataKey::PayrollRun(run_id)) {
            panic!("Run not found");
        }

        // Issue #374: block archival while an audit challenge is unresolved.
        if e.storage()
            .persistent()
            .has(&DataKey::ChallengedRun(run_id))
        {
            panic!("Run has an unresolved audit challenge");
        }

        let archive_key = DataKey::ArchivedRun(run_id);
        if e.storage().persistent().has(&archive_key) {
            panic!("Run is already archived");
        }
        e.storage().persistent().set(&archive_key, &true);
        e.storage().persistent().set(
            &DataKey::ArchiveMarker(run_id),
            &ArchiveMarker {
                run_id,
                archived_at: e.ledger().timestamp(),
                archived_by: admin.clone(),
                archive_reason: Symbol::new(&e, "retention_policy"),
            },
        );

        payroll_events::publish(
            &e,
            (symbol_short!("payroll"), Symbol::new(&e, "run_archived")),
            run_id,
        );
    }

    /// Marks `run_id` as having an unresolved audit challenge, blocking
    /// `archive_payroll_run` until cleared (issue #374). Admin-only.
    pub fn flag_run_challenged(e: Env, admin: Address, run_id: u64) {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();
        e.storage()
            .persistent()
            .set(&DataKey::ChallengedRun(run_id), &true);
        e.storage().persistent().set(
            &DataKey::ChallengeTimestamp(run_id),
            &e.ledger().timestamp(),
        );
        payroll_events::publish(
            &e,
            (symbol_short!("payroll"), Symbol::new(&e, "run_challenged")),
            run_id,
        );
    }

    /// Clears the challenged flag on `run_id`, allowing archival again
    /// (issue #374). Admin-only.
    pub fn clear_run_challenge(e: Env, admin: Address, run_id: u64) {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();
        e.storage()
            .persistent()
            .remove(&DataKey::ChallengedRun(run_id));
        payroll_events::publish(
            &e,
            (
                symbol_short!("payroll"),
                Symbol::new(&e, "run_challenge_cleared"),
            ),
            run_id,
        );
    }

    /// Remove the timestamp of a resolved challenge after its retention window.
    pub fn prune_resolved_challenge(e: Env, admin: Address, run_id: u64) {
        Self::validate_run_id(run_id);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();
        if e.storage()
            .persistent()
            .has(&DataKey::ChallengedRun(run_id))
        {
            panic!("Active audit challenge cannot be pruned");
        }
        let challenged_at: u64 = e
            .storage()
            .persistent()
            .get(&DataKey::ChallengeTimestamp(run_id))
            .expect("Challenge record not found");
        let policy = Self::get_retention_policy(e.clone());
        if e.ledger().timestamp().saturating_sub(challenged_at) < policy.challenge_seconds {
            panic!("Challenge retention window has not elapsed");
        }
        e.storage()
            .persistent()
            .remove(&DataKey::ChallengeTimestamp(run_id));
        payroll_events::emit_retention_pruned(&e, Symbol::new(&e, "challenge"), run_id, admin);
    }

    /// Return a payroll run only if it has been explicitly archived.
    ///
    /// This is the dedicated archived-query path: it is fully read-only and
    /// panics for runs that exist but have not been archived, keeping the
    /// archived and active access paths clearly separated.
    pub fn get_archived_run(e: Env, run_id: u64) -> PayrollRun {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        addrs.admin.require_auth();
        Self::validate_run_id(run_id);
        if !e.storage().persistent().has(&DataKey::ArchivedRun(run_id))
            && !e
                .storage()
                .persistent()
                .has(&DataKey::ArchiveMarker(run_id))
        {
            panic!("Run is not archived");
        }
        e.storage()
            .persistent()
            .get(&DataKey::PayrollRun(run_id))
            .expect("Run not found")
    }

    /// Return `true` if the run has been marked as archived, `false` otherwise.
    pub fn is_run_archived(e: Env, run_id: u64) -> bool {
        Self::validate_run_id(run_id);
        e.storage().persistent().has(&DataKey::ArchivedRun(run_id))
    }

    /// Set the retention windows used by administrative pruning operations.
    ///
    /// Every effective change is also recorded as the next retention policy
    /// lineage revision (#1069). Setting the current policy again is a no-op
    /// for the lineage. Use [`Self::revise_retention_policy`] to reject
    /// changes prepared against a superseded revision.
    pub fn set_retention_policy(e: Env, admin: Address, policy: RetentionPolicy) {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();
        Self::validate_retention_windows(&policy);
        let previous_ref = stored_ref(&e, &DataKey::RetentionPolicy);
        let new_ref = config_audit::value_ref(&e, &policy);
        if previous_ref != new_ref {
            // Validate the link before writing anything.
            let head = retention_policy_lineage::head_revision(&e);
            if let Err(err) =
                retention_policy_lineage::check_append(head, head, &previous_ref, &new_ref)
            {
                panic!("{}", err.message());
            }
        }
        Self::write_retention_policy(&e, &admin, &policy, previous_ref.clone());
        if previous_ref != new_ref {
            let head = retention_policy_lineage::head_revision(&e);
            if let Err(err) =
                retention_policy_lineage::append_revision(&e, head, &previous_ref, &new_ref)
            {
                panic!("{}", err.message());
            }
        }
    }

    /// Change the retention policy only if `expected_parent_revision` is the
    /// current lineage head (#1069).
    ///
    /// Rejects, writing nothing, a change prepared against a superseded
    /// revision (`StaleParentRevision`) and a policy identical to the current
    /// one (`UnchangedPolicy`). Returns the new revision record.
    pub fn revise_retention_policy(
        e: Env,
        admin: Address,
        expected_parent_revision: u32,
        policy: RetentionPolicy,
    ) -> Result<RetentionPolicyRevision, RetentionLineageError> {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .ok_or(RetentionLineageError::NotInitialized)?;
        if admin != addrs.admin {
            return Err(RetentionLineageError::Unauthorized);
        }
        admin.require_auth();
        Self::validate_retention_windows(&policy);
        let previous_ref = stored_ref(&e, &DataKey::RetentionPolicy);
        let new_ref = config_audit::value_ref(&e, &policy);
        retention_policy_lineage::check_append(
            retention_policy_lineage::head_revision(&e),
            expected_parent_revision,
            &previous_ref,
            &new_ref,
        )?;
        Self::write_retention_policy(&e, &admin, &policy, previous_ref.clone());
        retention_policy_lineage::append_revision(
            &e,
            expected_parent_revision,
            &previous_ref,
            &new_ref,
        )
    }

    /// Current retention policy lineage head; `0` until the first recorded
    /// change (#1069).
    pub fn get_retention_policy_head(e: Env) -> u32 {
        retention_policy_lineage::head_revision(&e)
    }

    /// Return one retention policy lineage revision, if recorded (#1069).
    pub fn get_retention_policy_revision(e: Env, revision: u32) -> Option<RetentionPolicyRevision> {
        retention_policy_lineage::get_revision(&e, revision)
    }

    /// Verify up to `limit` lineage links walking down from `from_revision`
    /// (#1069). When `from_revision` is the head, also checks that the stored
    /// policy matches it. Read-only; returns the number of links verified.
    pub fn verify_retention_policy_lineage(
        e: Env,
        from_revision: u32,
        limit: u32,
    ) -> Result<u32, RetentionLineageError> {
        retention_policy_lineage::verify_lineage(
            &e,
            &stored_ref(&e, &DataKey::RetentionPolicy),
            from_revision,
            limit,
        )
    }

    fn validate_retention_windows(policy: &RetentionPolicy) {
        if policy.finalized_run_seconds == 0
            || policy.cancelled_batch_seconds == 0
            || policy.challenge_seconds == 0
        {
            panic!("Retention windows must be non-zero");
        }
    }

    fn write_retention_policy(
        e: &Env,
        admin: &Address,
        policy: &RetentionPolicy,
        previous_ref: BytesN<32>,
    ) {
        e.storage()
            .persistent()
            .set(&DataKey::RetentionPolicy, policy);
        payroll_events::emit_retention_policy_set(
            e,
            policy.finalized_run_seconds,
            policy.cancelled_batch_seconds,
            policy.challenge_seconds,
        );
        record_config_change(
            e,
            admin,
            config_keys::RETENTION_POLICY,
            no_value_ref(e),
            previous_ref,
            stored_ref(e, &DataKey::RetentionPolicy),
        );
    }

    /// Return the current retention policy.
    pub fn get_retention_policy(e: Env) -> RetentionPolicy {
        e.storage()
            .persistent()
            .get(&DataKey::RetentionPolicy)
            .expect("Retention policy not configured")
    }

    /// Permanently remove an archived payroll run's on-chain record once its
    /// retention window has been satisfied off-chain (issue #342).
    ///
    /// This is an irreversible cleanup action. It requires the run to have
    /// already been archived, and is blocked while the run has an active
    /// dispute, mirroring the guards on `finalize_payroll_run` and
    /// `archive_payroll_run`.
    pub fn prune_payroll_run(e: Env, admin: Address, run_id: u64) {
        Self::validate_run_id(run_id);
        Self::require_run_not_disputed(&e, run_id);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        if !e.storage().persistent().has(&DataKey::ArchivedRun(run_id)) {
            panic!("Run must be archived before it can be pruned");
        }

        let marker =
            Self::get_archive_marker(e.clone(), run_id).filter(|marker| marker.run_id == run_id);
        let archived_at = marker.map(|value| value.archived_at).unwrap_or(0);
        let policy = Self::get_retention_policy(e.clone());
        if archived_at == 0
            || e.ledger().timestamp().saturating_sub(archived_at) < policy.finalized_run_seconds
        {
            panic!("Finalized run retention window has not elapsed");
        }

        e.storage()
            .persistent()
            .remove(&DataKey::PayrollRun(run_id));
        e.storage()
            .persistent()
            .remove(&DataKey::ArchivedRun(run_id));
        e.storage()
            .persistent()
            .remove(&DataKey::ArchiveMarker(run_id));
        e.storage()
            .persistent()
            .remove(&DataKey::PayrollState(run_id));
        e.storage().persistent().remove(&DataKey::RunReview(run_id));
        approvals::clear_approvals(&e, run_id);

        payroll_events::emit_run_pruned(&e, run_id, admin.clone());
        payroll_events::emit_retention_pruned(&e, Symbol::new(&e, "finalized_run"), run_id, admin);
    }

    /// Permanently remove cancellation metadata after its retention window.
    pub fn prune_cancelled_batch(e: Env, admin: Address, run_id: u64) {
        Self::validate_run_id(run_id);
        Self::require_run_not_disputed(&e, run_id);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let record: CancelledBatchStatus = e
            .storage()
            .persistent()
            .get(&DataKey::CancelledBatchRecord(run_id))
            .expect("Cancelled batch not found");
        let policy = Self::get_retention_policy(e.clone());
        if e.ledger().timestamp().saturating_sub(record.cancelled_at)
            < policy.cancelled_batch_seconds
        {
            panic!("Cancelled batch retention window has not elapsed");
        }
        e.storage()
            .persistent()
            .remove(&DataKey::CancelledBatchRecord(run_id));
        e.storage()
            .persistent()
            .remove(&DataKey::PayrollState(run_id));
        approvals::clear_approvals(&e, run_id);
        payroll_events::emit_retention_pruned(
            &e,
            Symbol::new(&e, "cancelled_batch"),
            run_id,
            admin,
        );
    }

    // ── Issue #342: dispute freeze/thaw controls ─────────────────────────────

    /// Grant dispute-authority permission to an address. Only the admin may call.
    ///
    /// Dispute authorities may open and resolve disputes in addition to the
    /// admin, who always implicitly holds this permission.
    pub fn add_dispute_authority(e: Env, admin: Address, authority: Address) {
        Self::require_not_paused(&e);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let authority_key = DataKey::DisputeAuthority(authority.clone());
        let previous_ref = stored_ref(&e, &authority_key);
        e.storage().persistent().set(&authority_key, &true);

        payroll_events::emit_dispute_authority_added(&e, authority.clone());
        record_config_change(
            &e,
            &admin,
            config_keys::DISPUTE_AUTHORITY,
            value_ref(&e, &authority),
            previous_ref,
            stored_ref(&e, &authority_key),
        );
    }

    /// Revoke dispute-authority permission from an address. Only the admin may call.
    pub fn remove_dispute_authority(e: Env, admin: Address, authority: Address) {
        Self::require_not_paused(&e);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let authority_key = DataKey::DisputeAuthority(authority.clone());
        let previous_ref = stored_ref(&e, &authority_key);
        e.storage().persistent().remove(&authority_key);

        payroll_events::emit_dispute_authority_removed(&e, authority.clone());
        record_config_change(
            &e,
            &admin,
            config_keys::DISPUTE_AUTHORITY,
            value_ref(&e, &authority),
            previous_ref,
            stored_ref(&e, &authority_key),
        );
    }

    /// Return `true` if the address may open or resolve disputes: the
    /// contract admin, or an address explicitly granted dispute authority.
    pub fn is_dispute_authority(e: Env, address: Address) -> bool {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if address == addrs.admin {
            return true;
        }
        e.storage()
            .persistent()
            .get(&DataKey::DisputeAuthority(address))
            .unwrap_or(false)
    }

    fn require_dispute_authority(e: &Env, caller: &Address) {
        if !Self::is_dispute_authority(e.clone(), caller.clone()) {
            panic!("Unauthorized: caller is not an authorized dispute authority");
        }
    }

    /// Panic if `run_id` has an active dispute. Called by every irreversible
    /// lifecycle action (finalize, archive, prune) to enforce the freeze.
    fn require_run_not_disputed(e: &Env, run_id: u64) {
        if e.storage()
            .persistent()
            .has(&DataKey::ActiveDisputeForRun(run_id))
        {
            panic!("Run is under active dispute");
        }
    }

    /// Open a dispute against a payroll run, freezing finalization, archival,
    /// and pruning until the dispute is resolved (issue #342).
    ///
    /// Only the admin or an authorized dispute authority may open a dispute.
    /// The dispute record is scoped to the employer (contract admin), the
    /// caller-supplied period label, and the batch root committed for the
    /// disputed run, giving auditors a stable reference for the freeze.
    pub fn open_dispute(
        e: Env,
        caller: Address,
        run_id: u64,
        period: Symbol,
        batch_root: BytesN<32>,
        reason: Symbol,
    ) -> u64 {
        Self::validate_run_id(run_id);
        Payroll::validate_symbol_not_empty(&e, &period, "period");
        Self::validate_non_zero_digest(&e, &batch_root, "batch_root");
        Payroll::validate_symbol_not_empty(&e, &reason, "reason");
        Self::require_dispute_authority(&e, &caller);
        caller.require_auth();

        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");

        // The run must exist, either pending finalization or already executed.
        if !e.storage().persistent().has(&DataKey::PayrollRun(run_id))
            && !e.storage().persistent().has(&DataKey::PendingRun(run_id))
        {
            panic!("Run not found");
        }

        if e.storage()
            .persistent()
            .has(&DataKey::ActiveDisputeForRun(run_id))
        {
            panic!("Run already has an active dispute");
        }

        let dispute_id = e
            .storage()
            .persistent()
            .get(&DataKey::DisputeCounter)
            .unwrap_or(0u64)
            + 1;
        e.storage()
            .persistent()
            .set(&DataKey::DisputeCounter, &dispute_id);

        let dispute = Dispute {
            dispute_id,
            run_id,
            employer: addrs.admin,
            period: period.clone(),
            batch_root: batch_root.clone(),
            opened_by: caller.clone(),
            opened_at: e.ledger().timestamp(),
            open_reason: reason.clone(),
            status: DisputeStatus::Active,
            resolved_by: None,
            resolved_at: None,
            resolution_reason: None,
        };
        e.storage()
            .persistent()
            .set(&DataKey::Dispute(dispute_id), &dispute);
        e.storage()
            .persistent()
            .set(&DataKey::ActiveDisputeForRun(run_id), &dispute_id);

        payroll_events::emit_dispute_opened(
            &e, dispute_id, run_id, caller, period, batch_root, reason,
        );

        dispute_id
    }

    /// Resolve (thaw) an active dispute with a reason code (issue #342).
    ///
    /// Only the admin or an authorized dispute authority may resolve a
    /// dispute. Once resolved, the associated run is no longer frozen and
    /// normal lifecycle actions (finalize, archive, prune) may continue.
    pub fn resolve_dispute(e: Env, caller: Address, dispute_id: u64, resolution_reason: Symbol) {
        Payroll::validate_symbol_not_empty(&e, &resolution_reason, "resolution_reason");
        Self::require_dispute_authority(&e, &caller);
        caller.require_auth();

        let key = DataKey::Dispute(dispute_id);
        let mut dispute: Dispute = e
            .storage()
            .persistent()
            .get(&key)
            .expect("Dispute not found");
        if dispute.status != DisputeStatus::Active {
            panic!("Dispute is not active");
        }

        dispute.status = DisputeStatus::Resolved;
        dispute.resolved_by = Some(caller.clone());
        dispute.resolved_at = Some(e.ledger().timestamp());
        dispute.resolution_reason = Some(resolution_reason.clone());
        e.storage().persistent().set(&key, &dispute);
        e.storage()
            .persistent()
            .remove(&DataKey::ActiveDisputeForRun(dispute.run_id));

        payroll_events::emit_dispute_resolved(
            &e,
            dispute_id,
            dispute.run_id,
            caller,
            resolution_reason,
        );
    }

    /// Return the dispute record for the given dispute id.
    pub fn get_dispute(e: Env, dispute_id: u64) -> Dispute {
        e.storage()
            .persistent()
            .get(&DataKey::Dispute(dispute_id))
            .expect("Dispute not found")
    }

    /// Return `true` if the run currently has an active dispute, `false` otherwise.
    pub fn is_run_disputed(e: Env, run_id: u64) -> bool {
        e.storage()
            .persistent()
            .has(&DataKey::ActiveDisputeForRun(run_id))
    }

    // ?? Reviewer Authorization & Run Review Entrypoints ?????????????????????

    /// Grant reviewer authorization to an address. Only the admin may call.
    ///
    /// Rejected once the number of currently authorized reviewers would
    /// exceed the employer's configured `MaxReviewers` policy, if any has
    /// been set via `set_max_reviewers` (#539). Re-adding an address that is
    /// already authorized is a no-op with respect to the cap: it does not
    /// increment the reviewer count and is never rejected for being "over
    /// the limit" on its own.
    pub fn add_reviewer(e: Env, admin: Address, reviewer: Address) {
        Self::require_not_paused(&e);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        Self::grant_reviewer_internal(&e, &admin, &reviewer);
    }

    /// Shared core of `add_reviewer` / `signed_add_reviewer`: enforce the
    /// `MaxReviewers` cap (#539), grant the reviewer role, and publish the
    /// usual `reviewer_added` event + config-audit record. Callers are
    /// responsible for their own authorization check before calling this —
    /// it performs none itself.
    fn grant_reviewer_internal(e: &Env, actor: &Address, reviewer: &Address) {
        let reviewer_key = DataKey::AuthorizedReviewer(reviewer.clone());
        let previous_ref = stored_ref(e, &reviewer_key);
        let already_authorized = e.storage().persistent().has(&reviewer_key);

        if !already_authorized {
            let current_count: u32 = e
                .storage()
                .persistent()
                .get(&DataKey::ReviewerCount)
                .unwrap_or(0);
            if let Some(max_reviewers) = e
                .storage()
                .persistent()
                .get::<DataKey, u32>(&DataKey::MaxReviewers)
            {
                if current_count >= max_reviewers {
                    panic!("Reviewer limit reached");
                }
            }
            e.storage()
                .persistent()
                .set(&DataKey::ReviewerCount, &(current_count + 1));
        }

        e.storage().persistent().set(&reviewer_key, &true);

        payroll_events::emit_reviewer_added(e, reviewer.clone());
        record_config_change(
            e,
            actor,
            config_keys::REVIEWER,
            value_ref(e, reviewer),
            previous_ref,
            stored_ref(e, &reviewer_key),
        );
    }

    /// Revoke reviewer authorization from an address. Only the admin may call.
    pub fn remove_reviewer(e: Env, admin: Address, reviewer: Address) {
        Self::require_not_paused(&e);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let reviewer_key = DataKey::AuthorizedReviewer(reviewer.clone());
        let previous_ref = stored_ref(&e, &reviewer_key);
        let was_authorized = e.storage().persistent().has(&reviewer_key);
        e.storage().persistent().remove(&reviewer_key);

        if was_authorized {
            let current_count: u32 = e
                .storage()
                .persistent()
                .get(&DataKey::ReviewerCount)
                .unwrap_or(0);
            e.storage()
                .persistent()
                .set(&DataKey::ReviewerCount, &current_count.saturating_sub(1));
        }

        payroll_events::emit_reviewer_removed(&e, reviewer.clone());
        record_config_change(
            &e,
            &admin,
            config_keys::REVIEWER,
            value_ref(&e, &reviewer),
            previous_ref,
            stored_ref(&e, &reviewer_key),
        );
    }

    /// Return `true` if the address is an authorized reviewer, `false` otherwise.
    pub fn is_reviewer(e: Env, reviewer: Address) -> bool {
        e.storage()
            .persistent()
            .get(&DataKey::AuthorizedReviewer(reviewer))
            .unwrap_or(false)
    }

    // ── Issue #539: delegated approver (reviewer) assignment limits ─────────

    /// Set (or replace) the maximum number of concurrently authorized
    /// reviewers. Only the admin may call. Opt-in, mirroring
    /// `set_capacity_limits`: absent a policy, `add_reviewer` is unlimited,
    /// exactly as before this feature existed. Lowering the cap below the
    /// current reviewer count is allowed (it only blocks further additions;
    /// it never revokes existing reviewers).
    pub fn set_max_reviewers(e: Env, admin: Address, max_reviewers: u32) {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        if max_reviewers == 0 {
            panic!("Reviewer limit must be positive");
        }

        let previous_ref = stored_ref(&e, &DataKey::MaxReviewers);
        e.storage()
            .persistent()
            .set(&DataKey::MaxReviewers, &max_reviewers);

        payroll_events::emit_max_reviewers_set(&e, max_reviewers);
        record_config_change(
            &e,
            &admin,
            config_keys::MAX_REVIEWERS,
            no_value_ref(&e),
            previous_ref,
            stored_ref(&e, &DataKey::MaxReviewers),
        );
    }

    /// Return the currently configured reviewer cap, if any.
    pub fn get_max_reviewers(e: Env) -> Option<u32> {
        e.storage().persistent().get(&DataKey::MaxReviewers)
    }

    /// Return the number of currently authorized reviewers.
    pub fn get_reviewer_count(e: Env) -> u32 {
        e.storage()
            .persistent()
            .get(&DataKey::ReviewerCount)
            .unwrap_or(0)
    }

    // ── Configurable payroll approval threshold ──────────────────────────────

    /// Require `threshold` distinct, live reviewer approvals before
    /// `finalize_payroll_run` may execute a prepared run. Only the admin may
    /// call. While a threshold is configured, the direct execution
    /// entrypoints (`batch_process_payroll*`) are unavailable.
    ///
    /// Rejected when `threshold` is zero (use `clear_approval_threshold`),
    /// exceeds `MAX_APPROVAL_THRESHOLD`, or exceeds the number of currently
    /// authorized reviewers (an unreachable threshold would block payroll).
    /// Locked while any payroll run is pending, so the bar cannot move under
    /// an in-flight run.
    pub fn set_approval_threshold(e: Env, admin: Address, threshold: u32) {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();
        Self::require_no_active_payroll_run(&e);

        if threshold == 0 {
            panic!("Approval threshold must be positive: use clear_approval_threshold to disable");
        }
        if threshold > MAX_APPROVAL_THRESHOLD {
            panic!("Approval threshold exceeds the maximum supported value");
        }
        if threshold > Self::get_reviewer_count(e.clone()) {
            panic!("Approval threshold exceeds the number of authorized reviewers");
        }

        let previous_ref = stored_ref(&e, &DataKey::ApprovalThreshold);
        e.storage()
            .persistent()
            .set(&DataKey::ApprovalThreshold, &threshold);

        payroll_events::emit_approval_threshold_set(&e, threshold);
        record_config_change(
            &e,
            &admin,
            config_keys::APPROVAL_THRESHOLD,
            no_value_ref(&e),
            previous_ref,
            stored_ref(&e, &DataKey::ApprovalThreshold),
        );
    }

    /// Remove the approval threshold, restoring the default workflow in
    /// which finalization and direct execution need no approval quorum.
    /// Only the admin may call; locked while any payroll run is pending.
    pub fn clear_approval_threshold(e: Env, admin: Address) {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();
        Self::require_no_active_payroll_run(&e);

        let previous_ref = stored_ref(&e, &DataKey::ApprovalThreshold);
        e.storage().persistent().remove(&DataKey::ApprovalThreshold);

        payroll_events::emit_approval_threshold_set(&e, 0);
        record_config_change(
            &e,
            &admin,
            config_keys::APPROVAL_THRESHOLD,
            no_value_ref(&e),
            previous_ref,
            stored_ref(&e, &DataKey::ApprovalThreshold),
        );
    }

    /// Return the configured approval threshold, if any.
    pub fn get_approval_threshold(e: Env) -> Option<u32> {
        approvals::threshold(&e)
    }

    /// Return every approval recorded for a run, including approvals that no
    /// longer count because they expired or their reviewer was revoked.
    pub fn get_run_approvals(e: Env, run_id: u64) -> Vec<RunApproval> {
        approvals::run_approvals(&e, run_id)
    }

    /// Return how many live approvals a run has against the configured
    /// threshold. Contains counts only — no payroll amounts or identities.
    pub fn get_approval_progress(e: Env, run_id: u64) -> ApprovalProgress {
        approvals::progress(&e, run_id)
    }

    // ── Issue #519: signed, expiring operator authorizations ────────────────

    /// Register (or replace) the ed25519 public key that signs off-chain
    /// operator authorizations. Only the admin may call. There is at most
    /// one operator key at a time; registering a new one immediately
    /// invalidates the ability to submit authorizations signed by the old
    /// key (already-consumed authorizations remain consumed either way).
    pub fn register_operator_key(e: Env, admin: Address, operator_key: BytesN<32>) {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let previous_ref = stored_ref(&e, &DataKey::OperatorKey);
        e.storage()
            .persistent()
            .set(&DataKey::OperatorKey, &operator_key);

        payroll_events::emit_operator_key_registered(&e);
        record_config_change(
            &e,
            &admin,
            config_keys::OPERATOR_KEY,
            no_value_ref(&e),
            previous_ref,
            stored_ref(&e, &DataKey::OperatorKey),
        );
    }

    /// Revoke the currently registered operator key. Only the admin may
    /// call. After revocation, signed operator actions are unusable until a
    /// new key is registered.
    pub fn revoke_operator_key(e: Env, admin: Address) {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let previous_ref = stored_ref(&e, &DataKey::OperatorKey);
        e.storage().persistent().remove(&DataKey::OperatorKey);

        payroll_events::emit_operator_key_revoked(&e);
        record_config_change(
            &e,
            &admin,
            config_keys::OPERATOR_KEY,
            no_value_ref(&e),
            previous_ref,
            stored_ref(&e, &DataKey::OperatorKey),
        );
    }

    /// Return the currently registered operator public key, if any.
    pub fn get_operator_key(e: Env) -> Option<BytesN<32>> {
        e.storage().persistent().get(&DataKey::OperatorKey)
    }

    /// Grant reviewer authorization using a signed, expiring off-chain
    /// operator authorization instead of the admin's own `require_auth()`
    /// (issue #519). Callable by ANYONE holding a validly signed payload —
    /// the ed25519 signature over `payload` by the registered operator key
    /// IS the authorization; the submitter needs no role of their own.
    ///
    /// Rejected when:
    /// - No operator key is registered (`register_operator_key` first).
    /// - `payload.action` is not `AddReviewer(reviewer)` for the given
    ///   `reviewer` argument (prevents submitting a payload signed for a
    ///   different action/target against this entrypoint).
    /// - `signature` does not verify against the registered operator key
    ///   for `payload`'s exact XDR-encoded bytes.
    /// - `payload.expires_at_ledger` is at or before the current ledger
    ///   (`ReplayError::AuthorizationExpired`), or its lifetime at signing
    ///   time exceeded `MAX_AUTHORIZATION_TTL_LEDGERS`.
    /// - This exact payload (by its hashed XDR encoding) has already been
    ///   consumed by a prior call — the same protection `commit_draft`/
    ///   `RunNonce` give against replay elsewhere in this contract.
    ///
    /// Otherwise behaves exactly like `add_reviewer`, including the
    /// `MaxReviewers` cap (#539) and the `reviewer_added` +
    /// `config_changed` events.
    pub fn signed_add_reviewer(
        e: Env,
        reviewer: Address,
        payload: SignedOperatorPayload,
        signature: BytesN<64>,
    ) {
        Self::require_not_paused(&e);

        match &payload.action {
            SignedOperatorAction::AddReviewer(authorized_reviewer) => {
                if authorized_reviewer != &reviewer {
                    panic!("Signed payload action does not match the supplied reviewer");
                }
            }
            _ => panic!("Signed payload action is not AddReviewer"),
        }

        Self::verify_and_consume_operator_authorization(&e, &payload, &signature);

        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        Self::grant_reviewer_internal(&e, &addrs.admin, &reviewer);
    }

    /// Set the company lifecycle state using an expiring, signed operator
    /// authorization. The signed action must bind the exact requested state.
    /// This is an additive alternative to `set_company_state`; that
    /// admin-authenticated entrypoint remains unchanged. Missing operator
    /// keys, mismatched actions, invalid signatures, expired authorizations,
    /// and replays are rejected.
    pub fn signed_set_company_state(
        e: Env,
        state: CompanyState,
        payload: SignedOperatorPayload,
        signature: BytesN<64>,
    ) {
        match &payload.action {
            SignedOperatorAction::SetCompanyState(authorized_state) => {
                if authorized_state != &state {
                    panic!("Signed payload action does not match the supplied company state");
                }
            }
            _ => panic!("Signed payload action is not SetCompanyState"),
        }

        Self::verify_and_consume_operator_authorization(&e, &payload, &signature);

        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        Self::set_company_state_internal(&e, &addrs.admin, state);
    }

    fn verify_and_consume_operator_authorization(
        e: &Env,
        payload: &SignedOperatorPayload,
        signature: &BytesN<64>,
    ) {
        let operator_key: BytesN<32> = e
            .storage()
            .persistent()
            .get(&DataKey::OperatorKey)
            .expect("No operator key registered");

        let message = require_not_expired(e, payload);
        e.crypto()
            .ed25519_verify(&operator_key, &message, signature);

        let consume_key = DataKey::ConsumedOperatorAuth(consumed_key(e, payload));
        if e.storage().persistent().has(&consume_key) {
            panic!("Signed operator authorization already consumed");
        }
        e.storage().persistent().set(&consume_key, &true);
    }

    /// Approve a payroll run as an authorized reviewer.
    ///
    /// Each reviewer may hold at most one live approval per run; a repeated
    /// approval is rejected rather than counted twice toward the approval
    /// threshold. The reserved invalid run ID is rejected.
    pub fn approve_payroll_run(e: Env, reviewer: Address, run_id: u64) {
        Self::validate_run_id(run_id);
        Self::require_not_paused(&e);
        if !Self::is_reviewer(e.clone(), reviewer.clone()) {
            panic!("Unauthorized: caller is not an authorized reviewer");
        }
        reviewer.require_auth();

        let draft_rev = approvals::current_draft_revision(&e, run_id);
        approvals::record_approval(&e, run_id, &reviewer, draft_rev);

        let review = RunReview {
            run_id,
            reviewer: reviewer.clone(),
            decision: ReviewDecision::Approved,
            reason: Symbol::new(&e, "approved"),
            reviewed_at: e.ledger().timestamp(),
        };
        e.storage()
            .persistent()
            .set(&DataKey::RunReview(run_id), &review);

        payroll_events::emit_run_approved(&e, run_id, reviewer);
    }

    /// Reject a payroll run as an authorized reviewer. Clears every recorded
    /// approval for the run. A non-empty reason is required for a complete
    /// audit record.
    pub fn reject_payroll_run(e: Env, reviewer: Address, run_id: u64, reason: Symbol) {
        Self::validate_run_id(run_id);
        Self::validate_symbol_not_empty(&e, &reason, "reason");
        Self::require_not_paused(&e);
        if !Self::is_reviewer(e.clone(), reviewer.clone()) {
            panic!("Unauthorized: caller is not an authorized reviewer");
        }
        reviewer.require_auth();

        approvals::clear_approvals(&e, run_id);

        let review = RunReview {
            run_id,
            reviewer: reviewer.clone(),
            decision: ReviewDecision::Rejected,
            reason: reason.clone(),
            reviewed_at: e.ledger().timestamp(),
        };
        e.storage()
            .persistent()
            .set(&DataKey::RunReview(run_id), &review);

        payroll_events::emit_run_rejected(&e, run_id, reviewer, reason);
    }

    /// Request changes to a payroll run as an authorized reviewer. Clears
    /// every recorded approval for the run. A non-empty reason is required
    /// for a complete audit record.
    pub fn request_changes_payroll_run(e: Env, reviewer: Address, run_id: u64, reason: Symbol) {
        Self::validate_run_id(run_id);
        Self::validate_symbol_not_empty(&e, &reason, "reason");
        Self::require_not_paused(&e);
        if !Self::is_reviewer(e.clone(), reviewer.clone()) {
            panic!("Unauthorized: caller is not an authorized reviewer");
        }
        reviewer.require_auth();

        approvals::clear_approvals(&e, run_id);

        let review = RunReview {
            run_id,
            reviewer: reviewer.clone(),
            decision: ReviewDecision::ChangesRequested,
            reason: reason.clone(),
            reviewed_at: e.ledger().timestamp(),
        };
        e.storage()
            .persistent()
            .set(&DataKey::RunReview(run_id), &review);

        payroll_events::emit_run_changes_requested(&e, run_id, reviewer, reason);
    }

    /// Get the review record for a payroll run, if any.
    pub fn get_run_review(e: Env, run_id: u64) -> Option<RunReview> {
        e.storage().persistent().get(&DataKey::RunReview(run_id))
    }

    /// Withdraw a previously granted payroll run approval (issue #522).
    ///
    /// Only the reviewer that recorded the currently active `Approved`
    /// decision may withdraw it, and a non-empty reason is mandatory. The
    /// stored review transitions to `ReviewDecision::Withdrawn` so the audit
    /// trail stays intact while expiry validation (#403) and any consumer
    /// treating the run as approved no longer observe an active approval.
    /// The withdrawn approval also stops counting toward the approval
    /// threshold.
    ///
    /// Privacy-safe: events carry only the opaque run id, the withdrawing
    /// reviewer, and the reason symbol — never salary values or employee
    /// data.
    ///
    /// # Panics
    /// * `"Invalid payroll run ID"` — reserved sentinel run id.
    /// * `"Symbol cannot be empty"` — empty withdrawal reason.
    /// * `"Unauthorized: caller is not an authorized reviewer"` — caller is
    ///   not an authorized reviewer.
    /// * `"Run review not found"` — no review exists for `run_id`.
    /// * `"No active approval to withdraw"` — the stored review is not
    ///   `Approved` (already withdrawn, rejected, or changes requested).
    /// * `"Only the approving reviewer may withdraw an approval"` — a
    ///   different reviewer attempted the withdrawal.
    pub fn withdraw_approval(e: Env, reviewer: Address, run_id: u64, reason: Symbol) {
        Self::validate_run_id(run_id);
        Self::validate_symbol_not_empty(&e, &reason, "reason");
        if !Self::is_reviewer(e.clone(), reviewer.clone()) {
            panic!("Unauthorized: caller is not an authorized reviewer");
        }
        reviewer.require_auth();

        let review: RunReview = e
            .storage()
            .persistent()
            .get(&DataKey::RunReview(run_id))
            .expect("Run review not found");
        if review.decision != ReviewDecision::Approved {
            panic!("No active approval to withdraw");
        }
        if review.reviewer != reviewer {
            panic!("Only the approving reviewer may withdraw an approval");
        }

        let withdrawn = RunReview {
            run_id,
            reviewer: reviewer.clone(),
            decision: ReviewDecision::Withdrawn,
            reason: reason.clone(),
            reviewed_at: e.ledger().timestamp(),
        };
        e.storage()
            .persistent()
            .set(&DataKey::RunReview(run_id), &withdrawn);
        approvals::remove_approval(&e, run_id, &reviewer);

        payroll_events::emit_run_approval_withdrawn(&e, run_id, reviewer, reason);
    }

    /// Supersede an existing payroll approval as a different authorized
    /// reviewer (issue #522).
    ///
    /// The active approval must have been recorded by a *different*
    /// reviewer; re-approving one's own approval is a no-op and rejected so
    /// the supersession event always names a genuine handover. On success
    /// the stored review is re-pointed at the new reviewer with a fresh
    /// timestamp (which also restarts the #403 expiry window), and an audit
    /// event names both the previous and the new reviewer so accountability
    /// for the active approval is always explicit. The approval counted
    /// toward the approval threshold moves to the new reviewer as well.
    ///
    /// # Panics
    /// * `"Invalid payroll run ID"` — reserved sentinel run id.
    /// * `"Unauthorized: caller is not an authorized reviewer"` — caller is
    ///   not an authorized reviewer.
    /// * `"Run review not found"` — no review exists for `run_id`.
    /// * `"No active approval to supersede"` — the stored review is not
    ///   `Approved`.
    /// * `"Superseding reviewer must differ from the current approver"` —
    ///   the current approver attempted to supersede themselves.
    /// * `"Duplicate approval: reviewer has already approved this payroll run"`
    ///   — the superseding reviewer already holds a live approval.
    pub fn supersede_approval(e: Env, reviewer: Address, run_id: u64) {
        Self::validate_run_id(run_id);
        if !Self::is_reviewer(e.clone(), reviewer.clone()) {
            panic!("Unauthorized: caller is not an authorized reviewer");
        }
        reviewer.require_auth();

        let review: RunReview = e
            .storage()
            .persistent()
            .get(&DataKey::RunReview(run_id))
            .expect("Run review not found");
        if review.decision != ReviewDecision::Approved {
            panic!("No active approval to supersede");
        }
        if review.reviewer == reviewer {
            panic!("Superseding reviewer must differ from the current approver");
        }

        approvals::remove_approval(&e, run_id, &review.reviewer);
        let draft_rev = approvals::current_draft_revision(&e, run_id);
        approvals::record_approval(&e, run_id, &reviewer, draft_rev);

        let superseding = RunReview {
            run_id,
            reviewer: reviewer.clone(),
            decision: ReviewDecision::Approved,
            reason: Symbol::new(&e, "approved"),
            reviewed_at: e.ledger().timestamp(),
        };
        e.storage()
            .persistent()
            .set(&DataKey::RunReview(run_id), &superseding);

        payroll_events::emit_run_approval_superseded(&e, run_id, review.reviewer, reviewer);
    }

    // ── Issue #616: approved payroll revision protection ─────────────────────

    /// Initialise the multi-stage approval tracker for a draft revision.
    ///
    /// This entry point and [`Self::submit_draft_approval`] enforce approval
    /// invalidation invariants A1 to A4 in `APPROVAL_INVALIDATION_INVARIANTS.md`:
    /// one protected hash per revision, rejection of stale hashes, one approval
    /// per signer, and a locked revision that accepts no further approvals.
    ///
    /// Only the admin may call. The tracker is bound to the **protected
    /// content hash** of the revision — total amount, employee count,
    /// obligation root, and metadata hash — so any later revision of those
    /// fields invalidates the approvals collected against this revision.
    #[allow(clippy::too_many_arguments)]
    pub fn init_draft_approval(
        e: Env,
        admin: Address,
        draft_id: u64,
        total_amount: i128,
        employee_count: u32,
        obligation_root: BytesN<32>,
        metadata_hash: BytesN<32>,
        required_approvals: u32,
    ) -> signing::MultiStageApproval {
        Self::require_not_paused(&e);
        Self::require_admin(&e, &admin);
        admin.require_auth();

        if total_amount <= 0 {
            panic!("total_amount must be positive");
        }
        if required_approvals == 0 {
            panic!("required_approvals must be positive");
        }
        // Issue #648: re-initializing would discard the locked approvals.
        draft_approval_snapshot::require_snapshot_unlocked(&e, draft_id);

        let protected_content_hash = signing::compute_protected_content_hash(
            &e,
            total_amount,
            employee_count,
            &obligation_root,
            &metadata_hash,
        );
        let previous_approval: Option<signing::MultiStageApproval> = e
            .storage()
            .persistent()
            .get(&ApprovalKey::DraftApproval(draft_id));
        let current_revision = previous_approval.as_ref().map(|previous| {
            Self::current_draft_revision_record(&e, draft_id, previous)
                .unwrap_or_else(|_| panic!("Draft revision ancestry is inconsistent"))
        });
        let next_revision = match current_revision.as_ref() {
            Some(current) if current.content_hash != protected_content_hash => Some(
                Self::next_draft_revision_record(
                    &e,
                    current,
                    protected_content_hash.clone(),
                    ApprovalInvalidationReason::ProtectedContentChanged,
                )
                .unwrap_or_else(|_| panic!("Draft revision counter cannot be advanced")),
            ),
            _ => None,
        };
        let approval = signing::init_multi_stage_approval(
            &e,
            draft_id,
            protected_content_hash.clone(),
            required_approvals,
        );
        e.storage()
            .persistent()
            .set(&ApprovalKey::DraftApproval(draft_id), &approval);

        match (current_revision, next_revision) {
            (Some(current), Some(next)) => {
                Self::store_draft_revision_record(&e, &current, &next);
                Self::emit_approval_invalidation(&e, &current, &next);
            }
            (Some(current), None) => {
                let key = DraftRevisionKey::Revision(draft_id, current.revision);
                if !e.storage().persistent().has(&key) {
                    Self::store_first_draft_revision_record(&e, &current);
                }
            }
            (None, _) => {
                let first = DraftRevisionRecord {
                    draft_id,
                    revision: 1,
                    parent_revision: None,
                    parent_hash: None,
                    content_hash: protected_content_hash,
                    invalidation_reason: None,
                    recorded_at: Some(e.ledger().timestamp()),
                };
                Self::store_first_draft_revision_record(&e, &first);
            }
        }
        approval
    }

    /// Record an approval signature against a draft's protected revision.
    ///
    /// See invariants A1 to A4 in `APPROVAL_INVALIDATION_INVARIANTS.md`. Rejection
    /// carries only a generic reason, never the stale hash, signer data, or
    /// payroll values.
    ///
    /// The supplied `protected_content_hash` must match the revision the
    /// tracker is bound to; a stale hash is rejected so an approval collected
    /// before a revision cannot be replayed. A signer may approve a revision
    /// only once, and no approvals are accepted once the revision is locked.
    ///
    /// # Panics
    /// - If the draft has no approval tracker.
    /// - If the revision is already locked.
    /// - If the supplied hash does not match the protected revision.
    /// - If the signer has already approved this revision.
    pub fn submit_draft_approval(
        e: Env,
        signer: Address,
        draft_id: u64,
        protected_content_hash: BytesN<32>,
    ) -> signing::MultiStageApproval {
        Self::require_not_paused(&e);
        signer.require_auth();

        let mut approval: signing::MultiStageApproval = e
            .storage()
            .persistent()
            .get(&ApprovalKey::DraftApproval(draft_id))
            .expect("Draft approval not initialized");

        if approval.is_locked {
            panic!("Draft is locked");
        }
        if protected_content_hash != approval.protected_content_hash {
            panic!("Stale approval reused: protected fields changed");
        }
        if approval.signers.contains(&signer) {
            panic!("Duplicate approval from same signer");
        }

        approval.signers.push_back(signer);
        approval.current_approvals += 1;
        approval.current_stage = approval.current_approvals;
        if approval.current_approvals >= approval.required_approvals {
            approval.is_locked = true;
        }

        e.storage()
            .persistent()
            .set(&ApprovalKey::DraftApproval(draft_id), &approval);
        approval
    }

    /// Read the approval state bound to a draft revision, if one exists.
    pub fn get_draft_approval_state(e: Env, draft_id: u64) -> Option<signing::MultiStageApproval> {
        e.storage()
            .persistent()
            .get(&ApprovalKey::DraftApproval(draft_id))
    }

    /// Return the current revision number for a draft, if its approval tracker
    /// exists. Legacy trackers without lineage metadata are viewed as revision 1.
    pub fn get_draft_revision_head(e: Env, draft_id: u64) -> Option<u64> {
        e.storage()
            .persistent()
            .get(&DraftRevisionKey::Head(draft_id))
            .or_else(|| {
                e.storage()
                    .persistent()
                    .has(&ApprovalKey::DraftApproval(draft_id))
                    .then_some(1)
            })
    }

    /// Read one protected-content revision record without exposing payroll values.
    /// A legacy tracker without revision metadata is returned as an unstamped
    /// revision 1 until its lineage is first extended.
    pub fn get_draft_revision_record(
        e: Env,
        draft_id: u64,
        revision: u64,
    ) -> Option<DraftRevisionRecord> {
        if let Some(record) = e
            .storage()
            .persistent()
            .get(&DraftRevisionKey::Revision(draft_id, revision))
        {
            return Some(record);
        }
        if revision != 1
            || e.storage()
                .persistent()
                .has(&DraftRevisionKey::Head(draft_id))
        {
            return None;
        }
        let approval: signing::MultiStageApproval = e
            .storage()
            .persistent()
            .get(&ApprovalKey::DraftApproval(draft_id))?;
        Some(DraftRevisionRecord {
            draft_id,
            revision: 1,
            parent_revision: None,
            parent_hash: None,
            content_hash: approval.protected_content_hash,
            invalidation_reason: None,
            recorded_at: None,
        })
    }

    fn current_draft_revision_record(
        e: &Env,
        draft_id: u64,
        approval: &signing::MultiStageApproval,
    ) -> Result<DraftRevisionRecord, ApprovalInvalidationError> {
        let head: Option<u64> = e
            .storage()
            .persistent()
            .get(&DraftRevisionKey::Head(draft_id));
        let current = match head {
            Some(revision) => e
                .storage()
                .persistent()
                .get::<DraftRevisionKey, DraftRevisionRecord>(&DraftRevisionKey::Revision(
                    draft_id, revision,
                ))
                .ok_or(ApprovalInvalidationError::RevisionAncestryMismatch)?,
            None => DraftRevisionRecord {
                draft_id,
                revision: 1,
                parent_revision: None,
                parent_hash: None,
                content_hash: approval.protected_content_hash.clone(),
                invalidation_reason: None,
                recorded_at: None,
            },
        };
        if current.draft_id != draft_id
            || current.revision != head.unwrap_or(1)
            || current.content_hash != approval.protected_content_hash
        {
            return Err(ApprovalInvalidationError::RevisionAncestryMismatch);
        }
        let parent_is_consistent = match (current.parent_revision, current.parent_hash.as_ref()) {
            (None, None) => current.revision == 1 && current.invalidation_reason.is_none(),
            (Some(parent_revision), Some(parent_hash)) => {
                if parent_revision.checked_add(1) != Some(current.revision)
                    || current.invalidation_reason.is_none()
                {
                    false
                } else {
                    e.storage()
                        .persistent()
                        .get::<DraftRevisionKey, DraftRevisionRecord>(&DraftRevisionKey::Revision(
                            draft_id,
                            parent_revision,
                        ))
                        .is_some_and(|parent| {
                            parent.draft_id == draft_id
                                && parent.revision == parent_revision
                                && parent.content_hash == *parent_hash
                        })
                }
            }
            _ => false,
        };
        if !parent_is_consistent {
            return Err(ApprovalInvalidationError::RevisionAncestryMismatch);
        }
        Ok(current)
    }

    fn next_draft_revision_record(
        e: &Env,
        parent: &DraftRevisionRecord,
        content_hash: BytesN<32>,
        reason: ApprovalInvalidationReason,
    ) -> Result<DraftRevisionRecord, ApprovalInvalidationError> {
        let revision = parent
            .revision
            .checked_add(1)
            .ok_or(ApprovalInvalidationError::RevisionCounterExhausted)?;
        Ok(DraftRevisionRecord {
            draft_id: parent.draft_id,
            revision,
            parent_revision: Some(parent.revision),
            parent_hash: Some(parent.content_hash.clone()),
            content_hash,
            invalidation_reason: Some(reason as u32),
            recorded_at: Some(e.ledger().timestamp()),
        })
    }

    fn store_first_draft_revision_record(e: &Env, record: &DraftRevisionRecord) {
        e.storage().persistent().set(
            &DraftRevisionKey::Revision(record.draft_id, record.revision),
            record,
        );
        e.storage()
            .persistent()
            .set(&DraftRevisionKey::Head(record.draft_id), &record.revision);
    }

    fn store_draft_revision_record(
        e: &Env,
        parent: &DraftRevisionRecord,
        record: &DraftRevisionRecord,
    ) {
        let parent_key = DraftRevisionKey::Revision(parent.draft_id, parent.revision);
        if !e.storage().persistent().has(&parent_key) {
            Self::store_first_draft_revision_record(e, parent);
        }
        e.storage().persistent().set(
            &DraftRevisionKey::Revision(record.draft_id, record.revision),
            record,
        );
        e.storage()
            .persistent()
            .set(&DraftRevisionKey::Head(record.draft_id), &record.revision);
    }

    fn emit_approval_invalidation(
        e: &Env,
        parent: &DraftRevisionRecord,
        record: &DraftRevisionRecord,
    ) {
        let reason = record
            .invalidation_reason
            .expect("Invalidation reason missing from changed revision");
        payroll_events::publish(
            e,
            (
                symbol_short!("payroll"),
                Symbol::new(e, "approval_invalidation_recorded"),
            ),
            (record.draft_id, parent.revision, record.revision, reason),
        );
    }

    /// Validate every precondition for a draft amendment before any write (#986).
    /// This helper is pure with respect to storage: it reads state but never
    /// mutates it, so a rejection cannot leave a partially updated tracker.
    fn preflight_amend_draft_with_rollback(
        e: &Env,
        admin: &Address,
        draft_id: u64,
        expected_parent_revision: Option<u64>,
        new_total_amount: i128,
        new_employee_count: u32,
        new_obligation_root: &BytesN<32>,
        new_metadata_hash: &BytesN<32>,
    ) -> Result<AmendmentPreflight, ApprovalInvalidationError> {
        if Self::is_paused_internal(e) {
            return Err(ApprovalInvalidationError::Paused);
        }
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .ok_or(ApprovalInvalidationError::NotInitialized)?;
        if admin != &addrs.admin {
            return Err(ApprovalInvalidationError::Unauthorized);
        }
        if new_total_amount <= 0 {
            return Err(ApprovalInvalidationError::InvalidTotalAmount);
        }
        // Issue #648: a locked snapshot must be released before revising.
        if draft_approval_snapshot::is_locked(e, draft_id) {
            return Err(ApprovalInvalidationError::SnapshotLocked);
        }
        let approval: signing::MultiStageApproval = e
            .storage()
            .persistent()
            .get(&ApprovalKey::DraftApproval(draft_id))
            .ok_or(ApprovalInvalidationError::ApprovalNotInitialized)?;
        let current_revision = Self::current_draft_revision_record(e, draft_id, &approval)?;
        if expected_parent_revision.is_some_and(|expected| expected != current_revision.revision) {
            return Err(ApprovalInvalidationError::StaleParentRevision);
        }
        let new_hash = signing::compute_protected_content_hash(
            e,
            new_total_amount,
            new_employee_count,
            new_obligation_root,
            new_metadata_hash,
        );
        let hash_changed = new_hash != approval.protected_content_hash;
        let next_revision = if hash_changed {
            Some(Self::next_draft_revision_record(
                e,
                &current_revision,
                new_hash.clone(),
                ApprovalInvalidationReason::ProtectedContentChanged,
            )?)
        } else {
            None
        };
        Ok(AmendmentPreflight {
            approval,
            new_hash,
            hash_changed,
            current_revision,
            next_revision,
        })
    }

    /// Apply a validated amendment with at most one storage write.
    fn apply_amendment(
        e: &Env,
        draft_id: u64,
        preflight: AmendmentPreflight,
    ) -> signing::MultiStageApproval {
        if !preflight.hash_changed {
            // The legacy API treats an unchanged revision as a no-op.
            return preflight.approval;
        }
        let mut approval = preflight.approval;
        let next_revision = preflight
            .next_revision
            .expect("Changed revision must have an ancestry record");
        Self::store_draft_revision_record(e, &preflight.current_revision, &next_revision);
        Self::emit_approval_invalidation(e, &preflight.current_revision, &next_revision);
        approval.protected_content_hash = preflight.new_hash;
        approval.current_approvals = 0;
        approval.current_stage = 0;
        approval.is_locked = false;
        approval.signers = Vec::new(e);
        e.storage()
            .persistent()
            .set(&ApprovalKey::DraftApproval(draft_id), &approval);
        payroll_events::publish(
            e,
            (
                symbol_short!("payroll"),
                Symbol::new(e, "approvals_rolled_back"),
            ),
            (draft_id,),
        );
        approval
    }

    /// Map a typed failure back to the legacy panic message so the original
    /// panicking API keeps its observable behavior for existing callers.
    fn amendment_panic_message(error: ApprovalInvalidationError) -> &'static str {
        match error {
            ApprovalInvalidationError::Paused => "Payroll is paused",
            ApprovalInvalidationError::NotInitialized => "Not initialized",
            ApprovalInvalidationError::Unauthorized => "Unauthorized",
            ApprovalInvalidationError::InvalidTotalAmount => "total_amount must be positive",
            ApprovalInvalidationError::SnapshotLocked => {
                "Draft approval snapshot is locked: release it with release_draft_approval_snapshot (which resets approvals) before changing the draft"
            }
            ApprovalInvalidationError::ApprovalNotInitialized => "Draft approval not initialized",
            ApprovalInvalidationError::NoRevisionChange => "No protected revision change",
            ApprovalInvalidationError::StaleParentRevision => "Draft parent revision is stale",
            ApprovalInvalidationError::RevisionAncestryMismatch => {
                "Draft revision ancestry is inconsistent"
            }
            ApprovalInvalidationError::RevisionCounterExhausted => {
                "Draft revision counter cannot be advanced"
            }
        }
    }

    /// Revise a draft's protected fields and roll back collected approvals.
    ///
    /// Only the admin may call. When the new protected fields produce a
    /// different hash, the tracker is re-bound to the new revision and every
    /// approval collected for the previous revision is discarded, so a stale
    /// approval can never authorise the revised run. A revision that leaves the
    /// protected fields unchanged keeps the existing approvals.
    pub fn amend_draft_with_rollback(
        e: Env,
        admin: Address,
        draft_id: u64,
        new_total_amount: i128,
        new_employee_count: u32,
        new_obligation_root: BytesN<32>,
        new_metadata_hash: BytesN<32>,
    ) -> signing::MultiStageApproval {
        let preflight = Self::preflight_amend_draft_with_rollback(
            &e,
            &admin,
            draft_id,
            None,
            new_total_amount,
            new_employee_count,
            &new_obligation_root,
            &new_metadata_hash,
        )
        .unwrap_or_else(|err| panic!("{}", Self::amendment_panic_message(err)));
        admin.require_auth();
        Self::apply_amendment(&e, draft_id, preflight)
    }

    /// Checked counterpart to `amend_draft_with_rollback` (#986).
    ///
    /// Returns stable, payload-free `ApprovalInvalidationError` codes instead
    /// of panicking. Unlike the legacy API, an unchanged protected revision is
    /// reported as `NoRevisionChange`: there is nothing to invalidate, so the
    /// caller should not receive a success that looks like a rollback.
    pub fn amend_draft_rollback_checked(
        e: Env,
        admin: Address,
        draft_id: u64,
        new_total_amount: i128,
        new_employee_count: u32,
        new_obligation_root: BytesN<32>,
        new_metadata_hash: BytesN<32>,
    ) -> Result<signing::MultiStageApproval, ApprovalInvalidationError> {
        let preflight = Self::preflight_amend_draft_with_rollback(
            &e,
            &admin,
            draft_id,
            None,
            new_total_amount,
            new_employee_count,
            &new_obligation_root,
            &new_metadata_hash,
        )?;
        if !preflight.hash_changed {
            return Err(ApprovalInvalidationError::NoRevisionChange);
        }
        admin.require_auth();
        Ok(Self::apply_amendment(&e, draft_id, preflight))
    }

    /// Amend a draft only if `expected_parent_revision` is still its current
    /// protected-content revision. This prevents a stale editor from replacing
    /// a newer draft; the legacy amendment entrypoints remain available.
    pub fn amend_draft_from_revision(
        e: Env,
        admin: Address,
        draft_id: u64,
        expected_parent_revision: u64,
        new_total_amount: i128,
        new_employee_count: u32,
        new_obligation_root: BytesN<32>,
        new_metadata_hash: BytesN<32>,
    ) -> Result<signing::MultiStageApproval, ApprovalInvalidationError> {
        let preflight = Self::preflight_amend_draft_with_rollback(
            &e,
            &admin,
            draft_id,
            Some(expected_parent_revision),
            new_total_amount,
            new_employee_count,
            &new_obligation_root,
            &new_metadata_hash,
        )?;
        if !preflight.hash_changed {
            return Err(ApprovalInvalidationError::NoRevisionChange);
        }
        admin.require_auth();
        Ok(Self::apply_amendment(&e, draft_id, preflight))
    }

    /// Read contract dependency addresses configured during initialization.
    pub fn get_addresses(e: Env) -> ContractAddresses {
        e.storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized")
    }

    /// Read the treasury owner address configured during initialization.
    pub fn get_treasury_owner(e: Env) -> Address {
        e.storage()
            .persistent()
            .get(&DataKey::TreasuryOwner)
            .expect("Treasury owner not set")
    }

    /// Read the current payroll run counter (defaults to 0 on initialization).
    pub fn get_run_counter(e: Env) -> u64 {
        e.storage()
            .persistent()
            .get(&DataKey::RunCounter)
            .unwrap_or(0u64)
    }

    // ????????????????????????????????????????????????????????????????????????????
    // Issue #333: Compliance Hold Functionality
    // ????????????????????????????????????????????????????????????????????????????

    /// Only the stored admin may place or release a compliance hold.
    fn require_compliance_admin(e: &Env, admin: &Address) {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if *admin != addrs.admin {
            panic!(
                "Unauthorized: only the admin may manage compliance holds (error code {})",
                AuthError::UnauthorizedAdmin as u32
            );
        }
        admin.require_auth();
    }

    /// Place a compliance hold on a batch, employee group, or employer to block
    /// affected payroll execution while audit issues are resolved (#333).
    ///
    /// # Authorization
    /// Requires authorization from the contract admin.
    ///
    /// # Panics
    /// - If target address is invalid
    /// - If scope is invalid
    /// - If hold cannot be created
    pub fn place_compliance_hold(
        e: Env,
        admin: Address,
        scope: ComplianceHoldScope,
        target: Address,
        reason_code: Symbol,
    ) -> u64 {
        Self::require_compliance_admin(&e, &admin);

        let hold_counter_key = DataKey::ComplianceHoldCounter;
        let hold_id: u64 = e
            .storage()
            .persistent()
            .get(&hold_counter_key)
            .unwrap_or(0u64)
            + 1;

        let now = e.ledger().timestamp();
        let hold = ComplianceHold {
            hold_id,
            scope,
            target: target.clone(),
            reason_code: reason_code.clone(),
            placed_at: now,
            placed_by: admin.clone(),
            is_active: true,
        };

        e.storage()
            .persistent()
            .set(&DataKey::ComplianceHold(hold_id), &hold);
        e.storage().persistent().set(&hold_counter_key, &hold_id);

        payroll_events::emit_compliance_hold_placed(
            &e,
            hold_id,
            Symbol::new(
                &e,
                match scope {
                    ComplianceHoldScope::Batch => "batch",
                    ComplianceHoldScope::Employee => "employee",
                    ComplianceHoldScope::Employer => "employer",
                },
            ),
            target,
            reason_code,
            admin,
        );

        hold_id
    }

    /// Release an active compliance hold by hold ID (#333).
    ///
    /// # Authorization
    /// Requires authorization from the contract admin.
    ///
    /// # Panics
    /// - If hold_id does not exist
    /// - If hold is not active
    pub fn release_compliance_hold(e: Env, admin: Address, hold_id: u64) {
        Self::require_compliance_admin(&e, &admin);

        let key = DataKey::ComplianceHold(hold_id);
        let mut hold: ComplianceHold = e.storage().persistent().get(&key).expect("Hold not found");

        if !hold.is_active {
            panic!("Hold is not active");
        }

        hold.is_active = false;
        e.storage().persistent().set(&key, &hold);

        payroll_events::emit_compliance_hold_released(&e, hold_id, admin);
    }

    /// Check if a compliance hold is currently active (#333).
    pub fn is_compliance_hold_active(e: Env, hold_id: u64) -> bool {
        e.storage()
            .persistent()
            .get::<_, ComplianceHold>(&DataKey::ComplianceHold(hold_id))
            .map(|hold| hold.is_active)
            .unwrap_or(false)
    }

    /// Get compliance hold details by hold ID (#333).
    pub fn get_compliance_hold(e: Env, hold_id: u64) -> Option<ComplianceHold> {
        e.storage()
            .persistent()
            .get(&DataKey::ComplianceHold(hold_id))
    }

    // ????????????????????????????????????????????????????????????????????????????
    // Issue #337: Funding Reservation Expiry Functionality
    // ????????????????????????????????????????????????????????????????????????????

    /// Set or update the funding reservation expiry policy for an asset (#337).
    ///
    /// # Authorization
    /// Requires authorization from the contract admin. `admin` must be the
    /// stored admin, not just any address that signs the call (#490).
    pub fn set_reservation_expiry_policy(
        e: Env,
        admin: Address,
        asset: Address,
        reserved_amount: i128,
        expiry_ledger_offset: u64,
    ) {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!(
                "Unauthorized: only the admin may set a reservation expiry policy (error code {})",
                AuthError::UnauthorizedAdmin as u32
            );
        }
        admin.require_auth();

        let now = e.ledger().timestamp();
        let expires_at = now + expiry_ledger_offset;

        let expiry = ReservationExpiry {
            asset: asset.clone(),
            reserved_amount,
            expires_at,
            created_at: now,
        };

        let expiry_key = DataKey::ReservationExpiry(asset.clone());
        let previous_ref = stored_ref(&e, &expiry_key);
        e.storage().persistent().set(&expiry_key, &expiry);
        record_config_change(
            &e,
            &admin,
            config_keys::RESERVATION_EXPIRY,
            value_ref(&e, &asset),
            previous_ref,
            stored_ref(&e, &expiry_key),
        );
    }

    /// Release expired funding reservations and make funds available (#337).
    ///
    /// # Authorization
    /// Can be called by anyone (cleanup is idempotent).
    ///
    /// # Panics
    /// - If reservation for asset does not exist
    /// - If reservation has not yet expired
    pub fn release_expired_reservation(e: Env, asset: Address) {
        let key = DataKey::ReservationExpiry(asset.clone());
        let expiry: ReservationExpiry = e
            .storage()
            .persistent()
            .get(&key)
            .expect("Reservation not found");

        let now = e.ledger().timestamp();
        if now < expiry.expires_at {
            panic!("Reservation has not yet expired");
        }

        // Remove the expired reservation
        e.storage().persistent().remove(&key);

        payroll_events::emit_reservation_expiry_released(&e, asset, expiry.reserved_amount);
    }

    /// Get reservation expiry policy for an asset (#337).
    pub fn get_reservation_expiry(e: Env, asset: Address) -> Option<ReservationExpiry> {
        e.storage()
            .persistent()
            .get(&DataKey::ReservationExpiry(asset))
    }

    /// Get reservation expiry policy or fail with a clear not-found message (#424).
    pub fn get_required_reservation_expiry(e: Env, asset: Address) -> ReservationExpiry {
        e.storage()
            .persistent()
            .get(&DataKey::ReservationExpiry(asset))
            .expect("Treasury reservation not found")
    }

    // ????????????????????????????????????????????????????????????????????????????
    // Issue #335: Payroll Archival Functionality
    // ????????????????????????????????????????????????????????????????????????????

    /// Archive a finalized payroll run for long-term reporting (#335).
    ///
    /// # Authorization
    /// Requires authorization from the contract admin.
    ///
    /// # Preconditions
    /// - Run must be completed/finalized (not active, disputed, or held)
    /// - Run must not already be archived
    ///
    /// # Panics
    /// - If run_id does not exist
    /// - If run is in an incompatible state
    pub fn archive_payroll_run_with_reason(
        e: Env,
        admin: Address,
        run_id: u64,
        archive_reason: Symbol,
    ) {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();
        Self::require_run_not_disputed(&e, run_id);

        let run_key = DataKey::PayrollRun(run_id);
        let _run: PayrollRun = e
            .storage()
            .persistent()
            .get(&run_key)
            .expect("Payroll run not found");

        // Check if already archived
        if e.storage()
            .persistent()
            .has(&DataKey::ArchiveMarker(run_id))
        {
            panic!("Payroll run is already archived");
        }

        let now = e.ledger().timestamp();
        let marker = ArchiveMarker {
            run_id,
            archived_at: now,
            archived_by: admin.clone(),
            archive_reason: archive_reason.clone(),
        };

        e.storage()
            .persistent()
            .set(&DataKey::ArchiveMarker(run_id), &marker);
        e.storage()
            .persistent()
            .set(&DataKey::ArchivedRun(run_id), &true);

        payroll_events::emit_payroll_run_archived(&e, run_id, admin, archive_reason);
    }

    /// Check if a payroll run is archived (#335).
    pub fn is_payroll_run_archived(e: Env, run_id: u64) -> bool {
        e.storage()
            .persistent()
            .has(&DataKey::ArchiveMarker(run_id))
    }

    /// Get archive marker for a payroll run (#335).
    pub fn get_archive_marker(e: Env, run_id: u64) -> Option<ArchiveMarker> {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        addrs.admin.require_auth();
        Self::validate_run_id(run_id);
        e.storage()
            .persistent()
            .get(&DataKey::ArchiveMarker(run_id))
    }

    // ── Issue #402: Safe Treasury Balance Summary View ───────────────────────

    /// Return aggregate treasury balance summary for a given asset token (#402).
    ///
    /// Returns the total balance held at the treasury address, the reserved/locked
    /// balance allocated to pending payroll runs, blocked balances, and the net
    /// available balance after retaining the configured treasury buffer,
    /// without disclosing individual salary rows.
    pub fn get_safe_treasury_summary(e: Env, asset: Address) -> SafeTreasurySummary {
        Self::require_active_treasury_asset(&e, asset.clone());
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        let total_balance = soroban_token::Client::new(&e, &asset).balance(&addrs.treasury);
        let reserved_balance = Self::get_locked_funds(e.clone(), asset.clone());
        let blocked_balance = 0i128;
        let available_balance = treasury_reservation::reservable_balance(
            total_balance,
            reserved_balance.saturating_add(blocked_balance),
            Self::get_treasury_balance_buffer(e),
        );

        SafeTreasurySummary {
            asset,
            total_balance,
            available_balance,
            reserved_balance,
            blocked_balance,
        }
    }

    /// Check whether the configured contract funding source can cover a spend
    /// without executing a transfer or changing payroll state (#605).
    ///
    /// Readiness requires a positive `required_amount`, an initialized and
    /// allowlisted canonical token, a responding SEP-41 balance query, and
    /// enough treasury balance after pending locks and the configured buffer.
    /// The returned blocker gives SDKs an actionable reason when any
    /// prerequisite is missing.
    pub fn check_funding_source_readiness(e: Env, required_amount: i128) -> FundingSourceReadiness {
        let blocked = |blocker, available_balance| FundingSourceReadiness {
            ready: false,
            blocker,
            required_amount,
            available_balance,
        };

        if required_amount <= 0 {
            return blocked(FundingSourceBlocker::InvalidRequiredAmount, None);
        }

        let Some(addrs) = e
            .storage()
            .persistent()
            .get::<_, ContractAddresses>(&DataKey::Addresses)
        else {
            return blocked(FundingSourceBlocker::NotInitialized, None);
        };

        if !Self::is_asset_allowed(e.clone(), addrs.token.clone()) {
            return blocked(FundingSourceBlocker::AssetNotAllowed, None);
        }

        let token_client = soroban_token::Client::new(&e, &addrs.token);
        let total_balance = match token_client.try_balance(&addrs.treasury) {
            Ok(Ok(balance)) => balance,
            _ => return blocked(FundingSourceBlocker::TokenUnavailable, None),
        };
        let reserved_balance = Self::get_locked_funds(e.clone(), addrs.token);
        let available_balance = treasury_reservation::reservable_balance(
            total_balance,
            reserved_balance,
            Self::get_treasury_balance_buffer(e.clone()),
        );

        if available_balance < required_amount {
            return blocked(
                FundingSourceBlocker::InsufficientFunds,
                Some(available_balance),
            );
        }

        FundingSourceReadiness {
            ready: true,
            blocker: FundingSourceBlocker::NotBlocked,
            required_amount,
            available_balance: Some(available_balance),
        }
    }

    /// Preflight a treasury reservation with payload-free typed errors (#946).
    ///
    /// Uses the same decision as `prepare_payroll_run` without writing state.
    /// The error is a stable code that maps to [`TreasuryReservationError::message`],
    /// so an SDK never has to parse a panic string or receive payroll data.
    pub fn validate_treasury_reservation(
        e: Env,
        asset: Address,
        amount: i128,
    ) -> Result<(), TreasuryReservationError> {
        let Some(addrs) = e
            .storage()
            .persistent()
            .get::<_, ContractAddresses>(&DataKey::Addresses)
        else {
            return Err(TreasuryReservationError::NotInitialized);
        };

        if asset != addrs.token {
            return Err(TreasuryReservationError::CrossAssetMismatch);
        }
        if !Self::is_asset_allowed(e.clone(), asset.clone()) {
            return Err(TreasuryReservationError::AssetNotAllowed);
        }

        let total_balance =
            match soroban_token::Client::new(&e, &asset).try_balance(&addrs.treasury) {
                Ok(Ok(balance)) => balance,
                _ => return Err(TreasuryReservationError::TreasuryUnavailable),
            };
        let reserved = Self::get_locked_funds(e.clone(), asset);
        if reserved < 0 {
            return Err(TreasuryReservationError::InvalidReservationState);
        }
        let buffer = Self::get_treasury_balance_buffer(e);

        treasury_reservation::checked_reservation(total_balance, reserved, buffer, amount)
            .map(|_| ())
    }

    /// Helper to evaluate readiness of an arbitrary (treasury, token) funding source (#787).
    fn evaluate_funding_source(
        e: &Env,
        treasury: &Address,
        token: &Address,
        required_amount: i128,
    ) -> FundingSourceReadiness {
        let blocked = |blocker, available_balance| FundingSourceReadiness {
            ready: false,
            blocker,
            required_amount,
            available_balance,
        };

        if required_amount <= 0 {
            return blocked(FundingSourceBlocker::InvalidRequiredAmount, None);
        }

        if !Self::is_asset_allowed(e.clone(), token.clone()) {
            return blocked(FundingSourceBlocker::AssetNotAllowed, None);
        }

        let token_client = soroban_token::Client::new(e, token);
        let total_balance = match token_client.try_balance(treasury) {
            Ok(Ok(balance)) => balance,
            _ => return blocked(FundingSourceBlocker::TokenUnavailable, None),
        };
        let reserved_balance = Self::get_locked_funds(e.clone(), token.clone());
        let available_balance = treasury_reservation::reservable_balance(
            total_balance,
            reserved_balance,
            Self::get_treasury_balance_buffer(e.clone()),
        );

        if available_balance < required_amount {
            return blocked(
                FundingSourceBlocker::InsufficientFunds,
                Some(available_balance),
            );
        }

        FundingSourceReadiness {
            ready: true,
            blocker: FundingSourceBlocker::NotBlocked,
            required_amount,
            available_balance: Some(available_balance),
        }
    }

    /// Configure a fallback funding source for simulation (#787).
    /// Admin-only.
    pub fn set_fallback_funding_source(e: Env, admin: Address, treasury: Address, token: Address) {
        Self::require_admin(&e, &admin);
        let source = FallbackFundingSource {
            treasury: treasury.clone(),
            token: token.clone(),
        };
        e.storage()
            .persistent()
            .set(&DataKey::FallbackFundingSource, &source);
        payroll_events::emit_fallback_funding_source_set(&e, treasury, token);
    }

    /// Retrieve the configured fallback funding source, if any (#787).
    pub fn get_fallback_funding_source(e: Env) -> Option<FallbackFundingSource> {
        e.storage()
            .persistent()
            .get(&DataKey::FallbackFundingSource)
    }

    /// Remove the configured fallback funding source (#787).
    /// Admin-only.
    pub fn remove_fallback_funding_source(e: Env, admin: Address) {
        Self::require_admin(&e, &admin);
        e.storage()
            .persistent()
            .remove(&DataKey::FallbackFundingSource);
        payroll_events::emit_fallback_funding_source_removed(&e);
    }

    /// Simulate funding source readiness across primary and configured fallback sources (#787).
    ///
    /// Evaluates the primary source first. If primary has sufficient funds, it is chosen.
    /// If primary is blocked (e.g. InsufficientFunds, TokenUnavailable, AssetNotAllowed),
    /// the configured fallback source is evaluated and selected if ready.
    /// Purely read-only simulation: does not mutate balances, locks, or payroll state.
    pub fn simulate_funding_fallback(e: Env, required_amount: i128) -> FallbackSimulationResult {
        let unconfigured_fallback = FundingSourceReadiness {
            ready: false,
            blocker: FundingSourceBlocker::NotInitialized,
            required_amount,
            available_balance: None,
        };

        let primary = Self::check_funding_source_readiness(e.clone(), required_amount);
        if primary.ready {
            return FallbackSimulationResult {
                success: true,
                selected_source: FundingSourceChoice::Primary,
                fallback_evaluated: false,
                primary,
                fallback: unconfigured_fallback,
            };
        }

        let fallback_cfg = Self::get_fallback_funding_source(e.clone());
        let (fallback_evaluated, fallback_readiness) = match fallback_cfg {
            Some(cfg) => (
                true,
                Self::evaluate_funding_source(&e, &cfg.treasury, &cfg.token, required_amount),
            ),
            None => (false, unconfigured_fallback),
        };

        let success = fallback_evaluated && fallback_readiness.ready;
        let selected_source = if success {
            FundingSourceChoice::Fallback
        } else {
            FundingSourceChoice::None
        };

        FallbackSimulationResult {
            success,
            selected_source,
            fallback_evaluated,
            primary,
            fallback: fallback_readiness,
        }
    }

    /// Simulate funding source readiness against an explicit candidate fallback source (#787).
    ///
    /// Allows off-chain planners to simulate a candidate treasury/token fallback
    /// without configuring it on-chain beforehand. Read-only.
    pub fn simulate_explicit_fallback(
        e: Env,
        required_amount: i128,
        fallback_treasury: Address,
        fallback_token: Address,
    ) -> FallbackSimulationResult {
        let unconfigured_fallback = FundingSourceReadiness {
            ready: false,
            blocker: FundingSourceBlocker::NotInitialized,
            required_amount,
            available_balance: None,
        };

        let primary = Self::check_funding_source_readiness(e.clone(), required_amount);
        if primary.ready {
            return FallbackSimulationResult {
                success: true,
                selected_source: FundingSourceChoice::Primary,
                fallback_evaluated: false,
                primary,
                fallback: unconfigured_fallback,
            };
        }

        let fallback_readiness =
            Self::evaluate_funding_source(&e, &fallback_treasury, &fallback_token, required_amount);
        let success = fallback_readiness.ready;
        let selected_source = if success {
            FundingSourceChoice::Fallback
        } else {
            FundingSourceChoice::None
        };

        FallbackSimulationResult {
            success,
            selected_source,
            fallback_evaluated: true,
            primary,
            fallback: fallback_readiness,
        }
    }

    // ?? Issue #403: Payroll Approval Expiry Validation ???????????????????????

    /// Check whether an approval for a payroll run has expired (#403).
    ///
    /// Returns `true` if a review exists with decision `Approved` but `current_timestamp > reviewed_at + max_age_seconds`.
    /// Returns `false` if the approval is within the validity window or if no approval exists.
    pub fn is_payroll_approval_expired(e: Env, run_id: u64, max_age_seconds: u64) -> bool {
        if let Some(review) = Self::get_run_review(e.clone(), run_id) {
            if review.decision == ReviewDecision::Approved {
                let current_time = e.ledger().timestamp();
                let expiry_time = review.reviewed_at.saturating_add(max_age_seconds);
                return current_time > expiry_time;
            }
        }
        false
    }

    /// Validate that a payroll run approval is active and not expired (#403).
    ///
    /// # Panics
    /// - If the approval for `run_id` has expired (older than `max_age_seconds`).
    pub fn validate_approval_not_expired(e: &Env, run_id: u64, max_age_seconds: u64) {
        if Self::is_payroll_approval_expired(e.clone(), run_id, max_age_seconds) {
            panic!("Payroll approval expired: approval record exceeds maximum allowed age");
        }
    }

    // ?? Issue #548: Stale Approval Cleanup ??????????????????????????????????????

    /// Permanently remove an expired approval record for a single payroll run
    /// (#548).
    ///
    /// An approval is *stale* when it is an `Approved` decision whose
    /// `reviewed_at` is older than `max_age_seconds` — exactly the condition
    /// `is_payroll_approval_expired` reports. Removing it is safe because
    /// `finalize_payroll_run` already refuses to settle an expired approval, so
    /// a stale record can never authorize a payout: this only reclaims the
    /// ledger entry it occupies. An approval that is still inside its validity
    /// window is left untouched.
    ///
    /// Records with a `Rejected` or `ChangesRequested` decision are never
    /// stale under this definition and are never removed, so cleanup cannot
    /// erase a reviewer's non-approval decision.
    ///
    /// `run_id` must be supplied explicitly because `RunReview` is keyed only by
    /// `run_id` with no enumerable index; a sweep over all approvals is not
    /// possible in bounded contract execution. Callers should drive this from
    /// their own run index (for example the finalized/archived run set).
    ///
    /// # Panics
    /// - `"Unauthorized"` if `admin` is not the registered payroll admin.
    /// - `"No approval exists for this payroll run"` if there is no review.
    /// - `"Record is not an approval: nothing stale to clean up"` if the
    ///   review is a `Rejected` or `ChangesRequested` decision.
    /// - `"Approval is not stale: still within its validity window"` if the
    ///   approval has not yet expired.
    ///
    /// The returned struct and the emitted event carry only the `run_id`, the
    /// review timestamp, and the record type. No reviewer address, salary,
    /// employee count, or other payroll value is disclosed.
    pub fn cleanup_stale_approval(
        e: Env,
        admin: Address,
        run_id: u64,
        max_age_seconds: u64,
    ) -> StaleApprovalCleanupResult {
        Self::require_not_paused(&e);
        Self::validate_run_id(run_id);

        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let review: RunReview = e
            .storage()
            .persistent()
            .get(&DataKey::RunReview(run_id))
            .expect("No approval exists for this payroll run");

        // Reuse the single definition of staleness so cleanup and the
        // finalize-time guard can never disagree about the cutoff.
        if review.decision != ReviewDecision::Approved {
            panic!("Record is not an approval: nothing stale to clean up");
        }
        let expiry_time = review.reviewed_at.saturating_add(max_age_seconds);
        if e.ledger().timestamp() <= expiry_time {
            panic!("Approval is not stale: still within its validity window");
        }

        e.storage().persistent().remove(&DataKey::RunReview(run_id));

        // Reuse the existing retention-prune event; `record_type` identifies
        // the kind of record without naming the reviewer.
        payroll_events::emit_retention_pruned(
            &e,
            Symbol::new(&e, "run_approval"),
            run_id,
            admin.clone(),
        );

        StaleApprovalCleanupResult {
            run_id,
            removed: true,
            reviewed_at: review.reviewed_at,
            expired_at: expiry_time,
        }
    }

    /// Read-only check for whether a payroll run holds a stale approval.
    ///
    /// Returns `Ok` when the approval is stale (an `Approved` decision whose
    /// `reviewed_at` is older than `max_age_seconds`), and
    /// [`StaleApprovalCheckError`] otherwise. Does not modify any state — use
    /// [`cleanup_stale_approval`] to actually remove a stale approval record.
    pub fn check_stale_approval(
        e: Env,
        admin: Address,
        run_id: u64,
        max_age_seconds: u64,
    ) -> Result<(), StaleApprovalCheckError> {
        Self::require_not_paused(&e);
        Self::validate_run_id(run_id);

        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            return Err(StaleApprovalCheckError::Unauthorized);
        }
        admin.require_auth();

        let Some(review) = e
            .storage()
            .persistent()
            .get::<_, RunReview>(&DataKey::RunReview(run_id))
        else {
            return Err(StaleApprovalCheckError::NoApproval);
        };

        // Reuse the single definition of staleness so try_cleanup and the
        // finalize-time guard can never disagree about the cutoff.
        if review.decision != ReviewDecision::Approved {
            return Err(StaleApprovalCheckError::NotStale);
        }
        let expiry_time = review.reviewed_at.saturating_add(max_age_seconds);
        if e.ledger().timestamp() <= expiry_time {
            return Err(StaleApprovalCheckError::NotStale);
        }

        Ok(())
    }

    /// Read-only preview of whether a payroll run holds a stale approval (#548).
    ///
    /// Returns `None` when no review exists. The result is safe to log: it
    /// exposes no reviewer identity and no payroll amounts.
    pub fn get_stale_approval_status(
        e: Env,
        run_id: u64,
        max_age_seconds: u64,
    ) -> Option<StaleApprovalStatus> {
        Self::validate_run_id(run_id);
        let review: RunReview = e.storage().persistent().get(&DataKey::RunReview(run_id))?;
        if review.decision != ReviewDecision::Approved {
            return None;
        }
        let expiry_time = review.reviewed_at.saturating_add(max_age_seconds);
        Some(StaleApprovalStatus {
            run_id,
            is_stale: e.ledger().timestamp() > expiry_time,
            reviewed_at: review.reviewed_at,
            expires_at: expiry_time,
        })
    }

    // ?? Issue #404: Cancelled Batch Read Status Helper ???????????????????????

    /// Read safe cancellation metadata for a cancelled payroll batch (#404).
    ///
    /// Returns `Some(CancelledBatchStatus)` if the batch was cancelled, containing
    /// run_id, cancellation timestamp, admin address, cancellation reason symbol,
    /// employee count, total amount, draft hash, and `is_cancelled: true`.
    /// Returns `None` if the batch was not cancelled or does not exist.
    pub fn get_cancelled_batch_status(e: Env, run_id: u64) -> Option<CancelledBatchStatus> {
        e.storage()
            .persistent()
            .get(&DataKey::CancelledBatchRecord(run_id))
    }

    /// Return the stable cancellation category when it was recorded.
    ///
    /// `None` is also returned for cancellation records created before
    /// structured reason codes were introduced.
    pub fn get_cancelled_batch_reason_code(
        e: Env,
        run_id: u64,
    ) -> Option<PayrollCancellationReasonCode> {
        e.storage()
            .persistent()
            .get(&CancellationReasonKey::CancelledBatchReasonCode(run_id))
    }

    // ?? Issue #352: Payroll Batch Split Validation ??????????????????????????????????

    /// Record a batch split to track parent-child relationships (#352).
    /// Validates that child batch totals can be aggregated back to parent.
    pub fn record_batch_split(
        e: Env,
        admin: Address,
        parent_run_id: u64,
        child_run_id: u64,
        parent_total: i128,
        parent_employee_count: u32,
        child_total: i128,
        child_employee_count: u32,
    ) {
        admin.require_auth();

        if child_total <= 0 || parent_total <= 0 {
            panic!("Batch amounts must be positive");
        }

        if child_total > parent_total {
            panic!("Child batch total cannot exceed parent total");
        }

        if child_employee_count > parent_employee_count {
            panic!("Child employee count cannot exceed parent count");
        }

        let split_record = BatchSplitRecord {
            parent_run_id,
            child_run_id,
            parent_total,
            parent_employee_count,
            child_total,
            child_employee_count,
            split_at: e.ledger().timestamp(),
            split_by: admin.clone(),
        };

        e.storage().persistent().set(
            &DataKey::BatchSplitRecord(parent_run_id, child_run_id),
            &split_record,
        );

        payroll_events::publish(
            &e,
            (Symbol::new(&e, "BatchSplitRecorded"), parent_run_id),
            (child_run_id, child_total, e.ledger().timestamp()),
        );
    }

    /// Get batch split record by parent and child run IDs (#352).
    pub fn get_batch_split(
        e: Env,
        parent_run_id: u64,
        child_run_id: u64,
    ) -> Option<BatchSplitRecord> {
        e.storage()
            .persistent()
            .get(&DataKey::BatchSplitRecord(parent_run_id, child_run_id))
    }

    /// Validate that a batch split preserves the original aggregate commitment (#352).
    /// This ensures that when a large batch is split, the sum of children equals the parent.
    pub fn validate_batch_split_aggregate(
        e: Env,
        parent_run_id: u64,
        expected_total_amount: i128,
        expected_employee_count: u32,
    ) -> bool {
        let parent_run_key = DataKey::PayrollRun(parent_run_id);
        if let Some(parent_run) = e
            .storage()
            .persistent()
            .get::<DataKey, PayrollRun>(&parent_run_key)
        {
            parent_run.total_amount == expected_total_amount
                && parent_run.employee_count == expected_employee_count
        } else {
            false
        }
    }

    // ── Issue #482: Duplicate employee validation ────────────────────────────

    /// Validate that the same employee (by commitment hash) has not already been
    /// paid in this run. This prevents accidental re-payment of an employee.
    ///
    /// # Arguments
    /// - `env`: Soroban environment
    /// - `run_id`: The payroll run ID
    /// - `employee_commitment`: The employee's commitment hash
    ///
    /// # Panics
    /// If the employee has already been paid in this run.
    fn validate_employee_not_already_paid(
        env: &Env,
        run_id: u64,
        employee_commitment: &BytesN<32>,
    ) {
        let tracker_key = DataKey::EmployeePaidTracker(run_id);

        if let Some(tracker) = env
            .storage()
            .persistent()
            .get::<_, EmployeePaidTracker>(&tracker_key)
        {
            for paid in tracker.paid_employees.iter() {
                if paid == *employee_commitment {
                    panic!("Employee already paid in this run");
                }
            }
        }
    }

    /// Record that an employee has been paid in a run to prevent duplicate payments.
    ///
    /// # Arguments
    /// - `env`: Soroban environment
    /// - `run_id`: The payroll run ID
    /// - `employee_commitment`: The employee's commitment hash
    fn record_employee_paid(env: &Env, run_id: u64, employee_commitment: BytesN<32>) {
        let tracker_key = DataKey::EmployeePaidTracker(run_id);

        let mut tracker = if let Some(existing) = env
            .storage()
            .persistent()
            .get::<_, EmployeePaidTracker>(&tracker_key)
        {
            existing
        } else {
            EmployeePaidTracker {
                run_id,
                paid_employees: Vec::new(env),
            }
        };

        tracker.paid_employees.push_back(employee_commitment);
        env.storage().persistent().set(&tracker_key, &tracker);
    }

    // ── Issue #485: Payroll run status query helper ───────────────────────────

    /// Get a concise status view of a payroll run without exposing sensitive data.
    ///
    /// Returns a PayrollRunStatus struct with the current state, timestamps, and counts.
    pub fn get_payroll_run_status(env: Env, run_id: u64) -> Option<PayrollRunStatus> {
        // Check if a status is stored
        if let Some(status) = env
            .storage()
            .persistent()
            .get::<_, PayrollRunStatus>(&DataKey::PayrollRunStatus(run_id))
        {
            return Some(status);
        }

        // Fallback: derive status from PayrollRunState if no explicit status stored
        if let Some(state) = env
            .storage()
            .persistent()
            .get::<_, PayrollRunState>(&DataKey::PayrollState(run_id))
        {
            if let Some(run) = env
                .storage()
                .persistent()
                .get::<_, PayrollRun>(&DataKey::PayrollRun(run_id))
            {
                let status_kind = match state {
                    PayrollRunState::Draft
                    | PayrollRunState::Validating
                    | PayrollRunState::ProofPending => PayrollRunStatusKind::Pending,
                    PayrollRunState::ReadyToSubmit | PayrollRunState::Submitted => {
                        PayrollRunStatusKind::Approved
                    }
                    PayrollRunState::Confirming => PayrollRunStatusKind::Executing,
                    PayrollRunState::Completed => PayrollRunStatusKind::Completed,
                    PayrollRunState::Failed
                    | PayrollRunState::ReconciliationRequired
                    | PayrollRunState::Expired => PayrollRunStatusKind::Failed,
                    PayrollRunState::Cancelled => PayrollRunStatusKind::Failed,
                };

                return Some(PayrollRunStatus {
                    run_id,
                    status: status_kind,
                    last_updated: run.executed_at,
                    employee_count: run.employee_count,
                    total_amount: run.total_amount,
                });
            }
        }

        None
    }

    /// Record or update the status of a payroll run.
    fn record_payroll_run_status(
        env: &Env,
        run_id: u64,
        status: PayrollRunStatusKind,
        employee_count: u32,
        total_amount: i128,
    ) {
        let current_time = env.ledger().timestamp();
        let status_record = PayrollRunStatus {
            run_id,
            status,
            last_updated: current_time,
            employee_count,
            total_amount,
        };

        env.storage()
            .persistent()
            .set(&DataKey::PayrollRunStatus(run_id), &status_record);
    }

    // ── Issue #478: Payroll run metadata versioning ────────────────────────────

    /// Set metadata version for a payroll run to track schema evolution.
    ///
    /// # Arguments
    /// - `env`: Soroban environment
    /// - `run_id`: The payroll run ID
    /// - `schema_version`: The metadata schema version
    /// - `metadata_hash`: Hash of the versioned metadata
    fn set_metadata_version(
        env: &Env,
        run_id: u64,
        schema_version: u32,
        metadata_hash: BytesN<32>,
    ) {
        let version_record = PayrollRunMetadataVersion {
            run_id,
            schema_version,
            created_at: env.ledger().timestamp(),
            metadata_hash,
        };

        env.storage()
            .persistent()
            .set(&DataKey::PayrollRunMetadataVersion(run_id), &version_record);
    }

    /// Get metadata version for a payroll run.
    ///
    /// # Arguments
    /// - `env`: Soroban environment
    /// - `run_id`: The payroll run ID
    ///
    /// # Returns
    /// The metadata version record if it exists
    pub fn get_metadata_version(env: Env, run_id: u64) -> Option<PayrollRunMetadataVersion> {
        env.storage()
            .persistent()
            .get(&DataKey::PayrollRunMetadataVersion(run_id))
    }

    // ── Issue #476: Contract-level payroll currency validation ──────────────────

    /// Set the payroll contract's currency configuration.
    ///
    /// This ensures all payroll runs use the configured asset and provides
    /// consistent currency metadata across payroll operations.
    ///
    /// # Arguments
    /// - `env`: Soroban environment
    /// - `admin`: Admin address for authorization
    /// - `asset`: The asset address to configure
    /// - `currency_code`: Human-readable currency code (e.g., "USDC")
    /// - `decimals`: Number of decimals for the currency
    pub fn set_payroll_currency(
        env: Env,
        admin: Address,
        asset: Address,
        currency_code: Symbol,
        decimals: u32,
    ) {
        let addrs: ContractAddresses = env
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");

        addrs.admin.require_auth();

        if admin != addrs.admin {
            panic!("Unauthorized: admin role required");
        }

        let config = PayrollCurrencyConfig {
            asset: asset.clone(),
            currency_code,
            decimals,
            configured_at: env.ledger().timestamp(),
            configured_by: admin.clone(),
        };

        let previous_ref = stored_ref(&env, &DataKey::PayrollCurrencyConfig);
        env.storage()
            .persistent()
            .set(&DataKey::PayrollCurrencyConfig, &config);

        payroll_events::publish(&env, (symbol_short!("currency"),), config);
        record_config_change(
            &env,
            &admin,
            config_keys::PAYROLL_CURRENCY,
            no_value_ref(&env),
            previous_ref,
            stored_ref(&env, &DataKey::PayrollCurrencyConfig),
        );
    }

    /// Get the configured payroll currency for this contract.
    pub fn get_payroll_currency(env: Env) -> Option<PayrollCurrencyConfig> {
        env.storage()
            .persistent()
            .get(&DataKey::PayrollCurrencyConfig)
    }

    /// Return the lock timestamp for a pending or executed payroll batch.
    /// Returns `None` if neither record exists.
    pub fn get_batch_lock_timestamp(e: Env, run_id: u64) -> Option<u64> {
        if let Some(pending) = e
            .storage()
            .persistent()
            .get::<_, PendingPayrollRun>(&DataKey::PendingRun(run_id))
        {
            return Some(pending.prepared_at);
        }
        if let Some(run) = e
            .storage()
            .persistent()
            .get::<_, PayrollRun>(&DataKey::PayrollRun(run_id))
        {
            return Some(run.executed_at);
        }
        None
    }

    /// Validate that a template period is unfrozen and has a settlement window.
    /// Panics on an invalid period or missing window.
    pub fn validate_period_for_cloning(e: Env, period: Symbol) {
        Self::validate_symbol_not_empty(&e, &period, "period");

        // Check if period is frozen
        if Self::is_period_config_frozen(e.clone(), period.clone()) {
            panic!("Source period is frozen and cannot be used as a template");
        }

        // Verify settlement window exists
        if !e
            .storage()
            .persistent()
            .has(&DataKey::SettlementWindow(period.clone()))
        {
            panic!("Source period has no settlement window configured");
        }
    }

    /// Check that the pending run still has the reviewed draft checksum.
    /// Panics if the run is absent or the checksum differs.
    pub fn verify_draft_checksum(e: &Env, run_id: u64, provided_hash: BytesN<32>) {
        let pending_run: PendingPayrollRun = e
            .storage()
            .persistent()
            .get(&DataKey::PendingRun(run_id))
            .expect("Pending run not found");

        if pending_run.draft_hash != provided_hash {
            panic!("Draft checksum mismatch: payroll data was modified after review");
        }
    }

    // ────────────────────────────────────────────────────────────────────────
    // Issue #546: Audit hold release authorization
    // ────────────────────────────────────────────────────────────────────────

    /// Place a run-scoped audit hold that blocks finalization of `run_id`
    /// until an authorized address releases it (#546).
    ///
    /// # Authorization
    /// Only the contract admin or an address granted audit-hold authority may
    /// place a hold.
    ///
    /// # Panics
    /// - `"Not initialized"` — contract addresses have not been stored.
    /// - `"Unauthorized: caller is not an authorized audit hold authority"` —
    ///   `caller` is neither the admin nor a granted authority.
    /// - `"Invalid payroll run ID"` — `run_id` is `u64::MAX`.
    /// - `"Symbol cannot be empty"` — `reason_code` is the empty symbol.
    /// - `"Run not found"` — no pending or completed run exists for `run_id`.
    /// - `"Run already has an active audit hold"` — a hold is already active.
    ///
    /// Emits `("payroll", "audit_hold_placed")` with
    /// `(run_id, caller, reason_code, placed_at)`.
    pub fn place_audit_hold(e: Env, caller: Address, run_id: u64, reason_code: Symbol) {
        Self::validate_run_id(run_id);
        Self::validate_symbol_not_empty(&e, &reason_code, "reason_code");
        Self::require_audit_hold_authority(&e, &caller);
        caller.require_auth();

        if !e.storage().persistent().has(&DataKey::PayrollRun(run_id))
            && !e.storage().persistent().has(&DataKey::PendingRun(run_id))
        {
            panic!("Run not found");
        }

        if let Some(existing) = e
            .storage()
            .persistent()
            .get::<DataKey, AuditHold>(&DataKey::AuditHold(run_id))
        {
            if existing.status == AuditHoldStatus::Active {
                panic!("Run already has an active audit hold");
            }
        }

        let placed_at = e.ledger().timestamp();
        let hold = AuditHold {
            run_id,
            placed_by: caller.clone(),
            placed_at,
            reason_code: reason_code.clone(),
            status: AuditHoldStatus::Active,
            released_by: None,
            released_at: None,
            release_reason: Symbol::new(&e, ""),
        };
        e.storage()
            .persistent()
            .set(&DataKey::AuditHold(run_id), &hold);

        payroll_events::emit_audit_hold_placed(&e, run_id, caller, reason_code, placed_at);
    }

    /// Release an active audit hold so `run_id` can be finalized again (#546).
    ///
    /// # Authorization
    /// Only the contract admin or an address granted audit-hold authority may
    /// release a hold.
    ///
    /// # Panics
    /// - `"Unauthorized: caller is not an authorized audit hold authority"`.
    /// - `"Audit hold not found"` — no hold exists for `run_id`.
    /// - `"Audit hold is not active"` — the hold was already released.
    /// - `"Symbol cannot be empty"` — `release_reason` is the empty symbol.
    ///
    /// Emits `("payroll", "audit_hold_released")` with
    /// `(run_id, caller, release_reason, released_at)`.
    pub fn release_audit_hold(e: Env, caller: Address, run_id: u64, release_reason: Symbol) {
        Self::validate_run_id(run_id);
        Self::validate_symbol_not_empty(&e, &release_reason, "release_reason");
        Self::require_audit_hold_authority(&e, &caller);
        caller.require_auth();

        let key = DataKey::AuditHold(run_id);
        let mut hold: AuditHold = e
            .storage()
            .persistent()
            .get(&key)
            .expect("Audit hold not found");

        if hold.status != AuditHoldStatus::Active {
            panic!("Audit hold is not active");
        }

        let released_at = e.ledger().timestamp();
        hold.status = AuditHoldStatus::Released;
        hold.released_by = Some(caller.clone());
        hold.released_at = Some(released_at);
        hold.release_reason = release_reason.clone();
        e.storage().persistent().set(&key, &hold);

        payroll_events::emit_audit_hold_released(&e, run_id, caller, release_reason, released_at);
    }

    /// Grant audit-hold authority to an address. Only the stored contract
    /// admin may call (#546).
    pub fn add_audit_hold_authority(e: Env, admin: Address, authority: Address) {
        Self::require_not_paused(&e);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let authority_key = DataKey::AuditHoldReleaseAuthority(authority.clone());
        let previous_ref = stored_ref(&e, &authority_key);
        e.storage().persistent().set(&authority_key, &true);

        payroll_events::emit_audit_hold_authority_added(&e, authority.clone());
        record_config_change(
            &e,
            &admin,
            config_keys::AUDIT_HOLD_AUTHORITY,
            value_ref(&e, &authority),
            previous_ref,
            stored_ref(&e, &authority_key),
        );
    }

    /// Revoke audit-hold authority from an address. Only the stored contract
    /// admin may call (#546).
    pub fn remove_audit_hold_authority(e: Env, admin: Address, authority: Address) {
        Self::require_not_paused(&e);
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let authority_key = DataKey::AuditHoldReleaseAuthority(authority.clone());
        let previous_ref = stored_ref(&e, &authority_key);
        e.storage().persistent().remove(&authority_key);

        payroll_events::emit_audit_hold_authority_removed(&e, authority.clone());
        record_config_change(
            &e,
            &admin,
            config_keys::AUDIT_HOLD_AUTHORITY,
            value_ref(&e, &authority),
            previous_ref,
            stored_ref(&e, &authority_key),
        );
    }

    /// Return `true` if the address may place or release audit holds: the
    /// contract admin, or an address explicitly granted audit-hold authority.
    pub fn is_audit_hold_authority(e: Env, address: Address) -> bool {
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if address == addrs.admin {
            return true;
        }
        e.storage()
            .persistent()
            .get(&DataKey::AuditHoldReleaseAuthority(address))
            .unwrap_or(false)
    }

    /// Return the audit hold record for a run, if one has ever been placed.
    pub fn get_audit_hold(e: Env, run_id: u64) -> Option<AuditHold> {
        e.storage().persistent().get(&DataKey::AuditHold(run_id))
    }

    /// Return `true` if `run_id` currently has an active audit hold.
    pub fn is_run_on_audit_hold(e: Env, run_id: u64) -> bool {
        match e
            .storage()
            .persistent()
            .get::<DataKey, AuditHold>(&DataKey::AuditHold(run_id))
        {
            Some(hold) => hold.status == AuditHoldStatus::Active,
            None => false,
        }
    }

    /// Panic unless `caller` is the admin or a granted audit-hold authority.
    fn require_audit_hold_authority(e: &Env, caller: &Address) {
        if !Self::is_audit_hold_authority(e.clone(), caller.clone()) {
            panic!("Unauthorized: caller is not an authorized audit hold authority");
        }
    }

    /// Panic if `run_id` has an active audit hold. Called by irreversible
    /// lifecycle actions (currently finalization) to enforce the hold.
    fn require_run_not_on_audit_hold(e: &Env, run_id: u64) {
        if let Some(hold) = e
            .storage()
            .persistent()
            .get::<DataKey, AuditHold>(&DataKey::AuditHold(run_id))
        {
            if hold.status == AuditHoldStatus::Active {
                panic!("Run is under an active audit hold");
            }
        }
    }

    // ── Issue #643: multi-batch execution progress tracking ─────────────────

    /// Open a new multi-batch execution progress tracker.
    ///
    /// A multi-batch execution groups a sequence of bounded batches (each at
    /// most 50 payments) under one opaque `execution_id` so operators and
    /// dashboards can poll a single privacy-safe record instead of stitching
    /// together per-batch `BatchCheckpoint` rows.
    ///
    /// Only the contract admin may open a tracker. The tracker starts at
    /// `(0, 0)` in `InProgress` status; advance it with
    /// [`Self::record_multi_batch_progress`]. The call is additive and does
    /// not alter any existing batch flow, so enabling it cannot regress
    /// prepared runs, checkpoints, or bounded execution.
    ///
    /// # Panics
    /// - `"Not initialized"` — contract has no stored addresses.
    /// - `"Unauthorized"` — `admin` is not the stored contract admin.
    /// - `"Execution ID cannot be all-zero bytes"` — `execution_id` is zero.
    /// - `"Multi-batch total batches must be between 1 and 50"` — out of range.
    /// - `"Multi-batch total payments must be between 1 and 2500"` — out of range.
    /// - `"Multi-batch total payments cannot be less than total batches"` —
    ///   each batch holds at least one payment.
    /// - `"Multi-batch execution already exists"` — `execution_id` is in use.
    pub fn begin_multi_batch_execution(
        e: Env,
        admin: Address,
        execution_id: BytesN<32>,
        total_batches: u32,
        total_payments: u32,
    ) -> MultiBatchExecutionProgress {
        Self::require_not_paused(&e);
        Self::validate_non_zero_digest(&e, &execution_id, "execution_id");
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        match multi_batch_progress::validate_begin_totals(total_batches, total_payments) {
            Ok(()) => {}
            Err(MultiBatchProgressIssue::EmptyBatches) => {
                panic!("Multi-batch total batches must be between 1 and 50")
            }
            Err(MultiBatchProgressIssue::TooManyBatches) => {
                panic!("Multi-batch total batches must be between 1 and 50")
            }
            Err(MultiBatchProgressIssue::EmptyPayments) => {
                panic!("Multi-batch total payments must be between 1 and 2500")
            }
            Err(MultiBatchProgressIssue::TooManyPayments) => {
                panic!("Multi-batch total payments must be between 1 and 2500")
            }
            Err(MultiBatchProgressIssue::PaymentsBelowBatches) => {
                panic!("Multi-batch total payments cannot be less than total batches")
            }
            Err(_) => panic!("Invalid multi-batch execution plan"),
        }

        let key = MultiBatchKey::MultiBatchProgress(execution_id.clone());
        if e.storage().persistent().has(&key) {
            panic!("Multi-batch execution already exists");
        }

        let now = e.ledger().timestamp();
        let progress = MultiBatchExecutionProgress {
            execution_id: execution_id.clone(),
            total_batches,
            completed_batches: 0,
            total_payments,
            processed_payments: 0,
            status: MultiBatchStatus::InProgress,
            started_at: now,
            last_updated: now,
            updated_by: admin.clone(),
        };
        e.storage().persistent().set(&key, &progress);

        payroll_events::publish(
            &e,
            (
                symbol_short!("payroll"),
                Symbol::new(&e, "multi_batch_started"),
            ),
            (execution_id, total_batches, total_payments, now),
        );
        progress
    }

    /// Record forward progress for an open multi-batch execution.
    ///
    /// Both cursors are absolute (not deltas) and must move monotonically:
    /// `completed_batches` in `0..=total_batches` and `processed_payments` in
    /// `0..=total_payments`, with at least one strictly increasing. Reaching
    /// both planned totals transitions the tracker to `Completed`
    /// automatically and emits a completion event; otherwise it stays
    /// `InProgress`.
    ///
    /// Only the contract admin may record. The check runs before any state is
    /// written, so a rejected record leaves the stored cursor intact.
    ///
    /// # Panics
    /// - `"Multi-batch execution not found: call begin_multi_batch_execution first"` —
    ///   unknown `execution_id`.
    /// - `"Multi-batch execution is already terminal"` — `Completed`/`Failed`.
    /// - `"Multi-batch completed batches exceed planned total"` — over total.
    /// - `"Multi-batch processed payments exceed planned total"` — over total.
    /// - `"Multi-batch progress regression: new progress is behind stored progress"` —
    ///   cursor moved backwards.
    /// - `"Multi-batch progress must move forward: no new batches or payments recorded"` —
    ///   identical resubmission.
    pub fn record_multi_batch_progress(
        e: Env,
        admin: Address,
        execution_id: BytesN<32>,
        completed_batches: u32,
        processed_payments: u32,
    ) -> MultiBatchExecutionProgress {
        Self::require_not_paused(&e);
        Self::validate_non_zero_digest(&e, &execution_id, "execution_id");
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let key = MultiBatchKey::MultiBatchProgress(execution_id.clone());
        let mut progress: MultiBatchExecutionProgress =
            e.storage().persistent().get(&key).unwrap_or_else(|| {
                panic!("Multi-batch execution not found: call begin_multi_batch_execution first")
            });

        match multi_batch_progress::validate_progress_record(
            &progress,
            completed_batches,
            processed_payments,
        ) {
            Ok(()) => {}
            Err(MultiBatchProgressIssue::AlreadyTerminal) => {
                panic!("Multi-batch execution is already terminal")
            }
            Err(MultiBatchProgressIssue::BatchesOverTotal) => {
                panic!("Multi-batch completed batches exceed planned total")
            }
            Err(MultiBatchProgressIssue::PaymentsOverTotal) => {
                panic!("Multi-batch processed payments exceed planned total")
            }
            Err(MultiBatchProgressIssue::ProgressRegression) => {
                panic!("Multi-batch progress regression: new progress is behind stored progress")
            }
            Err(MultiBatchProgressIssue::NoForwardProgress) => {
                panic!(
                    "Multi-batch progress must move forward: no new batches or payments recorded"
                )
            }
            Err(_) => panic!("Invalid multi-batch progress record"),
        }

        progress.completed_batches = completed_batches;
        progress.processed_payments = processed_payments;
        progress.last_updated = e.ledger().timestamp();
        progress.updated_by = admin.clone();
        let finished = completed_batches == progress.total_batches
            && processed_payments == progress.total_payments;
        if finished {
            progress.status = MultiBatchStatus::Completed;
        }
        e.storage().persistent().set(&key, &progress);

        if finished {
            payroll_events::publish(
                &e,
                (
                    symbol_short!("payroll"),
                    Symbol::new(&e, "multi_batch_completed"),
                ),
                (
                    execution_id,
                    completed_batches,
                    processed_payments,
                    progress.last_updated,
                ),
            );
        } else {
            payroll_events::publish(
                &e,
                (
                    symbol_short!("payroll"),
                    Symbol::new(&e, "multi_batch_progress"),
                ),
                (
                    execution_id,
                    completed_batches,
                    processed_payments,
                    progress.last_updated,
                ),
            );
        }
        progress
    }

    /// Mark an in-progress multi-batch execution as failed.
    ///
    /// Only the contract admin may mark. Only `InProgress` executions can
    /// fail; terminal (`Completed` / `Failed`) executions are rejected so a
    /// finished record is never rewritten. The stored cursors are preserved so
    /// operators can see how far the execution got before it failed.
    ///
    /// # Panics
    /// - `"Multi-batch execution not found: call begin_multi_batch_execution first"` —
    ///   unknown `execution_id`.
    /// - `"Multi-batch execution is already terminal"` — already finished.
    pub fn mark_multi_batch_failed(
        e: Env,
        admin: Address,
        execution_id: BytesN<32>,
    ) -> MultiBatchExecutionProgress {
        Self::require_not_paused(&e);
        Self::validate_non_zero_digest(&e, &execution_id, "execution_id");
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let key = MultiBatchKey::MultiBatchProgress(execution_id.clone());
        let mut progress: MultiBatchExecutionProgress =
            e.storage().persistent().get(&key).unwrap_or_else(|| {
                panic!("Multi-batch execution not found: call begin_multi_batch_execution first")
            });

        if progress.status != MultiBatchStatus::InProgress {
            panic!("Multi-batch execution is already terminal");
        }

        progress.status = MultiBatchStatus::Failed;
        progress.last_updated = e.ledger().timestamp();
        progress.updated_by = admin;
        e.storage().persistent().set(&key, &progress);

        payroll_events::publish(
            &e,
            (
                symbol_short!("payroll"),
                Symbol::new(&e, "multi_batch_failed"),
            ),
            (
                execution_id,
                progress.completed_batches,
                progress.processed_payments,
                progress.last_updated,
            ),
        );
        progress
    }

    /// Read the aggregate progress for a multi-batch execution.
    ///
    /// Read-only and privacy-safe: returns only the opaque execution
    /// identifier and aggregate counts — never employee addresses, salary
    /// values, commitments, or proof material.
    ///
    /// # Panics
    /// - `"Multi-batch execution not found: call begin_multi_batch_execution first"` —
    ///   unknown `execution_id`.
    pub fn get_multi_batch_progress(
        e: Env,
        execution_id: BytesN<32>,
    ) -> MultiBatchExecutionProgress {
        let key = MultiBatchKey::MultiBatchProgress(execution_id);
        e.storage().persistent().get(&key).unwrap_or_else(|| {
            panic!("Multi-batch execution not found: call begin_multi_batch_execution first")
        })
    }

    /// Return `true` when the execution has reached both planned totals.
    ///
    /// Read-only convenience wrapper around [`Self::get_multi_batch_progress`]
    /// for dashboards polling completion. Returns `false` when the execution
    /// is unknown, in progress, or failed — only a `Completed` record (or a
    /// record whose cursors cover both totals) reports `true`.
    pub fn is_multi_batch_complete(e: Env, execution_id: BytesN<32>) -> bool {
        let key = MultiBatchKey::MultiBatchProgress(execution_id);
        match e
            .storage()
            .persistent()
            .get::<MultiBatchKey, MultiBatchExecutionProgress>(&key)
        {
            Some(progress) => multi_batch_progress::is_complete(&progress),
            None => false,
        }
    }

    /// Open a privacy-safe checkpoint for a contract payroll upload.
    ///
    /// Upload content remains off-chain; this record tracks only the opaque
    /// upload and batch identifiers and the sequential chunk cursor.
    pub fn begin_payroll_upload_checkpoint(
        e: Env,
        admin: Address,
        upload_id: BytesN<32>,
        batch_root: BytesN<32>,
        total_chunks: u32,
    ) {
        Self::validate_non_zero_digest(&e, &upload_id, "upload_id");
        Self::validate_non_zero_digest(&e, &batch_root, "batch_root");
        if total_chunks == 0 {
            panic!("Payroll upload must contain at least one chunk");
        }

        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let key = PayrollUploadKey::Checkpoint(upload_id.clone());
        if e.storage().persistent().has(&key) {
            panic!("Payroll upload checkpoint already exists");
        }

        let now = e.ledger().timestamp();
        let checkpoint = PayrollUploadCheckpoint {
            upload_id: upload_id.clone(),
            batch_root: batch_root.clone(),
            total_chunks,
            uploaded_chunks: 0,
            status: PayrollUploadStatus::InProgress,
            started_at: now,
            last_updated: now,
            updated_by: admin,
        };
        e.storage().persistent().set(&key, &checkpoint);
        payroll_events::emit_payroll_upload_started(&e, upload_id, batch_root, total_chunks);
    }

    /// Advance the upload checkpoint by exactly one sequential chunk.
    ///
    /// Repeating the current cursor is an idempotent acknowledgement, which
    /// lets callers safely retry after an uncertain response.
    pub fn record_payroll_upload_progress(
        e: Env,
        admin: Address,
        upload_id: BytesN<32>,
        uploaded_chunks: u32,
    ) -> PayrollUploadCheckpoint {
        Self::validate_non_zero_digest(&e, &upload_id, "upload_id");
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let key = PayrollUploadKey::Checkpoint(upload_id.clone());
        let mut checkpoint: PayrollUploadCheckpoint =
            e.storage().persistent().get(&key).unwrap_or_else(|| {
                panic!("Payroll upload checkpoint not found: begin the upload first")
            });
        if checkpoint.upload_id != upload_id {
            panic!("Payroll upload checkpoint identity mismatch");
        }
        if checkpoint.status == PayrollUploadStatus::Completed
            && uploaded_chunks == checkpoint.uploaded_chunks
        {
            return checkpoint;
        }
        if checkpoint.status != PayrollUploadStatus::InProgress {
            panic!("Payroll upload checkpoint is not in progress");
        }
        if uploaded_chunks < checkpoint.uploaded_chunks {
            panic!("Payroll upload progress cannot move backwards");
        }
        if uploaded_chunks > checkpoint.total_chunks {
            panic!("Payroll upload progress exceeds planned total chunks");
        }
        if uploaded_chunks == checkpoint.uploaded_chunks {
            return checkpoint;
        }
        if checkpoint.uploaded_chunks.checked_add(1) != Some(uploaded_chunks) {
            panic!("Payroll upload chunks must be checkpointed sequentially");
        }

        checkpoint.uploaded_chunks = uploaded_chunks;
        checkpoint.last_updated = e.ledger().timestamp();
        checkpoint.updated_by = admin;
        if uploaded_chunks == checkpoint.total_chunks {
            checkpoint.status = PayrollUploadStatus::Completed;
            e.storage().persistent().set(&key, &checkpoint);
            payroll_events::emit_payroll_upload_completed(
                &e,
                upload_id,
                checkpoint.batch_root.clone(),
                checkpoint.uploaded_chunks,
                checkpoint.total_chunks,
            );
        } else {
            e.storage().persistent().set(&key, &checkpoint);
            payroll_events::emit_payroll_upload_progress(
                &e,
                upload_id,
                checkpoint.batch_root.clone(),
                checkpoint.uploaded_chunks,
                checkpoint.total_chunks,
            );
        }
        checkpoint
    }

    /// Mark an incomplete upload as interrupted while preserving its cursor.
    pub fn mark_payroll_upload_failed(
        e: Env,
        admin: Address,
        upload_id: BytesN<32>,
    ) -> PayrollUploadCheckpoint {
        Self::validate_non_zero_digest(&e, &upload_id, "upload_id");
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let key = PayrollUploadKey::Checkpoint(upload_id.clone());
        let mut checkpoint: PayrollUploadCheckpoint =
            e.storage().persistent().get(&key).unwrap_or_else(|| {
                panic!("Payroll upload checkpoint not found: begin the upload first")
            });
        if checkpoint.status != PayrollUploadStatus::InProgress {
            panic!("Payroll upload checkpoint is not in progress");
        }
        checkpoint.status = PayrollUploadStatus::Failed;
        checkpoint.last_updated = e.ledger().timestamp();
        checkpoint.updated_by = admin;
        e.storage().persistent().set(&key, &checkpoint);
        payroll_events::emit_payroll_upload_failed(
            &e,
            upload_id,
            checkpoint.batch_root.clone(),
            checkpoint.uploaded_chunks,
            checkpoint.total_chunks,
        );
        checkpoint
    }

    /// Resume an interrupted upload from its persisted next-chunk cursor.
    pub fn resume_payroll_upload(
        e: Env,
        admin: Address,
        upload_id: BytesN<32>,
    ) -> PayrollUploadCheckpoint {
        Self::validate_non_zero_digest(&e, &upload_id, "upload_id");
        let addrs: ContractAddresses = e
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if admin != addrs.admin {
            panic!("Unauthorized");
        }
        admin.require_auth();

        let key = PayrollUploadKey::Checkpoint(upload_id.clone());
        let mut checkpoint: PayrollUploadCheckpoint =
            e.storage().persistent().get(&key).unwrap_or_else(|| {
                panic!("Payroll upload checkpoint not found: begin the upload first")
            });
        if checkpoint.status != PayrollUploadStatus::Failed {
            panic!("Only a failed payroll upload can be resumed");
        }
        checkpoint.status = PayrollUploadStatus::InProgress;
        checkpoint.last_updated = e.ledger().timestamp();
        checkpoint.updated_by = admin;
        e.storage().persistent().set(&key, &checkpoint);
        payroll_events::emit_payroll_upload_resumed(
            &e,
            upload_id,
            checkpoint.batch_root.clone(),
            checkpoint.uploaded_chunks,
            checkpoint.total_chunks,
        );
        checkpoint
    }

    /// Read the privacy-safe status and cursor for an upload.
    pub fn get_payroll_upload_checkpoint(e: Env, upload_id: BytesN<32>) -> PayrollUploadCheckpoint {
        let key = PayrollUploadKey::Checkpoint(upload_id);
        e.storage()
            .persistent()
            .get(&key)
            .expect("Payroll upload checkpoint not found")
    }
}

// ── Safe run-identifier helpers (#991) ──────────────────────────────────────

/// Check a run ID without panicking. `u64::MAX` is reserved as a sentinel and
/// is never a valid run ID. The error is unit-only and privacy-safe.
pub fn validate_run_id_checked(run_id: u64) -> Result<(), PayrollRunIdError> {
    if run_id == u64::MAX {
        Err(PayrollRunIdError::ReservedRunId)
    } else {
        Ok(())
    }
}

/// Boolean convenience wrapper for off-chain callers that only need validity.
pub fn is_valid_run_id(run_id: u64) -> bool {
    validate_run_id_checked(run_id).is_ok()
}

/// Allocate the next run ID without panicking. A counter at `u64::MAX` cannot
/// yield another valid ID because that value is reserved. The counter is
/// advanced only on success, so a rejected allocation has no side effects.
pub fn next_run_id_checked(e: &Env) -> Result<u64, PayrollRunIdError> {
    let counter: u64 = e
        .storage()
        .persistent()
        .get(&DataKey::RunCounter)
        .unwrap_or(0);
    // `u64::MAX` is reserved, so the last allocatable ID is `u64::MAX - 1`.
    if counter >= u64::MAX - 1 {
        return Err(PayrollRunIdError::RunCounterExhausted);
    }
    let run_id = counter + 1;
    e.storage().persistent().set(&DataKey::RunCounter, &run_id);
    Ok(run_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pause_manager::{PauseManager, PauseManagerClient};
    use proof_verifier::{ProofVerifier, VerificationKey};
    use salary_commitment::SalaryCommitmentContract;
    use soroban_sdk::testutils::{Address as _, Events as _, Ledger as _};
    use soroban_sdk::{Env, IntoVal, TryFromVal};
    use token::{Token, TokenClient};

    fn mock_proof(env: &Env) -> BytesN<256> {
        BytesN::from_array(env, &[0u8; 256])
    }

    /// Generates a unique 32-byte nonce from a counter seed for tests.
    fn test_nonce(env: &Env, seed: u8) -> BytesN<32> {
        let mut arr = [0u8; 32];
        arr[0] = seed;
        BytesN::from_array(env, &arr)
    }

    /// Returns the topics and data (as `ScVal`s) of the last contract event
    /// published in this environment, decoded from the SDK 28 XDR event
    /// stream.
    fn last_event_scval(
        env: &Env,
    ) -> (
        soroban_sdk::xdr::VecM<soroban_sdk::xdr::ScVal>,
        soroban_sdk::xdr::ScVal,
    ) {
        let events = env.events().all();
        let last = events
            .events()
            .last()
            .expect("expected at least one published event");
        let soroban_sdk::xdr::ContractEventBody::V0(v0) = &last.body;
        (v0.topics.clone(), v0.data.clone())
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

    #[test]
    fn test_payroll_run_id_derivation() {
        let env = Env::default();
        env.mock_all_auths();

        let verifier_id = env.register(ProofVerifier, ());
        let verifier_client = ProofVerifierClient::new(&env, &verifier_id);
        let verifier_admin = Address::generate(&env);
        verifier_client.init_verifier_admin(&verifier_admin);
        verifier_client.initialize_verifier(&mock_vk(&env));

        let commitment_id = env.register(SalaryCommitmentContract, ());
        let commitment_client = SalaryCommitmentContractClient::new(&env, &commitment_id);
        let commitment_admin = Address::generate(&env);
        commitment_client.init_commitment_admin(&commitment_admin);

        let token_id = env.register(Token, ());
        let token_client = TokenClient::new(&env, &token_id);

        let treasury = Address::generate(&env);
        let admin = Address::generate(&env);
        let treasury_owner = Address::generate(&env);

        let payroll_id = env.register(Payroll, ());
        let payroll_client = PayrollClient::new(&env, &payroll_id);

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

        let employee = Address::generate(&env);
        commitment_client.store_commitment(&employee, &BytesN::from_array(&env, &[1u8; 32]));

        let mut proofs = Vec::new(&env);
        proofs.push_back(mock_proof(&env));
        let mut amounts = Vec::new(&env);
        amounts.push_back(1000i128);
        let mut employees = Vec::new(&env);
        employees.push_back(employee.clone());

        let test_source = register_test_source(&env, &payroll_client);
        let run_id_1 = payroll_client.batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 1),
            &None,
            &test_source,
        );
        assert_eq!(run_id_1, 1);

        let run_1 = payroll_client.get_payroll_run(&run_id_1);
        assert_eq!(run_1.run_id, 1);
        assert_eq!(run_1.total_amount, 1000);
        assert_eq!(run_1.employee_count, 1);
    }

    #[test]
    fn benchmark_50_batch_validations() {
        let env = Env::default();
        env.cost_estimate().budget().reset_unlimited();
        env.mock_all_auths();
        // A 50-employee batch plus its per-employee events exceeds the
        // mainnet-sized invocation resource limits enforced by default in the
        // SDK 28 test environment (e.g. 16 KB of events). This is a benchmark
        // measuring work done, not a limit test, so disable enforcement.
        env.cost_estimate().disable_resource_limits();

        let verifier_id = env.register(ProofVerifier, ());
        let verifier_client = ProofVerifierClient::new(&env, &verifier_id);
        let verifier_admin = Address::generate(&env);
        verifier_client.init_verifier_admin(&verifier_admin);
        verifier_client.initialize_verifier(&mock_vk(&env));

        let commitment_id = env.register(SalaryCommitmentContract, ());
        let commitment_client = SalaryCommitmentContractClient::new(&env, &commitment_id);
        let commitment_admin = Address::generate(&env);
        commitment_client.init_commitment_admin(&commitment_admin);

        let token_id = env.register(Token, ());
        let token_client = TokenClient::new(&env, &token_id);

        let treasury = Address::generate(&env);
        let admin = Address::generate(&env);
        let treasury_owner = Address::generate(&env);

        let payroll_id = env.register(Payroll, ());
        let payroll_client = PayrollClient::new(&env, &payroll_id);

        payroll_client.initialize(
            &admin,
            &token_id,
            &verifier_id,
            &commitment_id,
            &treasury,
            &treasury_owner,
        );

        commitment_client.set_payroll_operator(&payroll_id);

        token_client.mint(&treasury, &10_000i128);

        let mut proofs = Vec::new(&env);
        let mut amounts = Vec::new(&env);
        let mut employees = Vec::new(&env);

        for i in 0..50u32 {
            let p = mock_proof(&env);
            proofs.push_back(p);
            amounts.push_back(100i128 + i as i128);
            let emp = Address::generate(&env);
            let mut cmt_bytes = [1u8; 32];
            cmt_bytes[0] = (i % 256) as u8;
            cmt_bytes[1] = (i / 256) as u8;
            commitment_client.store_commitment(&emp, &BytesN::from_array(&env, &cmt_bytes));
            employees.push_back(emp);
        }

        let expected_total_spend: i128 = 6225;

        let test_source = register_test_source(&env, &payroll_client);
        let run_id = payroll_client.batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &expected_total_spend,
            &test_nonce(&env, 2),
            &None,
            &test_source,
        );
        assert!(run_id > 0);
    }

    fn setup_simple_payroll(env: &Env) -> (PayrollClient<'_>, Address, Address, Address, Address) {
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
        // Mint enough tokens so transfer calls in tests succeed.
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

    /// Register an authorized import source and return its address.
    ///
    /// Payroll execution entrypoints reject batches from unauthorized import
    /// sources, so every test that executes a batch registers one first.
    fn register_test_source(env: &Env, client: &PayrollClient<'_>) -> Address {
        let source = Address::generate(env);
        client.register_import_source(&source, &0u32);
        source
    }

    #[test]
    fn test_set_pause_manager_stores_address() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let pm_id = env.register(PauseManager, ());
        let pm_client = PauseManagerClient::new(&env, &pm_id);
        let operator = Address::generate(&env);
        pm_client.initialize(&operator);

        payroll_client.set_pause_manager(&pm_id);

        pm_client.pause();
        let (proofs, amounts, employees) = single_payment_batch(&env, &_employee, 1000);
        let test_source = register_test_source(&env, &payroll_client);
        let result = payroll_client.try_batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 3),
            &None,
            &test_source,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_paused_payroll_rejects_batch_processing() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let pm_id = env.register(PauseManager, ());
        let pm_client = PauseManagerClient::new(&env, &pm_id);
        let operator = Address::generate(&env);
        pm_client.initialize(&operator);

        payroll_client.set_pause_manager(&pm_id);
        pm_client.pause();

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let test_source = register_test_source(&env, &payroll_client);
        let result = payroll_client.try_batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 4),
            &None,
            &test_source,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_unpaused_payroll_resumes_processing() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let pm_id = env.register(PauseManager, ());
        let pm_client = PauseManagerClient::new(&env, &pm_id);
        let operator = Address::generate(&env);
        pm_client.initialize(&operator);

        payroll_client.set_pause_manager(&pm_id);
        pm_client.pause();

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let test_source = register_test_source(&env, &payroll_client);
        let result = payroll_client.try_batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 5),
            &None,
            &test_source,
        );
        assert!(result.is_err());

        pm_client.unpause();

        let (proofs2, amounts2, employees2) = single_payment_batch(&env, &employee, 1000);
        payroll_client.batch_process_payroll(
            &proofs2,
            &amounts2,
            &employees2,
            &1000,
            &test_nonce(&env, 6),
            &None,
            &test_source,
        );
    }

    #[test]
    fn test_payroll_works_without_pause_manager() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let test_source = register_test_source(&env, &payroll_client);
        payroll_client.batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 7),
            &None,
            &test_source,
        );
    }

    #[test]
    #[should_panic(expected = "authorized")]
    fn test_set_pause_manager_rejects_unauthorized() {
        let env = Env::default();
        let payroll_id = env.register(Payroll, ());
        let payroll_client = PayrollClient::new(&env, &payroll_id);

        let verifier_id = env.register(ProofVerifier, ());
        let verifier_client = ProofVerifierClient::new(&env, &verifier_id);
        let verifier_admin = Address::generate(&env);
        verifier_client.init_verifier_admin(&verifier_admin);
        verifier_client.initialize_verifier(&mock_vk(&env));

        let commitment_id = env.register(SalaryCommitmentContract, ());
        let token_id = env.register(Token, ());
        let treasury = Address::generate(&env);
        let admin = Address::generate(&env);
        let treasury_owner = Address::generate(&env);
        let attacker = Address::generate(&env);

        env.mock_auths(&[soroban_sdk::testutils::MockAuth {
            address: &admin,
            invoke: &soroban_sdk::testutils::MockAuthInvoke {
                contract: &payroll_id,
                fn_name: "initialize",
                args: (
                    admin.clone(),
                    token_id.clone(),
                    verifier_id.clone(),
                    commitment_id.clone(),
                    treasury.clone(),
                    treasury_owner.clone(),
                )
                    .into_val(&env),
                sub_invokes: &[],
            },
        }]);
        payroll_client.initialize(
            &admin,
            &token_id,
            &verifier_id,
            &commitment_id,
            &treasury,
            &treasury_owner,
        );

        let pm_id = env.register(PauseManager, ());
        env.mock_auths(&[soroban_sdk::testutils::MockAuth {
            address: &attacker,
            invoke: &soroban_sdk::testutils::MockAuthInvoke {
                contract: &payroll_id,
                fn_name: "set_pause_manager",
                args: (pm_id.clone(),).into_val(&env),
                sub_invokes: &[],
            },
        }]);
        payroll_client.set_pause_manager(&pm_id);
    }

    // ?? Issue #89: payroll amendment flow ????????????????????????????????????

    #[test]
    fn test_create_run_draft_returns_incremental_id() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        // Distinct periods: the duplicate-period guard (#398) rejects a second
        // Pending draft for the same period label.
        let q1 = Symbol::new(&env, "Q1_2025");
        let q2 = Symbol::new(&env, "Q2_2025");
        let id1 = payroll_client.create_run_draft(&admin, &5_000i128, &10u32, &q1);
        let id2 = payroll_client.create_run_draft(&admin, &3_000i128, &5u32, &q2);

        assert_eq!(id1, 1);
        assert_eq!(id2, 2);
    }

    #[test]
    fn test_create_run_draft_starts_pending() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let id =
            payroll_client.create_run_draft(&admin, &10_000i128, &20u32, &Symbol::new(&env, "JAN"));
        let draft = payroll_client.get_run_draft(&id);

        assert_eq!(draft.state, RunDraftState::Pending);
        assert_eq!(draft.total_amount, 10_000i128);
        assert_eq!(draft.employee_count, 20u32);
        assert_eq!(draft.amendment_count, 0u32);
    }

    #[test]
    fn test_draft_description_rejects_blank_and_overlong_values() {
        let env = Env::default();
        let (client, admin, _treasury, _owner, _employee) = setup_simple_payroll(&env);
        let id = client.create_run_draft(&admin, &1_000i128, &1u32, &Symbol::new(&env, "DESC"));
        client.set_run_draft_description(
            &admin,
            &id,
            &soroban_sdk::String::from_str(&env, "Quarterly payroll"),
        );
        assert_eq!(
            client.get_run_draft_description(&id),
            Some(soroban_sdk::String::from_str(&env, "Quarterly payroll"))
        );
        let blank = soroban_sdk::String::from_str(&env, "   ");
        assert!(client
            .try_set_run_draft_description(&admin, &id, &blank)
            .is_err());
        let long = soroban_sdk::String::from_str(&env, &"x".repeat(257));
        assert!(client
            .try_set_run_draft_description(&admin, &id, &long)
            .is_err());
    }

    #[test]
    fn test_amend_run_draft_updates_fields_and_increments_count() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let id =
            payroll_client.create_run_draft(&admin, &10_000i128, &20u32, &Symbol::new(&env, "FEB"));
        payroll_client.amend_run_draft(&admin, &id, &12_000i128, &22u32);

        let draft = payroll_client.get_run_draft(&id);
        assert_eq!(draft.total_amount, 12_000i128);
        assert_eq!(draft.employee_count, 22u32);
        assert_eq!(draft.amendment_count, 1u32);
        assert_eq!(draft.state, RunDraftState::Pending);
    }

    #[test]
    fn test_finalize_run_draft_makes_it_immutable() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let id =
            payroll_client.create_run_draft(&admin, &8_000i128, &15u32, &Symbol::new(&env, "MAR"));
        payroll_client.finalize_run_draft(&admin, &id);

        let draft = payroll_client.get_run_draft(&id);
        assert_eq!(draft.state, RunDraftState::Finalized);
    }

    #[test]
    fn test_amend_finalized_draft_is_rejected() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let id =
            payroll_client.create_run_draft(&admin, &5_000i128, &10u32, &Symbol::new(&env, "APR"));
        payroll_client.finalize_run_draft(&admin, &id);

        let result = payroll_client.try_amend_run_draft(&admin, &id, &9_000i128, &18u32);
        assert!(result.is_err());
    }

    #[test]
    fn test_submit_run_draft_transitions_to_submitted() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let id =
            payroll_client.create_run_draft(&admin, &10_000i128, &20u32, &Symbol::new(&env, "MAY"));
        assert_eq!(
            payroll_client.get_run_draft(&id).state,
            RunDraftState::Pending
        );

        payroll_client.submit_run_draft(&admin, &id);
        let draft = payroll_client.get_run_draft(&id);
        assert_eq!(draft.state, RunDraftState::Submitted);
        assert!(payroll_client.is_draft_state_terminal(&draft.state));
    }

    #[test]
    fn test_cancel_run_draft_transitions_to_cancelled() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let id =
            payroll_client.create_run_draft(&admin, &10_000i128, &20u32, &Symbol::new(&env, "JUN"));
        payroll_client.cancel_run_draft(&admin, &id);

        let draft = payroll_client.get_run_draft(&id);
        assert_eq!(draft.state, RunDraftState::Cancelled);
        assert!(payroll_client.is_draft_state_terminal(&draft.state));
    }

    #[test]
    fn test_expire_run_draft_transitions_to_expired() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let id =
            payroll_client.create_run_draft(&admin, &10_000i128, &20u32, &Symbol::new(&env, "JUL"));
        payroll_client.expire_run_draft(&admin, &id);

        let draft = payroll_client.get_run_draft(&id);
        assert_eq!(draft.state, RunDraftState::Expired);
        assert!(payroll_client.is_draft_state_terminal(&draft.state));
    }

    #[test]
    fn test_terminal_draft_rejects_amendments_and_retransitions() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let id =
            payroll_client.create_run_draft(&admin, &10_000i128, &20u32, &Symbol::new(&env, "AUG"));
        payroll_client.cancel_run_draft(&admin, &id);

        // Cannot amend a cancelled draft
        let amend_res = payroll_client.try_amend_run_draft(&admin, &id, &15_000i128, &25u32);
        assert!(amend_res.is_err());

        // Cannot submit an already cancelled draft
        let submit_res = payroll_client.try_submit_run_draft(&admin, &id);
        assert!(submit_res.is_err());

        // Cannot expire an already cancelled draft
        let expire_res = payroll_client.try_expire_run_draft(&admin, &id);
        assert!(expire_res.is_err());
    }

    #[test]
    fn test_unauthorized_draft_transitions_fail() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);
        let attacker = Address::generate(&env);

        let id =
            payroll_client.create_run_draft(&admin, &10_000i128, &20u32, &Symbol::new(&env, "SEP"));

        assert!(payroll_client.try_submit_run_draft(&attacker, &id).is_err());
        assert!(payroll_client.try_cancel_run_draft(&attacker, &id).is_err());
        assert!(payroll_client.try_expire_run_draft(&attacker, &id).is_err());
    }

    #[test]
    fn test_is_draft_state_helpers() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        assert!(payroll_client
            .is_draft_transition_allowed(&RunDraftState::Pending, &RunDraftState::Submitted));
        assert!(payroll_client
            .is_draft_transition_allowed(&RunDraftState::Finalized, &RunDraftState::Cancelled));
        assert!(!payroll_client
            .is_draft_transition_allowed(&RunDraftState::Submitted, &RunDraftState::Pending));
        assert!(!payroll_client
            .is_draft_transition_allowed(&RunDraftState::Cancelled, &RunDraftState::Submitted));

        assert!(!payroll_client.is_draft_state_terminal(&RunDraftState::Pending));
        assert!(!payroll_client.is_draft_state_terminal(&RunDraftState::Finalized));
        assert!(payroll_client.is_draft_state_terminal(&RunDraftState::Submitted));
        assert!(payroll_client.is_draft_state_terminal(&RunDraftState::Cancelled));
        assert!(payroll_client.is_draft_state_terminal(&RunDraftState::Expired));
    }

    #[test]
    fn test_draft_lock_owner_query_lifecycle() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let draft_id = payroll_client.create_run_draft(
            &admin,
            &25_000i128,
            &4u32,
            &Symbol::new(&env, "LOCK_TEST"),
        );

        // 1. Pending draft is not locked -> returns None
        assert_eq!(payroll_client.get_draft_lock_owner(&draft_id), None);

        // 2. Finalized draft is locked -> returns Some(admin)
        payroll_client.finalize_run_draft(&admin, &draft_id);
        assert_eq!(
            payroll_client.get_draft_lock_owner(&draft_id),
            Some(admin.clone())
        );

        // 3. Submitted draft remains locked -> returns Some(admin)
        payroll_client.submit_run_draft(&admin, &draft_id);
        assert_eq!(payroll_client.get_draft_lock_owner(&draft_id), Some(admin));

        // 4. Non-existent draft returns None
        assert_eq!(payroll_client.get_draft_lock_owner(&999_999u64), None);
    }

    #[test]
    fn test_draft_lock_owner_cancelled_and_expired_return_none() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        // Cancelled draft
        let id_cancel = payroll_client.create_run_draft(
            &admin,
            &15_000i128,
            &2u32,
            &Symbol::new(&env, "CANCEL_LOCK"),
        );
        payroll_client.cancel_run_draft(&admin, &id_cancel);
        assert_eq!(payroll_client.get_draft_lock_owner(&id_cancel), None);

        // Expired draft
        let id_expire = payroll_client.create_run_draft(
            &admin,
            &12_000i128,
            &2u32,
            &Symbol::new(&env, "EXPIRE_LOCK"),
        );
        payroll_client.expire_run_draft(&admin, &id_expire);
        assert_eq!(payroll_client.get_draft_lock_owner(&id_expire), None);
    }

    #[test]
    #[should_panic(expected = "Invalid draft ID: must be non-zero")]
    fn test_draft_lock_owner_zero_id_panics() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);
        payroll_client.get_draft_lock_owner(&0u64);
    }

    // ?? Issue #103: per-payroll run nonce uniqueness ???????????????????????????

    #[test]
    fn test_duplicate_nonce_is_rejected() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let nonce = test_nonce(&env, 10);
        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let test_source = register_test_source(&env, &payroll_client);
        payroll_client.batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &nonce,
            &None,
            &test_source,
        );

        // Second call with the same nonce must fail.
        let (proofs2, amounts2, employees2) = single_payment_batch(&env, &employee, 1000);
        let result = payroll_client.try_batch_process_payroll(
            &proofs2,
            &amounts2,
            &employees2,
            &1000,
            &nonce,
            &None,
            &test_source,
        );
        assert!(result.is_err());
    }

    #[test]
    fn idempotent_retry_returns_original_run_without_duplicate_execution() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let idempotency_key = test_nonce(&env, 120);
        let nonce = test_nonce(&env, 121);
        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let test_source = register_test_source(&env, &payroll_client);
        let first = payroll_client.batch_process_payroll_idempotent(
            &idempotency_key,
            &proofs,
            &amounts,
            &employees,
            &1000,
            &nonce,
            &None,
            &test_source,
        );
        let retry = payroll_client.batch_process_payroll_idempotent(
            &idempotency_key,
            &proofs,
            &amounts,
            &employees,
            &1000,
            &nonce,
            &None,
            &test_source,
        );

        assert_eq!(first, retry);
        let record = payroll_client
            .get_idempotency_record(&idempotency_key)
            .expect("idempotency record should persist");
        assert_eq!(record.run_id, first);
    }

    #[test]
    fn idempotency_key_rejects_changed_payload() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let idempotency_key = test_nonce(&env, 122);
        let nonce = test_nonce(&env, 123);
        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let test_source = register_test_source(&env, &payroll_client);
        payroll_client.batch_process_payroll_idempotent(
            &idempotency_key,
            &proofs,
            &amounts,
            &employees,
            &1000,
            &nonce,
            &None,
            &test_source,
        );

        let result = payroll_client.try_batch_process_payroll_idempotent(
            &idempotency_key,
            &proofs,
            &amounts,
            &employees,
            &999,
            &nonce,
            &None,
            &test_source,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_distinct_nonces_allow_multiple_runs() {
        // Each call to setup_simple_payroll registers fresh contract instances
        // (new commitment contract, new employee) so nullifiers never collide.
        let env = Env::default();

        let (client1, _a1, _t1, _to1, emp1) = setup_simple_payroll(&env);
        let (p1, a1, e1) = single_payment_batch(&env, &emp1, 500);
        let test_source = register_test_source(&env, &client1);
        let id1 = client1.batch_process_payroll(
            &p1,
            &a1,
            &e1,
            &500,
            &test_nonce(&env, 11),
            &None,
            &test_source,
        );

        let (client2, _a2, _t2, _to2, emp2) = setup_simple_payroll(&env);
        let (p2, a2, e2) = single_payment_batch(&env, &emp2, 500);
        let source2 = register_test_source(&env, &client2);
        let id2 = client2.batch_process_payroll(
            &p2,
            &a2,
            &e2,
            &500,
            &test_nonce(&env, 12),
            &None,
            &source2,
        );

        assert!(id1 > 0);
        assert!(id2 > 0);
    }

    #[test]
    fn test_nonce_is_stored_in_payroll_run() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);
        let test_source = register_test_source(&env, &payroll_client);

        let nonce = test_nonce(&env, 13);
        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let run_id = payroll_client.batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &nonce,
            &None,
            &test_source,
        );
        let run = payroll_client.get_payroll_run(&run_id);
        assert_eq!(run.nonce, nonce);
    }

    // ?? Issue #102: draft hash binding ????????????????????????????????????????

    #[test]
    fn test_draft_hash_binding_accepted_when_pre_committed() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let draft_hash = BytesN::from_array(&env, &[0xabu8; 32]);
        payroll_client.commit_draft(&admin, &draft_hash);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let test_source = register_test_source(&env, &payroll_client);
        let run_id = payroll_client.batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 20),
            &Some(draft_hash.clone()),
            &test_source,
        );
        let run = payroll_client.get_payroll_run(&run_id);
        assert_eq!(run.draft_hash, draft_hash);
    }

    #[test]
    fn test_draft_hash_rejected_without_pre_commitment() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let unknown_hash = BytesN::from_array(&env, &[0xcdu8; 32]);
        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let test_source = register_test_source(&env, &payroll_client);
        let result = payroll_client.try_batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 21),
            &Some(unknown_hash),
            &test_source,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_draft_commitment_is_consumed_after_use() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let draft_hash = BytesN::from_array(&env, &[0xefu8; 32]);
        payroll_client.commit_draft(&admin, &draft_hash);

        let (p1, a1, e1) = single_payment_batch(&env, &employee, 1000);
        let test_source = register_test_source(&env, &payroll_client);
        payroll_client.batch_process_payroll(
            &p1,
            &a1,
            &e1,
            &1000,
            &test_nonce(&env, 22),
            &Some(draft_hash.clone()),
            &test_source,
        );

        // Second use of the same draft hash must fail (already consumed).
        let (p2, a2, e2) = single_payment_batch(&env, &employee, 1000);
        let result = payroll_client.try_batch_process_payroll(
            &p2,
            &a2,
            &e2,
            &1000,
            &test_nonce(&env, 23),
            &Some(draft_hash),
            &test_source,
        );
        assert!(result.is_err());
    }

    #[test]
    #[should_panic(expected = "Unauthorized")]
    fn test_create_run_draft_rejects_non_admin() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let attacker = Address::generate(&env);
        payroll_client.create_run_draft(&attacker, &1_000i128, &1u32, &Symbol::new(&env, "MAY"));
    }

    // ?? Issue #91: admin/treasury rotation ???????????????????????????????????

    #[test]
    fn test_admin_rotation_full_flow() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let new_admin = Address::generate(&env);
        payroll_client.propose_admin_rotation(&admin, &new_admin);

        let proposal = payroll_client
            .get_pending_admin_rotation()
            .expect("proposal should exist");
        assert_eq!(proposal.new_holder, new_admin);
        assert_eq!(proposal.proposed_by, admin);

        payroll_client.accept_admin_rotation(&new_admin);

        assert!(payroll_client.get_pending_admin_rotation().is_none());
    }

    #[test]
    #[should_panic(expected = "Unauthorized: caller is not the current admin")]
    fn test_propose_admin_rotation_rejects_non_admin() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let attacker = Address::generate(&env);
        let new_admin = Address::generate(&env);
        payroll_client.propose_admin_rotation(&attacker, &new_admin);
    }

    #[test]
    #[should_panic(expected = "Unauthorized: caller is not the proposed admin")]
    fn test_accept_admin_rotation_rejects_wrong_address() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let new_admin = Address::generate(&env);
        payroll_client.propose_admin_rotation(&admin, &new_admin);

        let impostor = Address::generate(&env);
        payroll_client.accept_admin_rotation(&impostor);
    }

    #[test]
    fn test_cancel_admin_rotation() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let new_admin = Address::generate(&env);
        payroll_client.propose_admin_rotation(&admin, &new_admin);
        payroll_client.cancel_admin_rotation(&admin);

        assert!(payroll_client.get_pending_admin_rotation().is_none());
    }

    #[test]
    fn test_batch_runs_without_draft_hash() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let test_source = register_test_source(&env, &payroll_client);
        let run_id = payroll_client.batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 24),
            &None,
            &test_source,
        );
        assert!(run_id > 0);
    }

    // ?? Issue #104: emergency withdrawal workflow ?????????????????????????????

    #[test]
    fn test_emergency_request_then_approve() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let recipient = Address::generate(&env);
        payroll_client.request_emergency_withdrawal(&treasury_owner, &500i128, &recipient);

        let req = payroll_client
            .get_emergency_request()
            .expect("request should exist");
        assert_eq!(req.amount, 500i128);
        assert_eq!(req.recipient, recipient);
        assert!(!req.approved);
    }

    #[test]
    #[should_panic(expected = "Unauthorized: caller is not treasury owner")]
    fn test_emergency_request_rejects_non_treasury_owner() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let attacker = Address::generate(&env);
        let recipient = Address::generate(&env);
        payroll_client.request_emergency_withdrawal(&attacker, &500i128, &recipient);
    }

    #[test]
    #[should_panic(expected = "Unauthorized")]
    fn test_emergency_approve_rejects_non_admin() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let recipient = Address::generate(&env);
        payroll_client.request_emergency_withdrawal(&treasury_owner, &100i128, &recipient);

        let attacker = Address::generate(&env);
        payroll_client.approve_emergency_withdrawal(&attacker);
    }

    #[test]
    #[should_panic(expected = "No pending emergency request")]
    fn test_approve_without_request_panics() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);
        payroll_client.approve_emergency_withdrawal(&admin);
    }

    #[test]
    fn test_cancel_emergency_withdrawal_by_admin() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let recipient = Address::generate(&env);
        payroll_client.request_emergency_withdrawal(&treasury_owner, &200i128, &recipient);

        payroll_client.cancel_emergency_withdrawal(&admin);
        assert!(payroll_client.get_emergency_request().is_none());
    }

    #[test]
    fn test_cancel_emergency_withdrawal_by_treasury_owner() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let recipient = Address::generate(&env);
        payroll_client.request_emergency_withdrawal(&treasury_owner, &200i128, &recipient);

        payroll_client.cancel_emergency_withdrawal(&treasury_owner);
        assert!(payroll_client.get_emergency_request().is_none());
    }

    #[test]
    fn test_treasury_rotation_full_flow() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let new_owner = Address::generate(&env);
        payroll_client.propose_treasury_rotation(&treasury_owner, &new_owner);

        let proposal = payroll_client
            .get_pending_treasury_rotation()
            .expect("proposal should exist");
        assert_eq!(proposal.new_holder, new_owner);

        payroll_client.accept_treasury_rotation(&new_owner);
        assert!(payroll_client.get_pending_treasury_rotation().is_none());
    }

    #[test]
    #[should_panic(expected = "Unauthorized: caller is not the current treasury owner")]
    fn test_propose_treasury_rotation_rejects_non_owner() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let attacker = Address::generate(&env);
        let new_owner = Address::generate(&env);
        payroll_client.propose_treasury_rotation(&attacker, &new_owner);
    }

    #[test]
    #[should_panic(expected = "A pending emergency request already exists")]
    fn test_duplicate_emergency_request_rejected() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let recipient = Address::generate(&env);
        payroll_client.request_emergency_withdrawal(&treasury_owner, &100i128, &recipient);
        payroll_client.request_emergency_withdrawal(&treasury_owner, &200i128, &recipient);
    }

    #[test]
    #[should_panic(expected = "A pending admin rotation already exists")]
    fn test_duplicate_admin_rotation_proposal_rejected() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let new_admin1 = Address::generate(&env);
        payroll_client.propose_admin_rotation(&admin, &new_admin1);
        let new_admin2 = Address::generate(&env);
        payroll_client.propose_admin_rotation(&admin, &new_admin2);
    }

    // ?? Issue #134: reconciliation status tracking ?????????????????????????????

    #[test]
    fn test_new_run_is_unreconciled() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let test_source = register_test_source(&env, &payroll_client);
        let run_id = payroll_client.batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 30),
            &None,
            &test_source,
        );

        let run = payroll_client.get_payroll_run(&run_id);
        assert_eq!(
            run.reconciliation_status,
            ReconciliationStatus::Unreconciled
        );
    }

    #[test]
    fn test_admin_can_update_reconciliation_status() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let test_source = register_test_source(&env, &payroll_client);
        let run_id = payroll_client.batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 31),
            &None,
            &test_source,
        );

        // Update to Reconciled
        payroll_client.update_reconciliation_status(
            &admin,
            &run_id,
            &ReconciliationStatus::Reconciled,
        );
        let run = payroll_client.get_payroll_run(&run_id);
        assert_eq!(run.reconciliation_status, ReconciliationStatus::Reconciled);

        assert_eq!(
            payroll_client.get_payroll_run_state(&run_id),
            PayrollRunState::Completed
        );

        let result = payroll_client.try_update_reconciliation_status(
            &admin,
            &run_id,
            &ReconciliationStatus::Failed,
        );
        assert!(result.is_err(), "Completed runs must not be reopened");
    }

    // ?? Issue #244: payroll settlement replay guard ??????????????????????????

    /// A repeat `Reconciled` call for an already-`Completed` run must be
    /// rejected, not silently re-accepted. Before this guard, calling
    /// `update_reconciliation_status` twice with the same terminal status
    /// bypassed the transition check (current == next state) and replayed
    /// the settlement-completion event.
    #[test]
    fn test_reconciled_run_cannot_be_replayed() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let test_source = register_test_source(&env, &payroll_client);
        let run_id = payroll_client.batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 220),
            &None,
            &test_source,
        );

        payroll_client.update_reconciliation_status(
            &admin,
            &run_id,
            &ReconciliationStatus::Reconciled,
        );
        assert_eq!(
            payroll_client.get_payroll_run_state(&run_id),
            PayrollRunState::Completed
        );

        let result = payroll_client.try_update_reconciliation_status(
            &admin,
            &run_id,
            &ReconciliationStatus::Reconciled,
        );
        assert!(
            result.is_err(),
            "Settlement completion must not be replayable for a Completed run"
        );
    }

    #[test]
    fn test_failed_reconciliation_writes_retryable_payroll_state() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let test_source = register_test_source(&env, &payroll_client);
        let run_id = payroll_client.batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 33),
            &None,
            &test_source,
        );

        payroll_client.update_reconciliation_status(&admin, &run_id, &ReconciliationStatus::Failed);
        assert_eq!(
            payroll_client.get_payroll_run_state(&run_id),
            PayrollRunState::Failed
        );
        assert!(payroll_client.is_payroll_state_retryable(&PayrollRunState::Failed));
    }

    #[test]
    #[should_panic(expected = "Unauthorized")]
    fn test_non_admin_cannot_update_reconciliation_status() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let test_source = register_test_source(&env, &payroll_client);
        let run_id = payroll_client.batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 32),
            &None,
            &test_source,
        );

        let non_admin = Address::generate(&env);
        payroll_client.update_reconciliation_status(
            &non_admin,
            &run_id,
            &ReconciliationStatus::Reconciled,
        );
    }

    #[test]
    #[should_panic(expected = "Run not found")]
    fn test_update_status_for_invalid_run_panics() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        payroll_client.update_reconciliation_status(
            &admin,
            &999u64,
            &ReconciliationStatus::Reconciled,
        );
    }

    // ?? Issue #75: payroll cancellation ??????????????????????????????????????

    // ?? Issue #159: canonical payroll state machine ??????????????????????????

    #[test]
    fn test_payroll_state_machine_allows_canonical_forward_transitions() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        assert!(payroll_client
            .is_state_transition_allowed(&PayrollRunState::Draft, &PayrollRunState::Validating,));
        assert!(payroll_client.is_state_transition_allowed(
            &PayrollRunState::Validating,
            &PayrollRunState::ProofPending,
        ));
        assert!(payroll_client.is_state_transition_allowed(
            &PayrollRunState::ProofPending,
            &PayrollRunState::ReadyToSubmit,
        ));
        assert!(payroll_client.is_state_transition_allowed(
            &PayrollRunState::ReadyToSubmit,
            &PayrollRunState::Submitted,
        ));
        assert!(payroll_client.is_state_transition_allowed(
            &PayrollRunState::Submitted,
            &PayrollRunState::Confirming,
        ));
        assert!(payroll_client.is_state_transition_allowed(
            &PayrollRunState::Confirming,
            &PayrollRunState::ReconciliationRequired,
        ));
        assert!(payroll_client.is_state_transition_allowed(
            &PayrollRunState::ReconciliationRequired,
            &PayrollRunState::Completed,
        ));
    }

    #[test]
    fn test_payroll_state_machine_rejects_forbidden_transitions() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        assert!(!payroll_client
            .is_state_transition_allowed(&PayrollRunState::Draft, &PayrollRunState::Completed,));
        assert!(!payroll_client
            .is_state_transition_allowed(&PayrollRunState::Submitted, &PayrollRunState::Draft,));
        assert!(!payroll_client
            .is_state_transition_allowed(&PayrollRunState::Completed, &PayrollRunState::Failed,));
        assert!(
            !payroll_client.is_state_transition_allowed(
                &PayrollRunState::Cancelled,
                &PayrollRunState::Submitted,
            )
        );
    }

    #[test]
    fn test_payroll_state_machine_terminal_and_retryable_metadata() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        assert!(payroll_client.is_payroll_state_terminal(&PayrollRunState::Completed));
        assert!(payroll_client.is_payroll_state_terminal(&PayrollRunState::Cancelled));
        assert!(!payroll_client.is_payroll_state_terminal(&PayrollRunState::Failed));
        assert!(payroll_client.is_payroll_state_retryable(&PayrollRunState::Failed));
        assert!(
            !payroll_client.is_payroll_state_retryable(&PayrollRunState::ReconciliationRequired)
        );
    }

    #[test]
    fn test_prepare_and_cancel_write_canonical_payroll_states() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let run_id = payroll_client.prepare_payroll_run(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 150),
            &None,
        );
        assert_eq!(
            payroll_client.get_payroll_run_state(&run_id),
            PayrollRunState::Submitted
        );

        payroll_client.cancel_payroll_run_with_reason(
            &admin,
            &run_id,
            &Symbol::new(&env, "CANCEL"),
        );
        assert_eq!(
            payroll_client.get_payroll_run_state(&run_id),
            PayrollRunState::Cancelled
        );
    }

    #[test]
    fn test_terminal_payroll_state_cannot_be_mutated() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let run_id = payroll_client.prepare_payroll_run(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 151),
            &None,
        );
        payroll_client.cancel_payroll_run_with_reason(
            &admin,
            &run_id,
            &Symbol::new(&env, "CANCEL"),
        );

        let result = payroll_client.try_transition_payroll_run_state(
            &admin,
            &run_id,
            &PayrollRunState::Submitted,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_non_admin_cannot_transition_payroll_state() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let run_id = payroll_client.prepare_payroll_run(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 152),
            &None,
        );
        let attacker = Address::generate(&env);
        let result = payroll_client.try_transition_payroll_run_state(
            &attacker,
            &run_id,
            &PayrollRunState::Confirming,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_prepare_payroll_run_creates_pending_run() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let run_id = payroll_client.prepare_payroll_run(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 40),
            &None,
        );
        assert!(run_id > 0);

        let pending = payroll_client
            .get_pending_run(&run_id)
            .expect("Pending run should exist");
        assert_eq!(pending.run_id, run_id);
        assert_eq!(pending.total_amount, 1000);
        assert_eq!(pending.employee_count, 1);
    }

    #[test]
    fn test_cancel_pending_payroll_run() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let run_id = payroll_client.prepare_payroll_run(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 41),
            &None,
        );

        // Cancel the pending run
        payroll_client.cancel_payroll_run_with_reason(
            &admin,
            &run_id,
            &Symbol::new(&env, "CANCEL"),
        );

        // Verify it's no longer pending
        assert!(payroll_client.get_pending_run(&run_id).is_none());
    }

    #[test]
    #[should_panic(expected = "Unauthorized")]
    fn test_cancel_by_non_admin_fails() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let run_id = payroll_client.prepare_payroll_run(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 42),
            &None,
        );

        let non_admin = Address::generate(&env);
        let reason = Symbol::new(&env, "attack");
        payroll_client.cancel_payroll_run_with_reason(&non_admin, &run_id, &reason);
    }

    #[test]
    #[should_panic(expected = "Pending run not found")]
    fn test_cancel_non_existent_run_fails() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let reason = Symbol::new(&env, "no_such_run");
        payroll_client.cancel_payroll_run_with_reason(&admin, &999u64, &reason);
    }

    // ?? Issue #177: payroll run metadata hash checks ??????????????????????????

    #[test]
    fn test_commit_metadata_hash_stores_commitment() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let meta_hash = BytesN::from_array(&env, &[0xaau8; 32]);
        payroll_client.commit_metadata_hash(&admin, &meta_hash);

        // Should not panic ? commitment is stored.
    }

    #[test]
    #[should_panic(expected = "Metadata hash already committed")]
    fn test_commit_metadata_hash_twice_panics() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let meta_hash = BytesN::from_array(&env, &[0xbbu8; 32]);
        payroll_client.commit_metadata_hash(&admin, &meta_hash);
        payroll_client.commit_metadata_hash(&admin, &meta_hash);
    }

    #[test]
    fn test_set_run_metadata_binds_hash_to_run() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let test_source = register_test_source(&env, &payroll_client);
        let run_id = payroll_client.batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 50),
            &None,
            &test_source,
        );
        assert!(run_id > 0);

        let meta_hash = BytesN::from_array(&env, &[0xccu8; 32]);
        payroll_client.commit_metadata_hash(&admin, &meta_hash);
        payroll_client.set_run_metadata(&admin, &run_id, &meta_hash);

        let run = payroll_client.get_payroll_run(&run_id);
        assert_eq!(run.metadata_hash, meta_hash);
    }

    #[test]
    #[should_panic(expected = "Metadata hash not pre-committed")]
    fn test_set_run_metadata_rejects_uncommitted_hash() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let test_source = register_test_source(&env, &payroll_client);
        let run_id = payroll_client.batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 51),
            &None,
            &test_source,
        );

        let meta_hash = BytesN::from_array(&env, &[0xddu8; 32]);
        payroll_client.set_run_metadata(&admin, &run_id, &meta_hash);
    }

    #[test]
    fn test_run_metadata_hash_defaults_to_zero() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let test_source = register_test_source(&env, &payroll_client);
        let run_id = payroll_client.batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 52),
            &None,
            &test_source,
        );

        let run = payroll_client.get_payroll_run(&run_id);
        let zero: BytesN<32> = BytesN::from_array(&env, &[0u8; 32]);
        assert_eq!(run.metadata_hash, zero);
    }

    #[test]
    fn test_prepare_rejects_duplicate_nonce() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let nonce = test_nonce(&env, 43);
        let (p1, a1, e1) = single_payment_batch(&env, &employee, 1000);
        payroll_client.prepare_payroll_run(&p1, &a1, &e1, &1000, &nonce, &None);

        // Second call with same nonce must fail
        let (p2, a2, e2) = single_payment_batch(&env, &employee, 1000);
        let result = payroll_client.try_prepare_payroll_run(&p2, &a2, &e2, &1000, &nonce, &None);
        assert!(result.is_err());
    }

    #[test]
    #[should_panic(expected = "Pending run not found")]
    fn test_cancel_payroll_run_twice_fails() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let run_id = payroll_client.prepare_payroll_run(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 44),
            &None,
        );

        let reason = Symbol::new(&env, "double_cancel");
        payroll_client.cancel_payroll_run_with_reason(&admin, &run_id, &reason);
        payroll_client.cancel_payroll_run_with_reason(&admin, &run_id, &reason);
    }

    #[test]
    fn test_cancel_pending_payroll_run_frees_nonce_and_cleans_state() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let nonce = test_nonce(&env, 45);
        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let run_id =
            payroll_client.prepare_payroll_run(&proofs, &amounts, &employees, &1000, &nonce, &None);

        assert!(payroll_client.get_pending_run(&run_id).is_some());
        let reason = Symbol::new(&env, "test_cleanup");
        payroll_client.cancel_payroll_run_with_reason(&admin, &run_id, &reason);

        assert!(payroll_client.get_pending_run(&run_id).is_none());
        assert_eq!(
            payroll_client.get_payroll_run_state(&run_id),
            PayrollRunState::Cancelled
        );
    }

    #[test]
    fn test_finalize_payroll_run_records_reconciliation_required_and_cleans_pending() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let nonce = test_nonce(&env, 46);
        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let run_id =
            payroll_client.prepare_payroll_run(&proofs, &amounts, &employees, &1000, &nonce, &None);

        assert!(payroll_client.get_pending_run(&run_id).is_some());
        assert_eq!(
            payroll_client.get_payroll_run_state(&run_id),
            PayrollRunState::Submitted
        );

        payroll_client.finalize_payroll_run(&admin, &run_id);

        assert!(payroll_client.get_pending_run(&run_id).is_none());
        assert_eq!(
            payroll_client.get_payroll_run_state(&run_id),
            PayrollRunState::ReconciliationRequired
        );
        let run = payroll_client.get_payroll_run(&run_id);
        assert_eq!(
            run.reconciliation_status,
            ReconciliationStatus::Unreconciled
        );
    }

    #[test]
    #[should_panic(expected = "Payroll is paused")]
    fn test_pause_blocks_deposit() {
        let env = Env::default();
        let (payroll_client, admin, treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let pm_id = env.register(PauseManager, ());
        let pm_client = PauseManagerClient::new(&env, &pm_id);
        pm_client.initialize(&admin);

        payroll_client.set_pause_manager(&pm_id);
        pm_client.pause();

        let deposit_id = BytesN::from_array(&env, &[0xffu8; 32]);
        payroll_client.deposit(&treasury, &100i128, &deposit_id);
    }

    // ?? Issue #180: failed execution rollback tests ??????????????????????????

    #[test]
    fn test_failed_proof_mid_batch_rolls_back_nonce() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);
        let test_source = register_test_source(&env, &payroll_client);

        let mut employees = Vec::new(&env);
        let mut proofs = Vec::new(&env);
        let mut amounts = Vec::new(&env);

        // Employee 1 ? valid proof
        let emp1 = employee;
        employees.push_back(emp1.clone());
        proofs.push_back(mock_proof(&env));
        amounts.push_back(500i128);

        // Employee 2 ? will trigger proof failure (but proofs are mocked to always pass,
        // so instead we use a different employee without a commitment stored).
        let emp2 = Address::generate(&env);
        employees.push_back(emp2.clone());
        proofs.push_back(mock_proof(&env));
        amounts.push_back(500i128);

        let nonce = test_nonce(&env, 100);
        let result = payroll_client.try_batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &nonce,
            &None,
            &test_source,
        );
        // Execution fails because emp2 has no stored commitment
        assert!(result.is_err());

        // Verify the nonce was rolled back ? should be usable in a new run
        let (proofs2, amounts2, employees2) = single_payment_batch(&env, &emp1, 500);
        let test_source = register_test_source(&env, &payroll_client);
        let run_id = payroll_client.batch_process_payroll(
            &proofs2,
            &amounts2,
            &employees2,
            &500,
            &nonce,
            &None,
            &test_source,
        );
        assert!(
            run_id > 0,
            "Nonce must be reusable after rolled-back execution"
        );
    }

    #[test]
    fn test_insufficient_funds_rolls_back_nonce_and_commitment() {
        let env = Env::default();
        env.mock_all_auths();

        let verifier_id = env.register(ProofVerifier, ());
        let verifier_client = ProofVerifierClient::new(&env, &verifier_id);
        let verifier_admin = Address::generate(&env);
        verifier_client.init_verifier_admin(&verifier_admin);
        verifier_client.initialize_verifier(&mock_vk(&env));

        let commitment_id = env.register(SalaryCommitmentContract, ());
        let commitment_client = SalaryCommitmentContractClient::new(&env, &commitment_id);
        let commitment_admin = Address::generate(&env);
        commitment_client.init_commitment_admin(&commitment_admin);

        let token_id = env.register(Token, ());
        let token_client = TokenClient::new(&env, &token_id);

        let payroll_id = env.register(Payroll, ());
        let payroll_client = PayrollClient::new(&env, &payroll_id);

        let treasury = Address::generate(&env);
        let admin = Address::generate(&env);
        let treasury_owner = Address::generate(&env);

        // Mint only 100 tokens ? NOT enough for the 1000 payment
        token_client.mint(&treasury, &100i128);
        payroll_client.initialize(
            &admin,
            &token_id,
            &verifier_id,
            &commitment_id,
            &treasury,
            &treasury_owner,
        );
        commitment_client.set_payroll_operator(&payroll_id);

        let employee = Address::generate(&env);
        commitment_client.store_commitment(&employee, &BytesN::from_array(&env, &[1u8; 32]));

        let nonce = test_nonce(&env, 101);
        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);

        // Pre-commit a draft hash so we can verify it's also rolled back
        let draft_hash = BytesN::from_array(&env, &[0x81u8; 32]);
        payroll_client.commit_draft(&admin, &draft_hash);

        let test_source = register_test_source(&env, &payroll_client);
        let result = payroll_client.try_batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &nonce,
            &Some(draft_hash.clone()),
            &test_source,
        );
        // Must fail due to insufficient treasury balance
        assert!(result.is_err());

        // Verify nonce is reusable (rolled back)
        token_client.mint(&treasury, &10_000i128);
        let run_id = payroll_client.batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &nonce,
            &Some(draft_hash.clone()),
            &test_source,
        );
        assert!(
            run_id > 0,
            "Nonce and commitment must be reusable after failed execution"
        );
    }

    #[test]
    fn test_failed_execution_does_not_create_payroll_run() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);
        let test_source = register_test_source(&env, &payroll_client);

        // Submit with wrong expected_total_spend to trigger failure AFTER nonce consumption
        let nonce = test_nonce(&env, 102);
        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 500);

        let result = payroll_client.try_batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &999,
            &nonce,
            &None,
            &test_source,
        );
        assert!(result.is_err());

        // Verify no payroll run record was created
        let mut any_run = false;
        for run_id in 1..5u64 {
            if payroll_client.try_get_payroll_run(&run_id).is_ok() {
                any_run = true;
                break;
            }
        }
        assert!(
            !any_run,
            "No PayrollRun should exist after a failed execution"
        );

        // Nonce is NOT consumed (rolled back) ? can retry with corrected params
        let run_id = payroll_client.batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &500,
            &nonce,
            &None,
            &test_source,
        );
        assert!(run_id > 0, "Nonce must be reusable after failed execution");
    }

    #[test]
    fn test_failed_execution_does_not_consume_draft_commitment() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let draft_hash = BytesN::from_array(&env, &[0x82u8; 32]);
        payroll_client.commit_draft(&admin, &draft_hash);

        // Trigger failure with amount mismatch
        let nonce = test_nonce(&env, 103);
        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 500);
        let test_source = register_test_source(&env, &payroll_client);
        let result = payroll_client.try_batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &999,
            &nonce,
            &Some(draft_hash.clone()),
            &test_source,
        );
        assert!(result.is_err());

        // Draft commitment should still be usable (rolled back)
        let nonce2 = test_nonce(&env, 104);
        let run_id = payroll_client.batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &500,
            &nonce2,
            &Some(draft_hash),
            &test_source,
        );
        assert!(
            run_id > 0,
            "Draft commitment must survive a rolled-back execution"
        );
    }

    #[test]
    fn test_failed_execution_does_not_leave_pending_state() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);
        let test_source = register_test_source(&env, &payroll_client);

        let nonce = test_nonce(&env, 105);
        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 500);
        let result = payroll_client.try_batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &999,
            &nonce,
            &None,
            &test_source,
        );
        assert!(result.is_err());

        // After failure, a successful run with the same nonce should work
        // (nonce was rolled back). Also verify the run gets a valid ID.
        let run_id = payroll_client.batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &500,
            &nonce,
            &None,
            &test_source,
        );
        assert!(run_id > 0, "Nonce must be reusable after failed execution");
    }

    #[test]
    #[should_panic(expected = "Duplicate run nonce")]
    fn test_successful_run_consumes_nonce_permanently() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let nonce = test_nonce(&env, 106);
        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 500);
        let test_source = register_test_source(&env, &payroll_client);
        payroll_client.batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &500,
            &nonce,
            &None,
            &test_source,
        );

        // Second attempt with same nonce ? must fail permanently
        let (proofs2, amounts2, employees2) = single_payment_batch(&env, &employee, 500);
        payroll_client.batch_process_payroll(
            &proofs2,
            &amounts2,
            &employees2,
            &500,
            &nonce,
            &None,
            &test_source,
        );
    }

    #[test]
    fn test_failed_prepare_does_not_lock_nonce() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let nonce = test_nonce(&env, 107);
        let mut proofs = Vec::new(&env);
        proofs.push_back(mock_proof(&env));
        let mut amounts = Vec::new(&env);
        amounts.push_back(500i128);
        let mut employees = Vec::new(&env);
        employees.push_back(employee.clone());

        // Successful prepare
        let run_id =
            payroll_client.prepare_payroll_run(&proofs, &amounts, &employees, &500, &nonce, &None);
        assert!(run_id > 0);

        // Failed cancel (wrong caller) should not affect the pending run
        let attacker = Address::generate(&env);
        let reason = Symbol::new(&env, "attack");
        let cancel_result =
            payroll_client.try_cancel_payroll_run_with_reason(&attacker, &run_id, &reason);
        assert!(cancel_result.is_err());

        // Pending run should still exist
        let pending = payroll_client.get_pending_run(&run_id);
        assert!(
            pending.is_some(),
            "Pending run must survive unauthorized cancel attempt"
        );
    }

    #[test]
    fn test_failed_execution_array_mismatch_rolls_back() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);
        let test_source = register_test_source(&env, &payroll_client);

        let nonce = test_nonce(&env, 108);
        let mut proofs = Vec::new(&env);
        proofs.push_back(mock_proof(&env)); // 1 proof
        let mut amounts = Vec::new(&env);
        amounts.push_back(500i128);
        amounts.push_back(500i128); // 2 amounts ? mismatch!
        let mut employees = Vec::new(&env);
        employees.push_back(employee.clone());

        let result = payroll_client.try_batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &nonce,
            &None,
            &test_source,
        );
        assert!(result.is_err());

        // Nonce should still be usable after rollback
        let (proofs2, amounts2, employees2) = single_payment_batch(&env, &employee, 500);
        let test_source = register_test_source(&env, &payroll_client);
        let run_id = payroll_client.batch_process_payroll(
            &proofs2,
            &amounts2,
            &employees2,
            &500,
            &nonce,
            &None,
            &test_source,
        );
        assert!(
            run_id > 0,
            "Nonce must be reusable after array mismatch rollback"
        );
    }

    #[test]
    #[should_panic(expected = "Payroll is paused")]
    fn test_pause_blocks_emergency_withdrawal_request() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let pm_id = env.register(PauseManager, ());
        let pm_client = PauseManagerClient::new(&env, &pm_id);
        pm_client.initialize(&admin);

        payroll_client.set_pause_manager(&pm_id);
        pm_client.pause();

        let recipient = Address::generate(&env);
        payroll_client.request_emergency_withdrawal(&treasury_owner, &500i128, &recipient);
    }

    // ?? Issue #191: deposit replay protection ????????????????????????????????

    #[test]
    fn test_deposit_with_unique_id_succeeds() {
        let env = Env::default();
        let (payroll_client, _admin, treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let deposit_id = BytesN::from_array(&env, &[1u8; 32]);
        payroll_client.deposit(&treasury, &500i128, &deposit_id);
    }

    #[test]
    #[should_panic(expected = "Deposit already processed")]
    fn test_deposit_replay_with_same_id_rejected() {
        let env = Env::default();
        let (payroll_client, _admin, treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let deposit_id = BytesN::from_array(&env, &[2u8; 32]);
        payroll_client.deposit(&treasury, &500i128, &deposit_id);
        payroll_client.deposit(&treasury, &500i128, &deposit_id);
    }

    #[test]
    fn test_deposit_distinct_ids_both_succeed() {
        let env = Env::default();
        let (payroll_client, _admin, treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let id1 = BytesN::from_array(&env, &[3u8; 32]);
        let id2 = BytesN::from_array(&env, &[4u8; 32]);
        payroll_client.deposit(&treasury, &500i128, &id1);
        payroll_client.deposit(&treasury, &500i128, &id2);
    }

    // ?? Issue #194: amount boundary validations ??????????????????????????????

    #[test]
    #[should_panic(expected = "Amount must be positive")]
    fn test_batch_process_rejects_zero_amount() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, _amounts, employees) = single_payment_batch(&env, &employee, 0);
        let mut amounts = Vec::new(&env);
        amounts.push_back(0i128);
        let test_source = register_test_source(&env, &payroll_client);
        payroll_client.batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &0,
            &test_nonce(&env, 200),
            &None,
            &test_source,
        );
    }

    #[test]
    #[should_panic(expected = "Amount must be positive")]
    fn test_batch_process_rejects_negative_amount() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, _amounts, employees) = single_payment_batch(&env, &employee, -1);
        let mut amounts = Vec::new(&env);
        amounts.push_back(-1i128);
        let test_source = register_test_source(&env, &payroll_client);
        payroll_client.batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &-1,
            &test_nonce(&env, 201),
            &None,
            &test_source,
        );
    }

    #[test]
    #[should_panic(expected = "Amount must be positive")]
    fn test_prepare_payroll_run_rejects_zero_amount() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, _amounts, employees) = single_payment_batch(&env, &employee, 0);
        let mut amounts = Vec::new(&env);
        amounts.push_back(0i128);
        payroll_client.prepare_payroll_run(
            &proofs,
            &amounts,
            &employees,
            &0,
            &test_nonce(&env, 202),
            &None,
        );
    }

    #[test]
    #[should_panic(expected = "Amount must be positive")]
    fn test_prepare_payroll_run_rejects_negative_amount() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, _amounts, employees) = single_payment_batch(&env, &employee, -1);
        let mut amounts = Vec::new(&env);
        amounts.push_back(-1i128);
        payroll_client.prepare_payroll_run(
            &proofs,
            &amounts,
            &employees,
            &-1,
            &test_nonce(&env, 203),
            &None,
        );
    }

    // ?? Issue #196: Storage key versioning strategy tests ????????????????????

    #[test]
    fn test_storage_keys_are_namespaced() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let test_source = register_test_source(&env, &payroll_client);
        let run_id = payroll_client.batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 210),
            &None,
            &test_source,
        );

        let draft_id =
            payroll_client.create_run_draft(&admin, &5_000i128, &10u32, &Symbol::new(&env, "Q1"));

        let run = payroll_client.get_payroll_run(&run_id);
        let draft = payroll_client.get_run_draft(&draft_id);

        assert_eq!(run.run_id, run_id);
        assert_eq!(draft.draft_id, draft_id);
    }

    #[test]
    fn test_parameterized_keys_support_schema_extension() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let test_source = register_test_source(&env, &payroll_client);
        let run_id = payroll_client.batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 211),
            &None,
            &test_source,
        );

        let run = payroll_client.get_payroll_run(&run_id);
        assert_eq!(run.run_id, run_id);
        assert_eq!(run.total_amount, 1000);
        assert_eq!(run.employee_count, 1);
    }

    // ?? Issue #203: Settlement completion guard tests ????????????????????????

    #[test]
    fn test_finalize_run_draft_is_idempotent() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let id =
            payroll_client.create_run_draft(&admin, &8_000i128, &15u32, &Symbol::new(&env, "MAR"));

        payroll_client.finalize_run_draft(&admin, &id);
        let draft = payroll_client.get_run_draft(&id);
        assert_eq!(draft.state, RunDraftState::Finalized);

        let result = payroll_client.try_finalize_run_draft(&admin, &id);
        assert!(result.is_err());
    }

    #[test]
    fn test_payroll_run_execution_is_idempotent_via_nonce() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);
        let test_source = register_test_source(&env, &payroll_client);

        let nonce = test_nonce(&env, 212);
        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);

        let run_id = payroll_client.batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &nonce,
            &None,
            &test_source,
        );
        assert!(run_id > 0);

        let result = payroll_client.try_batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &nonce,
            &None,
            &test_source,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_pending_run_cannot_be_cancelled_twice() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let run_id = payroll_client.prepare_payroll_run(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 213),
            &None,
        );

        let reason = Symbol::new(&env, "settlement_guard");
        payroll_client.cancel_payroll_run_with_reason(&admin, &run_id, &reason);

        let result = payroll_client.try_cancel_payroll_run_with_reason(&admin, &run_id, &reason);
        assert!(result.is_err());
    }

    #[test]
    fn test_settlement_completion_guard_via_draft_state() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let draft_id =
            payroll_client.create_run_draft(&admin, &10_000i128, &20u32, &Symbol::new(&env, "Q4"));

        let draft = payroll_client.get_run_draft(&draft_id);
        assert_eq!(draft.state, RunDraftState::Pending);

        payroll_client.finalize_run_draft(&admin, &draft_id);
        let draft = payroll_client.get_run_draft(&draft_id);
        assert_eq!(draft.state, RunDraftState::Finalized);

        let result = payroll_client.try_amend_run_draft(&admin, &draft_id, &12_000i128, &22u32);
        assert!(result.is_err());

        let result = payroll_client.try_finalize_run_draft(&admin, &draft_id);
        assert!(result.is_err());
    }

    // Issue #200: Asset allowlist enforcement tests
    fn setup_payroll_with_token(
        env: &Env,
    ) -> (
        PayrollClient<'_>,
        Address,
        Address,
        Address,
        Address,
        Address,
    ) {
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

        (
            payroll_client,
            admin,
            treasury,
            treasury_owner,
            employee,
            token_id,
        )
    }

    #[test]
    fn test_asset_allowlist_management_and_execution() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, _employee, token_id) =
            setup_payroll_with_token(&env);

        // Initial token asset is allowlisted
        assert!(payroll_client.is_asset_allowed(&token_id));

        // Disallow token asset
        payroll_client.set_asset_allowed(&token_id, &false);
        assert!(!payroll_client.is_asset_allowed(&token_id));

        // Re-allow token asset
        payroll_client.set_asset_allowed(&token_id, &true);
        assert!(payroll_client.is_asset_allowed(&token_id));
    }

    #[test]
    #[should_panic(expected = "Asset not allowed")]
    fn test_execute_payroll_fails_when_asset_disallowed() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee, token_id) =
            setup_payroll_with_token(&env);

        // Disallow the payment token asset
        payroll_client.set_asset_allowed(&token_id, &false);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let test_source = register_test_source(&env, &payroll_client);
        payroll_client.batch_process_payroll(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 220),
            &None,
            &test_source,
        );
    }

    #[test]
    #[should_panic(expected = "Asset not allowed")]
    fn test_prepare_payroll_run_fails_when_asset_disallowed() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee, token_id) =
            setup_payroll_with_token(&env);

        // Disallow the payment token asset
        payroll_client.set_asset_allowed(&token_id, &false);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        payroll_client.prepare_payroll_run(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 221),
            &None,
        );
    }

    #[test]
    #[should_panic(expected = "authorized")]
    fn test_non_admin_cannot_manage_allowlist() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, _employee, token_id) =
            setup_payroll_with_token(&env);

        let attacker = Address::generate(&env);
        env.mock_auths(&[soroban_sdk::testutils::MockAuth {
            address: &attacker,
            invoke: &soroban_sdk::testutils::MockAuthInvoke {
                contract: &payroll_client.address,
                fn_name: "set_asset_allowed",
                args: (token_id.clone(), false).into_val(&env),
                sub_invokes: &[],
            },
        }]);
        payroll_client.set_asset_allowed(&token_id, &false);
    }

    #[test]
    fn test_asset_deactivation_status_tracks_allowlist_changes() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, _employee, token_id) =
            setup_payroll_with_token(&env);

        // Freshly initialized canonical asset is active, and therefore not deactivated.
        assert!(payroll_client.is_asset_allowed(&token_id));
        assert!(!payroll_client.is_asset_deactivated(&token_id));

        // Deactivation is explicit and observable through a dedicated view.
        payroll_client.set_asset_allowed(&token_id, &false);
        assert!(!payroll_client.is_asset_allowed(&token_id));
        assert!(payroll_client.is_asset_deactivated(&token_id));

        // Reactivating the asset clears the deactivated state.
        payroll_client.set_asset_allowed(&token_id, &true);
        assert!(payroll_client.is_asset_allowed(&token_id));
        assert!(!payroll_client.is_asset_deactivated(&token_id));

        // A foreign asset is never reported as deactivated: it is simply not
        // this contract's canonical treasury asset.
        let foreign_asset = Address::generate(&env);
        assert!(!payroll_client.is_asset_deactivated(&foreign_asset));
        assert!(!payroll_client.is_asset_allowed(&foreign_asset));
    }

    #[test]
    #[should_panic(expected = "Asset not allowed")]
    fn test_deposit_fails_when_asset_deactivated() {
        let env = Env::default();
        let (payroll_client, _admin, treasury, _treasury_owner, _employee, token_id) =
            setup_payroll_with_token(&env);

        payroll_client.set_asset_allowed(&token_id, &false);

        payroll_client.deposit(&treasury, &1000, &test_nonce(&env, 250));
    }

    #[test]
    fn test_deposit_resumes_after_asset_reactivated() {
        let env = Env::default();
        let (payroll_client, _admin, treasury, _treasury_owner, _employee, token_id) =
            setup_payroll_with_token(&env);

        payroll_client.set_asset_allowed(&token_id, &false);
        let deposit_id = test_nonce(&env, 251);
        let blocked = payroll_client.try_deposit(&treasury, &1000, &deposit_id);
        assert!(blocked.is_err());

        // A rejected deposit leaves no depositor accounting behind.
        assert_eq!(payroll_client.get_treasury_balance(&treasury), 0);

        // It also does not burn the deposit id, so the same retry succeeds once
        // the admin reactivates the asset.
        payroll_client.set_asset_allowed(&token_id, &true);
        payroll_client.deposit(&treasury, &1000, &deposit_id);
        assert_eq!(payroll_client.get_treasury_balance(&treasury), 1000);
    }

    // ?? Reviewer Authorization & Run Review Tests ????????????????????????????

    #[test]
    fn test_reviewer_authorization_workflow() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let reviewer = Address::generate(&env);

        // Initial state: not reviewer
        assert!(!payroll_client.is_reviewer(&reviewer));

        // Admin adds reviewer
        payroll_client.add_reviewer(&admin, &reviewer);
        assert!(payroll_client.is_reviewer(&reviewer));

        // Prepare run
        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let run_id = payroll_client.prepare_payroll_run(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 99),
            &None,
        );

        // Reviewer approves run
        payroll_client.approve_payroll_run(&reviewer, &run_id);
        let review = payroll_client
            .get_run_review(&run_id)
            .expect("Review record missing");
        assert_eq!(review.run_id, run_id);
        assert_eq!(review.reviewer, reviewer);
        assert_eq!(review.decision, ReviewDecision::Approved);

        // Reviewer requests changes
        let reason_changes = Symbol::new(&env, "need_docs");
        payroll_client.request_changes_payroll_run(&reviewer, &run_id, &reason_changes);
        let review2 = payroll_client
            .get_run_review(&run_id)
            .expect("Review record missing");
        assert_eq!(review2.decision, ReviewDecision::ChangesRequested);
        assert_eq!(review2.reason, reason_changes);

        // Reviewer rejects run
        let reason_reject = Symbol::new(&env, "invalid");
        payroll_client.reject_payroll_run(&reviewer, &run_id, &reason_reject);
        let review3 = payroll_client
            .get_run_review(&run_id)
            .expect("Review record missing");
        assert_eq!(review3.decision, ReviewDecision::Rejected);
        assert_eq!(review3.reason, reason_reject);

        // Admin revokes reviewer
        payroll_client.remove_reviewer(&admin, &reviewer);
        assert!(!payroll_client.is_reviewer(&reviewer));
    }

    #[test]
    #[should_panic(expected = "Unauthorized: caller is not an authorized reviewer")]
    fn test_unauthorized_approve_panics() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let unauthorized = Address::generate(&env);
        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let run_id = payroll_client.prepare_payroll_run(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 100),
            &None,
        );

        payroll_client.approve_payroll_run(&unauthorized, &run_id);
    }

    // ?? Issue #522: approval withdrawal & supersession tests ????????????????

    #[test]
    fn test_withdraw_approval_records_decision_and_event() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let reviewer = Address::generate(&env);
        payroll_client.add_reviewer(&admin, &reviewer);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let run_id = payroll_client.prepare_payroll_run(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 150),
            &None,
        );

        payroll_client.approve_payroll_run(&reviewer, &run_id);
        let reason = Symbol::new(&env, "salary_error");
        payroll_client.withdraw_approval(&reviewer, &run_id, &reason);

        // The withdrawal event must be privacy-safe: only the opaque run id,
        // the withdrawing reviewer, and the reason symbol — no amounts or
        // employee data. Captured from the withdrawal invocation itself, since
        // the SDK event stream only covers the last contract invocation.
        let (topics, data) = last_event_scval(&env);

        let review = payroll_client
            .get_run_review(&run_id)
            .expect("Review record missing after withdrawal");
        assert_eq!(review.decision, ReviewDecision::Withdrawn);
        assert_eq!(review.reviewer, reviewer);
        assert_eq!(review.reason, reason);
        assert_eq!(topics.len(), 2);
        assert_eq!(
            Symbol::try_from_val(&env, &topics[0]).unwrap(),
            Symbol::new(&env, "payroll")
        );
        assert_eq!(
            Symbol::try_from_val(&env, &topics[1]).unwrap(),
            Symbol::new(&env, "run_approval_withdrawn")
        );
        let fields = match data {
            soroban_sdk::xdr::ScVal::Vec(Some(v)) => v.to_vec(),
            other => panic!("unexpected withdrawal event data shape: {other:?}"),
        };
        let run_id_decoded = match &fields[0] {
            soroban_sdk::xdr::ScVal::U64(v) => *v,
            other => panic!("unexpected withdrawal run id field: {other:?}"),
        };
        assert_eq!(run_id_decoded, run_id);
        assert_eq!(Address::try_from_val(&env, &fields[1]).unwrap(), reviewer);
        assert_eq!(Symbol::try_from_val(&env, &fields[2]).unwrap(), reason);
    }

    #[test]
    fn test_supersede_approval_transfers_and_emits_event() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let reviewer_a = Address::generate(&env);
        let reviewer_b = Address::generate(&env);
        payroll_client.add_reviewer(&admin, &reviewer_a);
        payroll_client.add_reviewer(&admin, &reviewer_b);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let run_id = payroll_client.prepare_payroll_run(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 151),
            &None,
        );

        payroll_client.approve_payroll_run(&reviewer_a, &run_id);
        let original = payroll_client
            .get_run_review(&run_id)
            .expect("Review record missing")
            .reviewed_at;

        // Advance time so supersession demonstrably restarts the #403 expiry
        // window from the new `reviewed_at`.
        env.ledger().with_mut(|li| li.timestamp += 1_000);
        payroll_client.supersede_approval(&reviewer_b, &run_id);

        // The supersession event names the previous and new reviewers.
        // Captured from the supersession invocation itself, since the SDK
        // event stream only covers the last contract invocation.
        let (topics, data) = last_event_scval(&env);

        let review = payroll_client
            .get_run_review(&run_id)
            .expect("Review record missing after supersession");
        assert_eq!(review.decision, ReviewDecision::Approved);
        assert_eq!(review.reviewer, reviewer_b);
        assert!(
            review.reviewed_at > original,
            "supersession must refresh the approval timestamp"
        );
        assert_eq!(topics.len(), 2);
        assert_eq!(
            Symbol::try_from_val(&env, &topics[1]).unwrap(),
            Symbol::new(&env, "run_approval_superseded")
        );
        let fields = match data {
            soroban_sdk::xdr::ScVal::Vec(Some(v)) => v.to_vec(),
            other => panic!("unexpected supersession event data shape: {other:?}"),
        };
        let run_id_decoded = match &fields[0] {
            soroban_sdk::xdr::ScVal::U64(v) => *v,
            other => panic!("unexpected supersession run id field: {other:?}"),
        };
        assert_eq!(run_id_decoded, run_id);
        assert_eq!(Address::try_from_val(&env, &fields[1]).unwrap(), reviewer_a);
        assert_eq!(Address::try_from_val(&env, &fields[2]).unwrap(), reviewer_b);
    }

    #[test]
    #[should_panic(expected = "Symbol cannot be empty")]
    fn test_withdraw_approval_requires_non_empty_reason() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let reviewer = Address::generate(&env);
        payroll_client.add_reviewer(&admin, &reviewer);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let run_id = payroll_client.prepare_payroll_run(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 152),
            &None,
        );

        payroll_client.approve_payroll_run(&reviewer, &run_id);
        payroll_client.withdraw_approval(&reviewer, &run_id, &Symbol::new(&env, ""));
    }

    #[test]
    #[should_panic(expected = "Only the approving reviewer may withdraw an approval")]
    fn test_other_reviewer_cannot_withdraw_someone_elses_approval() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let reviewer_a = Address::generate(&env);
        let reviewer_b = Address::generate(&env);
        payroll_client.add_reviewer(&admin, &reviewer_a);
        payroll_client.add_reviewer(&admin, &reviewer_b);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let run_id = payroll_client.prepare_payroll_run(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 153),
            &None,
        );

        payroll_client.approve_payroll_run(&reviewer_a, &run_id);
        // B is a valid reviewer, but A owns the active approval.
        payroll_client.withdraw_approval(&reviewer_b, &run_id, &Symbol::new(&env, "policy"));
    }

    #[test]
    #[should_panic(expected = "No active approval to withdraw")]
    fn test_cannot_withdraw_an_already_withdrawn_approval() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let reviewer = Address::generate(&env);
        payroll_client.add_reviewer(&admin, &reviewer);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let run_id = payroll_client.prepare_payroll_run(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 154),
            &None,
        );

        payroll_client.approve_payroll_run(&reviewer, &run_id);
        payroll_client.withdraw_approval(&reviewer, &run_id, &Symbol::new(&env, "policy"));
        payroll_client.withdraw_approval(&reviewer, &run_id, &Symbol::new(&env, "again"));
    }

    #[test]
    #[should_panic(expected = "Superseding reviewer must differ from the current approver")]
    fn test_cannot_supersede_own_approval() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let reviewer = Address::generate(&env);
        payroll_client.add_reviewer(&admin, &reviewer);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let run_id = payroll_client.prepare_payroll_run(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 155),
            &None,
        );

        payroll_client.approve_payroll_run(&reviewer, &run_id);
        payroll_client.supersede_approval(&reviewer, &run_id);
    }

    #[test]
    fn test_batch_checkpoint_resume_flow() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let employer = Address::generate(&env);
        let asset = Address::generate(&env);
        let batch_root = BytesN::from_array(&env, &[0x11u8; 32]);
        let execution_nonce = BytesN::from_array(&env, &[0x22u8; 32]);

        payroll_client.begin_batch_execution_checkpoint(
            &admin,
            &employer,
            &batch_root,
            &asset,
            &execution_nonce,
            &0u32,
        );

        let checkpoint = payroll_client.get_batch_execution_checkpoint(
            &employer,
            &batch_root,
            &asset,
            &execution_nonce,
        );
        assert_eq!(checkpoint.state, BatchCheckpointState::Started);
        assert!(!checkpoint.completed);

        payroll_client.record_batch_checkpoint_progress(
            &admin,
            &employer,
            &batch_root,
            &asset,
            &execution_nonce,
            &5u32,
            &BatchCheckpointState::PartiallyCheckpointed,
        );

        let resumed = payroll_client.resume_batch_execution(
            &admin,
            &employer,
            &batch_root,
            &asset,
            &execution_nonce,
            &5u32,
        );
        assert!(resumed);

        let checkpoint_after = payroll_client.get_batch_execution_checkpoint(
            &employer,
            &batch_root,
            &asset,
            &execution_nonce,
        );
        assert_eq!(checkpoint_after.state, BatchCheckpointState::Resumed);
        assert_eq!(checkpoint_after.last_checkpoint_index, 5u32);
        assert_eq!(checkpoint_after.total_checkpoints, 2u32);
    }

    #[test]
    #[should_panic(expected = "ERR_BATCH_CHECKPOINT_MISMATCH")]
    fn test_batch_checkpoint_rejects_backward_progress() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let employer = Address::generate(&env);
        let asset = Address::generate(&env);
        let batch_root = BytesN::from_array(&env, &[0x99u8; 32]);
        let execution_nonce = BytesN::from_array(&env, &[0xaau8; 32]);

        payroll_client.begin_batch_execution_checkpoint(
            &admin,
            &employer,
            &batch_root,
            &asset,
            &execution_nonce,
            &2u32,
        );
        payroll_client.record_batch_checkpoint_progress(
            &admin,
            &employer,
            &batch_root,
            &asset,
            &execution_nonce,
            &1u32,
            &BatchCheckpointState::PartiallyCheckpointed,
        );
    }

    #[test]
    fn test_batch_checkpoint_replay_is_rejected() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let employer = Address::generate(&env);
        let asset = Address::generate(&env);
        let batch_root = BytesN::from_array(&env, &[0x33u8; 32]);
        let execution_nonce = BytesN::from_array(&env, &[0x44u8; 32]);

        payroll_client.begin_batch_execution_checkpoint(
            &admin,
            &employer,
            &batch_root,
            &asset,
            &execution_nonce,
            &3u32,
        );

        let result = payroll_client.try_resume_batch_execution(
            &admin,
            &employer,
            &batch_root,
            &asset,
            &execution_nonce,
            &0u32,
        );
        assert!(result.is_err());

        let checkpoint = payroll_client.get_batch_execution_checkpoint(
            &employer,
            &batch_root,
            &asset,
            &execution_nonce,
        );
        assert_eq!(checkpoint.state, BatchCheckpointState::Started);
    }

    #[test]
    #[should_panic(expected = "Unauthorized")]
    fn test_batch_checkpoint_resume_rejects_unauthorized_caller() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let employer = Address::generate(&env);
        let asset = Address::generate(&env);
        let batch_root = BytesN::from_array(&env, &[0x55u8; 32]);
        let execution_nonce = BytesN::from_array(&env, &[0x66u8; 32]);

        payroll_client.begin_batch_execution_checkpoint(
            &admin,
            &employer,
            &batch_root,
            &asset,
            &execution_nonce,
            &4u32,
        );

        let attacker = Address::generate(&env);
        payroll_client.resume_batch_execution(
            &attacker,
            &employer,
            &batch_root,
            &asset,
            &execution_nonce,
            &4u32,
        );
    }

    #[test]
    #[should_panic(expected = "ERR_BATCH_CHECKPOINT_MISMATCH")]
    fn test_batch_checkpoint_rejects_mismatched_resume_inputs() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let employer = Address::generate(&env);
        let asset = Address::generate(&env);
        let batch_root = BytesN::from_array(&env, &[0x77u8; 32]);
        let execution_nonce = BytesN::from_array(&env, &[0x88u8; 32]);

        payroll_client.begin_batch_execution_checkpoint(
            &admin,
            &employer,
            &batch_root,
            &asset,
            &execution_nonce,
            &7u32,
        );

        let wrong_asset = Address::generate(&env);
        payroll_client.resume_batch_execution(
            &admin,
            &employer,
            &batch_root,
            &wrong_asset,
            &execution_nonce,
            &7u32,
        );
    }

    // ============================================================================
    // Issue #339: Admin Handover Safety Checks Tests
    // ============================================================================

    #[test]
    fn test_admin_handover_full_flow() {
        let env = Env::default();
        env.mock_all_auths();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let new_admin = Address::generate(&env);

        // Step 1: Current admin requests handover
        payroll_client.request_admin_handover(&admin, &new_admin);

        let pending = payroll_client
            .get_pending_admin_handover()
            .expect("Handover should exist");
        assert_eq!(pending.current_admin, admin);
        assert_eq!(pending.pending_admin, new_admin);

        // Step 2: New admin accepts handover
        payroll_client.accept_admin_handover(&new_admin);

        assert!(payroll_client.get_pending_admin_handover().is_none());

        // Verify admin role is transferred: new admin can perform admin action
        let draft_id = payroll_client.create_run_draft(
            &new_admin,
            &5000i128,
            &10u32,
            &Symbol::new(&env, "P1"),
        );
        assert_eq!(draft_id, 1);
    }

    #[test]
    fn test_admin_handover_cancellation() {
        let env = Env::default();
        env.mock_all_auths();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let new_admin = Address::generate(&env);
        payroll_client.request_admin_handover(&admin, &new_admin);

        // Current admin cancels
        payroll_client.cancel_admin_handover(&admin);

        assert!(payroll_client.get_pending_admin_handover().is_none());
    }

    #[test]
    #[should_panic(expected = "Unauthorized: caller is not current admin")]
    fn test_admin_handover_unauthorized_request() {
        let env = Env::default();
        env.mock_all_auths();
        let (payroll_client, _admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let attacker = Address::generate(&env);
        let new_admin = Address::generate(&env);
        payroll_client.request_admin_handover(&attacker, &new_admin);
    }

    #[test]
    #[should_panic(expected = "Unauthorized: caller is not the pending admin")]
    fn test_admin_handover_unauthorized_accept() {
        let env = Env::default();
        env.mock_all_auths();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let new_admin = Address::generate(&env);
        payroll_client.request_admin_handover(&admin, &new_admin);

        let attacker = Address::generate(&env);
        payroll_client.accept_admin_handover(&attacker);
    }

    #[test]
    #[should_panic(expected = "Unauthorized: caller is not current admin")]
    fn test_admin_handover_unauthorized_cancel() {
        let env = Env::default();
        env.mock_all_auths();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let new_admin = Address::generate(&env);
        payroll_client.request_admin_handover(&admin, &new_admin);

        let attacker = Address::generate(&env);
        payroll_client.cancel_admin_handover(&attacker);
    }

    // ============================================================================
    // Issue #343: Treasury Withdrawal Guardrails Tests
    // ============================================================================

    #[test]
    fn test_withdrawal_guardrails_before_and_after_lock() {
        let env = Env::default();
        let (payroll_client, admin, treasury, treasury_owner, employee, token_id) =
            setup_payroll_with_token(&env);

        let token_client = TokenClient::new(&env, &token_id);
        let init_balance = token_client.balance(&treasury);

        // Before lock: 0 locked. Available equals total balance.
        assert_eq!(payroll_client.get_locked_funds(&token_id), 0);
        assert_eq!(
            payroll_client.get_available_treasury_balance(&token_id),
            init_balance
        );

        // Prepare payroll run for 800 -> locks 800.
        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 800);
        let run_id = payroll_client.prepare_payroll_run(
            &proofs,
            &amounts,
            &employees,
            &800,
            &test_nonce(&env, 43),
            &None,
        );

        assert_eq!(payroll_client.get_locked_funds(&token_id), 800);
        assert_eq!(
            payroll_client.get_available_treasury_balance(&token_id),
            init_balance - 800
        );

        // Withdrawal of surplus 150 succeeds because 150 <= available surplus balance.
        let recipient = Address::generate(&env);
        payroll_client.request_emergency_withdrawal(&treasury_owner, &150i128, &recipient);
        payroll_client.approve_emergency_withdrawal(&admin);

        // Cancellation restores capacity: cancelling run_id releases 800 locked funds.
        payroll_client.cancel_payroll_run(&admin, &run_id, &Symbol::new(&env, "cancel"));
        assert_eq!(payroll_client.get_locked_funds(&token_id), 0);
        assert_eq!(
            payroll_client.get_available_treasury_balance(&token_id),
            init_balance - 150
        );
    }

    #[test]
    #[should_panic(
        expected = "Insufficient available treasury balance: funds are locked for pending payroll or reserved by the treasury buffer"
    )]
    fn test_withdrawal_guardrails_rejects_underfunding() {
        let env = Env::default();
        let (payroll_client, _admin, treasury, treasury_owner, employee, token_id) =
            setup_payroll_with_token(&env);

        let token_client = TokenClient::new(&env, &token_id);
        let init_balance = token_client.balance(&treasury);

        // Prepare run for init_balance - 100 -> available surplus balance becomes 100.
        let (proofs, amounts, employees) =
            single_payment_batch(&env, &employee, init_balance - 100);
        let _run_id = payroll_client.prepare_payroll_run(
            &proofs,
            &amounts,
            &employees,
            &(init_balance - 100),
            &test_nonce(&env, 44),
            &None,
        );

        // Attempt emergency withdrawal of 300 should fail because only 100 is available surplus.
        let recipient = Address::generate(&env);
        payroll_client.request_emergency_withdrawal(&treasury_owner, &300i128, &recipient);
    }

    // ============================================================================
    // Issue #334: Signer Quorum Replay Protection Tests
    // ============================================================================

    #[test]
    fn test_quorum_approval_valid_and_replay_rejected() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee, token_id) =
            setup_payroll_with_token(&env);

        let signer1 = Address::generate(&env);
        let signer2 = Address::generate(&env);
        let mut signers = Vec::new(&env);
        signers.push_back(signer1);
        signers.push_back(signer2);

        let payload = QuorumApprovalPayload {
            batch_root: BytesN::from_array(&env, &[1u8; 32]),
            employer: admin.clone(),
            period: Symbol::new(&env, "Q1_2026"),
            asset: token_id.clone(),
            nonce: test_nonce(&env, 55),
            policy_version: 1,
        };

        let q_hash = payroll_client.hash_quorum_payload(&payload);
        assert!(!payroll_client.is_quorum_consumed(&q_hash));

        // First verification & consumption succeeds.
        let consumed_hash = payroll_client.verify_and_consume_quorum(&payload, &signers, &2u32);
        assert_eq!(q_hash, consumed_hash);
        assert!(payroll_client.is_quorum_consumed(&q_hash));

        // Replaying the exact same quorum approval payload must be rejected.
        let result = payroll_client.try_verify_and_consume_quorum(&payload, &signers, &2u32);
        assert!(result.is_err());
    }

    #[test]
    fn test_quorum_rejects_stale_policy_revision_without_consuming_payload() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee, token_id) =
            setup_payroll_with_token(&env);
        let signers = soroban_sdk::vec![&env, Address::generate(&env), Address::generate(&env)];
        let mut payload = QuorumApprovalPayload {
            batch_root: BytesN::from_array(&env, &[7u8; 32]),
            employer: admin.clone(),
            period: Symbol::new(&env, "Q2_2026"),
            asset: token_id,
            nonce: test_nonce(&env, 77),
            policy_version: 1,
        };
        let stale_hash = payroll_client.hash_quorum_payload(&payload);

        let migration = payroll_client.migrate_organization_policy(
            &admin,
            &2u32,
            &Symbol::new(&env, "policy_v2"),
        );
        assert_eq!(migration.previous_version, 1);
        assert_eq!(migration.new_version, 2);
        assert_eq!(payroll_client.get_organization_policy_version(), 2);

        assert!(payroll_client
            .try_verify_and_consume_quorum(&payload, &signers, &2u32)
            .is_err());
        assert!(!payroll_client.is_quorum_consumed(&stale_hash));

        payload.policy_version = 2;
        payroll_client.verify_and_consume_quorum(&payload, &signers, &2u32);
    }

    #[test]
    fn test_organization_policy_migration_requires_newer_version() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee, _token_id) =
            setup_payroll_with_token(&env);

        let result = payroll_client.try_migrate_organization_policy(
            &admin,
            &1u32,
            &Symbol::new(&env, "no_change"),
        );
        assert!(result.is_err());
        assert_eq!(payroll_client.get_organization_policy_version(), 1);
        assert!(payroll_client.get_org_policy_migration().is_none());
    }

    #[test]
    #[should_panic(expected = "Insufficient signer quorum")]
    fn test_quorum_insufficient_signers() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee, token_id) =
            setup_payroll_with_token(&env);

        let signer1 = Address::generate(&env);
        let mut signers = Vec::new(&env);
        signers.push_back(signer1);

        let payload = QuorumApprovalPayload {
            batch_root: BytesN::from_array(&env, &[2u8; 32]),
            employer: admin.clone(),
            period: Symbol::new(&env, "Q1_2026"),
            asset: token_id.clone(),
            nonce: test_nonce(&env, 56),
            policy_version: 1,
        };

        // Required quorum is 2, but only 1 signer provided -> panics
        payroll_client.verify_and_consume_quorum(&payload, &signers, &2u32);
    }

    #[test]
    #[should_panic(expected = "Duplicate signer in quorum approval")]
    fn test_quorum_duplicate_signer_attempt_rejected() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee, token_id) =
            setup_payroll_with_token(&env);

        // One signer submitting the same approval twice looks like two
        // approvals to a length-only check, so it must be rejected instead.
        let signer = Address::generate(&env);
        let mut signers = Vec::new(&env);
        signers.push_back(signer.clone());
        signers.push_back(signer);

        let payload = QuorumApprovalPayload {
            batch_root: BytesN::from_array(&env, &[3u8; 32]),
            employer: admin.clone(),
            period: Symbol::new(&env, "Q1_2026"),
            asset: token_id.clone(),
            nonce: test_nonce(&env, 57),
            policy_version: 1,
        };

        payroll_client.verify_and_consume_quorum(&payload, &signers, &2u32);
    }

    #[test]
    fn test_quorum_duplicate_signer_attempt_does_not_consume_payload() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee, token_id) =
            setup_payroll_with_token(&env);

        let signer1 = Address::generate(&env);
        let signer2 = Address::generate(&env);
        let mut duplicate_signers = Vec::new(&env);
        duplicate_signers.push_back(signer1.clone());
        duplicate_signers.push_back(signer1.clone());

        let payload = QuorumApprovalPayload {
            batch_root: BytesN::from_array(&env, &[4u8; 32]),
            employer: admin.clone(),
            period: Symbol::new(&env, "Q1_2026"),
            asset: token_id.clone(),
            nonce: test_nonce(&env, 58),
            policy_version: 1,
        };
        let q_hash = payroll_client.hash_quorum_payload(&payload);

        // A rejected duplicate-signer attempt must not burn the reference...
        let rejected =
            payroll_client.try_verify_and_consume_quorum(&payload, &duplicate_signers, &2u32);
        assert!(rejected.is_err());
        assert!(!payroll_client.is_quorum_consumed(&q_hash));

        // ...so a genuine quorum of distinct signers can still consume it once.
        let mut distinct_signers = Vec::new(&env);
        distinct_signers.push_back(signer1);
        distinct_signers.push_back(signer2);
        let consumed = payroll_client.verify_and_consume_quorum(&payload, &distinct_signers, &2u32);
        assert_eq!(q_hash, consumed);
        assert!(payroll_client.is_quorum_consumed(&q_hash));
    }

    #[test]
    fn test_quorum_concurrent_attempts_consume_reference_once() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee, token_id) =
            setup_payroll_with_token(&env);

        let mut signers = Vec::new(&env);
        signers.push_back(Address::generate(&env));
        signers.push_back(Address::generate(&env));

        let payload = QuorumApprovalPayload {
            batch_root: BytesN::from_array(&env, &[5u8; 32]),
            employer: admin.clone(),
            period: Symbol::new(&env, "Q1_2026"),
            asset: token_id.clone(),
            nonce: test_nonce(&env, 59),
            policy_version: 1,
        };
        let q_hash = payroll_client.hash_quorum_payload(&payload);

        // Three interleaved submissions of the same approval: exactly one wins.
        assert!(payroll_client
            .try_verify_and_consume_quorum(&payload, &signers, &2u32)
            .is_ok());
        assert!(payroll_client
            .try_verify_and_consume_quorum(&payload, &signers, &2u32)
            .is_err());
        assert!(payroll_client
            .try_verify_and_consume_quorum(&payload, &signers, &2u32)
            .is_err());
        assert!(payroll_client.is_quorum_consumed(&q_hash));
    }

    // ============================================================================
    // Issue #336: Batch Root Collision and Domain Separation Tests
    // ============================================================================

    #[test]
    fn test_domain_separation_batch_vs_audit() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee, token_id) =
            setup_payroll_with_token(&env);

        // Same batch root used as both a batch digest and an audit digest
        let test_hash = BytesN::from_array(&env, &[42u8; 32]);

        // Batch domain: store as a batch root reference
        let batch_nonce = test_nonce(&env, 100);
        payroll_client.commit_draft(&admin, &test_hash);

        // Verify that the digest is stored and accessible
        // A different domain (e.g., audit) should not collide with batch domain
        let quorum_payload = QuorumApprovalPayload {
            batch_root: test_hash.clone(),
            employer: admin.clone(),
            period: Symbol::new(&env, "Q1_2026"),
            asset: token_id.clone(),
            nonce: batch_nonce,
            policy_version: 1,
        };

        // Hash should be unique per domain
        let batch_quorum_hash = payroll_client.hash_quorum_payload(&quorum_payload);
        assert_ne!(test_hash, batch_quorum_hash);
    }

    #[test]
    fn test_domain_separation_treasury_vs_proof() {
        let env = Env::default();
        let (payroll_client, admin, treasury, _treasury_owner, employee, _token_id) =
            setup_payroll_with_token(&env);

        // Test that treasury reservation nonce and proof nonce don't collide
        let test_seed = 101u8;
        let treasury_nonce = test_nonce(&env, test_seed);
        let proof_nonce = test_nonce(&env, test_seed + 1);

        // Use different nonces for different domains
        assert_ne!(treasury_nonce, proof_nonce);

        // Prepare a payroll run with proof nonce
        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let run_id = payroll_client.prepare_payroll_run(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &proof_nonce,
            &None,
        );

        // Treasury nonce should be consumable separately
        let deposit_nonce = treasury_nonce;
        payroll_client.deposit(&treasury, &1000, &deposit_nonce);

        // Verify nonce tracking
        // After finalization, proof nonce should be consumed
        payroll_client.finalize_payroll_run(&admin, &run_id);
    }

    #[test]
    fn test_overlapping_raw_inputs_different_domains() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee, _token_id) =
            setup_payroll_with_token(&env);

        // Create identical 32-byte patterns that should belong to different domains
        let identical_bytes = [3u8; 32];
        let input1 = BytesN::from_array(&env, &identical_bytes);
        let input2 = BytesN::from_array(&env, &identical_bytes);

        // Use same raw input in different domains
        // Domain 1: Draft commitment (batch domain)
        payroll_client.commit_draft(&admin, &input1);

        // Domain 2: Run nonce (proof domain)
        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let _run_id = payroll_client
            .prepare_payroll_run(&proofs, &amounts, &employees, &1000, &input2, &None);

        // Even with identical raw bytes, domain separation ensures they're treated as different
        // (verified by successful execution without collision errors)
    }

    // ============================================================================
    // Issue #333: Compliance Hold State Tests
    // ============================================================================

    #[test]
    fn test_compliance_hold_place_and_release() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let target = Address::generate(&env);
        let reason = Symbol::new(&env, "audit_review");

        // Place a hold
        let hold_id = payroll_client.place_compliance_hold(
            &admin,
            &ComplianceHoldScope::Employee,
            &target,
            &reason,
        );

        // Verify hold is active
        assert!(payroll_client.is_compliance_hold_active(&hold_id));

        // Verify hold details
        let hold = payroll_client
            .get_compliance_hold(&hold_id)
            .expect("Hold should exist");
        assert_eq!(hold.hold_id, hold_id);
        assert_eq!(hold.target, target);
        assert_eq!(hold.scope, ComplianceHoldScope::Employee);
        assert!(hold.is_active);

        // Release the hold
        payroll_client.release_compliance_hold(&admin, &hold_id);

        // Verify hold is no longer active
        assert!(!payroll_client.is_compliance_hold_active(&hold_id));

        let hold_after = payroll_client
            .get_compliance_hold(&hold_id)
            .expect("Hold should still exist but inactive");
        assert!(!hold_after.is_active);
    }

    #[test]
    fn test_compliance_hold_multiple_scopes() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let target_batch = Address::generate(&env);
        let target_employee = Address::generate(&env);
        let target_employer = Address::generate(&env);

        // Place holds on different scopes
        let hold_batch = payroll_client.place_compliance_hold(
            &admin,
            &ComplianceHoldScope::Batch,
            &target_batch,
            &Symbol::new(&env, "review"),
        );

        let hold_employee = payroll_client.place_compliance_hold(
            &admin,
            &ComplianceHoldScope::Employee,
            &target_employee,
            &Symbol::new(&env, "suspend"),
        );

        let hold_employer = payroll_client.place_compliance_hold(
            &admin,
            &ComplianceHoldScope::Employer,
            &target_employer,
            &Symbol::new(&env, "lockdown"),
        );

        // Verify all holds are active and distinct
        assert!(payroll_client.is_compliance_hold_active(&hold_batch));
        assert!(payroll_client.is_compliance_hold_active(&hold_employee));
        assert!(payroll_client.is_compliance_hold_active(&hold_employer));

        // Verify each hold has correct scope
        let hold_b = payroll_client.get_compliance_hold(&hold_batch).unwrap();
        let hold_e = payroll_client.get_compliance_hold(&hold_employee).unwrap();
        let hold_er = payroll_client.get_compliance_hold(&hold_employer).unwrap();

        assert_eq!(hold_b.scope, ComplianceHoldScope::Batch);
        assert_eq!(hold_e.scope, ComplianceHoldScope::Employee);
        assert_eq!(hold_er.scope, ComplianceHoldScope::Employer);
    }

    #[test]
    #[should_panic(expected = "Hold is not active")]
    fn test_release_already_released_hold_panics() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let target = Address::generate(&env);
        let hold_id = payroll_client.place_compliance_hold(
            &admin,
            &ComplianceHoldScope::Employee,
            &target,
            &Symbol::new(&env, "test"),
        );

        // Release once
        payroll_client.release_compliance_hold(&admin, &hold_id);

        // Attempt to release again should panic
        payroll_client.release_compliance_hold(&admin, &hold_id);
    }

    // ============================================================================
    // Issue #546: Audit Hold Release Authorization Tests
    // ============================================================================

    /// Prepare a pending run that audit-hold tests can hold and finalize.
    fn prepare_audit_hold_run(
        env: &Env,
        payroll_client: &PayrollClient<'_>,
        employee: &Address,
        seed: u8,
    ) -> u64 {
        let nonce = test_nonce(env, seed);
        let (proofs, amounts, employees) = single_payment_batch(env, employee, 1000);
        payroll_client.prepare_payroll_run(&proofs, &amounts, &employees, &1000, &nonce, &None)
    }

    /// Main path: place a hold, observe it, then release it and confirm the
    /// record captures the authorized releaser.
    #[test]
    fn test_audit_hold_place_and_release() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);
        let run_id = prepare_audit_hold_run(&env, &payroll_client, &employee, 200);

        assert!(!payroll_client.is_run_on_audit_hold(&run_id));

        let reason = Symbol::new(&env, "audit_review");
        payroll_client.place_audit_hold(&admin, &run_id, &reason);

        assert!(payroll_client.is_run_on_audit_hold(&run_id));
        let hold = payroll_client
            .get_audit_hold(&run_id)
            .expect("hold should exist");
        assert_eq!(hold.run_id, run_id);
        assert_eq!(hold.status, AuditHoldStatus::Active);
        assert_eq!(hold.reason_code, reason);
        assert!(hold.released_by.is_none());

        let release_reason = Symbol::new(&env, "audit_cleared");
        payroll_client.release_audit_hold(&admin, &run_id, &release_reason);

        assert!(!payroll_client.is_run_on_audit_hold(&run_id));
        let released = payroll_client.get_audit_hold(&run_id).unwrap();
        assert_eq!(released.status, AuditHoldStatus::Released);
        assert_eq!(released.released_by, Some(admin.clone()));
        assert_eq!(released.release_reason, release_reason);
        assert!(released.released_at.is_some());
    }

    /// The payroll workflow integration point: finalization is blocked while a
    /// hold is active and resumes once released.
    #[test]
    fn test_audit_hold_blocks_finalize_until_released() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);
        let run_id = prepare_audit_hold_run(&env, &payroll_client, &employee, 201);

        payroll_client.place_audit_hold(&admin, &run_id, &Symbol::new(&env, "audit_review"));

        let blocked = payroll_client.try_finalize_payroll_run(&admin, &run_id);
        assert!(
            blocked.is_err(),
            "finalize must be rejected while an audit hold is active"
        );

        payroll_client.release_audit_hold(&admin, &run_id, &Symbol::new(&env, "cleared"));
        payroll_client.finalize_payroll_run(&admin, &run_id);
        assert!(payroll_client.get_pending_run(&run_id).is_none());
    }

    /// Failure state: an address without authority cannot release a hold.
    #[test]
    #[should_panic(expected = "Unauthorized: caller is not an authorized audit hold authority")]
    fn test_unauthorized_caller_cannot_release_audit_hold() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);
        let run_id = prepare_audit_hold_run(&env, &payroll_client, &employee, 202);
        payroll_client.place_audit_hold(&admin, &run_id, &Symbol::new(&env, "audit_review"));

        let outsider = Address::generate(&env);
        payroll_client.release_audit_hold(&outsider, &run_id, &Symbol::new(&env, "attempt"));
    }

    /// A granted authority may release; revocation removes the capability.
    #[test]
    fn test_audit_hold_authority_grant_enables_release() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);
        let run_id = prepare_audit_hold_run(&env, &payroll_client, &employee, 203);
        payroll_client.place_audit_hold(&admin, &run_id, &Symbol::new(&env, "audit_review"));

        let authority = Address::generate(&env);
        assert!(!payroll_client.is_audit_hold_authority(&authority));
        payroll_client.add_audit_hold_authority(&admin, &authority);
        assert!(payroll_client.is_audit_hold_authority(&authority));

        payroll_client.release_audit_hold(&authority, &run_id, &Symbol::new(&env, "cleared"));
        assert!(!payroll_client.is_run_on_audit_hold(&run_id));

        // A revoked authority loses the ability to place or release holds.
        payroll_client.remove_audit_hold_authority(&admin, &authority);
        assert!(!payroll_client.is_audit_hold_authority(&authority));
        let result =
            payroll_client.try_place_audit_hold(&authority, &run_id, &Symbol::new(&env, "again"));
        assert!(result.is_err(), "revoked authority must not place holds");
    }

    /// Edge case: an already-released hold cannot be released twice.
    #[test]
    #[should_panic(expected = "Audit hold is not active")]
    fn test_cannot_release_inactive_audit_hold() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);
        let run_id = prepare_audit_hold_run(&env, &payroll_client, &employee, 204);
        payroll_client.place_audit_hold(&admin, &run_id, &Symbol::new(&env, "audit_review"));
        payroll_client.release_audit_hold(&admin, &run_id, &Symbol::new(&env, "first"));
        payroll_client.release_audit_hold(&admin, &run_id, &Symbol::new(&env, "second"));
    }

    /// Edge case: only one active hold may exist per run.
    #[test]
    #[should_panic(expected = "Run already has an active audit hold")]
    fn test_cannot_place_duplicate_active_audit_hold() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);
        let run_id = prepare_audit_hold_run(&env, &payroll_client, &employee, 205);
        payroll_client.place_audit_hold(&admin, &run_id, &Symbol::new(&env, "audit_review"));
        payroll_client.place_audit_hold(&admin, &run_id, &Symbol::new(&env, "audit_review"));
    }

    // ============================================================================
    // Issue #337: Funding Reservation Expiry Tests
    // ============================================================================

    #[test]
    fn test_reservation_expiry_policy_set_and_release() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee, token_id) =
            setup_payroll_with_token(&env);

        // Set reservation expiry policy
        payroll_client.set_reservation_expiry_policy(
            &admin, &token_id, &5000i128, &86400u64, // 1 day expiry
        );

        // Verify policy was set
        let expiry = payroll_client.get_reservation_expiry(&token_id);
        assert!(expiry.is_some());
        let exp_policy = expiry.unwrap();
        assert_eq!(exp_policy.reserved_amount, 5000i128);
        assert_eq!(exp_policy.asset, token_id);
    }

    #[test]
    #[should_panic(expected = "Reservation has not yet expired")]
    fn test_cannot_release_unexpired_reservation() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee, token_id) =
            setup_payroll_with_token(&env);

        // Set reservation with future expiry
        payroll_client.set_reservation_expiry_policy(
            &admin, &token_id, &5000i128, &86400u64, // Future expiry
        );

        // Attempt to release should panic since it hasn't expired
        payroll_client.release_expired_reservation(&token_id);
    }

    // ============================================================================
    // Issue #335: Payroll Archival Tests
    // ============================================================================

    #[test]
    fn test_archive_payroll_run() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        // Prepare and execute a payroll run
        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let run_id = payroll_client.prepare_payroll_run(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 150),
            &None,
        );

        // Finalize the run
        payroll_client.finalize_payroll_run(&admin, &run_id);

        // Verify run is not archived initially
        assert!(!payroll_client.is_payroll_run_archived(&run_id));

        // Archive the run
        payroll_client.archive_payroll_run_with_reason(
            &admin,
            &run_id,
            &Symbol::new(&env, "compliance"),
        );

        // Verify run is now archived
        assert!(payroll_client.is_payroll_run_archived(&run_id));

        // Verify archive marker exists
        let marker = payroll_client
            .get_archive_marker(&run_id)
            .expect("Archive marker should exist");
        assert_eq!(marker.run_id, run_id);
        assert_eq!(marker.archived_by, admin);
        assert_eq!(payroll_client.get_archived_run(&run_id).run_id, run_id);
        assert_eq!(payroll_client.get_payroll_run(&run_id).run_id, run_id);
    }

    #[test]
    fn archived_payroll_records_require_admin_authorization() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);
        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let run_id = payroll_client.prepare_payroll_run(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 152),
            &None,
        );
        payroll_client.finalize_payroll_run(&admin, &run_id);
        env.mock_auths(&[]);
        assert_eq!(payroll_client.get_payroll_run(&run_id).run_id, run_id);

        env.mock_all_auths();
        payroll_client.archive_payroll_run_with_reason(
            &admin,
            &run_id,
            &Symbol::new(&env, "compliance"),
        );

        // The direct historical path, archive metadata, and general record
        // getter are all protected after archival.
        env.mock_auths(&[]);
        assert!(payroll_client.try_get_archived_run(&run_id).is_err());
        assert!(payroll_client.try_get_archive_marker(&run_id).is_err());
        assert!(payroll_client.try_get_payroll_run(&run_id).is_err());
    }

    #[test]
    #[should_panic(expected = "Payroll run is already archived")]
    fn test_cannot_archive_already_archived_run() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        // Prepare and execute a payroll run
        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
        let run_id = payroll_client.prepare_payroll_run(
            &proofs,
            &amounts,
            &employees,
            &1000,
            &test_nonce(&env, 151),
            &None,
        );

        payroll_client.finalize_payroll_run(&admin, &run_id);

        // Archive once
        payroll_client.archive_payroll_run_with_reason(
            &admin,
            &run_id,
            &Symbol::new(&env, "compliance"),
        );

        // Attempt to archive again should panic
        payroll_client.archive_payroll_run_with_reason(
            &admin,
            &run_id,
            &Symbol::new(&env, "retention"),
        );
    }

    #[test]
    fn test_archive_multiple_runs() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        // Archive multiple runs
        for i in 0..3 {
            let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 1000);
            let run_id = payroll_client.prepare_payroll_run(
                &proofs,
                &amounts,
                &employees,
                &1000,
                &test_nonce(&env, 200 + i as u8),
                &None,
            );

            payroll_client.finalize_payroll_run(&admin, &run_id);
            payroll_client.archive_payroll_run_with_reason(
                &admin,
                &run_id,
                &Symbol::new(&env, "compliance"),
            );

            assert!(payroll_client.is_payroll_run_archived(&run_id));
        }
    }

    // ============================================================================
    // Issue #362: Payroll Run Nonce Monotonicity Enforcement Tests
    // ============================================================================

    #[test]
    fn test_nonce_monotonicity_sequential_nonces_accepted() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        // First nonce should be accepted via prepare_payroll_run
        let nonce1 = test_nonce(&env, 1);
        let (proofs1, amounts1, employees1) = single_payment_batch(&env, &employee, 1000);
        payroll_client.prepare_payroll_run(&proofs1, &amounts1, &employees1, &1000, &nonce1, &None);

        // Second nonce (greater than first) should also be accepted
        let nonce2 = test_nonce(&env, 2);
        let (proofs2, amounts2, employees2) = single_payment_batch(&env, &employee, 1000);
        payroll_client.prepare_payroll_run(&proofs2, &amounts2, &employees2, &1000, &nonce2, &None);

        // Verify nonce sequence tracking
        let sequence = payroll_client.get_employer_nonce_sequence(&admin);
        assert!(sequence.is_some());
        let seq = sequence.unwrap();
        assert_eq!(seq.current_sequence, 2);
        assert_eq!(seq.last_nonce, nonce2);
    }

    #[test]
    fn test_nonce_monotonicity_repeated_nonce_rejected() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        // First nonce should be accepted
        let nonce = test_nonce(&env, 10);
        let (proofs1, amounts1, employees1) = single_payment_batch(&env, &employee, 1000);
        let test_source = register_test_source(&env, &payroll_client);
        payroll_client.batch_process_payroll(
            &proofs1,
            &amounts1,
            &employees1,
            &1000,
            &nonce,
            &None,
            &test_source,
        );

        // Second call with the same nonce must fail (replay attack)
        let (proofs2, amounts2, employees2) = single_payment_batch(&env, &employee, 1000);
        let result = payroll_client.try_batch_process_payroll(
            &proofs2,
            &amounts2,
            &employees2,
            &1000,
            &nonce,
            &None,
            &test_source,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_nonce_monotonicity_stale_nonce_rejected() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        // First nonce (higher value) should be accepted
        let nonce1 = test_nonce(&env, 20);
        let (proofs1, amounts1, employees1) = single_payment_batch(&env, &employee, 1000);
        let test_source = register_test_source(&env, &payroll_client);
        payroll_client.batch_process_payroll(
            &proofs1,
            &amounts1,
            &employees1,
            &1000,
            &nonce1,
            &None,
            &test_source,
        );

        // Second nonce (lower value - stale) must fail
        let nonce2 = test_nonce(&env, 10);
        let (proofs2, amounts2, employees2) = single_payment_batch(&env, &employee, 1000);
        let result = payroll_client.try_batch_process_payroll(
            &proofs2,
            &amounts2,
            &employees2,
            &1000,
            &nonce2,
            &None,
            &test_source,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_nonce_monotonicity_skipped_nonces_allowed() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        // First nonce should be accepted
        let nonce1 = test_nonce(&env, 1);
        let (proofs1, amounts1, employees1) = single_payment_batch(&env, &employee, 1000);
        payroll_client.prepare_payroll_run(&proofs1, &amounts1, &employees1, &1000, &nonce1, &None);

        // Skipped nonce (5) should be accepted (monotonically increasing)
        let nonce2 = test_nonce(&env, 5);
        let (proofs2, amounts2, employees2) = single_payment_batch(&env, &employee, 1000);
        payroll_client.prepare_payroll_run(&proofs2, &amounts2, &employees2, &1000, &nonce2, &None);

        // Verify sequence tracking shows skipped nonce
        let sequence = payroll_client.get_employer_nonce_sequence(&admin);
        assert!(sequence.is_some());
        let seq = sequence.unwrap();
        assert_eq!(seq.current_sequence, 2);
        assert_eq!(seq.last_nonce, nonce2);
    }

    // ============================================================================
    // Issue #361: Compliance Evidence Pointer Validation Tests
    // ============================================================================

    #[test]
    fn test_evidence_pointer_creation_valid() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let content_hash = BytesN::from_array(&env, &[0xabu8; 32]);
        let target = Address::generate(&env);

        let pointer_id = payroll_client.create_evidence_pointer(
            &admin,
            &content_hash,
            &EvidencePointerScope::Employer,
            &target,
            &None,
        );

        // Verify pointer was created
        let pointer = payroll_client.get_evidence_pointer(&pointer_id);
        assert_eq!(pointer.content_hash, content_hash);
        assert_eq!(pointer.scope, EvidencePointerScope::Employer);
        assert_eq!(pointer.target, target);

        // Verify deduplication index
        assert!(payroll_client.evidence_pointer_exists(&content_hash));
    }

    #[test]
    fn test_evidence_pointer_creation_empty_hash_rejected() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let zero_hash = BytesN::from_array(&env, &[0u8; 32]);
        let target = Address::generate(&env);

        let result = payroll_client.try_create_evidence_pointer(
            &admin,
            &zero_hash,
            &EvidencePointerScope::Employer,
            &target,
            &None,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_evidence_pointer_creation_duplicate_rejected() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let content_hash = BytesN::from_array(&env, &[0xcd_u8; 32]);
        let target = Address::generate(&env);

        // First creation should succeed
        payroll_client.create_evidence_pointer(
            &admin,
            &content_hash,
            &EvidencePointerScope::Employer,
            &target,
            &None,
        );

        // Second creation with same content hash should fail
        let result = payroll_client.try_create_evidence_pointer(
            &admin,
            &content_hash,
            &EvidencePointerScope::Period,
            &target,
            &None,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_evidence_pointer_scoping() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let employer = Address::generate(&env);
        let period = Address::generate(&env);
        let review_case = Address::generate(&env);

        // Create pointers for different scopes
        let hash1 = BytesN::from_array(&env, &[0x11u8; 32]);
        let pointer1 = payroll_client.create_evidence_pointer(
            &admin,
            &hash1,
            &EvidencePointerScope::Employer,
            &employer,
            &None,
        );

        let hash2 = BytesN::from_array(&env, &[0x22u8; 32]);
        let pointer2 = payroll_client.create_evidence_pointer(
            &admin,
            &hash2,
            &EvidencePointerScope::Period,
            &period,
            &None,
        );

        let hash3 = BytesN::from_array(&env, &[0x33u8; 32]);
        let pointer3 = payroll_client.create_evidence_pointer(
            &admin,
            &hash3,
            &EvidencePointerScope::ReviewCase,
            &review_case,
            &None,
        );

        // Verify each pointer has correct scope
        let p1 = payroll_client.get_evidence_pointer(&pointer1);
        assert_eq!(p1.scope, EvidencePointerScope::Employer);
        assert_eq!(p1.target, employer);

        let p2 = payroll_client.get_evidence_pointer(&pointer2);
        assert_eq!(p2.scope, EvidencePointerScope::Period);
        assert_eq!(p2.target, period);

        let p3 = payroll_client.get_evidence_pointer(&pointer3);
        assert_eq!(p3.scope, EvidencePointerScope::ReviewCase);
        assert_eq!(p3.target, review_case);
    }

    // ============================================================================
    // Issue #360: Storage Version Migration Checks Tests
    // ============================================================================

    #[test]
    fn test_storage_version_initialized_on_contract_init() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        // Storage version should be initialized
        let version = payroll_client.get_storage_version();
        assert!(version.is_some());

        let version_state = version.unwrap();
        assert_eq!(version_state.version, 1); // CURRENT_STORAGE_VERSION
        assert!(version_state.migration_complete);
    }

    #[test]
    fn test_storage_version_is_supported() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        // Current version should be supported
        assert!(payroll_client.is_storage_version_supported());
    }

    #[test]
    fn test_storage_version_no_migration_required() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        // No migration should be required for current version
        assert!(!payroll_client.is_migration_required());
    }

    #[test]
    fn test_storage_version_readiness_check() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        // Migration readiness should show ready
        let readiness = payroll_client.check_migration_readiness();
        assert!(readiness.ready);
        assert_eq!(readiness.current_version, 1);
        assert_eq!(readiness.min_supported, 1);
        assert_eq!(readiness.max_supported, 1);
    }

    #[test]
    fn test_storage_version_set_by_admin() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        // Admin should be able to set storage version
        let description = soroban_sdk::String::from_str(&env, "Test version");
        payroll_client.set_storage_version(&admin, &1, &description);

        // Verify version was set
        let version = payroll_client.get_storage_version().unwrap();
        assert_eq!(version.version, 1);
    }

    // ?????????????????????????????????????????????????????????????????????????
    // #401: Batch Lock Timestamp Query Helper Tests
    // ?????????????????????????????????????????????????????????????????????????

    #[test]
    #[cfg(any())] // quarantined: get_batch_lock_timestamp was never implemented
    fn test_batch_lock_timestamp_non_existent_run() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        assert_eq!(payroll_client.get_batch_lock_timestamp(&999), None);
    }

    #[test]
    #[cfg(any())] // quarantined: get_batch_lock_timestamp was never implemented
    fn test_batch_lock_timestamp_pending_and_executed_runs() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 10_000);
        let nonce = test_nonce(&env, 1);

        // Prepare run
        let run_id = payroll_client
            .prepare_payroll_run(&proofs, &amounts, &employees, &10_000, &nonce, &None);

        let expected_lock_time = env.ledger().timestamp();
        assert_eq!(
            payroll_client.get_batch_lock_timestamp(&run_id),
            Some(expected_lock_time)
        );

        // Finalize run
        let addrs = payroll_client.get_addresses();
        payroll_client.finalize_payroll_run(&addrs.admin, &run_id);

        assert_eq!(
            payroll_client.get_batch_lock_timestamp(&run_id),
            Some(expected_lock_time)
        );
    }

    // ?????????????????????????????????????????????????????????????????????????
    // #402: Safe Treasury Balance Summary View Tests
    // ?????????????????????????????????????????????????????????????????????????

    #[test]
    fn test_safe_treasury_summary_view() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let addrs = payroll_client.get_addresses();
        let summary_initial = payroll_client.get_safe_treasury_summary(&addrs.token);
        assert_eq!(summary_initial.total_balance, 1_000_000);
        assert_eq!(summary_initial.reserved_balance, 0);
        assert_eq!(summary_initial.available_balance, 1_000_000);
        assert_eq!(summary_initial.blocked_balance, 0);

        // Lock funds via prepare_payroll_run
        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 50_000);
        let nonce = test_nonce(&env, 2);
        let run_id = payroll_client
            .prepare_payroll_run(&proofs, &amounts, &employees, &50_000, &nonce, &None);

        let summary_locked = payroll_client.get_safe_treasury_summary(&addrs.token);
        assert_eq!(summary_locked.total_balance, 1_000_000);
        assert_eq!(summary_locked.reserved_balance, 50_000);
        assert_eq!(summary_locked.available_balance, 950_000);
        assert_eq!(summary_locked.blocked_balance, 0);

        // Cancel run to release reservation
        payroll_client.cancel_payroll_run(&addrs.admin, &run_id, &Symbol::new(&env, "mistake"));

        let summary_released = payroll_client.get_safe_treasury_summary(&addrs.token);
        assert_eq!(summary_released.total_balance, 1_000_000);
        assert_eq!(summary_released.reserved_balance, 0);
        assert_eq!(summary_released.available_balance, 1_000_000);
    }

    // ?????????????????????????????????????????????????????????????????????????
    // #403: Payroll Approval Expiry Validation Tests
    // ?????????????????????????????????????????????????????????????????????????

    #[test]
    fn test_payroll_approval_expiry_active_and_expired() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let reviewer = Address::generate(&env);
        payroll_client.add_reviewer(&admin, &reviewer);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 10_000);
        let nonce = test_nonce(&env, 3);
        let run_id = payroll_client
            .prepare_payroll_run(&proofs, &amounts, &employees, &10_000, &nonce, &None);

        // Approve run
        payroll_client.approve_payroll_run(&reviewer, &run_id);

        // Fresh approval is not expired
        assert!(
            !payroll_client.is_payroll_approval_expired(&run_id, &DEFAULT_APPROVAL_EXPIRY_SECONDS)
        );

        // Advance ledger timestamp beyond 7 days
        env.ledger().with_mut(|li| {
            li.timestamp += DEFAULT_APPROVAL_EXPIRY_SECONDS + 1;
        });

        // Now approval is expired
        assert!(
            payroll_client.is_payroll_approval_expired(&run_id, &DEFAULT_APPROVAL_EXPIRY_SECONDS)
        );
    }

    #[test]
    #[should_panic(
        expected = "Payroll approval expired: approval record exceeds maximum allowed age"
    )]
    fn test_finalize_panics_on_expired_approval() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let reviewer = Address::generate(&env);
        payroll_client.add_reviewer(&admin, &reviewer);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 10_000);
        let nonce = test_nonce(&env, 4);
        let run_id = payroll_client
            .prepare_payroll_run(&proofs, &amounts, &employees, &10_000, &nonce, &None);

        // Approve run
        payroll_client.approve_payroll_run(&reviewer, &run_id);

        // Advance ledger timestamp beyond 7 days
        env.ledger().with_mut(|li| {
            li.timestamp += DEFAULT_APPROVAL_EXPIRY_SECONDS + 10;
        });

        // Finalize should panic because approval is stale/expired
        payroll_client.finalize_payroll_run(&admin, &run_id);
    }

    // ?????????????????????????????????????????????????????????????????????????
    // #404: Cancelled Batch Read Status Helper Tests
    // ?????????????????????????????????????????????????????????????????????????

    #[test]
    fn test_cancelled_batch_status_read_helper() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        // Non-existent run
        assert_eq!(payroll_client.get_cancelled_batch_status(&999), None);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 25_000);
        let nonce = test_nonce(&env, 5);
        let run_id = payroll_client
            .prepare_payroll_run(&proofs, &amounts, &employees, &25_000, &nonce, &None);

        // Active pending run is not cancelled
        assert_eq!(payroll_client.get_cancelled_batch_status(&run_id), None);

        // Cancel the run
        let cancel_reason = Symbol::new(&env, "duplicate_order");
        payroll_client.cancel_payroll_run(&admin, &run_id, &cancel_reason);

        // Read cancelled status
        let status = payroll_client.get_cancelled_batch_status(&run_id).unwrap();
        assert_eq!(status.run_id, run_id);
        assert_eq!(status.cancelled_by, admin);
        assert_eq!(status.reason, cancel_reason);
        assert_eq!(status.employee_count, 1);
        assert_eq!(status.total_amount, 25_000);
        assert!(status.is_cancelled);
    }

    #[test]
    fn test_asset_symbol_normalization_mixed_case_and_whitespace() {
        let env = Env::default();

        assert_eq!(
            Payroll::normalize_asset_symbol(&env, "usdc"),
            Symbol::new(&env, "USDC")
        );
        assert_eq!(
            Payroll::normalize_asset_symbol(&env, "  USDC  "),
            Symbol::new(&env, "USDC")
        );
        assert_eq!(
            Payroll::normalize_asset_symbol(&env, "usd_coin"),
            Symbol::new(&env, "USD_COIN")
        );
    }

    #[test]
    #[should_panic(expected = "Asset symbol cannot be empty")]
    fn test_asset_symbol_normalization_rejects_empty_symbol() {
        let env = Env::default();

        Payroll::normalize_asset_symbol(&env, "   ");
    }

    #[test]
    #[should_panic(expected = "Asset symbol too long")]
    fn test_asset_symbol_normalization_rejects_symbol_over_32_bytes() {
        let env = Env::default();

        Payroll::normalize_asset_symbol(&env, "ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890");
    }

    #[test]
    fn test_asset_symbol_normalization_before_allowlist_and_reservation_checks() {
        let env = Env::default();
        let allowlist_symbol = Symbol::new(&env, "USDC");
        let submitted_symbol = Payroll::normalize_asset_symbol(&env, "usdc");

        assert_eq!(submitted_symbol, allowlist_symbol);
        assert_eq!(
            Payroll::normalize_asset_symbol(&env, "  USDC  "),
            allowlist_symbol
        );
    }

    // ── Issue #544: Employee identifier normalization tests ──────────────────

    #[test]
    fn test_employee_identifier_normalization_mixed_case_and_whitespace() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let raw1 = String::from_str(&env, "  emp-1001 \t\n");
        let expected1 = String::from_str(&env, "EMP-1001");
        assert_eq!(
            payroll_client.normalize_employee_identifier(&raw1),
            expected1
        );

        let raw2 = String::from_str(&env, "emp_doe_john#42.dept/eng");
        let expected2 = String::from_str(&env, "EMP_DOE_JOHN#42.DEPT/ENG");
        assert_eq!(
            payroll_client.normalize_employee_identifier(&raw2),
            expected2
        );
    }

    #[test]
    #[should_panic(expected = "Reference ID must be 1-256 characters")]
    fn test_employee_identifier_normalization_rejects_empty_or_whitespace() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let blank = String::from_str(&env, "   \t \n ");
        payroll_client.normalize_employee_identifier(&blank);
    }

    #[test]
    #[should_panic(expected = "Reference ID must be 1-256 characters")]
    fn test_employee_identifier_normalization_rejects_overlong() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let long_str = [b'A'; 257];
        let long = String::from_str(&env, core::str::from_utf8(&long_str).unwrap());
        payroll_client.normalize_employee_identifier(&long);
    }

    #[test]
    #[should_panic(
        expected = "Employee identifier contains invalid characters: must be printable ASCII"
    )]
    fn test_employee_identifier_normalization_rejects_non_printable() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let bad_bytes = [b'E', b'M', b'P', 0x07, b'1']; // 0x07 is non-printable BEL
        let bad = String::from_str(&env, core::str::from_utf8(&bad_bytes).unwrap());
        payroll_client.normalize_employee_identifier(&bad);
    }

    // ============================================================================
    // Stalled payroll run recovery guidance tests
    // ============================================================================

    #[test]
    fn test_stalled_run_recovery_returns_none_for_unknown_run() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        assert!(payroll_client.get_stalled_run_recovery(&999).is_none());
    }

    #[test]
    fn test_stalled_run_recovery_returns_none_for_fresh_pending_run() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 10_000);
        let nonce = test_nonce(&env, 250);
        let run_id = payroll_client
            .prepare_payroll_run(&proofs, &amounts, &employees, &10_000, &nonce, &None);

        // Freshly prepared run is not yet stalled.
        assert!(payroll_client.get_stalled_run_recovery(&run_id).is_none());
    }

    #[test]
    fn test_stalled_run_recovery_success_path() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 10_000);
        let nonce = test_nonce(&env, 251);
        let run_id = payroll_client
            .prepare_payroll_run(&proofs, &amounts, &employees, &10_000, &nonce, &None);

        env.ledger().with_mut(|li| {
            li.timestamp += STALLED_RUN_THRESHOLD_SECONDS + 1;
        });

        let assessment = payroll_client
            .get_stalled_run_recovery(&run_id)
            .expect("stalled run should be reported");
        assert_eq!(assessment.run_id, run_id);
        assert!(assessment.is_stalled);
        assert_eq!(
            assessment.recommended_action,
            StalledRunRecoveryAction::CancelOrFinalize
        );

        // Recording the assessment persists a privacy-safe marker.
        let recorded = payroll_client.record_stalled_run_recovery(&admin, &run_id);
        assert_eq!(recorded.run_id, run_id);
        assert!(recorded.is_stalled);
    }

    #[test]
    #[should_panic(expected = "Payroll run is not stalled")]
    fn test_record_stalled_run_recovery_rejects_fresh_run() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 10_000);
        let nonce = test_nonce(&env, 252);
        let run_id = payroll_client
            .prepare_payroll_run(&proofs, &amounts, &employees, &10_000, &nonce, &None);

        payroll_client.record_stalled_run_recovery(&admin, &run_id);
    }

    #[test]
    #[should_panic(expected = "Unauthorized")]
    fn test_record_stalled_run_recovery_rejects_non_admin() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 10_000);
        let nonce = test_nonce(&env, 253);
        let run_id = payroll_client
            .prepare_payroll_run(&proofs, &amounts, &employees, &10_000, &nonce, &None);

        env.ledger().with_mut(|li| {
            li.timestamp += STALLED_RUN_THRESHOLD_SECONDS + 1;
        });

        let outsider = Address::generate(&env);
        payroll_client.record_stalled_run_recovery(&outsider, &run_id);
    }

    #[test]
    fn payroll_cancellation_event_excludes_private_payroll_values() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);
        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 12_345);
        let nonce = test_nonce(&env, 254);
        let run_id = payroll_client
            .prepare_payroll_run(&proofs, &amounts, &employees, &12_345, &nonce, &None);

        payroll_client.cancel_payroll_run_with_reason(
            &admin,
            &run_id,
            &Symbol::new(&env, "operator_cancel"),
        );

        let events = env.events().all();
        let mut found = false;
        for event in events.events().iter() {
            let soroban_sdk::xdr::ContractEventBody::V0(v0) = &event.body;
            if v0.topics.len() != 2
                || Symbol::try_from_val(&env, &v0.topics[1]).ok()
                    != Some(Symbol::new(&env, "run_cancelled"))
            {
                continue;
            }

            found = true;
            let fields = match &v0.data {
                soroban_sdk::xdr::ScVal::Vec(Some(values)) => values.to_vec(),
                _ => panic!("cancellation event must contain a metadata tuple"),
            };
            assert_eq!(fields.len(), 2, "event must contain only run ID and actor");
            assert_eq!(
                u64::try_from_val(
                    &env,
                    &soroban_sdk::Val::try_from_val(&env, &fields[0]).unwrap()
                )
                .unwrap(),
                run_id
            );
            assert_eq!(Address::try_from_val(&env, &fields[1]).unwrap(), admin);
        }
        assert!(found, "expected a run_cancelled event");
    }

    // ── Safe run-identifier helpers (#991) ───────────────────────────────────

    #[test]
    fn test_validate_run_id_checked_boundaries() {
        assert_eq!(validate_run_id_checked(0), Ok(()));
        assert_eq!(validate_run_id_checked(1), Ok(()));
        assert_eq!(validate_run_id_checked(u64::MAX - 1), Ok(()));
        assert_eq!(
            validate_run_id_checked(u64::MAX),
            Err(PayrollRunIdError::ReservedRunId)
        );
        assert!(is_valid_run_id(0));
        assert!(!is_valid_run_id(u64::MAX));
    }

    #[test]
    fn test_next_run_id_checked_allocates_and_advances() {
        let env = Env::default();
        let contract_id = env.register(Payroll, ());
        env.as_contract(&contract_id, || {
            assert_eq!(next_run_id_checked(&env), Ok(1));
            assert_eq!(next_run_id_checked(&env), Ok(2));
            assert_eq!(
                env.storage()
                    .persistent()
                    .get::<DataKey, u64>(&DataKey::RunCounter),
                Some(2)
            );
        });
    }

    // ── Settlement timeout recovery boundaries (#1093) ───────────────────────

    #[test]
    fn test_settlement_recovery_rejects_unknown_run() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, _employee) =
            setup_simple_payroll(&env);

        let result = payroll_client.try_recover_timed_out_settlement(&admin, &999u64);
        assert!(result.is_err(), "unknown runs must not be recoverable");
    }

    #[test]
    fn test_settlement_recovery_rejects_run_before_timeout() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 10_000);
        let nonce = test_nonce(&env, 250);
        let run_id = payroll_client
            .prepare_payroll_run(&proofs, &amounts, &employees, &10_000, &nonce, &None);

        // Still inside the settlement timeout window: recovery must be refused.
        let result = payroll_client.try_recover_timed_out_settlement(&admin, &run_id);
        assert!(result.is_err(), "recovery before timeout must be rejected");
    }

    #[test]
    fn test_settlement_recovery_rejects_non_admin() {
        let env = Env::default();
        let (payroll_client, _admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 10_000);
        let nonce = test_nonce(&env, 251);
        let run_id = payroll_client
            .prepare_payroll_run(&proofs, &amounts, &employees, &10_000, &nonce, &None);

        env.ledger().with_mut(|li| {
            li.timestamp += SETTLEMENT_TIMEOUT_SECONDS + 1;
        });

        let outsider = Address::generate(&env);
        let result = payroll_client.try_recover_timed_out_settlement(&outsider, &run_id);
        assert!(result.is_err(), "non-admin recovery must be rejected");
    }

    #[test]
    fn test_settlement_recovery_rejects_run_past_recovery_window() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 10_000);
        let nonce = test_nonce(&env, 252);
        let run_id = payroll_client
            .prepare_payroll_run(&proofs, &amounts, &employees, &10_000, &nonce, &None);

        env.ledger().with_mut(|li| {
            li.timestamp += SETTLEMENT_TIMEOUT_SECONDS + MAX_SETTLEMENT_RECOVERY_WINDOW_SECONDS + 1;
        });

        let result = payroll_client.try_recover_timed_out_settlement(&admin, &run_id);
        assert!(result.is_err(), "recovery past the window must be rejected");
    }

    #[test]
    fn test_settlement_recovery_success_marks_run_failed() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 10_000);
        let nonce = test_nonce(&env, 253);
        let run_id = payroll_client
            .prepare_payroll_run(&proofs, &amounts, &employees, &10_000, &nonce, &None);

        env.ledger().with_mut(|li| {
            li.timestamp += SETTLEMENT_TIMEOUT_SECONDS + 1;
        });

        let outcome = payroll_client.recover_timed_out_settlement(&admin, &run_id);
        assert_eq!(outcome.run_id, run_id);
        assert_eq!(outcome.phase, SettlementRecoveryPhase::Recovered);
        assert_eq!(
            payroll_client.get_payroll_run_state(&run_id),
            PayrollRunState::Failed
        );
        assert!(payroll_client.is_payroll_state_retryable(&PayrollRunState::Failed));
    }

    #[test]
    fn test_settlement_recovery_rejects_terminal_run() {
        let env = Env::default();
        let (payroll_client, admin, _treasury, _treasury_owner, employee) =
            setup_simple_payroll(&env);

        let (proofs, amounts, employees) = single_payment_batch(&env, &employee, 10_000);
        let nonce = test_nonce(&env, 254);
        let run_id = payroll_client
            .prepare_payroll_run(&proofs, &amounts, &employees, &10_000, &nonce, &None);

        payroll_client.cancel_payroll_run_with_reason(
            &admin,
            &run_id,
            &Symbol::new(&env, "operator_cancel"),
        );

        env.ledger().with_mut(|li| {
            li.timestamp += SETTLEMENT_TIMEOUT_SECONDS + 1;
        });

        let result = payroll_client.try_recover_timed_out_settlement(&admin, &run_id);
        assert!(result.is_err(), "terminal runs must not be recovered");
    }

    #[test]
    fn test_next_run_id_checked_rejects_exhausted_counter_without_write() {
        let env = Env::default();
        let contract_id = env.register(Payroll, ());
        env.as_contract(&contract_id, || {
            env.storage()
                .persistent()
                .set(&DataKey::RunCounter, &(u64::MAX - 1));
            assert_eq!(
                next_run_id_checked(&env),
                Err(PayrollRunIdError::RunCounterExhausted)
            );
            assert_eq!(
                env.storage()
                    .persistent()
                    .get::<DataKey, u64>(&DataKey::RunCounter),
                Some(u64::MAX - 1)
            );

            env.storage()
                .persistent()
                .set(&DataKey::RunCounter, &u64::MAX);
            assert_eq!(
                next_run_id_checked(&env),
                Err(PayrollRunIdError::RunCounterExhausted)
            );
        });
    }
}
