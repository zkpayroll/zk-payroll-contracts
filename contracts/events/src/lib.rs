#![no_std]

//! Centralized structured event emission for the zk-payroll contract suite.
//!
//! # Overview
//! This module provides typed helper functions for publishing Soroban contract
//! events across all payroll-related contracts. Every state-changing entrypoint
//! should emit an event through these helpers to ensure consistent, structured
//! event payloads for explorers, indexers, SDKs, and off-chain consumers.
//!
//! # Event Schema
//! Each event uses a consistent topic+data pattern:
//! - **Topics** (indexed): contract domain symbol + event type symbol + entity IDs
//! - **Data** (non-indexed): payload fields (amounts, hashes, addresses, etc.)
//!
//! # Consumers
//! - **SDKs**: Filter by topic symbols for efficient event streaming
//! - **Indexers**: Parse structured data tuples for database storage
//! - **Explorers**: Display human-readable event names and key fields
//!
//! # Naming Convention
//! Event type symbols use `snake_case` for new events. Existing events that
//! predate this module may use other conventions and are preserved for
//! backward compatibility.

use soroban_sdk::{contractevent, symbol_short, Address, BytesN, Env, IntoVal, Symbol, Val, Vec};

/// Publish an existing topic/data schema through the current Soroban event API.
/// The adapter preserves the serialized fields used by existing indexers.
pub fn publish<T, D>(env: &Env, topics: T, data: D)
where
    T: IntoVal<Env, Vec<Val>>,
    D: IntoVal<Env, Val>,
{
    struct ExistingEvent {
        topics: Vec<Val>,
        data: Val,
    }

    impl soroban_sdk::events::Event for ExistingEvent {
        fn topics(&self, _env: &Env) -> Vec<Val> {
            self.topics.clone()
        }

        fn data(&self, _env: &Env) -> Val {
            self.data
        }
    }

    env.events().publish_event(&ExistingEvent {
        topics: topics.into_val(env),
        data: data.into_val(env),
    });
}

/// Pause category symbols for event emission.
/// Defined here to avoid circular dependency with pause_manager.
#[allow(dead_code)]
mod pause_category_symbols {
    use soroban_sdk::{Env, Symbol};

    pub fn payroll(e: &Env) -> Symbol {
        Symbol::new(e, "payroll")
    }
    pub fn treasury(e: &Env) -> Symbol {
        Symbol::new(e, "treasury")
    }
    pub fn audit(e: &Env) -> Symbol {
        Symbol::new(e, "audit")
    }
    pub fn admin(e: &Env) -> Symbol {
        Symbol::new(e, "admin")
    }
}

// ?????????????????????????????????????????????????????????????????????????????
// Topic helpers
// ?????????????????????????????????????????????????????????????????????????????

/// Returns the "payroll" domain topic used by the Payroll contract.
pub mod timezone_boundaries;

pub fn payroll_topic() -> Symbol {
    symbol_short!("payroll")
}

// ?????????????????????????????????????????????????????????????????????????????
// Payroll Contract Events
// ?????????????????????????????????????????????????????????????????????????????

/// Emitted when the Payroll contract is initialized.
pub fn emit_payroll_initialized(
    e: &Env,
    admin: Address,
    token: Address,
    verifier: Address,
    commitment: Address,
    treasury: Address,
    treasury_owner: Address,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "initialized")),
        (admin, token, verifier, commitment, treasury, treasury_owner),
    );
}

/// Emitted when the pause manager is set or changed.
pub fn emit_pause_manager_set(e: &Env, pause_manager: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "pause_mgr_set")),
        (pause_manager,),
    );
}

/// Emitted when an asset is added to or removed from the employer allowlist.
///
/// The event contains only the asset address and resulting status; it does not
/// expose payroll data or other employer-sensitive information.
pub fn emit_asset_allowlist_updated(e: &Env, asset: Address, allowed: bool) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "asset_allowlist_updated")),
        (asset, allowed),
    );
}

/// Emitted when the admin deprecates or un-deprecates a payment asset (#708).
///
/// A deprecated asset accepts no new commitments but still settles runs that
/// were prepared before deprecation. Carries only the asset and the resulting
/// flag; no payroll data.
pub fn emit_asset_deprecation_updated(e: &Env, asset: Address, deprecated: bool) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "asset_deprecation_updated")),
        (asset, deprecated),
    );
}

/// Emitted when a deposit is made to the treasury.
pub fn emit_deposit(e: &Env, from: Address, amount: i128, deposit_id: BytesN<32>) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "deposit")),
        (from, amount, deposit_id),
    );
}

/// Emit an aggregate treasury balance snapshot after a funding or payroll
/// lifecycle transition. The payload contains no employee, salary-row, or
/// proof data; consumers can update treasury health dashboards without
/// polling token and reservation storage.
#[allow(clippy::too_many_arguments)]
pub fn emit_treasury_balance_snapshot(
    e: &Env,
    asset: Address,
    total_balance: i128,
    available_balance: i128,
    reserved_balance: i128,
    blocked_balance: i128,
    observed_at: u64,
    trigger: Symbol,
) {
    publish(
        e,
        (
            payroll_topic(),
            Symbol::new(e, "treasury_balance_snapshot"),
            asset,
        ),
        (
            total_balance,
            available_balance,
            reserved_balance,
            blocked_balance,
            observed_at,
            trigger,
        ),
    );
}

/// Emitted when a metadata hash is pre-committed.
pub fn emit_metadata_committed(e: &Env, metadata_hash: BytesN<32>) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "meta_committed")),
        metadata_hash,
    );
}

/// Emitted when a metadata hash is bound to a payroll run.
pub fn emit_metadata_bound(e: &Env, run_id: u64, metadata_hash: BytesN<32>) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "meta_bound")),
        (run_id, metadata_hash),
    );
}

/// Emitted when a payroll note hash is pre-committed. Deliberately carries
/// only the hash, never the note's actual content, the employee it
/// concerns, or any amount.
pub fn emit_note_committed(e: &Env, note_hash: BytesN<32>) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "note_committed")),
        note_hash,
    );
}

/// Emitted when a payroll note hash is bound to a payroll run.
pub fn emit_note_bound(e: &Env, run_id: u64, note_hash: BytesN<32>) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "note_bound")),
        (run_id, note_hash),
    );
}

/// Emitted when a confidential memo's hash is registered for a payroll
/// batch. Deliberately carries only the hash plus the already-public
/// (employer, period, batch_id) identifiers, never the memo's actual
/// content.
pub fn emit_memo_registered(
    e: &Env,
    employer: Address,
    period: Symbol,
    batch_id: BytesN<32>,
    memo_hash: BytesN<32>,
) {
    publish(
        e,
        (
            payroll_topic(),
            Symbol::new(e, "memo_registered"),
            employer,
            period,
            batch_id,
        ),
        memo_hash,
    );
}

/// Emitted when a draft hash is pre-committed on-chain.
pub fn emit_draft_committed(e: &Env, draft_hash: BytesN<32>) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "draft_committed")),
        draft_hash,
    );
}

/// Emitted when an emergency withdrawal is requested.
pub fn emit_emergency_requested(e: &Env, amount: i128, recipient: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "emrg_requested")),
        (amount, recipient),
    );
}

/// Emitted when an emergency withdrawal is approved and executed.
pub fn emit_emergency_approved(e: &Env, amount: i128, recipient: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "emrg_approved")),
        (amount, recipient),
    );
}

/// Emitted when a pending emergency withdrawal is cancelled.
pub fn emit_emergency_cancelled(e: &Env, caller: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "emrg_cancelled")),
        caller,
    );
}

/// Emitted when a pending payroll run is prepared.
pub fn emit_run_prepared(e: &Env, run_id: u64, total_spend: i128) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "run_prepared")),
        (run_id, total_spend),
    );
}

/// Emitted when a pending payroll run is cancelled.
///
/// The payload deliberately contains only the run ID and cancelling admin.
/// It excludes amounts, employee counts, draft hashes, and free-form reasons.
pub fn emit_run_cancelled(e: &Env, run_id: u64, cancelled_by: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "run_cancelled")),
        (run_id, cancelled_by),
    );
}

/// Emitted for each individual payment within a batch payroll run.
pub fn emit_payment_executed(e: &Env, employee: Address, amount: i128) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "payment_executed")),
        (employee, amount),
    );
}

/// Emitted when a payroll correction (draft amendment) is rejected (#886).
///
/// Privacy-safe: carries only the opaque draft id, the period label and a
/// short reason code (`not_pending`, `invalid_total`, `count_limit`,
/// `delta_limit`, `employee_limit`). Amounts, employee counts, employee
/// addresses and commitments are deliberately omitted.
pub fn emit_correction_rejected(e: &Env, draft_id: u64, period: Symbol, reason: Symbol) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "correction_rejected")),
        (draft_id, period, reason),
    );
}

/// Emitted when a payroll draft edit is attempted while another pending draft
/// edit window is active for the same draft (#790).
///
/// Privacy-safe: carries only the opaque draft id, the period label and the
/// ledger timestamp of the previous edit. No payroll amounts, employee
/// counts, addresses, or commitments are included.
pub fn emit_draft_edit_conflict_warning(
    e: &Env,
    draft_id: u64,
    period: Symbol,
    previous_updated_at: u64,
    current_updated_at: u64,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "draft_edit_warning")),
        (draft_id, period, previous_updated_at, current_updated_at),
    );
}

/// Emitted when a payroll run is fully executed and recorded on-chain.
pub fn emit_run_executed(e: &Env, run_id: u64, total_spend: i128) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "run_executed")),
        (run_id, total_spend),
    );
}

/// Emitted when a long-running payroll batch starts checkpointing.
pub fn emit_batch_checkpoint_started(
    e: &Env,
    employer: Address,
    batch_root: BytesN<32>,
    asset: Address,
    execution_nonce: BytesN<32>,
    checkpoint_index: u32,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "batch_checkpoint_started")),
        (
            employer,
            batch_root,
            asset,
            execution_nonce,
            checkpoint_index,
        ),
    );
}

/// Emitted when a payroll batch checkpoint advances without exposing salary rows.
pub fn emit_batch_checkpoint_updated(
    e: &Env,
    employer: Address,
    batch_root: BytesN<32>,
    asset: Address,
    execution_nonce: BytesN<32>,
    checkpoint_index: u32,
    state: u32,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "batch_checkpoint_updated")),
        (
            employer,
            batch_root,
            asset,
            execution_nonce,
            checkpoint_index,
            state,
        ),
    );
}

/// Emitted when a caller checks whether an incomplete failed payout can be
/// retried. The payload contains only opaque execution identifiers and a
/// boolean result.
pub fn emit_failed_payout_retry_eligibility_checked(
    e: &Env,
    employer: Address,
    batch_root: BytesN<32>,
    asset: Address,
    execution_nonce: BytesN<32>,
    expected_payment_count: u32,
    eligible: bool,
) {
    publish(
        e,
        (
            payroll_topic(),
            Symbol::new(e, "failed_payout_retry_eligibility_checked"),
        ),
        (
            employer,
            batch_root,
            asset,
            execution_nonce,
            expected_payment_count,
            eligible,
        ),
    );
}

/// Emitted when a batch checkpoint is resumed after an interruption.
pub fn emit_batch_checkpoint_resumed(
    e: &Env,
    employer: Address,
    batch_root: BytesN<32>,
    asset: Address,
    execution_nonce: BytesN<32>,
    checkpoint_index: u32,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "batch_checkpoint_resumed")),
        (
            employer,
            batch_root,
            asset,
            execution_nonce,
            checkpoint_index,
        ),
    );
}

/// Emitted when the admin stops remaining work in a payroll batch.
/// The processed cursor is retained for reconciliation.
pub fn emit_batch_checkpoint_rolled_back(
    e: &Env,
    employer: Address,
    batch_root: BytesN<32>,
    asset: Address,
    execution_nonce: BytesN<32>,
    processed_count: u32,
    total_count: u32,
) {
    publish(
        e,
        (
            payroll_topic(),
            Symbol::new(e, "batch_checkpoint_rolled_back"),
        ),
        (
            employer,
            batch_root,
            asset,
            execution_nonce,
            processed_count,
            total_count,
        ),
    );
}

/// Emitted when a terminal batch checkpoint is cleaned up.
pub fn emit_batch_checkpoint_cleaned(
    e: &Env,
    employer: Address,
    batch_root: BytesN<32>,
    asset: Address,
    execution_nonce: BytesN<32>,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "batch_checkpoint_cleaned")),
        (employer, batch_root, asset, execution_nonce),
    );
}

/// Emitted when an upload recovery checkpoint is opened.
pub fn emit_payroll_upload_started(
    e: &Env,
    upload_id: BytesN<32>,
    batch_root: BytesN<32>,
    total_chunks: u32,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "payroll_upload_started")),
        (upload_id, batch_root, total_chunks),
    );
}

/// Emitted when an upload recovery cursor advances.
pub fn emit_payroll_upload_progress(
    e: &Env,
    upload_id: BytesN<32>,
    batch_root: BytesN<32>,
    uploaded_chunks: u32,
    total_chunks: u32,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "payroll_upload_progress")),
        (upload_id, batch_root, uploaded_chunks, total_chunks),
    );
}

/// Emitted when all chunks in an upload have been checkpointed.
pub fn emit_payroll_upload_completed(
    e: &Env,
    upload_id: BytesN<32>,
    batch_root: BytesN<32>,
    uploaded_chunks: u32,
    total_chunks: u32,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "payroll_upload_completed")),
        (upload_id, batch_root, uploaded_chunks, total_chunks),
    );
}

/// Emitted when an upload is interrupted; its cursor remains recoverable.
pub fn emit_payroll_upload_failed(
    e: &Env,
    upload_id: BytesN<32>,
    batch_root: BytesN<32>,
    uploaded_chunks: u32,
    total_chunks: u32,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "payroll_upload_failed")),
        (upload_id, batch_root, uploaded_chunks, total_chunks),
    );
}

/// Emitted when an interrupted upload is reopened at its saved cursor.
pub fn emit_payroll_upload_resumed(
    e: &Env,
    upload_id: BytesN<32>,
    batch_root: BytesN<32>,
    uploaded_chunks: u32,
    total_chunks: u32,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "payroll_upload_resumed")),
        (upload_id, batch_root, uploaded_chunks, total_chunks),
    );
}

/// Emitted when a payroll run draft is created.
pub fn emit_draft_created(e: &Env, draft_id: u64, admin: Address, period_label: Symbol) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "draft_created")),
        (draft_id, admin, period_label),
    );
}

/// Emitted when a payroll run draft is amended.
pub fn emit_draft_amended(e: &Env, draft_id: u64, new_total: i128, amendment_count: u32) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "draft_amended")),
        (draft_id, new_total, amendment_count),
    );
}

/// Emitted when a payroll run draft update should include the period label.
pub fn emit_draft_updated(
    e: &Env,
    draft_id: u64,
    period_label: Symbol,
    new_total: i128,
    new_employee_count: u32,
    amendment_count: u32,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "draft_updated")),
        (
            draft_id,
            period_label,
            new_total,
            new_employee_count,
            amendment_count,
        ),
    );
}

/// Emitted when the registry pause manager is set.
pub fn emit_registry_pause_manager_set(e: &Env, pause_manager: Address) {
    publish(
        e,
        (Symbol::new(e, "RegistryPauseMgrSet"),),
        (pause_manager,),
    );
}

/// Emitted when a company admin rotation is proposed (step 1 of 2).
pub fn emit_company_admin_proposed(
    e: &Env,
    company_id: u64,
    current_admin: Address,
    new_admin: Address,
) {
    publish(
        e,
        (
            Symbol::new(e, "CompanyAdminProposed"),
            company_id,
            current_admin,
        ),
        (new_admin,),
    );
}

/// Emitted when a company admin rotation is accepted (step 2 of 2).
pub fn emit_company_admin_rotated(
    e: &Env,
    company_id: u64,
    old_admin: Address,
    new_admin: Address,
) {
    publish(
        e,
        (Symbol::new(e, "CompanyAdminRotated"), company_id, old_admin),
        (new_admin,),
    );
}

/// Emitted when a company admin rotation is cancelled.
pub fn emit_company_admin_rotation_cancelled(e: &Env, company_id: u64, caller: Address) {
    publish(
        e,
        (
            Symbol::new(e, "CompanyAdminRotCancelled"),
            company_id,
            caller,
        ),
        (),
    );
}

/// Emitted when a company admin authorization is revoked.
pub fn emit_company_admin_revoked(e: &Env, company_id: u64, admin: Address) {
    publish(
        e,
        (Symbol::new(e, "CompanyAdminRevoked"), company_id, admin),
        (),
    );
}

/// Emitted when a company treasury rotation is proposed.
pub fn emit_company_treasury_proposed(
    e: &Env,
    company_id: u64,
    current_admin: Address,
    new_treasury: Address,
) {
    publish(
        e,
        (
            Symbol::new(e, "CompanyTreasProposed"),
            company_id,
            current_admin,
        ),
        (new_treasury,),
    );
}

/// Emitted when a company treasury rotation is accepted.
pub fn emit_company_treasury_rotated(
    e: &Env,
    company_id: u64,
    old_treasury: Address,
    new_treasury: Address,
) {
    publish(
        e,
        (
            Symbol::new(e, "CompanyTreasRotated"),
            company_id,
            old_treasury,
        ),
        (new_treasury,),
    );
}

/// Emitted when a company treasury rotation is cancelled.
pub fn emit_company_treasury_rotation_cancelled(e: &Env, company_id: u64, caller: Address) {
    publish(
        e,
        (
            Symbol::new(e, "CompanyTreasRotCancelled"),
            company_id,
            caller,
        ),
        (),
    );
}

// ═════════════════════════════════════════════════════════════════════════════
// Salary Commitment Events
// ═════════════════════════════════════════════════════════════════════════════

/// Emitted when a salary commitment is stored for an employee.
pub fn emit_commitment_stored(e: &Env, employee: Address, commitment: BytesN<32>) {
    publish(
        e,
        (Symbol::new(e, "CommitmentUpdated"), employee),
        (commitment,),
    );
}

/// Emitted when a salary commitment is rotated (old revoked, new active).
pub fn emit_commitment_rotated(
    e: &Env,
    employee: Address,
    old_commitment: BytesN<32>,
    new_commitment: BytesN<32>,
) {
    publish(
        e,
        (Symbol::new(e, "CommitmentRotated"), employee),
        (old_commitment, new_commitment),
    );
}

/// Emitted when a locked (approved or already settled) commitment is rotated
/// with `rotate_approved_commitment` (issue #520). The lock is retained, so
/// payroll records produced against the retired value stay bound to it.
pub fn emit_commitment_approved_rotated(
    e: &Env,
    employee: Address,
    old_commitment: BytesN<32>,
    new_commitment: BytesN<32>,
) {
    publish(
        e,
        (Symbol::new(e, "ApprovedCommitmentRotated"), employee),
        (old_commitment, new_commitment),
    );
}

/// Emitted when an employee's commitment is locked (no updates allowed).
pub fn emit_commitment_locked(e: &Env, employee: Address) {
    publish(e, (Symbol::new(e, "CommitmentLocked"), employee), ());
}

/// Emitted when an employee's commitment is unlocked.
pub fn emit_commitment_unlocked(e: &Env, employee: Address) {
    publish(e, (Symbol::new(e, "CommitmentUnlocked"), employee), ());
}

/// Emitted when an employee's external reference ID is set.
pub fn emit_reference_id_set(e: &Env, employee: Address, reference_id: soroban_sdk::String) {
    publish(
        e,
        (Symbol::new(e, "ReferenceIdSet"), employee),
        (reference_id,),
    );
}

/// Emitted when a payment nullifier is recorded.
pub fn emit_nullifier_recorded(e: &Env, nullifier: BytesN<32>) {
    publish(e, (Symbol::new(e, "NullifierRecorded"),), (nullifier,));
}

/// Emitted when the payroll operator is set.
pub fn emit_payroll_operator_set(e: &Env, operator: Address) {
    publish(e, (Symbol::new(e, "PayrollOperatorSet"),), (operator,));
}

/// Emitted when the payroll operator is removed.
/// This event intentionally publishes only the operator address that was
/// removed and does not include any payroll-sensitive values.
pub fn emit_payroll_operator_removed(e: &Env, operator: Address) {
    publish(e, (Symbol::new(e, "PayrollOperatorRemoved"),), (operator,));
}

/// Emitted when a commitment admin rotation is proposed.
pub fn emit_commitment_admin_proposed(e: &Env, current_admin: Address, new_admin: Address) {
    publish(
        e,
        (Symbol::new(e, "AdminRotationProposed"), current_admin),
        (new_admin,),
    );
}

/// Emitted when a commitment admin rotation is accepted.
pub fn emit_commitment_admin_accepted(e: &Env, new_admin: Address) {
    publish(e, (Symbol::new(e, "AdminRotationAccepted"), new_admin), ());
}

/// Emitted when a commitment admin rotation is cancelled.
pub fn emit_commitment_admin_cancelled(e: &Env, current_admin: Address) {
    publish(
        e,
        (Symbol::new(e, "AdminRotationCancelled"), current_admin),
        (),
    );
}

/// Emitted when the salary commitment pause manager is set.
pub fn emit_commitment_pause_manager_set(e: &Env, pause_manager: Address) {
    publish(e, (Symbol::new(e, "CommitPauseMgrSet"),), (pause_manager,));
}

// ═════════════════════════════════════════════════════════════════════════════
// Payment Executor Events
// ═════════════════════════════════════════════════════════════════════════════

/// Emitted when the payment executor is initialized.
pub fn emit_executor_initialized(e: &Env, registry: Address, token: Address) {
    publish(
        e,
        (Symbol::new(e, "ExecutorInitialized"),),
        (registry, token),
    );
}

/// Emitted when the executor admin is set.
pub fn emit_executor_admin_set(e: &Env, admin: Address) {
    publish(e, (Symbol::new(e, "ExecutorAdminSet"),), (admin,));
}

/// Emitted when the executor pause manager is set.
pub fn emit_executor_pause_manager_set(e: &Env, pause_manager: Address) {
    publish(
        e,
        (Symbol::new(e, "ExecutorPauseMgrSet"),),
        (pause_manager,),
    );
}

/// Emitted when a payroll period is created for a company.
pub fn emit_period_created(e: &Env, company_id: u64, period_id: u32) {
    publish(
        e,
        (Symbol::new(e, "PeriodCreated"), company_id),
        (period_id,),
    );
}

/// Emitted when a payroll period is closed.
pub fn emit_period_closed(e: &Env, company_id: u64, period_id: u32) {
    publish(
        e,
        (Symbol::new(e, "PeriodClosed"), company_id),
        (period_id,),
    );
}

/// Emitted when a closed payroll period is reopened for a company.
pub fn emit_period_reopened(e: &Env, company_id: u64, period_id: u32) {
    publish(
        e,
        (Symbol::new(e, "PeriodReopened"), company_id),
        (period_id,),
    );
}

/// Emitted when a single payment is executed in the payment executor.
pub fn emit_executor_payment_processed(
    e: &Env,
    company_id: u64,
    employee: Address,
    amount: i128,
    period: u32,
) {
    publish(
        e,
        (Symbol::new(e, "PayrollProcessed"), company_id),
        (employee, amount, period),
    );
}

/// Emitted when `execute_batch_with_receipt` settles a batch and consumes its
/// settlement receipt.
///
/// The payload is limited to the company, period and number of payments
/// settled. The receipt ID, employee addresses and amounts are deliberately
/// excluded: receipt IDs are opaque idempotency handles that could otherwise be
/// correlated with off-chain settlement records.
///
/// A rejected replay emits nothing: the call fails, so Soroban discards any
/// events it would have published.
pub fn emit_settlement_receipt_consumed(e: &Env, company_id: u64, period: u32, payment_count: u32) {
    publish(
        e,
        (Symbol::new(e, "SettlementReceiptConsumed"), company_id),
        (period, payment_count),
    );
}

/// Emitted when withholding configuration is set or updated for a company (issue #538).
///
/// No rate values or recipient addresses are included in the event payload to
/// avoid exposing sensitive operational parameters on-chain. Off-chain indexers
/// can query `get_withholding_config` if they need the full configuration.
pub fn emit_withholding_config_set(e: &Env, company_id: u64, actor: Address) {
    publish(
        e,
        (Symbol::new(e, "WithholdingCfgSet"), company_id),
        (actor, e.ledger().timestamp()),
    );
}

/// Emitted when an asset token is allowed or disallowed for payments.
pub fn emit_asset_allowed_changed(e: &Env, asset: Address, allowed: bool) {
    publish(
        e,
        (Symbol::new(e, "AssetAllowedChanged"),),
        (asset, allowed),
    );
}

/// Emitted when the minimum payout amount threshold is set or updated (issue #514).
///
/// The event contains only the threshold value and timestamp; it does not expose
/// individual payroll amounts or employee data.
pub fn emit_minimum_payout_amount_set(e: &Env, minimum_amount: i128) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "min_payout_set")),
        (minimum_amount, e.ledger().timestamp()),
    );
}

/// Emitted when a payroll batch violates the minimum payout amount threshold (issue #514).
///
/// The event contains only the threshold value; it does not expose the actual
/// payout amounts or employee data.
pub fn emit_minimum_payout_amount_violation(e: &Env, minimum_amount: i128) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "min_payout_violation")),
        (minimum_amount,),
    );
}

/// Emitted after a payroll batch passes payout precision validation (issue #1085).
///
/// The payload carries only aggregate metadata: run identifier, pinned payment
/// precision (if any), and timestamp. Individual payout amounts, salaries,
/// employees, and proofs are deliberately omitted.
pub fn emit_payout_precision_validated(
    e: &Env,
    run_id: u64,
    decimals: Option<u32>,
    checked_at: u64,
) {
    publish(
        e,
        (
            payroll_topic(),
            Symbol::new(e, "payout_precision_validated"),
        ),
        (run_id, decimals, checked_at),
    );
}

// ═════════════════════════════════════════════════════════════════════════════
// Pause Manager Events
// ═════════════════════════════════════════════════════════════════════════════

/// Emitted when the pause manager is initialized.
pub fn emit_pause_manager_initialized(e: &Env, operator: Address) {
    publish(
        e,
        (
            Symbol::new(e, "PauseManager"),
            Symbol::new(e, "initialized"),
        ),
        (operator,),
    );
}

/// Emitted when the system is paused.
pub fn emit_paused(e: &Env) {
    publish(
        e,
        (Symbol::new(e, "PauseManager"), Symbol::new(e, "paused")),
        (),
    );
}

/// Emitted when the system is unpaused.
pub fn emit_unpaused(e: &Env) {
    publish(
        e,
        (Symbol::new(e, "PauseManager"), Symbol::new(e, "unpaused")),
        (),
    );
}

/// Emitted when a specific category is paused.
pub fn emit_category_paused(e: &Env, category_symbol: Symbol) {
    publish(
        e,
        (
            Symbol::new(e, "PauseManager"),
            Symbol::new(e, "category_paused"),
        ),
        (category_symbol,),
    );
}

/// Emitted when a specific category is unpaused.
pub fn emit_category_unpaused(e: &Env, category_symbol: Symbol) {
    publish(
        e,
        (
            Symbol::new(e, "PauseManager"),
            Symbol::new(e, "category_unpaused"),
        ),
        (category_symbol,),
    );
}

/// Emitted when a pause operator rotation is proposed.
pub fn emit_pause_operator_proposed(e: &Env, current: Address, new_op: Address) {
    publish(
        e,
        (
            Symbol::new(e, "PauseManager"),
            Symbol::new(e, "op_proposed"),
        ),
        (current, new_op),
    );
}

/// Emitted when a pause operator rotation is accepted.
pub fn emit_pause_operator_rotated(e: &Env, new_op: Address) {
    publish(
        e,
        (Symbol::new(e, "PauseManager"), Symbol::new(e, "op_rotated")),
        new_op,
    );
}

/// Emitted when a pause operator rotation is cancelled.
pub fn emit_pause_operator_cancelled(e: &Env, current: Address) {
    publish(
        e,
        (
            Symbol::new(e, "PauseManager"),
            Symbol::new(e, "op_cancelled"),
        ),
        current,
    );
}

// ═════════════════════════════════════════════════════════════════════════════
// Audit Module Events
// ═════════════════════════════════════════════════════════════════════════════

/// Emitted when an audit view key is generated for an auditor.
pub fn emit_view_key_generated(e: &Env, auditor: Address, expiration_ledger: u32) {
    publish(
        e,
        (Symbol::new(e, "ViewKeyGenerated"), auditor),
        (expiration_ledger,),
    );
}

/// Emitted when an audit access view key is revoked.
pub fn emit_audit_access_revoked(e: &Env, admin: Address, auditor: Address) {
    publish(
        e,
        (Symbol::new(e, "AuditAccessRevoked"), admin, auditor),
        (),
    );
}

/// Emitted when an expired audit grant is permanently removed.
pub fn emit_audit_grant_pruned(e: &Env, admin: Address, auditor: Address) {
    publish(e, (Symbol::new(e, "AuditGrantPruned"), admin, auditor), ());
}

/// Emitted when an audit commitment verification succeeds.
pub fn emit_audit_successful(e: &Env, auditor: Address, scope: Symbol) {
    publish(e, (Symbol::new(e, "AuditSuccessful"), auditor), (scope,));
}

/// Emitted when an aggregate audit report is generated.
pub fn emit_aggregate_audit_generated(
    e: &Env,
    auditor: Address,
    company_id: Symbol,
    period_start: u64,
    period_end: u64,
) {
    publish(
        e,
        (Symbol::new(e, "AggregateAuditGenerated"), auditor),
        (company_id, period_start, period_end),
    );
}

/// Emitted when an audit summary is exported.
pub fn emit_audit_summary_exported(
    e: &Env,
    auditor: Address,
    company_id: Symbol,
    period_start: u64,
    period_end: u64,
    total: u32,
) {
    publish(
        e,
        (Symbol::new(e, "AuditSummaryExported"), auditor),
        (company_id, period_start, period_end, total),
    );
}

/// Emitted when the audit module pause manager is set.
pub fn emit_audit_pause_manager_set(e: &Env, pause_manager: Address) {
    publish(e, (Symbol::new(e, "AuditPauseMgrSet"),), (pause_manager,));
}

/// Emitted when locked payroll funds are updated (#343).
pub fn emit_locked_funds_updated(e: &Env, asset: Address, locked_amount: i128) {
    publish(
        e,
        (
            Symbol::new(e, "treasury"),
            Symbol::new(e, "locked_funds_updated"),
        ),
        (asset, locked_amount),
    );
}

/// Emitted when a multi-signer quorum approval payload reference is consumed (#334).
pub fn emit_quorum_consumed(e: &Env, batch_root: BytesN<32>, employer: Address, nonce: BytesN<32>) {
    publish(
        e,
        (Symbol::new(e, "signing"), Symbol::new(e, "quorum_consumed")),
        (batch_root, employer, nonce),
    );
}

// ═════════════════════════════════════════════════════════════════════════════
// Settlement Window Events (#316)
// ═════════════════════════════════════════════════════════════════════════════

/// Emitted when the settlement window contract is initialised with its admin.
pub fn emit_settlement_window_initialized(e: &Env, admin: Address) {
    publish(e, (Symbol::new(e, "SettlementWindowInit"),), (admin,));
}

/// Emitted when a payout window period is created.
pub fn emit_settlement_period_created(
    e: &Env,
    company_id: u64,
    period_id: u32,
    open_at: u64,
    execute_at: u64,
    grace_until: u64,
    close_at: u64,
) {
    publish(
        e,
        (
            Symbol::new(e, "SettlementPeriodCreated"),
            company_id,
            period_id,
        ),
        (open_at, execute_at, grace_until, close_at),
    );
}

/// Emitted when a payout window period advances to a new lifecycle phase.
pub fn emit_settlement_period_phase_changed(
    e: &Env,
    company_id: u64,
    period_id: u32,
    phase: Symbol,
) {
    publish(
        e,
        (
            Symbol::new(e, "SettlementPhaseChanged"),
            company_id,
            period_id,
        ),
        (phase,),
    );
}

/// Emitted when a payout window period is cancelled by an admin.
pub fn emit_settlement_period_cancelled(e: &Env, company_id: u64, period_id: u32, at: u64) {
    publish(
        e,
        (
            Symbol::new(e, "SettlementPeriodCancelled"),
            company_id,
            period_id,
        ),
        (at,),
    );
}

/// Emitted when a payout window period expires after its grace boundary.
pub fn emit_settlement_period_expired(e: &Env, company_id: u64, period_id: u32, at: u64) {
    publish(
        e,
        (
            Symbol::new(e, "SettlementPeriodExpired"),
            company_id,
            period_id,
        ),
        (at,),
    );
}

// ═════════════════════════════════════════════════════════════════════════════
// Versioned Admin Configuration Events
// ═════════════════════════════════════════════════════════════════════════════

// ═════════════════════════════════════════════════════════════════════════════
// Compliance Hold Events (#333)
// ═════════════════════════════════════════════════════════════════════════════

/// Emitted when a compliance hold is placed on a batch, employee group, or employer (#333).
pub fn emit_compliance_hold_placed(
    e: &Env,
    hold_id: u64,
    scope: Symbol,
    target: Address,
    reason_code: Symbol,
    placed_by: Address,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "hold_placed")),
        (hold_id, scope, target, reason_code, placed_by),
    );
}

/// Emitted when a compliance hold is released (#333).
pub fn emit_compliance_hold_released(e: &Env, hold_id: u64, released_by: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "hold_released")),
        (hold_id, released_by),
    );
}

// ═════════════════════════════════════════════════════════════════════════════
// Audit Hold Release Authorization Events (#546)
// ═════════════════════════════════════════════════════════════════════════════

/// Emitted when a run-scoped audit hold is placed (#546).
///
/// Privacy-safe: carries only the opaque run id, the placing address, an
/// opaque reason code, and the ledger timestamp. No amounts, employee
/// addresses, or commitment data are included.
pub fn emit_audit_hold_placed(
    e: &Env,
    run_id: u64,
    placed_by: Address,
    reason_code: Symbol,
    placed_at: u64,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "audit_hold_placed")),
        (run_id, placed_by, reason_code, placed_at),
    );
}

/// Emitted when an authorized address releases an audit hold (#546).
///
/// Privacy-safe: carries only the opaque run id, the releasing address, an
/// opaque reason code, and the ledger timestamp.
pub fn emit_audit_hold_released(
    e: &Env,
    run_id: u64,
    released_by: Address,
    release_reason: Symbol,
    released_at: u64,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "audit_hold_released")),
        (run_id, released_by, release_reason, released_at),
    );
}

/// Emitted when audit-hold authority is granted to an address (#546).
pub fn emit_audit_hold_authority_added(e: &Env, authority: Address) {
    publish(
        e,
        (
            payroll_topic(),
            Symbol::new(e, "audit_hold_authority_added"),
        ),
        authority,
    );
}

/// Emitted when audit-hold authority is revoked from an address (#546).
pub fn emit_audit_hold_authority_removed(e: &Env, authority: Address) {
    publish(
        e,
        (
            payroll_topic(),
            Symbol::new(e, "audit_hold_authority_removed"),
        ),
        authority,
    );
}

// ═════════════════════════════════════════════════════════════════════════════
// Funding Reservation Expiry Events (#337)
// ═════════════════════════════════════════════════════════════════════════════

/// Emitted when a funding reservation is created for a payroll batch (#337).
pub fn emit_reservation_created(e: &Env, asset: Address, reserved_amount: i128, expires_at: u64) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "reservation_created")),
        (asset, reserved_amount, expires_at),
    );
}

/// Emitted when a funding reservation expires (#337).
pub fn emit_reservation_expired(e: &Env, asset: Address, amount: i128, expired_at: u64) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "reservation_expired")),
        (asset, amount, expired_at),
    );
}

/// Emitted when an expired reservation is released and funds become available (#337).
pub fn emit_reservation_expiry_released(e: &Env, asset: Address, released_amount: i128) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "reservation_released")),
        (asset, released_amount),
    );
}

// ═════════════════════════════════════════════════════════════════════════════
// Payroll Archival Events (#335)
// ═════════════════════════════════════════════════════════════════════════════

/// Emitted when a payroll run is archived for long-term reporting (#335).
pub fn emit_payroll_run_archived(
    e: &Env,
    run_id: u64,
    archived_by: Address,
    archive_reason: Symbol,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "run_archived")),
        (run_id, archived_by, archive_reason),
    );
}

/// Emitted when a payroll run draft is finalized (locked).
pub fn emit_draft_finalized(e: &Env, draft_id: u64, total: i128, amendment_count: u32) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "draft_finalized")),
        (draft_id, total, amendment_count),
    );
}

/// Emitted when a payroll run draft is submitted.
pub fn emit_draft_submitted(e: &Env, draft_id: u64, admin: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "draft_submitted")),
        (draft_id, admin),
    );
}

/// Emitted when a pending payroll run expires before finalization.
pub fn emit_run_expired(e: &Env, run_id: u64, expired_by: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "run_expired")),
        (run_id, expired_by),
    );
}

/// Emitted when a payroll run draft is cancelled.
pub fn emit_draft_cancelled(e: &Env, draft_id: u64, admin: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "draft_cancelled")),
        (draft_id, admin),
    );
}

/// Emitted when a payroll run draft is expired.
pub fn emit_draft_expired(e: &Env, draft_id: u64, admin: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "draft_expired")),
        (draft_id, admin),
    );
}

/// Emitted when a payroll period is frozen (#471).
///
/// `reason` is a short operator-supplied label (e.g. `finalized` when the
/// freeze was applied automatically by `submit_run_draft`). No salary values
/// or per-employee data are ever included in this event.
pub fn emit_period_frozen(e: &Env, period_label: Symbol, frozen_by: Address, reason: Symbol) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "period_frozen")),
        (period_label, frozen_by, reason),
    );
}

/// Emitted when a payroll period freeze is lifted (#471).
pub fn emit_period_unfrozen(e: &Env, period_label: Symbol, unfrozen_by: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "period_unfrozen")),
        (period_label, unfrozen_by),
    );
}

/// Emitted when a payroll run's reconciliation status is updated.
pub fn emit_reconciliation_updated(e: &Env, run_id: u64, status: Symbol) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "reconciliation_updated")),
        (run_id, status),
    );
}

/// Emitted when the employer's per-period capacity policy is set or replaced (#338).
pub fn emit_capacity_limits_set(
    e: &Env,
    max_batches: u32,
    max_employees: u32,
    max_total_value: i128,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "capacity_limits_set")),
        (max_batches, max_employees, max_total_value),
    );
}

/// Emitted when a new payroll period is opened for capacity accounting (#338).
pub fn emit_capacity_period_opened(e: &Env, period: Symbol) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "capacity_period_opened")),
        period,
    );
}

/// Emitted after a batch is accepted and its usage recorded against the
/// active period's capacity counters (#338).
pub fn emit_capacity_usage_recorded(
    e: &Env,
    period: Symbol,
    batch_count: u32,
    employee_count: u32,
    total_value: i128,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "capacity_usage")),
        (period, batch_count, employee_count, total_value),
    );
}

/// Emitted when a batch is rejected for exceeding a capacity limit. `kind`
/// identifies the exceeded category: 0 = batch count, 1 = employee count,
/// 2 = total value (mirrors `payroll::CapacityLimitKind`) (#338).
pub fn emit_capacity_limit_exceeded(e: &Env, period: Symbol, kind: u32) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "capacity_exceeded")),
        (period, kind),
    );
}

// ── Issue #316: settlement window enforcement ───────────────────────────────

/// Emitted when an admin sets (or replaces) the settlement window for a
/// payroll period. Only timing metadata is exposed — no payroll amounts,
/// commitments, or employee identities (#316).
pub fn emit_settlement_window_set(
    e: &Env,
    period: Symbol,
    open_at: u64,
    execution_start: u64,
    execution_end: u64,
    close_at: u64,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "settlement_window_set")),
        (period, open_at, execution_start, execution_end, close_at),
    );
}

/// Emitted when a batch operation is rejected because the period's
/// settlement window is not currently open for execution. `status` mirrors
/// `payroll::SettlementWindowStatus` (0 = pre-open, 2 = grace, 3 = closed);
/// only the timing status is exposed, never payroll amounts (#316).
pub fn emit_settlement_window_rejected(e: &Env, period: Symbol, status: u32, now: u64) {
    publish(
        e,
        (
            payroll_topic(),
            Symbol::new(e, "settlement_window_rejected"),
        ),
        (period, status, now),
    );
}

/// Emitted when a pending payroll run is auto-expired after its period's
/// settlement window has fully closed (#316).
pub fn emit_settlement_window_expired(e: &Env, run_id: u64, period: Symbol, expired_at: u64) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "settlement_window_expired")),
        (run_id, period, expired_at),
    );
}

/// Emitted when a settlement timeout recovery attempt is accepted (#1093).
///
/// Privacy-safe: carries only the opaque run id, the period label, the
/// recovery mode symbol, and timing metadata (the ledger timestamp of the
/// attempt plus the window's close boundary). Salary rows, employee
/// addresses, commitments, and proof material are deliberately omitted.
pub fn emit_settlement_recovery_attempted(
    e: &Env,
    run_id: u64,
    period: Symbol,
    recovery_mode: Symbol,
    attempted_at: u64,
    window_close_at: u64,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "settlement_recovery")),
        (run_id, period, recovery_mode, attempted_at, window_close_at),
    );
}

/// Emitted when a settlement timeout recovery attempt is rejected because it
/// falls outside the permitted recovery boundaries (#1093).
///
/// Privacy-safe: carries only the opaque run id, the period label, a short
/// reason code (e.g. `too_early`, `too_late`, `not_expired`, `bad_state`),
/// and the ledger timestamp of the rejected attempt. No salary, employee, or
/// proof data is ever included.
pub fn emit_settlement_recovery_rejected(
    e: &Env,
    run_id: u64,
    period: Symbol,
    reason: Symbol,
    rejected_at: u64,
) {
    publish(
        e,
        (
            payroll_topic(),
            Symbol::new(e, "settlement_recovery_rejected"),
        ),
        (run_id, period, reason, rejected_at),
    );
}

/// Emitted when a new admin is proposed (step 1 of 2).
pub fn emit_admin_proposed(e: &Env, current_admin: Address, new_admin: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "admin_proposed")),
        (current_admin, new_admin),
    );
}

/// Emitted when an admin rotation is completed (step 2 of 2).
pub fn emit_admin_rotated(e: &Env, old_admin: Address, new_admin: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "admin_rotated")),
        (old_admin, new_admin),
    );
}

/// Emitted when a pending admin rotation is cancelled.
pub fn emit_admin_rotation_cancelled(e: &Env, caller: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "admin_rot_cancel")),
        caller,
    );
}

/// Emitted when an admin handover is requested (#339).
pub fn emit_admin_handover_requested(e: &Env, current_admin: Address, pending_admin: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "admin_handover_req")),
        (current_admin, pending_admin),
    );
}

/// Emitted when an admin handover is accepted (#339).
pub fn emit_admin_handover_accepted(e: &Env, old_admin: Address, new_admin: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "admin_handover_acc")),
        (old_admin, new_admin),
    );
}

/// Emitted when a pending admin handover is cancelled (#339).
pub fn emit_admin_handover_cancelled(e: &Env, caller: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "admin_handover_can")),
        caller,
    );
}

/// Emitted when a new treasury owner is proposed (step 1 of 2).
pub fn emit_treasury_proposed(e: &Env, current_owner: Address, new_owner: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "treasury_proposed")),
        (current_owner, new_owner),
    );
}

/// Emitted when a treasury owner rotation is completed (step 2 of 2).
pub fn emit_treasury_rotated(e: &Env, old_owner: Address, new_owner: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "treasury_rotated")),
        (old_owner, new_owner),
    );
}

/// Emitted when a pending treasury rotation is cancelled.
pub fn emit_treasury_rotation_cancelled(e: &Env, caller: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "treas_rot_cancel")),
        caller,
    );
}

/// Emitted when a reviewer is authorized by admin.
pub fn emit_reviewer_added(e: &Env, reviewer: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "reviewer_added")),
        reviewer,
    );
}

/// Emitted when a reviewer authorization is revoked by admin.
pub fn emit_reviewer_removed(e: &Env, reviewer: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "reviewer_removed")),
        reviewer,
    );
}

/// Emitted when the maximum concurrently authorized reviewer count is set
/// or replaced by admin (issue #539).
pub fn emit_max_reviewers_set(e: &Env, max_reviewers: u32) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "max_reviewers_set")),
        max_reviewers,
    );
}

/// Emitted when the payroll approval threshold is set or replaced by admin.
/// `threshold == 0` means the threshold was cleared.
pub fn emit_approval_threshold_set(e: &Env, threshold: u32) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "approval_threshold_set")),
        threshold,
    );
}

/// Emitted when the operator key for signed off-chain authorizations is
/// registered or replaced by admin (issue #519). Never carries the key
/// itself in the event; `get_operator_key` is the read path for that.
pub fn emit_operator_key_registered(e: &Env) {
    publish(e, (payroll_topic(), Symbol::new(e, "operator_key_set")), ());
}

/// Emitted when the operator key is revoked by admin (issue #519).
pub fn emit_operator_key_revoked(e: &Env) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "operator_key_revoked")),
        (),
    );
}

/// Emitted when an authorized reviewer approves a payroll run.
pub fn emit_run_approved(e: &Env, run_id: u64, reviewer: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "run_approved")),
        (run_id, reviewer),
    );
}

/// Emitted when an authorized reviewer rejects a payroll run.
pub fn emit_run_rejected(e: &Env, run_id: u64, reviewer: Address, reason: Symbol) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "run_rejected")),
        (run_id, reviewer, reason),
    );
}

/// Emitted when an authorized reviewer requests changes to a payroll run.
pub fn emit_run_changes_requested(e: &Env, run_id: u64, reviewer: Address, reason: Symbol) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "changes_requested")),
        (run_id, reviewer, reason),
    );
}

/// Emitted when an authorized reviewer withdraws a pending payroll approval (#522).
///
/// Privacy-safe: carries only the opaque run id, the withdrawing reviewer's
/// address, and a short reason symbol. No amounts, employee data, or
/// commitment/proof material is included.
pub fn emit_run_approval_withdrawn(e: &Env, run_id: u64, reviewer: Address, reason: Symbol) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "run_approval_withdrawn")),
        (run_id, reviewer, reason),
    );
}

/// Emitted when an existing payroll approval is superseded by a different
/// authorized reviewer (#522).
///
/// Privacy-safe: carries only the opaque run id and the previous and new
/// reviewer addresses. No amounts or employee data is included.
pub fn emit_run_approval_superseded(
    e: &Env,
    run_id: u64,
    previous_reviewer: Address,
    new_reviewer: Address,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "run_approval_superseded")),
        (run_id, previous_reviewer, new_reviewer),
    );
}

/// Emitted when a payroll run's archived on-chain record is permanently pruned (#342).
pub fn emit_run_pruned(e: &Env, run_id: u64, admin: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "run_pruned")),
        (run_id, admin),
    );
}

/// Emitted when an eligible retained record is permanently removed.
pub fn emit_retention_pruned(e: &Env, record_type: Symbol, record_id: u64, admin: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "retention_pruned")),
        (record_type, record_id, admin),
    );
}

/// Emitted when the retention manager contract is initialized.
///
/// Privacy-safe: only the administrator address is disclosed; no retained
/// record content is included.
pub fn emit_retention_manager_initialized(e: &Env, admin: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "retention_mgr_init")),
        admin,
    );
}

/// Emitted when a retention record is registered for a company.
///
/// Privacy-safe: only the company id, opaque record id, record type, and the
/// expiry timestamp are disclosed.
pub fn emit_retention_record_registered(
    e: &Env,
    company_id: u64,
    record_id: u64,
    record_type: Symbol,
    expires_at: u64,
) {
    publish(
        e,
        (
            payroll_topic(),
            Symbol::new(e, "retention_record_registered"),
        ),
        (company_id, record_id, record_type, expires_at),
    );
}

/// Emitted when an audit or challenge block is set or cleared on a retention
/// record.
///
/// Privacy-safe: only the company id, opaque record id, block kind, and the
/// resulting boolean are disclosed.
pub fn emit_retention_block_changed(
    e: &Env,
    company_id: u64,
    record_id: u64,
    block_kind: Symbol,
    blocked: bool,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "retention_block_changed")),
        (company_id, record_id, block_kind, blocked),
    );
}

/// Emitted when a retention record is pruned after its retention window
/// elapsed.
///
/// Privacy-safe: only the company id, opaque record id, record type, and the
/// prune timestamp are disclosed.
pub fn emit_retention_record_pruned(
    e: &Env,
    company_id: u64,
    record_id: u64,
    record_type: Symbol,
    pruned_at: u64,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "retention_record_pruned")),
        (company_id, record_id, record_type, pruned_at),
    );
}

/// Emitted when the administrator changes the retention policy.
pub fn emit_retention_policy_set(
    e: &Env,
    finalized_run_seconds: u64,
    cancelled_batch_seconds: u64,
    challenge_seconds: u64,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "retention_policy_set")),
        (
            finalized_run_seconds,
            cancelled_batch_seconds,
            challenge_seconds,
        ),
    );
}

/// Emitted when a per-company retention window override is set, extended, or
/// cleared (#975). This is a distinct event from `retention_policy_set` because
/// its payload has a different shape; indexers must not confuse the two.
///
/// Privacy-safe: only the company id, record-type symbol, and the previous and
/// new numeric windows are disclosed. No retained record content is included.
pub fn emit_retention_override_set(
    e: &Env,
    company_id: u64,
    record_type: Symbol,
    previous_window_secs: u64,
    new_window_secs: u64,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "retention_override_set")),
        (
            company_id,
            record_type,
            previous_window_secs,
            new_window_secs,
        ),
    );
}

/// Emitted when an address is granted dispute-authority permission (#342).
pub fn emit_dispute_authority_added(e: &Env, authority: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "dispute_auth_added")),
        authority,
    );
}

/// Emitted when an address has dispute-authority permission revoked (#342).
pub fn emit_dispute_authority_removed(e: &Env, authority: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "dispute_auth_removed")),
        authority,
    );
}

/// Emitted when a dispute is opened against a payroll run, freezing its
/// finalization, archival, and pruning (#342).
pub fn emit_dispute_opened(
    e: &Env,
    dispute_id: u64,
    run_id: u64,
    opened_by: Address,
    period: Symbol,
    batch_root: BytesN<32>,
    reason: Symbol,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "dispute_opened")),
        (dispute_id, run_id, opened_by, period, batch_root, reason),
    );
}

/// Emitted when an active dispute is resolved, thawing the associated run (#342).
pub fn emit_dispute_resolved(
    e: &Env,
    dispute_id: u64,
    run_id: u64,
    resolved_by: Address,
    resolution_reason: Symbol,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "dispute_resolved")),
        (dispute_id, run_id, resolved_by, resolution_reason),
    );
}

/// Emitted when an overpayment review is resolved, with the actor, reason,
/// and timestamp required for an actionable audit trail.
pub fn emit_review_resolution_audit(
    e: &Env,
    review_id: u64,
    run_id: u64,
    resolved_by: Address,
    resolution_reason: Symbol,
    resolved_at: u64,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "review_resolution_audit")),
        (
            review_id,
            run_id,
            resolved_by,
            resolution_reason,
            resolved_at,
        ),
    );
}

// ── Issue #490: payroll configuration audit events ──────────────────────────

/// Emitted by the Payroll contract once per successful configuration change
/// (#490). Published through `record_config_change` in the payroll
/// contract's `config_audit` module.
///
/// ```text
/// topics = ( Symbol("payroll"), Symbol("config_changed"), Symbol(key) )
/// data   = ( actor, subject_ref, previous_ref, new_ref, revision,
///            ledger_sequence, timestamp )
/// ```
///
/// Configuration values are never published in plaintext: `subject_ref`,
/// `previous_ref`, and `new_ref` are `sha256` digests of the canonical XDR
/// encoding of the subject and values, with an all-zero digest meaning
/// "no subject" / "no value". See `docs/config-audit-events.md`.
#[contractevent(topics = ["payroll", "config_changed"], data_format = "vec")]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigChanged {
    /// Configuration setting that changed (e.g. `"capacity_limits"`).
    #[topic]
    pub key: Symbol,
    /// Authenticated address that made the change.
    pub actor: Address,
    /// Digest of the asset, period, or role holder the setting is keyed by.
    pub subject_ref: BytesN<32>,
    /// Digest of the value before the change.
    pub previous_ref: BytesN<32>,
    /// Digest of the value after the change.
    pub new_ref: BytesN<32>,
    /// Contract-wide configuration revision after this change.
    pub revision: u64,
    /// Ledger sequence at which the change was applied.
    pub ledger_sequence: u32,
    /// Ledger timestamp at which the change was applied.
    pub timestamp: u64,
}

// ?????????????????????????????????????????????????????????????????????????????
// Payroll Registry Events
// ?????????????????????????????????????????????????????????????????????????????

/// Emitted when a new company is registered.
pub fn emit_company_registered(e: &Env, company_id: u64, admin: Address, treasury: Address) {
    publish(
        e,
        (Symbol::new(e, "CompanyRegistered"), company_id),
        (admin, treasury),
    );
}

/// Emitted when an employee is added to a company.
pub fn emit_employee_added(e: &Env, company_id: u64, employee: Address, commitment: BytesN<32>) {
    publish(
        e,
        (Symbol::new(e, "EmployeeAdded"), company_id, employee),
        (commitment,),
    );
}

/// Emitted when an employee is removed from a company.
pub fn emit_employee_removed(e: &Env, company_id: u64, employee: Address) {
    publish(
        e,
        (Symbol::new(e, "EmployeeRemoved"), company_id, employee),
        (),
    );
}

/// Emitted when an employee's commitment is updated in the registry.
pub fn emit_registry_commitment_updated(
    e: &Env,
    company_id: u64,
    employee: Address,
    new_commitment: BytesN<32>,
) {
    publish(
        e,
        (Symbol::new(e, "CommitmentUpdated"), company_id, employee),
        (new_commitment,),
    );
}

/// Emitted when an employee's eligibility status is changed.
pub fn emit_employee_status_changed(
    e: &Env,
    company_id: u64,
    employee: Address,
    previous_status: Symbol,
    new_status: Symbol,
) {
    publish(
        e,
        (
            Symbol::new(e, "EmployeeStatusChanged"),
            company_id,
            employee,
        ),
        (previous_status, new_status),
    );
}

// ── Issue: Versioned Admin Configuration Updates ─────────────────────────────

/// Emitted when the admin configuration version is updated.
pub fn emit_registry_admin_config_version_updated(
    e: &Env,
    company_id: u64,
    new_version: u64,
    updated_by: Address,
) {
    publish(
        e,
        (Symbol::new(e, "AdminConfigVersionUpdated"), company_id),
        (new_version, updated_by),
    );
}

// ── Issue #479: Employee Status Change Events ────────────────────────────────

/// Emitted when an employee is activated or reactivated in the registry.
pub fn emit_employee_activated(
    e: &Env,
    company_id: u64,
    employee: Address,
    previous_status: u32,
    new_status: u32,
) {
    publish(
        e,
        (Symbol::new(e, "EmployeeActivated"), company_id, employee),
        (
            previous_status,
            new_status,
            e.ledger().sequence(),
            e.ledger().timestamp(),
        ),
    );
}

/// Emitted when an employee is suspended in the registry.
pub fn emit_employee_suspended(
    e: &Env,
    company_id: u64,
    employee: Address,
    previous_status: u32,
    new_status: u32,
) {
    publish(
        e,
        (Symbol::new(e, "EmployeeSuspended"), company_id, employee),
        (
            previous_status,
            new_status,
            e.ledger().sequence(),
            e.ledger().timestamp(),
        ),
    );
}

/// Emitted when an employee is offboarded in the registry.
pub fn emit_employee_offboarded(
    e: &Env,
    company_id: u64,
    employee: Address,
    previous_status: u32,
    new_status: u32,
) {
    publish(
        e,
        (Symbol::new(e, "EmployeeOffboarded"), company_id, employee),
        (
            previous_status,
            new_status,
            e.ledger().sequence(),
            e.ledger().timestamp(),
        ),
    );
}

// ── Issue #481: Interrupted Payroll Run Recovery Events ───────────────────────

/// Emitted when an interrupted payroll run is safely recovered for resumption.
pub fn emit_interrupted_run_recovered(
    e: &Env,
    employer: Address,
    batch_root: BytesN<32>,
    asset: Address,
    execution_nonce: BytesN<32>,
    resumed_checkpoint_index: u32,
    total_checkpoints: u32,
) {
    publish(
        e,
        (Symbol::new(e, "InterruptedRunRecovered"), employer, asset),
        (
            batch_root,
            execution_nonce,
            resumed_checkpoint_index,
            total_checkpoints,
        ),
    );
}

// ---------------------------------------------------------------------------
pub mod export_integrity;

// Cross-asset treasury isolation events (#317)
// ---------------------------------------------------------------------------

/// Emitted once when a `treasury_isolation` contract instance is initialized.
pub fn emit_treasury_isolation_initialized(e: &Env, admin: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "treas_iso_init")),
        admin,
    );
}

/// Emitted when a new asset is registered for a company's treasury.
pub fn emit_treasury_asset_registered(
    e: &Env,
    company_id: u64,
    asset: Address,
    issuer: Address,
    symbol: Symbol,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "treas_asset_reg")),
        (company_id, asset, issuer, symbol),
    );
}

/// Emitted when a company's (company, asset) balance is credited.
pub fn emit_treasury_credited(e: &Env, company_id: u64, asset: Address, amount: i128) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "treas_credited")),
        (company_id, asset, amount),
    );
}

/// Emitted when an amount is reserved against a (company, asset) balance for
/// an in-flight payroll batch.
pub fn emit_treasury_reserved(e: &Env, company_id: u64, asset: Address, amount: i128) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "treas_reserved")),
        (company_id, asset, amount),
    );
}

/// Emitted when a previously reserved amount is released back to available
/// balance (e.g. batch cancellation).
pub fn emit_treasury_reserve_released(e: &Env, company_id: u64, asset: Address, amount: i128) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "treas_reserve_rel")),
        (company_id, asset, amount),
    );
}

/// Emitted when a (company, asset) balance is debited on successful batch
/// execution.
pub fn emit_treasury_debited(e: &Env, company_id: u64, asset: Address, amount: i128) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "treas_debited")),
        (company_id, asset, amount),
    );
}

/// Emitted when an explicit reserve authorizer is granted permission for a company (#819).
pub fn emit_treasury_reserve_authorizer_set(e: &Env, company_id: u64, authorizer: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "treas_auth_set")),
        (company_id, authorizer),
    );
}

/// Emitted when an explicit reserve authorizer's permission is revoked for a company (#819).
pub fn emit_treasury_reserve_authorizer_removed(e: &Env, company_id: u64, authorizer: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "treas_auth_rem")),
        (company_id, authorizer),
    );
}

/// `authority` value of `treas_rel_authd`: the contract admin approved the
/// release.
pub const RESERVE_AUTHORITY_ADMIN: u32 = 0;

/// `authority` value of `treas_rel_authd`: an address granted reserve
/// authority for the company approved the release.
pub const RESERVE_AUTHORITY_COMPANY: u32 = 1;

/// Emitted when a treasury reserve release is authorized (#1187).
///
/// Records who approved the release and under which authority so auditors
/// can follow reserve reductions without another lookup. The payload is
/// `(company_id, authorizer, authority)` only: no amount, balance, salary,
/// employee, or proof data.
pub fn emit_treasury_reserve_release_authorized(
    e: &Env,
    company_id: u64,
    authorizer: Address,
    authority: u32,
) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "treas_rel_authd")),
        (company_id, authorizer, authority),
    );
}

/// Emitted when a fallback funding source is configured (#787).
pub fn emit_fallback_funding_source_set(e: &Env, treasury: Address, token: Address) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "fallback_funding_set")),
        (treasury, token),
    );
}

/// Emitted when a fallback funding source is removed (#787).
pub fn emit_fallback_funding_source_removed(e: &Env) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "fallback_funding_rem")),
        (),
    );
}

// ---------------------------------------------------------------------------
pub mod settlement_finality;

// Privacy-safe payroll integrity events (#1169, #1175, #1183)
//
// These payloads carry only opaque run identifiers, counts, ledger timestamps,
// and reviewer addresses that are already public through delegation events.
// They never carry salary amounts, employee addresses, commitment hashes,
// settlement receipt references, proof bytes, or free-form reason strings.
// ---------------------------------------------------------------------------

/// Emitted when a settlement receipt reference is consumed to finalize a run
/// (#1169). The receipt reference itself is deliberately not emitted.
///
/// Distinct from [`emit_settlement_receipt_consumed`], which is the
/// company/period-level receipt event emitted by the payment executor.
pub fn emit_run_settlement_receipt_consumed(e: &Env, run_id: u64, consumed_at: u64) {
    publish(
        e,
        (
            payroll_topic(),
            Symbol::new(e, "settlement_receipt_consumed"),
        ),
        (run_id, consumed_at),
    );
}

/// Emitted when every commitment in a payroll batch has been verified as
/// distinct (#1173, #1175). Only the run identifier and the number of checked
/// commitments are published; no commitment hash or employee is emitted.
pub fn emit_commitment_uniqueness_verified(e: &Env, run_id: u64, checked: u32) {
    publish(
        e,
        (
            payroll_topic(),
            Symbol::new(e, "commitment_uniqueness_verified"),
        ),
        (run_id, checked),
    );
}

/// Emitted when an expired approver delegation is observed and cleared
/// (#1183). The delegate and the delegator's free-form reason are omitted.
pub fn emit_delegation_expired(e: &Env, delegator: Address, expires_at: u64) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "delegation_expired")),
        (delegator, expires_at),
    );
}

// ---------------------------------------------------------------------------
pub mod event_version_compatibility;
pub mod run_cancellation;
pub mod snapshot_freshness;
pub mod treasury_balance_reconciliation;

// Settlement integrity events (#1069, #1070, #1071)
//
// Payloads carry only opaque identifiers, revision counters, and flags. They
// never carry salary amounts, per-run reservation amounts, employee
// addresses, policy contents, or free-form reason strings.
// ---------------------------------------------------------------------------

/// Emitted when a retention policy change is recorded as a new lineage
/// revision (#1069). The policy windows themselves are published separately
/// by [`emit_retention_policy_set`]; this event only links the revision to
/// its parent so indexers can rebuild the lineage.
pub fn emit_retention_policy_revised(e: &Env, revision: u32, parent_revision: u32) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "retention_policy_revised")),
        (revision, parent_revision, e.ledger().timestamp()),
    );
}

/// Emitted when a draft's approval snapshot pins the payroll configuration
/// revision it was approved under (#1070).
pub fn emit_config_version_pinned(e: &Env, draft_id: u64, config_revision: u64) {
    publish(
        e,
        (payroll_topic(), Symbol::new(e, "config_version_pinned")),
        (draft_id, config_revision),
    );
}

/// Emitted when part of a pending run's treasury reservation is released
/// (#1071). The released amount is deliberately omitted: the aggregate locked
/// total is already published by [`emit_locked_funds_updated`], and a per-run
/// figure could reveal salary information for small runs.
pub fn emit_run_reserve_partially_released(e: &Env, run_id: u64, fully_released: bool) {
    publish(
        e,
        (
            payroll_topic(),
            Symbol::new(e, "run_reserve_partially_released"),
        ),
        (run_id, fully_released),
    );
}

/// Emitted when an asset decimal precision constraint is updated or cleared
/// (#1221). Carries only the pinned precision (or `None` when cleared) and
/// ledger timestamp; salary, employee, and proof data are omitted.
pub fn emit_asset_decimal_precision_updated(e: &Env, decimals: Option<u32>, updated_at: u64) {
    publish(
        e,
        (
            payroll_topic(),
            Symbol::new(e, "asset_decimal_precision_updated"),
        ),
        (decimals, updated_at),
    );
}

/// Emitted when an asset decimal precision constraint check completes (#1221).
/// Carries only expected/actual precision metadata, compatibility flag, and
/// timestamp without exposing payroll or employee details.
pub fn emit_asset_decimal_precision_checked(
    e: &Env,
    expected_decimals: Option<u32>,
    actual_decimals: Option<u32>,
    compatible: bool,
    checked_at: u64,
) {
    publish(
        e,
        (
            payroll_topic(),
            Symbol::new(e, "asset_decimal_precision_checked"),
        ),
        (expected_decimals, actual_decimals, compatible, checked_at),
    );
}

#[cfg(all(test, feature = "testutils"))]
mod asset_decimal_precision_event_tests {
    use super::*;
    use soroban_sdk::{contract, contractimpl, testutils::Events as _};

    #[contract]
    struct DummyContract;

    #[contractimpl]
    impl DummyContract {}

    #[test]
    fn emits_asset_decimal_precision_updated_and_checked_events() {
        let env = Env::default();
        let contract = env.register(DummyContract, ());
        env.as_contract(&contract, || {
            emit_asset_decimal_precision_updated(&env, Some(7), 123);
            emit_asset_decimal_precision_checked(&env, Some(7), Some(7), true, 124);
            emit_asset_decimal_precision_checked(&env, Some(7), Some(6), false, 125);
            emit_asset_decimal_precision_updated(&env, None, 126);
        });
        assert_eq!(env.events().all().events().len(), 4);
    }
}
