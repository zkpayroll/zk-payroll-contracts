# Contract Error Cases

This guide maps common ZK Payroll contract failures to likely causes and
client recovery guidance for SDK, dashboard, and indexer contributors. Error
context surfaced to clients is filtered to be privacy-safe: it must never leak
salary commitments, blinding factors, nullifiers, or other contributor secrets.

## How to Classify Failures

| Class | Meaning | Client behavior |
|-------|---------|-----------------|
| Retryable | The same user intent may succeed after waiting, refreshing state, funding an account, or resubmitting with fresh inputs. | Show an actionable message and preserve the user's draft. |
| Non-retryable | The request violates contract invariants, authorization, or proof semantics. | Stop automatic retries; require a corrected input, different signer, or new workflow. |

Soroban host authorization failures and explicit `panic!` messages are surfaced
as invocation failures. `#[contracterror]` values are returned as typed errors
where the contract exposes `Result<_, Error>`.

## Privacy-Safe Error Context

Contract errors may include a human-readable context string to help integrators
diagnose failures. That context is filtered before it leaves the contract so it
cannot be used to reconstruct private payroll data.

| Rule | Guarantee | Client behavior |
|------|-----------|-----------------|
| Secret redaction | Commitment values, blinding factors, nullifiers, and proof bytes are replaced with a fixed redaction marker. | Never attempt to parse redacted segments; treat them as opaque. |
| Length cap | Context is truncated to a bounded length so oversized inputs cannot be echoed back. | Do not rely on full input echo for debugging; log inputs client-side instead. |
| Allow-listed fields | Only non-sensitive identifiers (company ID, employee index, period label, run ID, error code) are preserved verbatim. | Use these identifiers to correlate with local state and events. |
| Deterministic output | The same failure produces the same filtered context, so it is safe to deduplicate and cache. | Deduplicate by error code plus filtered context. |

Filtered context is still actionable: it names the failing entrypoint, the
invariant that was violated, and the recovery step. If a message appears to
contain a raw commitment, nullifier, or proof, treat it as a contract bug and
report it rather than displaying it to end users.

## Company Setup and Administration

| Contract / entrypoint | Error case | Likely cause | Retry? | Recommended recovery |
|-----------------------|------------|--------------|--------|----------------------|
| `payroll_registry.register_company` | `"Company already registered"` | The admin address already owns a company record. | Non-retryable with the same admin | Load the existing company ID for that admin or use a different admin address. |
| `payroll_registry.*` | `"Payroll is paused"` | A configured `pause_manager` has paused payroll operations. | Retryable after unpause | Disable submit buttons, subscribe to pause events, and retry only after `is_paused()` is false. |
| `payroll_registry.*` | `"Company not found"` | Unknown `company_id` or stale dashboard cache. | Retryable after state refresh | Refresh registry state and validate the company ID before resubmitting. |
| Rotation entrypoints | `"Unauthorized: caller is not the company admin"` or host `authorized` failure | Wrong signer or wrong `current_admin` argument. | Non-retryable until signer changes | Prompt the registered admin to sign or fetch current company metadata. |
| Rotation entrypoints | Pending rotation already exists / no pending rotation | The UI attempted a duplicate, stale, or out-of-order rotation step. | Retryable after refresh | Refresh pending rotation state and render the correct next action. |
| `payroll.accept_admin_rotation`, `accept_treasury_rotation`, `set_asset_allowed`, `set_company_state` | `"Configuration is locked: a payroll run is currently in progress..."` | A payroll run is prepared (`prepare_payroll_run`) but not yet resolved. | Retryable after the run resolves | Cancel the pending run(s) via `cancel_payroll_run`, or wait for resolution, then retry. See [Admin Configuration Locks](./admin-config-locks.md). |
| `payroll.prepare_payroll_run`, `batch_process_payroll` | `"Company is paused/archived/setup is incomplete; payroll execution is not permitted"` | The company's `CompanyState` is not `Active`. | Retryable once state returns to `Active` | Ask the admin to call `set_company_state(Active)`, then retry. See [Admin Configuration Locks](./admin-config-locks.md). |
| `payroll.prepare_payroll_run` | `"Insufficient available treasury balance: run needs {amount} but only {available} is reservable after the {buffer} buffer ({locked} of {balance} is locked for pending payroll); fund the treasury, reduce the buffer, or cancel a pending run"` | The run's total exceeds the treasury balance after pending-run locks and the configured retained-balance buffer (#699/#712). | Retryable after funding, resizing, or changing configuration | Deposit to the treasury, reduce the buffer, cancel a pending run with `cancel_payroll_run` to release its lock, or shrink the batch; preflight with `check_funding_source_readiness`. The nonce is not consumed, so it can be reused. See [Treasury Balance Reservation Checks](./treasury-reservation-checks.md) and [Treasury Balance Buffer Enforcement](./treasury-balance-buffer.md). |
| `payroll.validate_treasury_reservation` | `TreasuryReservationError` codes 8600–8608 | The read-only preflight rejected a reservation (uninitialized contract, foreign/disallowed asset, invalid amount, insufficient unreserved balance, unavailable token, or invalid reservation state). | Retryable after the stated recovery | Map the code to its fixed message in [Treasury Reservation Invariants](./treasury-reservation-invariants.md#6-error-code-registry). The errors are payload-free and safe to log verbatim; preflight writes no state. |
| `payroll.batch_process_payroll*` | `"Treasury balance buffer would be breached"` | The payout would leave less than the admin-configured minimum balance in the treasury (#712). | Retryable after funding or changing configuration | Fund the treasury or lower the buffer, then retry. See [Treasury Balance Buffer Enforcement](./treasury-balance-buffer.md). |
| `payroll.prepare_payroll_run` | `"Treasury token unavailable: cannot confirm the balance to reserve against"` | The token contract did not answer a balance query (#699). | Retryable | Retry; if it persists, check the configured payout asset. |
| `payroll.set_reservation_expiry_policy` | `"Unauthorized: only the admin may set a reservation expiry policy (error code 1)"` | The `admin` argument is not the stored payroll admin (`AuthError::UnauthorizedAdmin`). | Non-retryable until signer changes | Pass and sign with the current admin from `get_addresses().admin`. |
| `payroll` configuration setters | No `("payroll", "config_changed")` event after a successful call | The call did not change the stored value (no-op), so no audit record or revision bump is produced. | Not an error | Compare against the current value before submitting. See [Configuration Audit Events](./config-audit-events.md). |

## Employee Onboarding and Lifecycle

| Contract / entrypoint | Error case | Likely cause | Retry? | Recommended recovery |
|-----------------------|------------|--------------|--------|----------------------|
| `payroll_registry.add_employee` | `"Company not found"` | Employee is being added under a missing company. | Retryable after state refresh | Re-query company setup and require company creation first. |
| `payroll_registry.add_employee`, `remove_employee`, `update_commitment`, `set_employee_status` | Host `authorized` failure | The transaction is not signed by the company's admin. | Non-retryable until signer changes | Ask the company admin to reconnect/sign; do not retry with the treasury or employee signer. |
| `payroll_registry.update_commitment`, `set_employee_status`, `get_commitment` | `"Employee not found"` | Unknown or deleted employee record. | Retryable after roster refresh | Refresh the roster, then onboard the employee before updating status or commitment. |
| `salary_commitment.update_commitment` / `rotate_commitment` | `"Commitment is locked..."` | A payroll draft or audit lock prevents changing the salary commitment. | Retryable after unlock | Show the lock reason and wait for an admin unlock or payroll finalization rollback. |
| `salary_commitment.rotate_commitment` | `"Commitment is locked: cannot rotate until unlocked by admin (or use rotate_approved_commitment to rotate it in place)"` | The employee's commitment is locked by an approved or settled payroll run. | Non-retryable with the same entrypoint | Call `rotate_approved_commitment` instead — it rotates in place and keeps the lock, leaving the settled record valid. |
| `salary_commitment.rotate_approved_commitment` | `"Commitment is not locked: use rotate_commitment to rotate an unlocked commitment"` | The employee's commitment is not bound to an approved/settled payroll run. | Non-retryable until the state changes | Use `rotate_commitment` (or `update_commitment` for a compensation change that is not a rotation). |
| `salary_commitment.rotate_approved_commitment` | `"New commitment must differ from the current commitment"` | The submitted value equals the active commitment — a no-op rotation. | Non-retryable until corrected | Generate a fresh commitment off-chain (new blinding factor) and resubmit. |
| `salary_commitment.rotate_approved_commitment` / `rotate_commitment` | `"Commitment already in use: commitments must be unique across employees and payroll runs"` | The new value is already bound to an employee, active or archived. | Non-retryable until corrected | Generate a fresh commitment; retired values stay reserved for the life of the contract so settled payroll records remain attributable. |
| `salary_commitment.set_reference_id` | Invalid or duplicate reference ID | Empty/oversized HR reference or reference already assigned. | Non-retryable until corrected | Validate length and uniqueness client-side before submission. |
| `salary_commitment.set_employee_reference_id` | `BeneficiaryError::ReferenceIdTaken` (1) | Another employee already holds the normalised reference id. | Non-retryable until corrected | Pick a free id, or move the other employee first. |
| `salary_commitment.set_employee_reference_id` | `BeneficiaryError::ReferenceIdLocked` (2) | The employee's commitment is locked and they already have a different id. | Retryable after unlock | Unlock the commitment, or leave the id as it is. |
| `retention_manager.set_retention_override` | `RetentionError::Paused` (10) | Payroll is paused, so the retention policy cannot change. | Retryable after unpause | Wait for the unpause, then resubmit. |
| `retention_manager.set_retention_override` | `RetentionError::NotInitialized` (11) | The contract has no admin yet. | Non-retryable until initialised | Call `initialize` first. |
| `payroll_registry.confirm_payout_method` | `"Employee not found"` | Confirmation for an unknown or removed `(company_id, employee)` (#642). | Retryable after roster refresh | Refresh the roster and onboard the employee before confirming. |
| `payroll_registry.confirm_payout_method` | `"A payout destination change is under review: resolve or cancel it before confirming"` | A `Pending` payout destination review exists for the employee (#642). | Retryable after the review resolves | Wait for the admin decision or ask the employee to cancel the pending change, then confirm. |
| `payroll_registry.confirm_payout_method` | `"Company admin is revoked"` | The company is revoked (#642). | Non-retryable until restored | Require the canonical admin/rotation flow to restore the company before confirming. |
| `payroll_registry.confirm_payout_method` | Host `authorized` failure | The transaction is not signed by the employee (#642). | Non-retryable until signer changes | Ask the employee to sign their own confirmation; the admin cannot confirm on their behalf. |

## Payroll Execution and Periods

| Contract / entrypoint | Error case | Likely cause | Retry? | Recommended recovery |
|-----------------------|------------|--------------|--------|----------------------|
| `payment_executor.process_payment` | `PaymentError::PeriodNotFound (4)` | Payment submitted before creating the period. | Retryable after creating period | Create or select a valid period, then regenerate/sign the payment request. |
| `payment_executor.create_period` | `PaymentError::PeriodAlreadyExists (6)` | The company already has the requested period. | Non-retryable | Load the existing period and continue with payment submission. |
| `payment_executor.close_period` / `process_payment` | `PaymentError::PeriodClosed (5)` | Attempted to pay into a closed period. | Non-retryable for that period | Open a new period or select the active period. |
| `payment_executor.reopen_period` | `PaymentError::PeriodAlreadyOpen (19)` | Attempted to reopen a period that is already open (#484). | Non-retryable for open period | Use the currently open period without reopening. |
| `payment_executor.reopen_period` | `PaymentError::PeriodAlreadyExists (6)` | Another period is currently active for the company. | Retryable after active period closes | Close the currently active period before reopening an earlier period. |
| `payment_executor.execute_payment` / `execute_batch_payroll` | `PaymentError::RecipientUnresolved (20)` | The recipient is not active for this company, has no active salary commitment, or is the company treasury or the executor contract (#877, #889). Rejected before proof verification, transfer, or state write; the nullifier stays unused. | Retryable after the recipient is resolved | Register the employee under the paying company and ensure the active commitment is available, then resubmit with the same proof. |
| `payment_executor.execute_batch_payroll` / `execute_batch_with_receipt` | `PaymentError::DuplicateRecipientPosition (21)` | The same recipient appears more than once in the batch. Rejected before any payment or state mutation; no recipient address or salary amount is returned. | Non-retryable until corrected | Remove duplicate recipient rows and resubmit the corrected batch. |
| `payment_executor.reopen_period` | Host `authorized` failure or `"Company admin is revoked"` | Transaction signer is not the company admin or is revoked (#484). | Non-retryable until signer changes | Require the registered, active company admin to sign the transaction. |
| `payment_executor.process_payment` | `PaymentError::AlreadyPaid (3)` | Employee already received a payment for that period. | Non-retryable | Mark the payroll item reconciled; investigate only if the UI expected an unpaid status. |
| `payment_executor.execute_payment`, `execute_batch_payroll`, `execute_batch_with_receipt` | `PaymentError::Overflow (20)` | Recording the payout would overflow an aggregate counter: the company's cumulative `TotalPaid` (`i128`) or the period's `payment_count` (`u32`) (#814). Batches are checked as a whole before any row runs. | Non-retryable for the same payload | Nothing was transferred or written, and the nullifier and settlement receipt were not consumed. For `payment_count`, close the period and continue in a new one. A cumulative total near `i128::MAX` almost always means amounts are being sent in the wrong unit scale; check asset decimals before resubmitting. |
| `payroll.prepare_payroll_run`, `batch_process_payroll` | `"Missing payroll proof: one proof is required per payment"` | The batch was submitted with an empty proofs array. | Non-retryable until corrected | Attach one proof per payment row and resubmit. |
| `payroll.batch_process_payroll_bounded` | `"Failed payout retry requires an eligibility check and explicit resume"` | A checkpoint is marked failed and was not explicitly cleared for retry. | Retryable only when `is_failed_payout_retry_eligible` returns `true` | Refresh the checkpoint, verify payments remain, call `resume_failed_payout_retry` with the saved index, then retry the same batch identity and nonce. If ineligible, reconcile the original payout before creating another attempt. |
| `payroll.resume_failed_payout_retry` | `"Failed payout retry is not eligible: refresh the batch checkpoint"` | The checkpoint is missing, stale, complete, or has no payments remaining. | Non-retryable for the current checkpoint state | Refresh checkpoint status and payment count; do not create a new payout attempt until the original outcome is reconciled. |
| Batch payment entrypoints | `PaymentError::ArrayLengthMismatch (2)` or `"Array length mismatch"` | Employees, amounts, proofs, or other batch arrays have different lengths. | Non-retryable until corrected | Validate all array lengths before invoking the contract. |
| `payroll.process_payroll` / `payment_executor.process_payment` | `"Amount must be positive"` / `"Amount must be non-negative"` | Invalid payment or deposit amount. | Non-retryable until corrected | Enforce token-unit amount validation in forms and SDK builders. |
| `payroll.create_run_draft`, `amend_run_draft`, `set_run_draft_description`, `finalize_run_draft`, `submit_run_draft` | `"Payroll period is frozen: it has been finalized and can no longer be edited"` | The period was frozen (manually by the admin, or automatically when its draft was submitted into an executable run). | Non-retryable for the frozen period | Check `is_period_frozen(period_label)` before offering edits. If a correction is genuinely required, the admin can lift the guard via `unfreeze_payroll_period` — treat that as an exceptional, audited action. See [Payroll Period Freeze Guard](./period-freeze-guard.md). |
| `payroll.freeze_payroll_period` / `unfreeze_payroll_period` | `"Payroll period is already frozen"` / `"Payroll period is not frozen"` | Duplicate freeze, or unfreeze on a period that is not frozen. | Retryable after state refresh | Refresh the freeze state (`get_period_freeze`) and render the correct action. |
| `payroll.freeze_payroll_period`, `unfreeze_payroll_period` | Host `authorized` failure | The signer is not the contract admin. | Non-retryable until signer changes | Require the admin to sign; do not expose freeze controls to non-admin sessions. |
| `payroll` draft flows | Draft missing, duplicate nonce, or hash not pre-committed | UI skipped the commit step or reused a finalized run nonce. | Non-retryable for same nonce/hash | Restart the draft flow with a new nonce and pre-commit the expected hash. |
| `payroll.finalize_payroll_run` | `"Run has expired: it was not finalized within the configured window; call expire_payroll_run"` | The run was prepared but not finalized before the configured expiry window (#474) elapsed. | Non-retryable for this run | Submit `expire_payroll_run` (anyone can) to release the reserved funds, then prepare a fresh run with a new nonce. See [Payroll Run Expiration](./run-expiration.md). |
| `payroll.expire_payroll_run` | `"Run has not expired: the configured expiry window has not elapsed"` | Expiry was submitted while the run was still inside its window. | Retryable after the window elapses | Wait until `is_payroll_run_expired(run_id)` returns true, or finalize/cancel the run instead. |
| `payroll.expire_payroll_run` | `"Pending run not found"` | The run is unknown, or already finalized/cancelled/expired. | Non-retryable for this run ID | Refresh state via `get_payroll_run_state`; for expired runs read `get_expired_run_record`. |
| `payroll.set_run_expiration_policy` | `"Cannot disable run expiration while payroll runs are pending"` | Admin passed `max_age_seconds = 0` while runs are pending. | Non-retryable until runs resolve | Resolve (finalize/cancel/expire) the pending runs first, then disable. |
| `payroll.amend_run_draft`, `require_payroll_variance` | `"Payroll variance threshold exceeded: proposed total deviates ..."` | The amendment's relative move past the configured `max_variance_bps` ceiling (#644). | Non-retryable until corrected | Shrink the amendment to fit the ceiling (preflight via `check_payroll_variance`), or ask the admin to deliberately raise/clear the threshold. See [Payroll Variance Threshold](./payroll-variance-threshold.md). |
| `payroll.set_payroll_variance_threshold` | `"Variance threshold must not exceed 10000 basis points (100%)"` | The configured ceiling is above the 100% maximum (#644). | Non-retryable until corrected | Reconfigure with a value in `0..=10_000` bps. |
| `payroll.begin_multi_batch_execution` | `"Multi-batch total batches must be between 1 and 50"` / `"Multi-batch total payments must be between 1 and 2500"` / `"Multi-batch total payments cannot be less than total batches"` | The planned totals are zero, over-cap, or inconsistent (#643). | Non-retryable until corrected | Replan with `1..=50` batches, `1..=2500` payments, and `total_payments >= total_batches`. See [Multi-Batch Progress](./multi-batch-progress.md). |
| `payroll.begin_multi_batch_execution` | `"Multi-batch execution already exists"` | The `execution_id` is already tracking an execution (#643). | Non-retryable for the same id | Reuse the existing tracker via `get_multi_batch_progress` or pick a fresh `execution_id`. |
| `payroll.record_multi_batch_progress` | `"Multi-batch execution not found: call begin_multi_batch_execution first"` | Progress was recorded for an unknown `execution_id` (#643). | Retryable after opening | Call `begin_multi_batch_execution` first, then record. |
| `payroll.record_multi_batch_progress` | `"Multi-batch completed batches exceed planned total"` / `"Multi-batch processed payments exceed planned total"` | The record exceeds the planned totals (#643). | Non-retryable until corrected | Resubmit within `total_batches` / `total_payments`. |
| `payroll.record_multi_batch_progress` | `"Multi-batch progress regression: new progress is behind stored progress"` | A cursor moved backwards (#643). | Non-retryable until corrected | Resubmit with cursors at or ahead of the stored values. |
| `payroll.record_multi_batch_progress` | `"Multi-batch progress must move forward: no new batches or payments recorded"` | Identical resubmission with no new work (#643). | Non-retryable until corrected | Advance at least one cursor. |
| `payroll.record_multi_batch_progress`, `mark_multi_batch_failed` | `"Multi-batch execution is already terminal"` | The execution is `Completed` or `Failed` (#643). | Non-retryable for this id | Start a new execution with a fresh `execution_id`; terminal records are immutable. |
| `payroll.transfer_pending_run_admin` | `"Delegation limit reached: this run has already been handed over 100 times; finalize or cancel it instead of transferring again"` | The run's delegation audit trail is full (#714). | Non-retryable for this run | Finalize or cancel the run; audit it with `verify_run_delegation_audit`. See [Payroll Responsibility Delegation Audit](./run-delegation-audit.md). |
| `payroll.get_admin_approval_history` | `AdminApprovalAuditError::PageLimitZero` (7910) / `AdminApprovalAuditError::PageLimitTooLarge` (7911) | `limit` was `0` or above `MAX_ADMIN_APPROVAL_PAGE` (50) (#791). | Non-retryable until corrected | Request `1..=50` records per page and walk the history with `after_sequence`. See [Admin Approval Audit History](./admin-approval-audit-history.md). |
| `payroll.commit_recipient_ordering` | `"Recipient ordering must contain at least one recipient"` / `"Recipient ordering exceeds the maximum batch size"` / `"A recipient ordering has already been committed for this nonce"` (`PayoutOrderingError` 8150–8152) | Empty list, more than 50 recipients, or duplicate commitment for the same run nonce (#815). | Non-retryable until corrected | Commit a non-empty list of at most 50 addresses once per nonce, or choose a fresh nonce. See [Payout Ordering Validation](./payout-ordering-validation.md). |
| `payroll.prepare_payroll_run`, `batch_process_payroll*` | `"Payout ordering mismatch: recipient count does not match committed ordering"` / `"...recipient positions do not match committed ordering"` (`PayoutOrderingError` 8154–8155) | A commitment exists for the run nonce, but the payout array length or positional order differs (#815). | Non-retryable until corrected | Preflight with `check_payout_ordering`, then resubmit employees in the exact committed order. Failure does not consume the commitment. See [Payout Ordering Validation](./payout-ordering-validation.md). |
| `payroll.check_payment_asset_compat`, `set_payment_asset_decimals` | `PaymentAssetCompatibilityError` 6460–6468 | The asset is foreign, disallowed, deprecated, the amount is non-positive, or the token's decimals differ from the pinned precision (#646). | Non-retryable until corrected | Follow the per-code recovery in [Payment Asset Compatibility Validation](./payment-asset-compatibility.md). |
| `payroll.prepare_payroll_run` | `"Payment asset precision mismatch: ..."` / `"Payment asset precision unavailable: ..."` | A payment precision is pinned and the token reports different decimals, or none (#646). | Non-retryable until configuration changes | Correct or clear the pin with `set_payment_asset_decimals` / `clear_payment_asset_decimals`. |
| `payroll.lock_draft_approval_snapshot`, `release_draft_approval_snapshot`, `verify_draft_approval_snapshot` | `DraftSnapshotError` 6480–6489 | Quorum not met, snapshot already locked or missing, or the draft/approvals drifted from the snapshot (#648). | Depends on code | See [Draft Payroll Approval Snapshot Locking](./draft-approval-snapshot-locking.md). |
| `payroll.amend_run_draft`, `amend_draft_with_rollback`, `init_draft_approval` | `"Draft approval snapshot is locked: ..."` | The draft's approved content is snapshot-locked (#648). | Retryable after release | Call `release_draft_approval_snapshot` (which resets approvals), amend, then re-approve. |
| `payroll.amend_draft_from_revision` | `ApprovalInvalidationError::StaleParentRevision (8408)`, `RevisionAncestryMismatch (8409)`, or `RevisionCounterExhausted (8410)` | The caller's parent revision is stale, stored lineage disagrees with the active approval hash, or the revision counter is exhausted. | Refresh and retry only for a stale parent; investigate other errors | Read `get_draft_revision_head` and submit against the current revision. Errors do not include payroll values or hashes. |
| `payroll.check_run_references`, `check_draft_references` | `PayrollReferenceError` 6490–6500 | A run or draft reference is dangling or contradictory (#649). | Non-retryable; investigate | See [Payroll Reference Integrity Validation](./payroll-reference-integrity.md). |
| `payroll.check_payout_precision`, `validate_payout_batch` | `PayoutPrecisionError` 8700–8706 | A payout amount, precision, share, tolerance, aggregation, or rounding drift failed validation (#1085). Errors contain no amounts or identities. | Non-retryable until corrected | See [Payout Amount Precision and Rounding](./payout-precision-and-rounding.md). |
| `payroll.prepare_payroll_run`, `batch_process_payroll*` | `"Payout batch total overflow: amounts cannot be represented in i128"` / `"Expected spend mismatch: ..."` | Checked batch aggregation rejected an unrepresentable total or a total that differs from the authorised spend (#1085). | Non-retryable until corrected | Resubmit with positive amounts whose checked sum exactly equals `expected_total_spend`; preflight with `validate_payout_batch`. |
| `payroll.dry_run_batch_process_payroll` | `PayrollFailureReason::PayoutTotalOverflow` (24) | Aggregating the submitted amounts would overflow `i128` (#1085). | Non-retryable until corrected | Resubmit with a representable batch total. |

## Administrative Pause State

| Contract / entrypoint | Error case | Likely cause | Retry? | Recommended recovery |
|-----------------------|------------|--------------|--------|----------------------|
| `pause_manager.check_pause_action` | `PauseError::NotInitialized (1)` | No operator has been configured. | No | Initialize the manager before changing pause state. |
| `pause_manager.check_pause_action` | `PauseError::AlreadyInitialized (2)` | An operator already exists. | No | Use the existing operator; reinitialization is not supported. |
| `pause_manager.check_pause_action` | `PauseError::UnauthorizedOperator (3)` | The signer is not the operator authorized for this action. | No | Ask the current operator to sign; do not retry with another key. |
| `pause_manager.check_pause_action` | `PauseError::PendingRotationExists (4)` | A rotation proposal is already pending. | No | Accept or cancel the pending rotation before proposing another. |
| `pause_manager.check_pause_action` | `PauseError::NoPendingRotation (5)` | There is no proposal to accept or cancel. | No | Propose a rotation first. |
| `pause_manager.check_pause_action` | `PauseError::InvalidRotationTarget (6)` | The proposed operator is the current operator. | No | Choose a different operator address. |

The preflight query is read-only and permissionless. Its messages are stable,
actionable, and contain no payroll data. The state-changing pause entrypoints
retain their existing panic behavior for backward compatibility. See the
[pause-manager error taxonomy](./error-taxonomy.md#contract-local-pause-manager-errors-1-6)
for code stability guarantees.

## Treasury and Token Checks

| Contract / entrypoint | Error case | Likely cause | Retry? | Recommended recovery |
|-----------------------|------------|--------------|--------|----------------------|
| `token.transfer` | `"Insufficient balance"` | Treasury does not hold enough token balance. | Retryable after funding | Show funding instructions and retry after the treasury balance updates. |
| Treasury withdrawal / emergency flows | `"Unauthorized: caller is not treasury owner"` | Wrong signer is approving treasury movement. | Non-retryable until signer changes | Require the configured treasury owner to sign. |
| Emergency request flows | Pending request already exists / no pending request | Duplicate, stale, or out-of-order emergency action. | Retryable after refresh | Refresh treasury request state before showing approve/cancel controls. |
| `payroll.set_liquidity_reserve_thresholds`, `get_liquidity_reserve_status`, `record_liquidity_reserve_check` | `LiquidityReserveError` 6520–6525 | Invalid reserve levels, wrong signer, a foreign asset, or the token did not answer a balance query (#650). | Depends on code | See [Treasury Liquidity Reserve Monitoring](./treasury-liquidity-reserve-monitoring.md). |
| Asset allow-list check | `"Asset not allowed"` | Payment asset is not configured for payroll. | Non-retryable until configuration changes | Select an allowed asset or ask an admin to update deployment/configuration. |

## Audit Access

| Contract / entrypoint | Error case | Likely cause | Retry? | Recommended recovery |
|-----------------------|------------|--------------|--------|----------------------|
| `audit_module` | `AuditError::KeyNotFound (1)` | Auditor has no granted view key. | Non-retryable until granted | Ask an admin to grant a view key. |
| `audit_module` | `AuditError::WrongAuditor (2)` / `InvalidViewKey (7)` | The caller or supplied key material does not match the grant. | Non-retryable until corrected | Re-authenticate the auditor and load the correct key material. |
| `audit_module` | `AuditError::KeyExpired (3)` | The view key expired by ledger sequence. | Retryable after renewal | Request a fresh grant; do not retry the old key. |
| `audit_module.check_grant_expiry`, `audit_module.prune_expired_view_key` | `AuditError::GrantNotExpired (22)` | Grant is still valid at or before its expiration ledger. | Non-retryable until expiry | Do not resubmit; wait or renew with `refresh_view_key`. |
| `audit_module.check_grant_expiry`, `audit_module.prune_expired_view_key` | `AuditError::GrantNotYetPrunable (23)` | Grant expired but the retention window has not elapsed. | Retryable after the retention window | Wait until `expiration_ledger + retention_ledgers`, or renew the grant. |
| `audit_module.generate_view_key`, `audit_module.delegate_view_key` | `AuditError::ExpirationInPast (24)` | Requested expiration ledger is earlier than the current ledger. | Non-retryable as submitted | Resubmit with an expiration at or after the current ledger. |
| `audit_module` | `AuditError::NotKeyGranter (4)` | Caller is not the administrator that granted the key. | Non-retryable until signer changes | Ask the original grantor to sign. |

See [Auditor Grant Expiry Invariants](./audit-grant-expiry-invariants.md) for the
full state model, boundary semantics (expiration is inclusive, retention is
inclusive at its far edge), and the guarantee that a rejected prune never
changes grant state.
| `audit_module` | `AuditError::InsufficientScope (5)` | Auditor scope does not cover the requested report or employee. | Non-retryable until scope changes | Request broader scope or narrow the query. |
| `audit_module` | `AuditError::CommitmentMismatch (6)` | Claimed salary/blinding pair does not match stored commitment. | Non-retryable for same proof data | Regenerate the disclosure package from source payroll data. |
| `audit_module.verify_audit_export_integrity` | `AuditError::IntegrityMarkerMissing (18)` | The supplied `AuditMetadataSummary` has an all-zero integrity marker, so its contents cannot be bound. | Non-retryable until re-exported | Re-run `export_audit_summary` and verify the fresh summary; do not trust summaries received without a marker. See [Audit Export Integrity](./audit-export-integrity.md). |

## Proof Verification and Replay Protection

| Contract / entrypoint | Error case | Likely cause | Retry? | Recommended recovery |
|-----------------------|------------|--------------|--------|----------------------|
| `payment_executor.process_payment` | `PaymentError::ProofAlreadyUsed (1)` | Proof/nullifier was already consumed. Nullifiers are global and permanent: one consumed in any period, by any employee or company, is rejected in every later period, after the original period closes, in a reopened period, and after its freshness window has passed (#816). | Non-retryable for same nullifier | Generate a fresh proof with a new nullifier; never auto-retry the same proof. |
| `payment_executor.execute_batch_payroll`, `execute_batch_with_receipt` | `PaymentError::ProofAlreadyUsed (1)` | A row reuses a consumed nullifier, or the same nullifier appears twice in one batch (#816). | Non-retryable for the same batch | The whole batch is rejected: no row is paid, and the settlement receipt is not consumed. Remove or regenerate the offending row and resubmit; the other rows' proofs remain valid. |
| `payment_executor.process_payment` | `PaymentError::ProofExpired (7)` | Proof timestamp is outside the accepted freshness window. | Retryable with a new proof | Regenerate proof inputs for the current period/timestamp. |
| `payment_executor.process_payment` | `"Invalid payment proof"` | Verifier rejected proof bytes or public inputs. | Non-retryable until proof regenerated | Rebuild the proof using the expected schema and public input ordering. |
| `proof_verifier.verify_payment_proof` | Returns `false` | Proof schema, verifying key, or public input count mismatch. | Non-retryable for the same proof | Negotiate the proof schema version and regenerate the proof. See [Proof Schema Version Negotiation](./interop/proof-schema-version-negotiation.md). |
| `proof_verifier.validate_public_inputs` | `ProofError::InvalidPublicInputLength (10)` | The public input vector is not exactly `vk.ic.len() - 1` long: too few, too many, empty, or the stored key has an empty `ic` (#821). | Non-retryable for the same inputs | Build the inputs for the schema version of the stored key. Call this entrypoint as a preflight before submitting. Returns `ProofError::NotInitialized (1)` if no key is stored. |
| `payment_executor.execute_payment`, `execute_batch_payroll`, `execute_batch_with_receipt` | `PaymentError::InvalidPublicInputLength (21)` | The verifier's stored key expects a different number of public inputs than the executor's `[commitment, amount]` (v1) schema: a circuit or verification-key version mismatch, not a bad proof (#821). | Non-retryable until configuration changes | Nothing was transferred or written, and the nullifier was not consumed. Escalate to an operator: install the v1 verification key, or upgrade the executor to the key's schema. Regenerating the proof does not help. |
| `salary_commitment.mark_nullifier_used` | `"Nullifier already used"` | Replay attempt or duplicate payment submission. | Non-retryable for same nullifier | Treat as duplicate; reconcile against the original payment event. |
| `payment_executor.execute_batch_with_receipt` | `PaymentError::SettlementReceiptAlreadyUsed (17)` | The same settlement `receipt_id` was already consumed by a prior successful batch (globally unique across companies/periods). | Non-retryable for the same receipt | Treat as a duplicate settlement attempt; reconcile against the original batch outcome. Use a new receipt ID only for a genuinely new settlement. Receipt IDs are opaque and never exposed in events. |
| `payment_executor.execute_payment` / batch entrypoints | `PaymentError::AssetDecimalsMissing (9)` | Treasury asset decimal precision is not configured on the executor. | Retryable after configuration | Configure the asset with `set_asset_decimals` to the token's actual decimals, then retry. |
| `payment_executor.execute_payment` / batch entrypoints | `PaymentError::AssetDecimalsMismatch (10)` | Configured decimals do not match the token contract's decimals, or the amount violates precision/normalization guardrails. | Non-retryable until corrected | Align executor decimals with the token's reported decimals and ensure amounts are correctly normalized; do not bypass with altered values. |

## SDK Mapping Notes

- Prefer typed errors where available (`PaymentError`, `AuditError`) and map
  panics by exact message only as a compatibility fallback.
- Treat proof replay, duplicate payroll period, already-paid, authorization,
  and invalid proof failures as non-retryable for the same payload.
- Treat paused contracts, missing/stale state, expired audit keys, expired
  proofs, and insufficient treasury funds as retryable only after a specific
  recovery action.
- Treat any error context containing a redaction marker as safe to display, but
  never re-derive secrets from surrounding identifiers.
- Related client guidance: [SDK Contract Interface](./sdk-contract-interface.md),
  [Client Fallback Behavior](./interop/client-fallback-behavior.md), and
  [Proof Schema Version Negotiation](./interop/proof-schema-version-negotiation.md).
