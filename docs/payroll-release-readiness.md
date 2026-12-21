# Payroll Release Readiness Gate (#1244)

Releasing a prepared payroll run — transferring funds out to employees — is
irreversible once it happens. Before this issue, the conditions that make a
run safe to release lived in separate, independently-enforced modules:

- `approvals` — whether the run's approval quorum has been met.
- `treasury_reservation` — whether the treasury has confirmed it can cover
  the run's total.
- `settlement_asset_guard` — whether the run's settlement asset is on the
  allowlist.
- pending payment instructions — whether every instruction for the run has
  been executed or expired.

Each check existed and was enforced on its own entrypoint, but there was no
single place an operator, SDK, or dashboard could ask "is this run actually
ready to release" before committing to the attempt, and no shared set of
error codes for "not ready" across all four reasons.

## The gate

`contracts/payroll/src/payroll_release_readiness.rs` adds a pure aggregation
gate, `ReleaseReadiness`, mirroring the pattern already used for pay-period
closure (`period_closure_prerequisites.rs`):

- `check_release_readiness(...)` builds a `ReleaseReadiness` snapshot from
  caller-supplied booleans/counts (not from storage — the caller is
  responsible for sourcing those from the existing individual checks).
- `ReleaseReadiness::is_ready()` returns `true` only when every prerequisite
  holds and the run has not already been released.
- `ReleaseReadiness::first_unmet()` / `assert_release_ready(...)` return the
  first blocking `ReleaseReadinessError`, in a fixed precedence:
  1. `AlreadyReleased`
  2. `ApprovalQuorumNotMet`
  3. `TreasuryNotReserved`
  4. `SettlementAssetNotGuarded`
  5. `PendingPaymentInstructions`

This module does not read storage or call into the other modules itself —
it composes their already-computed results, exactly as the period-closure
gate does, so it cannot drift from or duplicate their underlying logic.

## Error codes

`ReleaseReadinessError` codes are permanently assigned in the 12440-12449
range (issue number x10, following the convention used by
`SettlementFinalityError` for #1271), and are append-only: existing codes
must never be reused or renumbered.

## Events

`contracts/events/src/release_readiness.rs` adds `emit_release_ready` and
`emit_release_not_ready`, following the existing settlement-finality event
pair. Both carry only the opaque run ID (and, for the failure case, the
blocking error code and a timestamp) — never salary amounts, employee
identities, or proof material.

## Privacy

Every function in this module operates on booleans and counts only. No
salary amount, employee identity, or proof material is read, stored, or
surfaced by this gate.
