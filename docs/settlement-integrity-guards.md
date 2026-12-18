# Settlement Integrity Guards (#1067, #1069, #1070, #1071)

Four guards that keep payroll settlement consistent with what was configured
and approved. All of them follow the repository's privacy rules: errors are
unit-only codes with fixed messages, and events carry only identifiers,
revision counters and flags, never salary amounts, per-run reservation
amounts, employee addresses or policy contents.

| Issue | Module | Error codes |
|-------|--------|-------------|
| #1067 | `contracts/payroll/src/settlement_asset_guard.rs` | 10670–10679 |
| #1069 | `contracts/payroll/src/retention_policy_lineage.rs` | 10690–10699 |
| #1070 | `contracts/payroll/src/config_version_guard.rs` | 10700–10709, plus `DraftSnapshotError::ConfigChangedSinceSnapshot` (6501) |
| #1071 | `contracts/payroll/src/partial_treasury_release.rs` | 10710–10719 |

## Unsupported payout assets during settlement (#1067)

Every batch settlement entrypoint (`batch_process_payroll`,
`batch_process_with_expiry` and `batch_process_payroll_bounded`) now runs the
same check before any checkpoint is written or token moves. Before this
change, `batch_process_payroll_bounded` had no asset check at all.

| Rule | Error (code) | Panic message |
|------|--------------|---------------|
| Payroll is initialized | `NotConfigured` (10670) | `Not initialized` |
| The asset is the canonical treasury asset | `UnsupportedAsset` (10671) | `Unsupported settlement asset` |
| The asset is explicitly allowed | `AssetNotAllowed` (10672) | `Asset not allowed` |

The `Asset not allowed` text is unchanged from before, so clients matching on
it keep working. **Deprecated assets still settle.** Deprecation blocks new
commitments only, so runs already committed against a deprecated asset can
drain (the same rule as the existing release paths, #708).

## Retention policy revision lineage (#1069)

Every effective retention policy change is recorded as a revision that names
its parent: `1 (parent 0) -> 2 (parent 1) -> ... -> head`. Revision `0` is the
implicit baseline written at initialization.

- `set_retention_policy` (unchanged signature) appends a revision whenever the
  stored policy actually changes. Re-setting the current policy is a no-op for
  the lineage.
- `revise_retention_policy(admin, expected_parent_revision, policy)` is the
  strict path. It writes nothing and returns `StaleParentRevision` (10690)
  when `expected_parent_revision` is not the current head, and
  `UnchangedPolicy` (10691) when the policy would not change. Use it when a
  change is prepared off-chain against a revision that may have moved.
- `verify_retention_policy_lineage(from_revision, limit)` walks up to
  `limit` (at most 50) links downward. It reports `MissingRevision` (10693),
  `BrokenLineage` (10694: wrong parent number, out-of-order timestamps, or no
  change between revisions) and, when starting at the head, `PolicyDrift`
  (10695) if the stored policy does not match the head revision.
- `get_retention_policy_head()` and `get_retention_policy_revision(n)` read
  the lineage.

Each revision stores only `revision`, `parent_revision`, `recorded_at` and
`policy_ref` (`sha256` of the policy's XDR, the same reference the config
audit ledger uses). Event: `("payroll", "retention_policy_revised")` →
`(revision, parent_revision, timestamp)`.

## Stale payroll configuration versions (#1070)

Each audited configuration change bumps the contract-wide configuration
revision (see [config-audit-events.md](config-audit-events.md)). When a
draft's approval snapshot is locked, the live revision is pinned for that
draft. After that:

- `submit_run_draft` panics with `Stale payroll configuration version: ...`
  if the configuration changed since the snapshot was locked.
- `verify_draft_approval_snapshot` returns
  `DraftSnapshotError::ConfigChangedSinceSnapshot` (6501).
- `verify_draft_config_version(draft_id)` returns the pinned revision, or
  `StaleConfigVersion` (10700), `ConfigVersionAhead` (10701, inconsistent
  state) or `ConfigVersionNotPinned` (10702).
- `get_draft_config_version(draft_id)` returns the pin, if any.

To proceed after a configuration change, release the snapshot (which discards
approvals, as it does for any other change) and re-approve. A write that leaves
a setting byte-for-byte identical does not bump the revision, so it does not
make a draft stale. Drafts that were never snapshot-locked have no pin and
behave exactly as before. Event: `("payroll", "config_version_pinned")` →
`(draft_id, config_revision)`.

## Partial treasury release accounting (#1071)

`prepare_payroll_run` locks a run's total in the aggregate
`LockedPayrollFunds`. Two accounting gaps are closed:

1. `subtract_locked_funds` used `i128::checked_sub`, which only catches i128
   overflow. Releasing more than was locked drove the locked total negative,
   which inflated the available treasury balance, and a negative amount
   increased it. Every decrement must now be positive
   (`NonPositiveAmount`, 10710) and no larger than the locked total
   (`AggregateLockUnderflow`, 10712).
2. A pending run's reservation can now be released in parts with
   `release_run_reserve_partial(admin, run_id, amount)`, which returns the
   amount still reserved. Releases are tracked per run, so the cumulative
   release can never exceed the run's reservation
   (`ExceedsRemainingReservation`, 10711). When the run is finalized,
   cancelled or expired, only the remainder is released and the per-run
   record is cleared. Previously the full total was subtracted again.

`get_run_released_amount(run_id)` returns the cumulative partial release.
A rejected release writes nothing. Event:
`("payroll", "run_reserve_partially_released")` → `(run_id, fully_released)`.
The amount is deliberately not published; the aggregate locked total remains
visible through `locked_funds_updated`.
