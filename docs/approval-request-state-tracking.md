# Approval Request State Tracking

`approval_quorum::approval_request_state` (#1080) derives an explicit
lifecycle state for a payroll approval request from its
`PayrollApprovalRecord` and `PayrollQuorumConfig`.

## Why this exists

`PayrollApprovalRecord` (#697) already tracks everything a state needs —
`confirmed_approvers`, `is_ready`, `executed`, `created_at` — but exposes it
as separate flags rather than a single state a client can switch on. In
particular, there was no way to tell "pending, below quorum" apart from
"the approval window expired before quorum was ever met" without a caller
re-deriving the expiry check itself from `config.expiration_window_secs`
and `record.created_at`. `approval_request_state` centralizes that
derivation in one place instead of leaving every caller to reimplement it.

This is a pure, read-only addition: it introduces no new storage, and
nothing about `add_approval`, `validate_quorum_met`, or the existing
`is_ready`/`executed` fields changes.

## States

```rust
pub enum ApprovalRequestState {
    Pending = 0,
    QuorumMet = 1,
    Expired = 2,
    Executed = 3,
}
```

| State | Meaning |
| --- | --- |
| `Pending` | Collecting approvals; quorum has not yet been met. |
| `QuorumMet` | Quorum has been met but the run has not been executed yet. |
| `Expired` | The approval window expired before quorum was met. Terminal — a new approval record must be initialized to try again. |
| `Executed` | Execution has completed. Terminal. |

## Precedence

`approval_request_state(env, record, config)` checks in this fixed order:

1. **`Executed`** — once executed, a record's state never changes again,
   regardless of whether the expiration window has since passed. Execution
   is a one-way door.
2. **`Expired`** — only possible when `config.expiration_window_secs > 0`.
   Having met quorum does **not** prevent a record from later reporting
   `Expired` if it was never executed before the window closed — quorum
   alone does not finalize a payroll run.
3. **`QuorumMet`** — `confirmed_approvers.len() >= config.threshold`.
4. **`Pending`** — the default, initial state.

A config with `expiration_window_secs == 0` never expires; such a record
stays `Pending` or `QuorumMet` indefinitely until executed.

## Related behavior

- `approvals.rs` (a separate, independently-shipped payroll-run approval
  threshold system) has its own `ApprovalProgress` view with a
  `threshold_met` boolean and its own expiry handling via
  `DEFAULT_APPROVAL_EXPIRY_SECONDS`. `ApprovalRequestState` here applies
  only to the `approval_quorum` module's `PayrollApprovalRecord`/
  `PayrollQuorumConfig` pair, not to `approvals.rs`'s `RunApproval` list.
