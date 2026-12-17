# Settlement receipts, commitment uniqueness, and delegation expiry

Covers #1169, #1173, #1175 and #1183 in the payroll contract.

## Settlement receipt replay prevention (#1169)

`finalize_settlement_with_receipt(admin, run_id, receipt_ref)` marks a run
`Reconciled` and consumes `receipt_ref`, the opaque 32-byte settlement
evidence for the run. `is_settlement_receipt_consumed(receipt_ref)` returns a
boolean.

- A receipt is single-use across every run, including the run that consumed
  it. Reuse panics with `Settlement receipt already consumed: replay rejected`.
- An all-zero reference is rejected as `Invalid settlement receipt`.
- Every check of `update_reconciliation_status` still applies (admin auth,
  pause, a `Completed` run cannot be settled again). A rejected call consumes
  nothing.
- The receipt is never emitted or put in an error message.

Module API: `payroll::settlement_receipt::{validate_settlement_receipt,
consume_settlement_receipt, is_settlement_receipt_consumed}`.

## Salary commitment uniqueness within a batch (#1173)

`batch_process_payroll` and `batch_process_with_expiry` resolve every
employee's commitment before any proof is verified or any transfer is made,
and reject the batch if two entries share a commitment:
`Duplicate salary commitment: each batch entry must use a distinct commitment`.
The message carries no commitment, position or employee. The salary
commitment contract already blocks binding one value to two employees (#242);
this is the payroll-side guard against data that bypasses it.

## Events

| Event | Topics | Payload |
|---|---|---|
| Receipt consumed (#1169) | `payroll:Symbol → settlement_receipt_consumed:Symbol` | `run_id:u64, consumed_at:u64` |
| Commitments verified unique (#1175) | `payroll:Symbol → commitment_uniqueness_verified:Symbol` | `run_id:u64, checked:u32` |
| Delegation expired (#1183) | `payroll:Symbol → delegation_expired:Symbol` | `delegator:Address, expires_at:u64` |

None of these carry salary amounts, employee addresses, commitment hashes,
receipt references, proof bytes, or free-form reason strings. Rejections
panic, so they emit nothing.

## Delegation expiry (#1183)

Approver delegations still expire on read. `expire_delegation(delegator)`
lets anyone clear an expired record: it returns `true` and emits
`delegation_expired` once, and returns `false` without changes when there is
no record or the delegation is still active (`expires_at > now`). Creating a
new delegation over an expired one emits the same event for the old record
first. The delegate and the reason string are not emitted.
