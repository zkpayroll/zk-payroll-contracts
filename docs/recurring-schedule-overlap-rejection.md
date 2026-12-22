# Recurring Schedule Overlap Rejection

`recurring_schedule::create_schedule` (#351) rejects a new payroll schedule
period whose window overlaps a schedule that is still pending execution for
the same company (#1078).

## Why this exists

Before this change, `create_schedule` validated a single schedule's own
window boundaries (`period_start <= period_end`, the execution window
nested inside the period) but never checked the proposed window against any
other schedule for the same company. Two recurring schedules with
overlapping `[period_start, period_end]` ranges could both reach the
`Executable` state at once, risking a double payroll execution for the same
company and confusing settlement accounting. (This is a distinct schedule
registry from the `settlement_window` contract's `SettlementPeriod`, which
already rejects overlapping payout windows at `create_period` — see that
contract's own tests for the equivalent check on settlement periods.)

## How it works

Every schedule ID created for a company is appended to a per-company index
(`ScheduleKey::CompanyScheduleIds`), capped at
`MAX_TRACKED_SCHEDULES_PER_COMPANY` (`500`) entries. `create_schedule` walks
that index and rejects the new period if it overlaps any existing schedule
that is still in a state that occupies the company's schedule slot:

- **Blocking states:** `Draft`, `Locked`, `Executable` — anything not yet
  resolved.
- **Non-blocking states:** `Finalized`, `Missed`, `Cancelled` — these are
  resolved and free the slot. In particular, cancelling a schedule
  immediately allows a new, overlapping schedule to be created in its
  place.

Overlap uses inclusive period boundaries — `[a_start, a_end]` and
`[b_start, b_end]` overlap when `a_start <= b_end && b_start <= a_end` — and
is scoped per `company_id`: two different companies may have schedules with
identical or overlapping windows without conflict.

On rejection, `create_schedule` panics with a message naming
`ScheduleTransitionError::OverlappingSchedule` (code `8`), consistent with
the panic-based validation style already used for this function's other
boundary checks. No schedule or index state is mutated when a creation is
rejected this way.

## Public API addition

```rust
pub fn company_schedule_ids(e: &Env, company_id: &BytesN<32>) -> Vec<BytesN<32>>
```

Returns every schedule ID ever created for a company, oldest first,
including resolved ones. Intended for dashboards/SDKs that need the full
schedule history for a company, not just whichever one `create_schedule`
checked against most recently.

## Error reference

| Variant | Code | Meaning |
| --- | --- | --- |
| `OverlappingSchedule` | `8` | The proposed period overlaps a schedule still pending execution for this company. |

## Related behavior

- `contracts/settlement_window/src/lib.rs` — the separate, already-shipped
  overlap check on `SettlementPeriod` payout windows at `create_period`.
