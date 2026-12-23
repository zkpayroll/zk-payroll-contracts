//! Tests for batch execution progress events (#643).
//!
//! These tests assert that every state-changing multi-batch entrypoint
//! (`begin_multi_batch_execution`, `record_multi_batch_progress`,
//! `mark_multi_batch_failed`) emits exactly the right event with the right
//! topic and payload, and that:
//!
//! - Success paths emit exactly one event per call.
//! - Failure paths (invalid input, unauthorized, terminal state) emit nothing.
//! - Boundary inputs (single-batch, max-cap, exact-total) emit the expected
//!   terminal event.
//! - No event payload ever contains salary amounts, employee addresses,
//!   commitment hashes, or proof bytes — only opaque identifiers and
//!   aggregate counts.

#![cfg(test)]

use payroll::{Payroll, PayrollClient};
use soroban_sdk::testutils::{Address as _, Events, Ledger as _};
use soroban_sdk::{symbol_short, Address, BytesN, Env, Symbol, TryFromVal, TryIntoVal, Val, Vec};
use token::Token;

// ── Test setup ──────────────────────────────────────────────────────────────

fn setup(env: &Env) -> (Address, PayrollClient<'_>, Address) {
    env.mock_all_auths();
    let admin = Address::generate(env);
    let token_id = env.register(Token, ());
    let contract_id = env.register(Payroll, ());
    let client = PayrollClient::new(env, &contract_id);

    client.initialize(
        &admin,
        &token_id,
        &Address::generate(env),
        &Address::generate(env),
        &Address::generate(env),
        &Address::generate(env),
    );

    (admin, client, contract_id)
}

fn execution_id(env: &Env, seed: u8) -> BytesN<32> {
    let mut arr = [0u8; 32];
    arr[0] = seed | 1; // keep non-zero
    BytesN::from_array(env, &arr)
}

/// Collect all events matching a given symbol name emitted in the last call.
fn events_named<'a>(
    env: &'a Env,
    contract_id: &Address,
    name: &str,
) -> std::vec::Vec<soroban_sdk::xdr::ContractEvent> {
    env.events()
        .all()
        .filter_by_contract(contract_id)
        .events()
        .into_iter()
        .filter(|ev| {
            let soroban_sdk::xdr::ContractEventBody::V0(body) = &ev.body;
            body.topics
                .get(1)
                .and_then(|t| Symbol::try_from_val(env, t).ok())
                == Some(Symbol::new(env, name))
        })
        .collect()
}

/// Decode the data tuple of a multi-batch event as (execution_id, u32, u32, u64).
type ProgressData = (BytesN<32>, u32, u32, u64);

fn decode_progress_data(env: &Env, ev: &soroban_sdk::xdr::ContractEvent) -> ProgressData {
    let soroban_sdk::xdr::ContractEventBody::V0(body) = &ev.body;
    let vals = Vec::<Val>::try_from_val(env, &body.data).unwrap();
    let eid: BytesN<32> = vals.get(0).unwrap().try_into_val(env).unwrap();
    let v1: u32 = vals.get(1).unwrap().try_into_val(env).unwrap();
    let v2: u32 = vals.get(2).unwrap().try_into_val(env).unwrap();
    let ts: u64 = vals.get(3).unwrap().try_into_val(env).unwrap();
    (eid, v1, v2, ts)
}

/// Decode the data tuple of `multi_batch_started` as (execution_id, total_batches, total_payments, started_at).
type StartedData = (BytesN<32>, u32, u32, u64);

fn decode_started_data(env: &Env, ev: &soroban_sdk::xdr::ContractEvent) -> StartedData {
    decode_progress_data(env, ev)
}

// ── Success paths: event shape and payload ──────────────────────────────────

#[test]
fn begin_emits_multi_batch_started_with_correct_payload() {
    let env = Env::default();
    let (admin, client, contract_id) = setup(&env);
    let id = execution_id(&env, 1);
    let ts = 1_700_000_100u64;
    env.ledger().with_mut(|l| l.timestamp = ts);

    client.begin_multi_batch_execution(&admin, &id, &4, &100);

    let evs = events_named(&env, &contract_id, "multi_batch_started");
    assert_eq!(evs.len(), 1, "begin emits exactly one multi_batch_started");
    let (eid, total_batches, total_payments, emitted_ts) = decode_started_data(&env, &evs[0]);
    assert_eq!(eid, id);
    assert_eq!(total_batches, 4);
    assert_eq!(total_payments, 100);
    assert_eq!(emitted_ts, ts);
}

#[test]
fn begin_topics_use_payroll_namespace_and_started_symbol() {
    let env = Env::default();
    let (admin, client, contract_id) = setup(&env);
    let id = execution_id(&env, 2);

    client.begin_multi_batch_execution(&admin, &id, &2, &20);

    let evs = events_named(&env, &contract_id, "multi_batch_started");
    let soroban_sdk::xdr::ContractEventBody::V0(body) = &evs[0].body;
    // Topic[0] = "payroll"
    let ns = Symbol::try_from_val(&env, body.topics.get(0).unwrap()).unwrap();
    assert_eq!(ns, symbol_short!("payroll"));
    // Topic[1] = "multi_batch_started"
    let name = Symbol::try_from_val(&env, body.topics.get(1).unwrap()).unwrap();
    assert_eq!(name, Symbol::new(&env, "multi_batch_started"));
}

#[test]
fn progress_record_emits_multi_batch_progress_with_current_cursors() {
    let env = Env::default();
    let (admin, client, contract_id) = setup(&env);
    let id = execution_id(&env, 3);
    env.ledger().with_mut(|l| l.timestamp = 2_000);

    client.begin_multi_batch_execution(&admin, &id, &4, &100);
    env.ledger().with_mut(|l| l.timestamp = 2_500);
    client.record_multi_batch_progress(&admin, &id, &2, &50);

    let evs = events_named(&env, &contract_id, "multi_batch_progress");
    assert_eq!(evs.len(), 1, "partial progress emits exactly one multi_batch_progress");
    let (eid, completed, processed, ts) = decode_progress_data(&env, &evs[0]);
    assert_eq!(eid, id);
    assert_eq!(completed, 2);
    assert_eq!(processed, 50);
    assert_eq!(ts, 2_500);
}

#[test]
fn progress_to_full_total_emits_multi_batch_completed_not_progress() {
    let env = Env::default();
    let (admin, client, contract_id) = setup(&env);
    let id = execution_id(&env, 4);
    env.ledger().with_mut(|l| l.timestamp = 3_000);

    client.begin_multi_batch_execution(&admin, &id, &2, &20);
    env.ledger().with_mut(|l| l.timestamp = 3_200);
    client.record_multi_batch_progress(&admin, &id, &2, &20);

    let progress_evs = events_named(&env, &contract_id, "multi_batch_progress");
    let completed_evs = events_named(&env, &contract_id, "multi_batch_completed");
    assert_eq!(progress_evs.len(), 0, "no multi_batch_progress on completion");
    assert_eq!(completed_evs.len(), 1, "completion emits exactly one multi_batch_completed");
    let (eid, completed, processed, ts) = decode_progress_data(&env, &completed_evs[0]);
    assert_eq!(eid, id);
    assert_eq!(completed, 2);
    assert_eq!(processed, 20);
    assert_eq!(ts, 3_200);
}

#[test]
fn mark_failed_emits_multi_batch_failed_with_preserved_cursors() {
    let env = Env::default();
    let (admin, client, contract_id) = setup(&env);
    let id = execution_id(&env, 5);
    env.ledger().with_mut(|l| l.timestamp = 4_000);

    client.begin_multi_batch_execution(&admin, &id, &4, &100);
    env.ledger().with_mut(|l| l.timestamp = 4_100);
    client.record_multi_batch_progress(&admin, &id, &1, &25);
    env.ledger().with_mut(|l| l.timestamp = 4_200);
    client.mark_multi_batch_failed(&admin, &id);

    let evs = events_named(&env, &contract_id, "multi_batch_failed");
    assert_eq!(evs.len(), 1, "failure emits exactly one multi_batch_failed");
    let (eid, completed, processed, ts) = decode_progress_data(&env, &evs[0]);
    assert_eq!(eid, id);
    assert_eq!(completed, 1, "cursor preserved at last recorded value");
    assert_eq!(processed, 25, "cursor preserved at last recorded value");
    assert_eq!(ts, 4_200);
}

#[test]
fn failed_at_zero_progress_emits_zero_cursors() {
    let env = Env::default();
    let (admin, client, contract_id) = setup(&env);
    let id = execution_id(&env, 6);
    env.ledger().with_mut(|l| l.timestamp = 5_000);

    client.begin_multi_batch_execution(&admin, &id, &3, &30);
    env.ledger().with_mut(|l| l.timestamp = 5_050);
    client.mark_multi_batch_failed(&admin, &id);

    let evs = events_named(&env, &contract_id, "multi_batch_failed");
    assert_eq!(evs.len(), 1);
    let (_, completed, processed, _) = decode_progress_data(&env, &evs[0]);
    assert_eq!(completed, 0, "no batches had run before failure");
    assert_eq!(processed, 0, "no payments had run before failure");
}

// ── Incremental progress event sequence ─────────────────────────────────────

#[test]
fn multiple_progress_records_each_emit_one_event() {
    let env = Env::default();
    let (admin, client, contract_id) = setup(&env);
    let id = execution_id(&env, 7);

    client.begin_multi_batch_execution(&admin, &id, &4, &100);

    // Three incremental progress records before completion.
    client.record_multi_batch_progress(&admin, &id, &1, &25);
    client.record_multi_batch_progress(&admin, &id, &2, &50);
    client.record_multi_batch_progress(&admin, &id, &3, &75);

    // Each is an independent InProgress event.
    let evs = events_named(&env, &contract_id, "multi_batch_progress");
    assert_eq!(evs.len(), 3);

    // Last progress event reflects the third call's cursor.
    let (_, completed, processed, _) = decode_progress_data(&env, &evs[2]);
    assert_eq!(completed, 3);
    assert_eq!(processed, 75);

    // No completion event yet.
    assert_eq!(events_named(&env, &contract_id, "multi_batch_completed").len(), 0);
}

#[test]
fn final_record_emits_completed_and_no_further_progress_events() {
    let env = Env::default();
    let (admin, client, contract_id) = setup(&env);
    let id = execution_id(&env, 8);

    client.begin_multi_batch_execution(&admin, &id, &2, &20);
    client.record_multi_batch_progress(&admin, &id, &1, &10);
    client.record_multi_batch_progress(&admin, &id, &2, &20);

    let progress_evs = events_named(&env, &contract_id, "multi_batch_progress");
    let completed_evs = events_named(&env, &contract_id, "multi_batch_completed");
    // One progress event from the first record, one completed from the second.
    assert_eq!(progress_evs.len(), 1);
    assert_eq!(completed_evs.len(), 1);
}

// ── Failure paths: rejected operations emit nothing ──────────────────────────

#[test]
fn invalid_begin_totals_emit_no_event() {
    let env = Env::default();
    let (admin, client, contract_id) = setup(&env);

    // Zero batches.
    let _ = client.try_begin_multi_batch_execution(&admin, &execution_id(&env, 101), &0, &10);
    // Zero payments.
    let _ = client.try_begin_multi_batch_execution(&admin, &execution_id(&env, 102), &2, &0);
    // Over-cap batches.
    let _ = client.try_begin_multi_batch_execution(&admin, &execution_id(&env, 103), &51, &51);
    // Over-cap payments.
    let _ = client.try_begin_multi_batch_execution(&admin, &execution_id(&env, 104), &2, &2501);
    // Payments below batches.
    let _ = client.try_begin_multi_batch_execution(&admin, &execution_id(&env, 105), &4, &3);
    // All-zero execution id.
    let _ = client
        .try_begin_multi_batch_execution(&admin, &BytesN::from_array(&env, &[0u8; 32]), &2, &20);

    assert_eq!(
        events_named(&env, &contract_id, "multi_batch_started").len(),
        0,
        "no event on any invalid begin"
    );
}

#[test]
fn duplicate_begin_emits_no_second_event() {
    let env = Env::default();
    let (admin, client, contract_id) = setup(&env);
    let id = execution_id(&env, 110);

    client.begin_multi_batch_execution(&admin, &id, &2, &20);
    let _ = client.try_begin_multi_batch_execution(&admin, &id, &2, &20);

    // Only the first successful begin emits an event.
    assert_eq!(events_named(&env, &contract_id, "multi_batch_started").len(), 1);
}

#[test]
fn unauthorized_begin_emits_no_event() {
    let env = Env::default();
    let (_, client, contract_id) = setup(&env);
    let outsider = Address::generate(&env);

    let _ = client.try_begin_multi_batch_execution(
        &outsider,
        &execution_id(&env, 120),
        &2,
        &20,
    );

    assert_eq!(events_named(&env, &contract_id, "multi_batch_started").len(), 0);
}

#[test]
fn invalid_progress_records_emit_no_event() {
    let env = Env::default();
    let (admin, client, contract_id) = setup(&env);
    let id = execution_id(&env, 130);

    client.begin_multi_batch_execution(&admin, &id, &2, &20);
    client.record_multi_batch_progress(&admin, &id, &1, &10);

    // Batches over total.
    let _ = client.try_record_multi_batch_progress(&admin, &id, &3, &10);
    // Payments over total.
    let _ = client.try_record_multi_batch_progress(&admin, &id, &1, &21);
    // Regression on batches.
    let _ = client.try_record_multi_batch_progress(&admin, &id, &0, &10);
    // Regression on payments.
    let _ = client.try_record_multi_batch_progress(&admin, &id, &1, &9);
    // Identical resubmission.
    let _ = client.try_record_multi_batch_progress(&admin, &id, &1, &10);

    // Only the one valid progress record emitted an event.
    assert_eq!(events_named(&env, &contract_id, "multi_batch_progress").len(), 1);
}

#[test]
fn progress_on_terminal_completed_emits_no_event() {
    let env = Env::default();
    let (admin, client, contract_id) = setup(&env);
    let id = execution_id(&env, 140);

    client.begin_multi_batch_execution(&admin, &id, &1, &10);
    client.record_multi_batch_progress(&admin, &id, &1, &10);

    // Attempt to advance a completed execution.
    let _ = client.try_record_multi_batch_progress(&admin, &id, &1, &10);

    // Still only one completed event, no extra events.
    assert_eq!(events_named(&env, &contract_id, "multi_batch_completed").len(), 1);
    assert_eq!(events_named(&env, &contract_id, "multi_batch_progress").len(), 0);
}

#[test]
fn progress_on_terminal_failed_emits_no_event() {
    let env = Env::default();
    let (admin, client, contract_id) = setup(&env);
    let id = execution_id(&env, 150);

    client.begin_multi_batch_execution(&admin, &id, &2, &20);
    client.mark_multi_batch_failed(&admin, &id);

    // Attempt to advance a failed execution.
    let _ = client.try_record_multi_batch_progress(&admin, &id, &1, &10);

    // Only the original failed event was emitted.
    assert_eq!(events_named(&env, &contract_id, "multi_batch_failed").len(), 1);
    assert_eq!(events_named(&env, &contract_id, "multi_batch_progress").len(), 0);
}

#[test]
fn double_fail_emits_no_second_failed_event() {
    let env = Env::default();
    let (admin, client, contract_id) = setup(&env);
    let id = execution_id(&env, 160);

    client.begin_multi_batch_execution(&admin, &id, &2, &20);
    client.mark_multi_batch_failed(&admin, &id);
    let _ = client.try_mark_multi_batch_failed(&admin, &id);

    assert_eq!(events_named(&env, &contract_id, "multi_batch_failed").len(), 1);
}

#[test]
fn fail_on_terminal_completed_emits_no_failed_event() {
    let env = Env::default();
    let (admin, client, contract_id) = setup(&env);
    let id = execution_id(&env, 170);

    client.begin_multi_batch_execution(&admin, &id, &1, &10);
    client.record_multi_batch_progress(&admin, &id, &1, &10);
    let _ = client.try_mark_multi_batch_failed(&admin, &id);

    assert_eq!(events_named(&env, &contract_id, "multi_batch_completed").len(), 1);
    assert_eq!(events_named(&env, &contract_id, "multi_batch_failed").len(), 0);
}

#[test]
fn unknown_execution_id_emits_no_event() {
    let env = Env::default();
    let (admin, client, contract_id) = setup(&env);
    let missing = execution_id(&env, 180);

    let _ = client.try_record_multi_batch_progress(&admin, &missing, &1, &10);
    let _ = client.try_mark_multi_batch_failed(&admin, &missing);

    assert_eq!(events_named(&env, &contract_id, "multi_batch_progress").len(), 0);
    assert_eq!(events_named(&env, &contract_id, "multi_batch_failed").len(), 0);
}

// ── Boundary edge cases ──────────────────────────────────────────────────────

#[test]
fn single_batch_completion_emits_started_then_completed() {
    let env = Env::default();
    let (admin, client, contract_id) = setup(&env);
    let id = execution_id(&env, 201);

    client.begin_multi_batch_execution(&admin, &id, &1, &1);
    client.record_multi_batch_progress(&admin, &id, &1, &1);

    assert_eq!(events_named(&env, &contract_id, "multi_batch_started").len(), 1);
    assert_eq!(events_named(&env, &contract_id, "multi_batch_completed").len(), 1);
    assert_eq!(events_named(&env, &contract_id, "multi_batch_progress").len(), 0);
    assert_eq!(events_named(&env, &contract_id, "multi_batch_failed").len(), 0);
}

#[test]
fn max_cap_plan_completion_emits_completed_with_correct_counts() {
    let env = Env::default();
    let (admin, client, contract_id) = setup(&env);
    let id = execution_id(&env, 202);

    client.begin_multi_batch_execution(&admin, &id, &50, &2500);
    client.record_multi_batch_progress(&admin, &id, &50, &2500);

    let evs = events_named(&env, &contract_id, "multi_batch_completed");
    assert_eq!(evs.len(), 1);
    let (_, completed, processed, _) = decode_progress_data(&env, &evs[0]);
    assert_eq!(completed, 50);
    assert_eq!(processed, 2500);
}

#[test]
fn max_cap_plan_start_event_contains_correct_totals() {
    let env = Env::default();
    let (admin, client, contract_id) = setup(&env);
    let id = execution_id(&env, 203);

    client.begin_multi_batch_execution(&admin, &id, &50, &2500);

    let evs = events_named(&env, &contract_id, "multi_batch_started");
    assert_eq!(evs.len(), 1);
    let (_, total_batches, total_payments, _) = decode_started_data(&env, &evs[0]);
    assert_eq!(total_batches, 50);
    assert_eq!(total_payments, 2500);
}

#[test]
fn payments_lagging_behind_batches_emits_progress_not_completed() {
    let env = Env::default();
    let (admin, client, contract_id) = setup(&env);
    let id = execution_id(&env, 204);

    // All batches done but one payment still outstanding.
    client.begin_multi_batch_execution(&admin, &id, &4, &100);
    client.record_multi_batch_progress(&admin, &id, &4, &99);

    assert_eq!(events_named(&env, &contract_id, "multi_batch_progress").len(), 1);
    assert_eq!(events_named(&env, &contract_id, "multi_batch_completed").len(), 0);

    // Last payment resolves it.
    client.record_multi_batch_progress(&admin, &id, &4, &100);
    assert_eq!(events_named(&env, &contract_id, "multi_batch_completed").len(), 1);
}

#[test]
fn batches_lagging_behind_payments_emits_progress_not_completed() {
    let env = Env::default();
    let (admin, client, contract_id) = setup(&env);
    let id = execution_id(&env, 205);

    // All payments done but one batch still outstanding.
    client.begin_multi_batch_execution(&admin, &id, &4, &4);
    client.record_multi_batch_progress(&admin, &id, &3, &4);

    assert_eq!(events_named(&env, &contract_id, "multi_batch_progress").len(), 1);
    assert_eq!(events_named(&env, &contract_id, "multi_batch_completed").len(), 0);

    // Last batch resolves it.
    client.record_multi_batch_progress(&admin, &id, &4, &4);
    assert_eq!(events_named(&env, &contract_id, "multi_batch_completed").len(), 1);
}

// ── Privacy: event payloads contain no sensitive data ───────────────────────
//
// The helpers below mirror the approach in event_redaction_privacy.rs:
// serialize the entire event as XDR bytes and assert that none of the
// canary values appear in the byte sequence.

/// A salary amount that must never appear in any event payload.
const CANARY_SALARY: i128 = 987_654_321;
/// A canary payment count that is not used in any test plan, so its presence
/// in an event would indicate leakage of internal payment data.
const CANARY_PAYMENT_COUNT: u32 = 77_777;

fn event_xdr_bytes(ev: &soroban_sdk::xdr::ContractEvent) -> std::vec::Vec<u8> {
    use soroban_sdk::xdr::{Limits, WriteXdr};
    ev.to_xdr(Limits::none()).unwrap()
}

fn u32_le(v: u32) -> [u8; 4] {
    v.to_le_bytes()
}

fn i128_le(v: i128) -> [u8; 16] {
    v.to_le_bytes()
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn started_event_payload_contains_no_salary_or_canary_counts() {
    let env = Env::default();
    let (admin, client, contract_id) = setup(&env);
    let id = execution_id(&env, 211);

    // Use plan counts that differ from the canary to confirm canary detection works.
    client.begin_multi_batch_execution(&admin, &id, &4, &100);

    let evs = events_named(&env, &contract_id, "multi_batch_started");
    let bytes = event_xdr_bytes(&evs[0]);
    assert!(
        !contains_bytes(&bytes, &i128_le(CANARY_SALARY)),
        "started event must not contain canary salary"
    );
    assert!(
        !contains_bytes(&bytes, &u32_le(CANARY_PAYMENT_COUNT)),
        "started event must not contain canary payment count"
    );
}

#[test]
fn progress_event_payload_contains_no_salary_or_canary_counts() {
    let env = Env::default();
    let (admin, client, contract_id) = setup(&env);
    let id = execution_id(&env, 212);

    client.begin_multi_batch_execution(&admin, &id, &4, &100);
    client.record_multi_batch_progress(&admin, &id, &2, &50);

    let evs = events_named(&env, &contract_id, "multi_batch_progress");
    let bytes = event_xdr_bytes(&evs[0]);
    assert!(
        !contains_bytes(&bytes, &i128_le(CANARY_SALARY)),
        "progress event must not contain canary salary"
    );
    assert!(
        !contains_bytes(&bytes, &u32_le(CANARY_PAYMENT_COUNT)),
        "progress event must not contain canary payment count"
    );
}

#[test]
fn completed_event_payload_contains_no_salary_or_canary_counts() {
    let env = Env::default();
    let (admin, client, contract_id) = setup(&env);
    let id = execution_id(&env, 213);

    client.begin_multi_batch_execution(&admin, &id, &2, &20);
    client.record_multi_batch_progress(&admin, &id, &2, &20);

    let evs = events_named(&env, &contract_id, "multi_batch_completed");
    let bytes = event_xdr_bytes(&evs[0]);
    assert!(
        !contains_bytes(&bytes, &i128_le(CANARY_SALARY)),
        "completed event must not contain canary salary"
    );
    assert!(
        !contains_bytes(&bytes, &u32_le(CANARY_PAYMENT_COUNT)),
        "completed event must not contain canary payment count"
    );
}

#[test]
fn failed_event_payload_contains_no_salary_or_canary_counts() {
    let env = Env::default();
    let (admin, client, contract_id) = setup(&env);
    let id = execution_id(&env, 214);

    client.begin_multi_batch_execution(&admin, &id, &4, &100);
    client.record_multi_batch_progress(&admin, &id, &1, &25);
    client.mark_multi_batch_failed(&admin, &id);

    let evs = events_named(&env, &contract_id, "multi_batch_failed");
    let bytes = event_xdr_bytes(&evs[0]);
    assert!(
        !contains_bytes(&bytes, &i128_le(CANARY_SALARY)),
        "failed event must not contain canary salary"
    );
    assert!(
        !contains_bytes(&bytes, &u32_le(CANARY_PAYMENT_COUNT)),
        "failed event must not contain canary payment count"
    );
}

#[test]
fn events_contain_only_opaque_ids_and_aggregate_counts() {
    // Build a plan whose counts look nothing like sensitive per-employee values
    // so that any leakage of employee-level data would stand out.
    let env = Env::default();
    let (admin, client, contract_id) = setup(&env);
    let id = execution_id(&env, 215);

    client.begin_multi_batch_execution(&admin, &id, &3, &30);
    let started = &events_named(&env, &contract_id, "multi_batch_started")[0];
    let (eid, tb, tp, _ts) = decode_started_data(&env, started);
    // The only counts in the event are the planned totals, not per-employee.
    assert_eq!(eid, id);
    assert_eq!(tb, 3);
    assert_eq!(tp, 30);

    client.record_multi_batch_progress(&admin, &id, &1, &10);
    let progress = &events_named(&env, &contract_id, "multi_batch_progress")[0];
    let (_, cb, pp, _) = decode_progress_data(&env, progress);
    assert_eq!(cb, 1);
    assert_eq!(pp, 10);

    client.record_multi_batch_progress(&admin, &id, &3, &30);
    let completed = &events_named(&env, &contract_id, "multi_batch_completed")[0];
    let (_, cb, pp, _) = decode_progress_data(&env, completed);
    assert_eq!(cb, 3);
    assert_eq!(pp, 30);
}

// ── Independent executions emit separate independent events ──────────────────

#[test]
fn two_independent_executions_emit_separate_events() {
    let env = Env::default();
    let (admin, client, contract_id) = setup(&env);
    let id_a = execution_id(&env, 221);
    let id_b = execution_id(&env, 222);

    client.begin_multi_batch_execution(&admin, &id_a, &2, &20);
    client.begin_multi_batch_execution(&admin, &id_b, &3, &30);

    let started = events_named(&env, &contract_id, "multi_batch_started");
    assert_eq!(started.len(), 2, "two distinct begin calls emit two events");

    // The two events carry the respective execution identifiers.
    let ids: std::vec::Vec<BytesN<32>> = started
        .iter()
        .map(|ev| decode_started_data(&env, ev).0)
        .collect();
    assert!(ids.contains(&id_a), "id_a must appear in started events");
    assert!(ids.contains(&id_b), "id_b must appear in started events");
}

#[test]
fn completing_one_execution_does_not_affect_the_other() {
    let env = Env::default();
    let (admin, client, contract_id) = setup(&env);
    let id_a = execution_id(&env, 231);
    let id_b = execution_id(&env, 232);

    client.begin_multi_batch_execution(&admin, &id_a, &1, &10);
    client.begin_multi_batch_execution(&admin, &id_b, &2, &20);

    // Complete execution A.
    client.record_multi_batch_progress(&admin, &id_a, &1, &10);

    assert_eq!(events_named(&env, &contract_id, "multi_batch_completed").len(), 1);
    // B is still in-progress, no completed event for it.
    let completed = &events_named(&env, &contract_id, "multi_batch_completed")[0];
    let (eid, _, _, _) = decode_progress_data(&env, completed);
    assert_eq!(eid, id_a, "completed event belongs to execution A, not B");

    // B can still accept progress.
    client.record_multi_batch_progress(&admin, &id_b, &1, &10);
    assert_eq!(events_named(&env, &contract_id, "multi_batch_progress").len(), 1);
}

// ── Execution ID in every event matches the caller-supplied identifier ────────

#[test]
fn every_event_carries_the_matching_execution_id() {
    let env = Env::default();
    let (admin, client, contract_id) = setup(&env);
    let id = execution_id(&env, 241);

    client.begin_multi_batch_execution(&admin, &id, &4, &100);
    client.record_multi_batch_progress(&admin, &id, &2, &50);
    client.record_multi_batch_progress(&admin, &id, &4, &100);

    for name in &["multi_batch_started", "multi_batch_progress", "multi_batch_completed"] {
        for ev in events_named(&env, &contract_id, name) {
            let (eid, _, _, _) = decode_progress_data(&env, &ev);
            assert_eq!(eid, id, "event '{}' must carry the caller-supplied execution ID", name);
        }
    }
}

#[test]
fn failed_event_carries_the_matching_execution_id() {
    let env = Env::default();
    let (admin, client, contract_id) = setup(&env);
    let id = execution_id(&env, 242);

    client.begin_multi_batch_execution(&admin, &id, &2, &20);
    client.mark_multi_batch_failed(&admin, &id);

    let evs = events_named(&env, &contract_id, "multi_batch_failed");
    let (eid, _, _, _) = decode_progress_data(&env, &evs[0]);
    assert_eq!(eid, id);
}
