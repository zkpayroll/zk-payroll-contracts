//! Privacy-safe event redaction tests using `payroll::events`.
//!
//! These tests assert that redacted payroll event payloads only carry opaque
//! numeric identifiers and ledger timestamps and never contain sensitive
//! payroll fields (salaries, employee identifiers, or proof bytes).

use payroll::events::{
    assert_privacy_safe, redact_archival, redact_period_transition, redact_review,
    RedactedEventData, ARCHIVAL_BLOCKED, HEALTH_SCORED, HEALTH_SCORE_REJECTED, PAYROLL_NS,
    PERIOD_TRANSITION, PERIOD_TRANSITION_REJECTED, REVIEW_OPENED, REVIEW_RESOLVED,
};

#[test]
fn redacted_review_payload_preserves_only_opaque_identifiers() {
    let payload = assert_privacy_safe(redact_review(11, 42, 1_700_000_000));
    assert_eq!(payload, RedactedEventData::new(42, 11, 0, 0, 1_700_000_000));
    assert_eq!(payload.run_id, 42);
    assert_eq!(payload.review_id, 11);
    assert_eq!(payload.from_period, 0);
    assert_eq!(payload.to_period, 0);
    assert_eq!(payload.timestamp, 1_700_000_000);
}

#[test]
fn redacted_archival_payload_zeroes_non_archival_fields() {
    let payload = assert_privacy_safe(redact_archival(7, 9));
    assert_eq!(payload, RedactedEventData::new(7, 9, 0, 0, 0));
}

#[test]
fn redacted_period_transition_payload_keeps_only_run_and_periods() {
    let payload = assert_privacy_safe(redact_period_transition(99, 202601, 202602));
    assert_eq!(payload, RedactedEventData::new(99, 0, 202601, 202602, 0));
}

#[test]
fn event_symbol_constants_fit_soroban_symbol_limit() {
    let symbols = [
        PAYROLL_NS,
        REVIEW_OPENED,
        REVIEW_RESOLVED,
        ARCHIVAL_BLOCKED,
        HEALTH_SCORED,
        HEALTH_SCORE_REJECTED,
        PERIOD_TRANSITION,
        PERIOD_TRANSITION_REJECTED,
    ];
    for sym in symbols {
        assert!(!sym.is_empty());
        assert!(sym.len() <= 32, "symbol exceeds Soroban limit: {sym}");
    }
}
