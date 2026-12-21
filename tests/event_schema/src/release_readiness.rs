//! Release-readiness checks that run across every checked-in event fixture.
//!
//! These are not snapshot tests against live-emitted events (the per-domain
//! modules already cover that) — they validate the fixtures themselves, as
//! a last-mile gate before a release: every event has a sane
//! `schema_version`, no two domains accidentally claim the same event key,
//! and no release-critical payroll event has silently disappeared from the
//! fixture without anyone noticing.

use crate::support::{EventSchema, SchemaMap};

/// Every domain's fixture file, paired with its name for error messages.
/// Kept in one place so a newly added fixture is wired into these checks by
/// construction instead of being silently skipped.
fn all_fixtures() -> Vec<(&'static str, SchemaMap)> {
    let sources: &[(&str, &str)] = &[
        (
            "audit_module",
            include_str!("../fixtures/events/audit_module.json"),
        ),
        (
            "employer_onboarding",
            include_str!("../fixtures/events/employer_onboarding.json"),
        ),
        (
            "pause_manager",
            include_str!("../fixtures/events/pause_manager.json"),
        ),
        (
            "payment_executor",
            include_str!("../fixtures/events/payment_executor.json"),
        ),
        ("payroll", include_str!("../fixtures/events/payroll.json")),
        (
            "registry",
            include_str!("../fixtures/events/registry.json"),
        ),
        (
            "salary_commitment",
            include_str!("../fixtures/events/salary_commitment.json"),
        ),
    ];

    sources
        .iter()
        .copied()
        .map(|(name, json): (&'static str, &'static str)| {
            let parsed: SchemaMap = serde_json::from_str(json)
                .unwrap_or_else(|err| panic!("fixtures/events/{name}.json failed to parse: {err}"));
            (name, parsed)
        })
        .collect()
}

/// Every event's `schema_version` must be a positive, sane counter. A `0`
/// (the default an author gets from a typo like forgetting to set the
/// field, since `u32::default()` is `0`) is never a valid released version.
#[test]
fn every_event_has_a_positive_schema_version() {
    for (domain, schemas) in all_fixtures() {
        for (event, schema) in &schemas {
            assert!(
                schema.schema_version >= 1,
                "fixtures/events/{domain}.json: `{event}` has schema_version \
                 {}, but released events must start at schema_version 1.",
                schema.schema_version
            );
        }
    }
}

/// Every event's `data` field names must be unique within that event — a
/// duplicate name is a copy-paste mistake in the fixture that would make
/// the human-readable payload documentation actively misleading, even
/// though it wouldn't break the positional decode the snapshot tests check.
#[test]
fn every_event_has_unique_data_field_names() {
    for (domain, schemas) in all_fixtures() {
        for (event, schema) in &schemas {
            let mut seen = std::collections::BTreeSet::new();
            for field in &schema.data {
                assert!(
                    seen.insert(field.name.as_str()),
                    "fixtures/events/{domain}.json: `{event}` lists the data field \
                     `{}` more than once.",
                    field.name
                );
            }
        }
    }
}

/// No event key should be defined in more than one domain fixture — each
/// key already embeds its domain prefix (e.g. `payroll.deposit`), so a
/// collision here means two fixtures accidentally used the same prefix or a
/// copy-paste left a stale entry in the wrong file.
#[test]
fn no_event_key_is_defined_in_more_than_one_domain() {
    let mut owners: std::collections::BTreeMap<String, &'static str> =
        std::collections::BTreeMap::new();
    for (domain, schemas) in all_fixtures() {
        for event in schemas.keys() {
            if let Some(existing) = owners.insert(event.clone(), domain) {
                panic!(
                    "event key `{event}` is defined in both fixtures/events/{existing}.json \
                     and fixtures/events/{domain}.json"
                );
            }
        }
    }
}

/// Events that downstream payroll-release consumers (indexers, the payout
/// reconciliation dashboard, treasury monitoring) depend on for a correct
/// release. If one of these disappears from the fixture, it's either a
/// deliberate breaking removal that needs sign-off from those consumers, or
/// an accidental deletion — either way, this should never pass silently.
const RELEASE_CRITICAL_PAYROLL_EVENTS: &[&str] = &[
    "payroll.run_prepared",
    "payroll.run_approved",
    "payroll.run_executed",
    "payroll.run_cancelled",
    "payroll.payment_executed",
    "payroll.draft_finalized",
    "payroll.treasury_rotated",
    "payroll.treasury_balance_snapshot",
    "payroll.reconciliation_updated",
];

#[test]
fn payroll_release_critical_events_are_present_with_a_valid_schema() {
    let payroll_fixture: SchemaMap =
        serde_json::from_str(include_str!("../fixtures/events/payroll.json"))
            .expect("fixtures/events/payroll.json failed to parse");

    for event in RELEASE_CRITICAL_PAYROLL_EVENTS {
        let schema = payroll_fixture.get(*event).unwrap_or_else(|| {
            panic!(
                "release-critical event `{event}` is missing from fixtures/events/payroll.json. \
                 If this removal is intentional, update RELEASE_CRITICAL_PAYROLL_EVENTS in \
                 release_readiness.rs and get sign-off from indexer/dashboard owners first."
            )
        });
        assert!(
            schema.schema_version >= 1,
            "release-critical event `{event}` has an invalid schema_version \
             ({})",
            schema.schema_version
        );
        assert!(
            !schema.topics.is_empty(),
            "release-critical event `{event}` has no topics recorded"
        );
    }
}

/// Sanity-checks the fixture-loading helper itself: every fixture must
/// parse, be non-empty, and not collide with another on `all_fixtures()`'s
/// domain name.
#[test]
fn every_fixture_parses_and_is_non_empty() {
    let fixtures = all_fixtures();
    assert_eq!(
        fixtures.len(),
        7,
        "expected exactly 7 domain fixtures wired into all_fixtures(); if you added or \
         removed one, update this test and the count"
    );
    for (domain, schemas) in &fixtures {
        assert!(
            !schemas.is_empty(),
            "fixtures/events/{domain}.json parsed but contains no events"
        );
    }
}

/// Every event in every fixture is internally "compatible with itself" —
/// this is a cheap sanity check that the compatibility checker in
/// `compatibility.rs` doesn't flag a false positive against a fixture's own
/// unchanged state (a schema is always compatible with an identical copy of
/// itself, regardless of version).
#[test]
fn every_fixture_event_is_self_compatible() {
    for (domain, schemas) in all_fixtures() {
        for (event, schema) in &schemas {
            let copy: EventSchema = schema.clone();
            assert_eq!(
                crate::compatibility::check_event_compatibility(event, schema, &copy),
                Ok(()),
                "fixtures/events/{domain}.json: `{event}` is not self-compatible, which \
                 should be impossible — this points at a bug in check_event_compatibility"
            );
        }
    }
}
