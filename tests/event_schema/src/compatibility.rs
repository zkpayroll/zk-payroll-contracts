//! Validates and enforces version compatibility between two observations of
//! an event's schema (e.g. the checked-in fixture vs. a proposed change).
//!
//! The fixture README already documents the intended discipline: "Bump
//! `schema_version` for every changed event." [`assert_matches_fixture`]
//! enforces that the *current* observed shape matches the checked-in
//! fixture exactly, but it cannot catch an author who changes an event's
//! shape, updates the fixture to match, and simply forgets to bump
//! `schema_version` — both sides of that comparison already agree, so
//! nothing flags it. This module closes that gap: given an "old" and a
//! "new" [`EventSchema`] for the same event, it determines whether the pair
//! is a compatible pairing (same shape, any version; or different shape,
//! strictly increasing version) or a violation (shape changed with no
//! version bump, or the version went backward).

use std::fmt;

use crate::support::{EventSchema, SchemaMap};

/// A compatibility problem between two schema observations of the same
/// event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompatibilityViolation {
    /// The event's topics and/or data shape changed, but `schema_version`
    /// did not increase to reflect that.
    ShapeChangedWithoutVersionBump {
        event: String,
        old_version: u32,
        new_version: u32,
    },
    /// `schema_version` decreased relative to the baseline it's being
    /// compared against.
    VersionDecreased {
        event: String,
        old_version: u32,
        new_version: u32,
    },
}

impl fmt::Display for CompatibilityViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompatibilityViolation::ShapeChangedWithoutVersionBump {
                event,
                old_version,
                new_version,
            } => write!(
                f,
                "event `{event}` changed topics/data shape but schema_version stayed at \
                 {new_version} (was {old_version}). Bump schema_version for this event per \
                 fixtures/events/README.md."
            ),
            CompatibilityViolation::VersionDecreased {
                event,
                old_version,
                new_version,
            } => write!(
                f,
                "event `{event}` schema_version decreased from {old_version} to {new_version}. \
                 schema_version must never go backward."
            ),
        }
    }
}

/// Compare one event's schema across two observations ("old" being the
/// previously accepted baseline, "new" being the current/proposed one) and
/// report any compatibility violation.
///
/// This function only judges the pairing it's given — it has no notion of
/// "the event was removed" (that's a separate, legitimate lifecycle event
/// this check does not flag) and does not attempt to diff historical git
/// state itself; callers supply the two snapshots to compare.
pub fn check_event_compatibility(
    event: &str,
    old: &EventSchema,
    new: &EventSchema,
) -> Result<(), CompatibilityViolation> {
    if new.schema_version < old.schema_version {
        return Err(CompatibilityViolation::VersionDecreased {
            event: event.to_string(),
            old_version: old.schema_version,
            new_version: new.schema_version,
        });
    }

    let shape_changed = old.topics != new.topics || old.data != new.data;
    if shape_changed && new.schema_version == old.schema_version {
        return Err(CompatibilityViolation::ShapeChangedWithoutVersionBump {
            event: event.to_string(),
            old_version: old.schema_version,
            new_version: new.schema_version,
        });
    }

    Ok(())
}

/// Run [`check_event_compatibility`] over every event present in both maps.
/// An event present only in `old` (removed) or only in `new` (added) is not
/// checked — those are legitimate lifecycle changes, not compatibility
/// violations of an existing event's wire shape.
pub fn check_schema_map_compatibility(
    old: &SchemaMap,
    new: &SchemaMap,
) -> Vec<CompatibilityViolation> {
    let mut violations = Vec::new();
    for (event, old_schema) in old {
        if let Some(new_schema) = new.get(event) {
            if let Err(violation) = check_event_compatibility(event, old_schema, new_schema) {
                violations.push(violation);
            }
        }
    }
    violations
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::support::{dynamic, field, sym};

    fn schema(version: u32, topic_value: &str, field_name: &str, field_ty: &str) -> EventSchema {
        EventSchema {
            schema_version: version,
            topics: vec![sym(topic_value)],
            data: vec![field(field_name, field_ty)],
        }
    }

    #[test]
    fn identical_shape_is_compatible_regardless_of_version() {
        let old = schema(1, "deposit", "amount", "i128");
        let new = schema(1, "deposit", "amount", "i128");
        assert_eq!(check_event_compatibility("payroll.deposit", &old, &new), Ok(()));
    }

    #[test]
    fn bumping_version_with_no_shape_change_is_compatible() {
        let old = schema(1, "deposit", "amount", "i128");
        let new = schema(2, "deposit", "amount", "i128");
        assert_eq!(check_event_compatibility("payroll.deposit", &old, &new), Ok(()));
    }

    #[test]
    fn shape_change_with_version_bump_is_compatible() {
        let old = schema(1, "deposit", "amount", "i128");
        let new = EventSchema {
            schema_version: 2,
            data: vec![field("amount", "i128"), field("memo", "String")],
            ..schema(2, "deposit", "amount", "i128")
        };
        assert_eq!(check_event_compatibility("payroll.deposit", &old, &new), Ok(()));
    }

    #[test]
    fn data_shape_change_without_version_bump_is_a_violation() {
        let old = schema(1, "deposit", "amount", "i128");
        let new = EventSchema {
            data: vec![field("amount", "i128"), field("memo", "String")],
            ..schema(1, "deposit", "amount", "i128")
        };
        assert_eq!(
            check_event_compatibility("payroll.deposit", &old, &new),
            Err(CompatibilityViolation::ShapeChangedWithoutVersionBump {
                event: "payroll.deposit".to_string(),
                old_version: 1,
                new_version: 1,
            })
        );
    }

    #[test]
    fn topic_shape_change_without_version_bump_is_a_violation() {
        let old = schema(1, "deposit", "amount", "i128");
        let new = EventSchema {
            topics: vec![sym("deposit"), dynamic("Address")],
            ..schema(1, "deposit", "amount", "i128")
        };
        assert!(matches!(
            check_event_compatibility("payroll.deposit", &old, &new),
            Err(CompatibilityViolation::ShapeChangedWithoutVersionBump { .. })
        ));
    }

    #[test]
    fn version_decrease_is_a_violation_even_with_identical_shape() {
        let old = schema(2, "deposit", "amount", "i128");
        let new = schema(1, "deposit", "amount", "i128");
        assert_eq!(
            check_event_compatibility("payroll.deposit", &old, &new),
            Err(CompatibilityViolation::VersionDecreased {
                event: "payroll.deposit".to_string(),
                old_version: 2,
                new_version: 1,
            })
        );
    }

    #[test]
    fn version_decrease_with_shape_change_reports_the_decrease_not_the_bump() {
        let old = schema(2, "deposit", "amount", "i128");
        let new = EventSchema {
            schema_version: 1,
            data: vec![field("amount", "i128"), field("memo", "String")],
            ..schema(1, "deposit", "amount", "i128")
        };
        assert!(matches!(
            check_event_compatibility("payroll.deposit", &old, &new),
            Err(CompatibilityViolation::VersionDecreased { .. })
        ));
    }

    #[test]
    fn map_comparison_only_checks_events_present_on_both_sides() {
        let mut old: SchemaMap = SchemaMap::new();
        old.insert("payroll.deposit".to_string(), schema(1, "deposit", "amount", "i128"));
        old.insert("payroll.removed_event".to_string(), schema(1, "removed", "x", "u32"));

        let mut new: SchemaMap = SchemaMap::new();
        new.insert("payroll.deposit".to_string(), schema(1, "deposit", "amount", "i128"));
        new.insert("payroll.added_event".to_string(), schema(1, "added", "y", "u32"));

        assert!(check_schema_map_compatibility(&old, &new).is_empty());
    }

    #[test]
    fn map_comparison_collects_every_violation_in_the_shared_events() {
        let mut old: SchemaMap = SchemaMap::new();
        old.insert("payroll.deposit".to_string(), schema(1, "deposit", "amount", "i128"));
        old.insert("payroll.withdraw".to_string(), schema(3, "withdraw", "amount", "i128"));

        let mut new: SchemaMap = SchemaMap::new();
        new.insert(
            "payroll.deposit".to_string(),
            EventSchema {
                data: vec![field("amount", "i128"), field("memo", "String")],
                ..schema(1, "deposit", "amount", "i128")
            },
        );
        new.insert("payroll.withdraw".to_string(), schema(2, "withdraw", "amount", "i128"));

        let violations = check_schema_map_compatibility(&old, &new);
        assert_eq!(violations.len(), 2);
        assert!(violations
            .iter()
            .any(|v| matches!(v, CompatibilityViolation::ShapeChangedWithoutVersionBump { .. })));
        assert!(violations
            .iter()
            .any(|v| matches!(v, CompatibilityViolation::VersionDecreased { .. })));
    }

    #[test]
    fn display_messages_name_the_event_and_point_at_the_readme() {
        let violation = CompatibilityViolation::ShapeChangedWithoutVersionBump {
            event: "payroll.deposit".to_string(),
            old_version: 1,
            new_version: 1,
        };
        let message = violation.to_string();
        assert!(message.contains("payroll.deposit"));
        assert!(message.contains("fixtures/events/README.md"));
    }
}
