//! Re-export of privacy-safe contract event version compatibility helpers (#1249).
pub use payroll_events::event_version_compatibility::{
    check_and_emit_event_version, emit_event_version_compatible, emit_event_version_incompatible,
    validate_event_version_compatibility, EventVersionCompatibilityError,
    CURRENT_EVENT_SCHEMA_VERSION, MIN_SUPPORTED_EVENT_SCHEMA_VERSION,
};
