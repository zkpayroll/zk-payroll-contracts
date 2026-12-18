//! Approval snapshot freshness validation (#1264).
use soroban_sdk::contracterror;

/// Default maximum age for an approval snapshot (1 hour).
pub const MAX_SNAPSHOT_AGE_SECS: u64 = 3_600;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum SnapshotFreshnessError {
    InvalidMaxAge = 12640,
    MissingSnapshotTimestamp = 12641,
    SnapshotFromFuture = 12642,
    SnapshotExpired = 12643,
}

/// Validates that an approval snapshot timestamp is present, not in the future,
/// and within `max_age_secs` of `now`.
pub fn validate_snapshot_freshness(
    snapshot_ts: u64,
    now: u64,
    max_age_secs: u64,
) -> Result<u64, SnapshotFreshnessError> {
    if max_age_secs == 0 {
        return Err(SnapshotFreshnessError::InvalidMaxAge);
    }
    if snapshot_ts == 0 {
        return Err(SnapshotFreshnessError::MissingSnapshotTimestamp);
    }
    if snapshot_ts > now {
        return Err(SnapshotFreshnessError::SnapshotFromFuture);
    }
    let age = now - snapshot_ts;
    if age > max_age_secs {
        return Err(SnapshotFreshnessError::SnapshotExpired);
    }
    Ok(age)
}
