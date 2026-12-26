//! Focused tests for approval snapshot freshness validation (#1266).
use payroll::approval_snapshot_freshness::{
    validate_snapshot_freshness, SnapshotFreshnessError, MAX_SNAPSHOT_AGE_SECS,
};

#[test]
fn fresh_and_exact_boundary_snapshots_pass() {
    assert_eq!(
        validate_snapshot_freshness(1_000, 1_000, MAX_SNAPSHOT_AGE_SECS),
        Ok(0)
    );
    assert_eq!(
        validate_snapshot_freshness(1_000, 1_000 + MAX_SNAPSHOT_AGE_SECS, MAX_SNAPSHOT_AGE_SECS),
        Ok(MAX_SNAPSHOT_AGE_SECS)
    );
}

#[test]
fn expired_snapshot_fails() {
    assert_eq!(
        validate_snapshot_freshness(
            1_000,
            1_000 + MAX_SNAPSHOT_AGE_SECS + 1,
            MAX_SNAPSHOT_AGE_SECS
        ),
        Err(SnapshotFreshnessError::SnapshotExpired)
    );
}

#[test]
fn zero_and_future_timestamps_fail() {
    assert_eq!(
        validate_snapshot_freshness(0, 1_000, MAX_SNAPSHOT_AGE_SECS),
        Err(SnapshotFreshnessError::MissingSnapshotTimestamp)
    );
    assert_eq!(
        validate_snapshot_freshness(1_001, 1_000, MAX_SNAPSHOT_AGE_SECS),
        Err(SnapshotFreshnessError::SnapshotFromFuture)
    );
    assert_eq!(
        validate_snapshot_freshness(1_000, 1_000, 0),
        Err(SnapshotFreshnessError::InvalidMaxAge)
    );
}
