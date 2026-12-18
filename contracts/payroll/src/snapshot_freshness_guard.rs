//! Approval snapshot freshness enforcement (#1263).
use soroban_sdk::contracterror;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum SnapshotGuardError {
    RevisionMismatch = 12630,
    SnapshotStale = 12631,
    InvalidTimestamp = 12632,
}

/// Enforces that an approval snapshot matches the current revision and has not
/// exceeded its freshness window.
pub fn enforce_snapshot_freshness(
    snapshot_revision: u64,
    current_revision: u64,
    snapshot_ts: u64,
    now: u64,
    max_age_secs: u64,
) -> Result<(), SnapshotGuardError> {
    if snapshot_revision != current_revision {
        return Err(SnapshotGuardError::RevisionMismatch);
    }
    if snapshot_ts == 0 || snapshot_ts > now {
        return Err(SnapshotGuardError::InvalidTimestamp);
    }
    if now - snapshot_ts > max_age_secs {
        return Err(SnapshotGuardError::SnapshotStale);
    }
    Ok(())
}
