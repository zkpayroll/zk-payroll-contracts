//! Settlement timeout recovery boundaries (#1093).
use soroban_sdk::{contracterror, contracttype, Env};

/// Default timeout before a prepared settlement becomes eligible for recovery.
pub const SETTLEMENT_TIMEOUT_SECONDS: u64 = 3_600;

/// Maximum window after `SETTLEMENT_TIMEOUT_SECONDS` during which recovery is permitted.
pub const MAX_SETTLEMENT_RECOVERY_WINDOW_SECONDS: u64 = 86_400;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum SettlementRecoveryError {
    NotTimedOut = 10930,
    WindowExpired = 10931,
    InvalidBoundary = 10932,
}

#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettlementRecoveryPhase {
    Pending = 0,
    Recovered = 1,
    Expired = 2,
}

#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettlementRecoveryBoundary {
    pub timeout_seconds: u64,
    pub max_window_seconds: u64,
}

#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettlementRecoveryOutcome {
    pub run_id: u64,
    pub phase: SettlementRecoveryPhase,
    pub recovered_at: u64,
}

pub fn check_settlement_recovery(
    env: &Env,
    prepared_at: u64,
    boundary: &SettlementRecoveryBoundary,
) -> Result<SettlementRecoveryPhase, SettlementRecoveryError> {
    if boundary.timeout_seconds == 0 || boundary.max_window_seconds == 0 {
        return Err(SettlementRecoveryError::InvalidBoundary);
    }
    let now = env.ledger().timestamp();
    let elapsed = now.saturating_sub(prepared_at);
    if elapsed < boundary.timeout_seconds {
        return Err(SettlementRecoveryError::NotTimedOut);
    }
    let deadline = boundary
        .timeout_seconds
        .saturating_add(boundary.max_window_seconds);
    if elapsed > deadline {
        return Err(SettlementRecoveryError::WindowExpired);
    }
    Ok(SettlementRecoveryPhase::Recovered)
}

pub fn assert_settlement_recovery_allowed(
    env: &Env,
    prepared_at: u64,
    boundary: &SettlementRecoveryBoundary,
) -> Result<(), SettlementRecoveryError> {
    check_settlement_recovery(env, prepared_at, boundary).map(|_| ())
}
