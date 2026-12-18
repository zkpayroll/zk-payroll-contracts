//! Settlement transaction finality enforcement (#1271).
use soroban_sdk::contracterror;

/// Minimum ledger confirmations required before marking a settlement final.
pub const MIN_FINALITY_CONFIRMATIONS: u32 = 2;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum SettlementFinalityError {
    AlreadyFinalized = 12710,
    InsufficientConfirmations = 12711,
    InvalidSettlementLedger = 12712,
    FutureSettlementLedger = 12713,
}

/// Enforces that a settlement transaction has sufficient confirmations and a
/// valid ledger height before transitioning to finalized state.
pub fn enforce_settlement_finality(
    already_finalized: bool,
    settlement_ledger: u32,
    current_ledger: u32,
) -> Result<u32, SettlementFinalityError> {
    if already_finalized {
        return Err(SettlementFinalityError::AlreadyFinalized);
    }
    if settlement_ledger == 0 {
        return Err(SettlementFinalityError::InvalidSettlementLedger);
    }
    if settlement_ledger > current_ledger {
        return Err(SettlementFinalityError::FutureSettlementLedger);
    }
    let confirmations = current_ledger - settlement_ledger + 1;
    if confirmations < MIN_FINALITY_CONFIRMATIONS {
        return Err(SettlementFinalityError::InsufficientConfirmations);
    }
    Ok(confirmations)
}
