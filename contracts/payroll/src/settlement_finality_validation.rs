//! Settlement transaction finality validation (#1272).
use soroban_sdk::contracterror;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum FinalityValidationError {
    ZeroMinConfirmations = 12720,
    ZeroLedgerSequence = 12721,
    FutureLedgerSequence = 12722,
    NotFinalized = 12723,
}

/// Validates that a settlement ledger satisfies the required confirmation window.
pub fn validate_settlement_finality(
    settlement_ledger: u32,
    current_ledger: u32,
    min_confirmations: u32,
) -> Result<(), FinalityValidationError> {
    if min_confirmations == 0 {
        return Err(FinalityValidationError::ZeroMinConfirmations);
    }
    if settlement_ledger == 0 {
        return Err(FinalityValidationError::ZeroLedgerSequence);
    }
    if settlement_ledger > current_ledger {
        return Err(FinalityValidationError::FutureLedgerSequence);
    }
    let confirmations = current_ledger - settlement_ledger + 1;
    if confirmations < min_confirmations {
        return Err(FinalityValidationError::NotFinalized);
    }
    Ok(())
}
