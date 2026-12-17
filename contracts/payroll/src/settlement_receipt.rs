//! Settlement receipt replay prevention (#1169).
//!
//! A settlement receipt is an opaque 32-byte reference to the off-chain or
//! on-chain evidence that a payroll run actually settled (for example the
//! decoded transaction hash validated by
//! [`crate::payout_confirmation::validate_transaction_hash_format`]).
//! Finalizing a run with a receipt consumes it, so the same evidence can never
//! settle a second run.
//!
//! Invariants:
//! - **Globally single-use.** A consumed receipt is rejected for every run,
//!   including the run that consumed it.
//! - **All-zero references are invalid.** They match the "unset" sentinel used
//!   elsewhere in the contract and are never accepted as evidence.
//! - **Failures consume nothing.** Validation runs before any write, and the
//!   entrypoint is atomic, so a rejected finalization leaves the receipt free.
//! - **Privacy.** The receipt reference is never emitted or echoed in a panic
//!   message. The `settlement_receipt_consumed` event carries only the run id
//!   and the ledger timestamp.

use soroban_sdk::{contracttype, BytesN, Env};

/// Storage keys for consumed settlement receipts.
///
/// Kept apart from [`crate::DataKey`], which is already past the Soroban
/// contract-spec ceiling for enum cases.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettlementReceiptKey {
    /// Run id that consumed the receipt.
    Consumed(BytesN<32>),
}

/// Why a settlement receipt was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum SettlementReceiptError {
    /// The receipt reference is all zeroes.
    InvalidReceipt = 1,
    /// The receipt reference was already used to settle a run.
    ReceiptAlreadyConsumed = 2,
}

impl SettlementReceiptError {
    pub fn code(self) -> u32 {
        self as u32
    }

    /// Stable, data-free panic message for contract entrypoints.
    pub fn message(self) -> &'static str {
        match self {
            Self::InvalidReceipt => "Invalid settlement receipt: reference must be non-zero",
            Self::ReceiptAlreadyConsumed => "Settlement receipt already consumed: replay rejected",
        }
    }
}

/// Return `true` iff `receipt` has already settled a run.
pub fn is_settlement_receipt_consumed(e: &Env, receipt: &BytesN<32>) -> bool {
    e.storage()
        .persistent()
        .has(&SettlementReceiptKey::Consumed(receipt.clone()))
}

/// Check that `receipt` could be consumed, without writing anything.
pub fn validate_settlement_receipt(
    e: &Env,
    receipt: &BytesN<32>,
) -> Result<(), SettlementReceiptError> {
    if receipt.to_array() == [0u8; 32] {
        return Err(SettlementReceiptError::InvalidReceipt);
    }
    if is_settlement_receipt_consumed(e, receipt) {
        return Err(SettlementReceiptError::ReceiptAlreadyConsumed);
    }
    Ok(())
}

/// Consume `receipt` for `run_id` and emit
/// `("payroll", "settlement_receipt_consumed")` with `(run_id, consumed_at)`.
///
/// Returns an error, and writes nothing, if the receipt is invalid or was
/// already consumed.
pub fn consume_settlement_receipt(
    e: &Env,
    run_id: u64,
    receipt: &BytesN<32>,
) -> Result<(), SettlementReceiptError> {
    validate_settlement_receipt(e, receipt)?;
    e.storage()
        .persistent()
        .set(&SettlementReceiptKey::Consumed(receipt.clone()), &run_id);
    payroll_events::emit_run_settlement_receipt_consumed(e, run_id, e.ledger().timestamp());
    Ok(())
}
