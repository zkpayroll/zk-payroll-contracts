//! Settlement payout asset guard (#1067).
//!
//! Every path that settles payroll by transferring tokens out of the treasury
//! must pay in a supported asset. Before this module the check was inlined in
//! `batch_process_payroll` and `batch_process_with_expiry`, and
//! `batch_process_payroll_bounded` transferred tokens with no asset check at
//! all, so a bounded (or resumed bounded) batch could settle in an asset the
//! admin had switched off.
//!
//! A payout asset is supported for settlement when all of the following hold:
//!
//! 1. Payroll is initialized, so a canonical treasury asset exists.
//! 2. The asset **is** the canonical treasury asset. Any other token, even one
//!    with the same symbol or issuer, is a different asset and is rejected.
//! 3. The asset has an explicit `true` allowlist entry. An asset that was
//!    never enabled, or was deactivated with `set_asset_allowed(asset,
//!    false)`, cannot settle payouts.
//!
//! Deprecation is intentionally **not** a settlement blocker. A deprecated
//! asset accepts no *new* commitments (see `require_new_commitment_asset`),
//! but runs that were already committed against it must still be able to
//! settle and drain, matching the existing release-path semantics (#708).
//!
//! The decision is pure, so it is tested without a Soroban host. Errors are
//! unit-only codes with fixed messages: no amount, employee, or address is
//! ever echoed. The `AssetNotAllowed` message is kept byte-identical to the
//! panic text the batch entrypoints used before, so existing clients that
//! match on it keep working.

use soroban_sdk::{contracterror, Address};

/// Why a payout asset was rejected during settlement (#1067).
///
/// Codes are append-only in the 10670–10679 range.
#[contracterror]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum SettlementAssetError {
    /// Payroll is not initialized, so no settlement asset is configured.
    NotConfigured = 10670,
    /// The asset is not this contract's canonical treasury asset.
    UnsupportedAsset = 10671,
    /// The canonical asset was never enabled, or was deactivated, for payouts.
    AssetNotAllowed = 10672,
}

impl SettlementAssetError {
    /// Stable numeric code.
    pub fn code(self) -> u32 {
        self as u32
    }

    /// Fixed, data-free panic message for contract entrypoints.
    pub fn message(self) -> &'static str {
        match self {
            Self::NotConfigured => "Not initialized",
            Self::UnsupportedAsset => "Unsupported settlement asset",
            Self::AssetNotAllowed => "Asset not allowed",
        }
    }
}

/// Decide whether `asset` may settle payroll payouts.
///
/// * `canonical` is the contract's treasury asset, or `None` before
///   initialization.
/// * `allowlist_entry` is the stored allowlist flag for `asset`: `Some(true)`
///   when enabled, `Some(false)` when deactivated, `None` when never set.
pub fn validate_settlement_asset(
    canonical: Option<&Address>,
    allowlist_entry: Option<bool>,
    asset: &Address,
) -> Result<(), SettlementAssetError> {
    let canonical = canonical.ok_or(SettlementAssetError::NotConfigured)?;
    if canonical != asset {
        return Err(SettlementAssetError::UnsupportedAsset);
    }
    if allowlist_entry != Some(true) {
        return Err(SettlementAssetError::AssetNotAllowed);
    }
    Ok(())
}
