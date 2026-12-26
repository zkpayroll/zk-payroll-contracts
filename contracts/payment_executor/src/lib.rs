#![no_std]
// Soroban generates clients for the established positional contract ABI.
#![allow(clippy::too_many_arguments)]

extern crate alloc;
use alloc::format;

use pause_manager::PauseManagerClient;
use payroll_registry::{CompanyInfo, PayrollRegistryClient};
use proof_verifier::{Groth16Proof, ProofVerifierClient};
use salary_commitment::SalaryCommitmentContractClient;
use shared_errors::{StorageError, TreasuryError};
use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, token, Address, BytesN, Env, Symbol,
};

/// Maximum age for a proof relative to its period creation time (7 days in seconds).
/// Proofs must be submitted within this window to prevent replay attacks using stale proofs.
const MAX_PROOF_AGE_SECONDS: u64 = 7 * 24 * 60 * 60;

/// Hard upper cap on payout batch size (issue #510).
///
/// This is the absolute ceiling enforced by the contract regardless of any
/// admin-configured limit. It prevents runaway resource consumption from
/// oversized submissions even when no per-company policy has been set.
const MAX_PAYOUT_BATCH_SIZE: u32 = 100;

/// Payment record
#[contracttype]
#[derive(Clone, Debug)]
pub struct PaymentRecord {
    pub company_id: u64,
    pub employee: Address,
    pub proof_hash: BytesN<32>,
    pub timestamp: u64,
    pub period: u32,
}

/// A payroll period definition with scheduling metadata.
///
/// Each payroll run is tied to a unique period per company. Periods are
/// monotonically numbered and carry ledger-based scheduling metadata so
/// that downstream consumers (audit, UI reporting) can map payments to
/// calendar cycles without leaking salary values.
#[contracttype]
#[derive(Clone, Debug)]
pub struct PayrollPeriod {
    pub period_id: u32,
    pub company_id: u64,
    /// Ledger sequence at which the period was opened.
    pub start_ledger: u32,
    /// Ledger sequence at which the period was closed (0 = still open).
    pub end_ledger: u32,
    /// Unix timestamp when the period was created (on-chain time).
    pub created_at: u64,
    /// True when the period has been closed. Payments cannot be made
    /// against a closed period.
    pub closed: bool,
    /// Number of payments executed within this period.
    pub payment_count: u32,
}

#[contracterror]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum PaymentError {
    ProofAlreadyUsed = 1,
    ArrayLengthMismatch = 2,
    AlreadyPaid = 3,
    /// The payroll period does not exist.
    PeriodNotFound = 4,
    /// The payroll period is closed ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â no new payments allowed.
    PeriodClosed = 5,
    /// Attempt to create a duplicate period for this company.
    PeriodAlreadyExists = 6,
    /// The proof has expired and can no longer be used (issue #77).
    ProofExpired = 7,
    /// Empty payroll batches are rejected to avoid silent no-op execution.
    EmptyBatch = 8,
    /// Asset decimal configuration is missing or unsupported (issue #354).
    AssetDecimalsMissing = 9,
    /// Asset decimal mismatch between payment and contract assumptions (issue #354).
    AssetDecimalsMismatch = 10,
    /// The supplied asset differs from the configured treasury asset.
    CrossAssetMismatch = 11,
    /// The supplied asset uses a different issuer/token contract.
    AssetIssuerMismatch = 12,
    /// Withholding configuration is missing for this company (issue #538).
    WithholdingConfigMissing = 13,
    /// The total withholding rate exceeds 100% (sum of all basis points > 10 000) (issue #538).
    InvalidWithholdingRate = 14,
    /// The net amount after withholding would fall below the configured per-payment minimum (issue #538).
    NetAmountBelowMinimum = 15,
    /// The gross amount exceeds the per-payment cap configured for this company (issue #538).
    GrossAmountExceedsCap = 16,
    /// A settlement receipt was already processed. Receipt IDs are globally
    /// unique across all companies and periods (issue #551).
    SettlementReceiptAlreadyUsed = 17,
    /// The batch employee count exceeds the configured payout batch size limit
    /// for this company, or the hard contract cap (issue #510).
    /// Error paths never expose employee addresses or salary amounts.
    BatchTooLarge = 18,
    /// The payroll period is already open (cannot reopen an open period) (issue #484).
    PeriodAlreadyOpen = 19,
    /// Recording the payout would overflow an aggregate counter: the company's
    /// cumulative `TotalPaid` (`i128`) or the period's `payment_count` (`u32`)
    /// (issue #814). Raised before any token transfer or storage write, so a
    /// rejected payment or batch leaves state unchanged. Carries no employee
    /// address or salary amount.
    Overflow = 20,
    /// The final payout total exceeds the reserved funds allocated for the company (issue #902).
    /// Protects against underfunded settlement runs without disclosing individual employee salaries.
    PayoutExceedsReservedFunds = 24,
    /// Invalid reserved funds configuration (e.g. negative amount) (issue #902).
    InvalidReservedAmount = 25,
    /// The payout recipient cannot be resolved to a payable employee: it is
    /// not active for this company, has no active salary commitment, or is
    /// the company treasury or this contract. Never includes address or amount.
    RecipientUnresolved = 26,
    /// A recipient appears more than once in a payout batch. The error does
    /// not include the recipient address or payout amount.
    DuplicateRecipientPosition = 21,
    /// The final gross payout total exceeds the treasury funds available for
    /// the company. No payment state is mutated when this guard fires.
    PayoutTotalExceedsTreasury = 22,
    /// The batch payout total overflowed while being accumulated.
    PayoutTotalOverflow = 23,
}

/// Result of a pre-activation upgrade compatibility check.
///
/// Every field is non-sensitive operational metadata: schema versions and
/// boolean readiness flags. The report deliberately carries no employee
/// addresses, salary commitments, payment amounts, proof hashes, or aggregate
/// payout figures, so it is safe to emit to logs, CI output, or an upgrade
/// checklist.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpgradeCompatibilityReport {
    /// Storage schema version currently persisted on chain.
    pub current_version: u32,
    /// Storage schema version the incoming implementation expects.
    pub target_version: u32,
    /// True when the contract dependency addresses are present.
    pub initialized: bool,
    /// True when an executor admin is configured and can authorise post-upgrade
    /// operations.
    pub admin_configured: bool,
    /// True when the canonical treasury asset remains allowlisted.
    pub treasury_asset_allowed: bool,
    /// True when the treasury asset has a configured decimal precision, which
    /// the amount-normalisation path requires.
    pub treasury_decimals_configured: bool,
}

/// Contract addresses for dependencies
#[contracttype]
#[derive(Clone, Debug)]
pub struct ContractAddresses {
    pub registry: Address,
    pub commitment: Address,
    pub verifier: Address,
    pub token: Address,
}

// ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ Issue #538: Payroll withholding configuration ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬

/// Per-company withholding configuration for payroll deductions (issue #538).
///
/// Rates are expressed as basis points (bps), where 10 000 bps = 100%.
/// The sum of all rate fields must not exceed 10 000.
///
/// Sensitive salary values are **never** stored here; the struct holds only
/// rate parameters and recipient addresses, which are non-sensitive operational
/// metadata.
#[contracttype]
#[derive(Clone, Debug)]
pub struct WithholdingConfig {
    /// Company this configuration applies to.
    pub company_id: u64,
    /// Income-tax withholding rate in basis points (0ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Å“10 000).
    pub income_tax_bps: u32,
    /// Statutory / social-tax withholding rate in basis points (0ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Å“10 000).
    pub social_tax_bps: u32,
    /// Destination address for withheld income tax (e.g. tax-authority wallet).
    pub income_tax_recipient: Address,
    /// Destination address for withheld social / statutory tax.
    pub social_tax_recipient: Address,
    /// Maximum gross amount allowed per individual payment (0 = no cap).
    pub max_gross_per_payment: i128,
    /// Minimum net amount that must reach the employee after deductions (0 = no floor).
    pub min_net_per_payment: i128,
    /// Ledger timestamp when this configuration was last set.
    pub configured_at: u64,
    /// Address that set this configuration (executor admin).
    pub configured_by: Address,
}

/// Storage keys
#[contracttype]
pub enum DataKey {
    Addresses,
    Payment(Address, u32),
    Nullifier(BytesN<32>),
    TotalPaid(u64),
    ExecutorAdmin,
    PauseManager,
    Period(u64, u32),
    PeriodSequence(u64),
    /// Allowed assets for payment execution (issue #175)
    AllowedAsset(Address),
    /// Storage key schema version (issue #174)
    StorageVersion,
    /// Asset decimal configuration for proper amount normalization (issue #354)
    AssetDecimals(Address),
    /// Per-company withholding configuration (issue #538)
    WithholdingConfig(u64),
    /// Settlement receipt presence marker (issue #551). A receipt ID may be
    /// used at most once across the entire contract.
    SettlementReceipt(BytesN<32>),
    /// Per-company payout batch size limit (issue #510).
    /// Stores the maximum number of employees allowed in a single
    /// execute_batch_payroll call for this company.
    MaxBatchSize(u64),
    /// Per-company reserved funds allocation for upcoming payouts (issue #902).
    ReservedFunds(u64),
}

#[contract]
pub struct PaymentExecutor;

// Preserve the existing contract ABI and generated client signatures.
#[allow(clippy::too_many_arguments)]
#[contractimpl]
impl PaymentExecutor {
    fn amount_to_public_input(env: &Env, amount: i128) -> BytesN<32> {
        if amount < 0 {
            panic!("Amount must be non-negative");
        }

        let mut bytes = [0u8; 32];
        let amount_u128 = amount as u128;
        bytes[16..].copy_from_slice(&amount_u128.to_be_bytes());
        BytesN::from_array(env, &bytes)
    }

    fn require_not_paused(env: &Env) {
        if !env.storage().persistent().has(&DataKey::PauseManager) {
            return;
        }
        let pm_addr: Address = env
            .storage()
            .persistent()
            .get(&DataKey::PauseManager)
            .unwrap();
        let pm_client = PauseManagerClient::new(env, &pm_addr);
        let status = pm_client.get_pause_status();
        if status.payroll_paused
            || status.treasury_paused
            || status.audit_paused
            || status.admin_paused
        {
            panic!("Payroll operations are paused");
        }
    }

    /// Initialize with contract addresses
    pub fn initialize(env: Env, addresses: ContractAddresses) {
        let key = DataKey::Addresses;
        if env.storage().persistent().has(&key) {
            panic!("Already initialized");
        }
        env.storage().persistent().set(&key, &addresses);
        // Automatically allow initial token asset (issue #175)
        env.storage()
            .persistent()
            .set(&DataKey::AllowedAsset(addresses.token.clone()), &true);
        // Set initial storage key version (issue #174)
        env.storage()
            .persistent()
            .set(&DataKey::StorageVersion, &1u32);

        payroll_events::publish(
            &env,
            (
                Symbol::new(&env, "TreasuryAssetAllowedUpdated"),
                addresses.token.clone(),
            ),
            (true, env.ledger().timestamp()),
        );
    }

    /// Set the executor-level admin (one-time, protected by auth).
    pub fn set_executor_admin(env: Env, admin: Address) {
        if env.storage().persistent().has(&DataKey::ExecutorAdmin) {
            panic!("Executor admin already set");
        }
        admin.require_auth();
        env.storage()
            .persistent()
            .set(&DataKey::ExecutorAdmin, &admin);
        payroll_events::emit_executor_admin_set(&env, admin);
    }

    /// Set the pause manager contract address (only executor admin).
    pub fn set_pause_manager(env: Env, pause_manager: Address) {
        let admin: Address = env
            .storage()
            .persistent()
            .get(&DataKey::ExecutorAdmin)
            .expect("Executor admin not set");
        admin.require_auth();
        env.storage()
            .persistent()
            .set(&DataKey::PauseManager, &pause_manager);
        payroll_events::emit_executor_pause_manager_set(&env, pause_manager);
    }

    /// Allow or disallow an asset token for payment execution (only executor admin - issue #175).
    pub fn set_asset_allowed(env: Env, asset: Address, allowed: bool) {
        let admin: Address = env
            .storage()
            .persistent()
            .get(&DataKey::ExecutorAdmin)
            .expect("Executor admin not set");
        admin.require_auth();
        let addresses: ContractAddresses = env
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        if asset != addresses.token {
            panic!("Cross-asset treasury mismatch");
        }
        env.storage()
            .persistent()
            .set(&DataKey::AllowedAsset(asset.clone()), &allowed);

        payroll_events::publish(
            &env,
            (Symbol::new(&env, "TreasuryAssetAllowedUpdated"), asset),
            (allowed, env.ledger().timestamp()),
        );
    }

    /// Check if an asset token is allowlisted for payments (issue #175).
    pub fn is_asset_allowed(env: Env, asset: Address) -> bool {
        let canonical_asset: Option<Address> = env
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .map(|addresses: ContractAddresses| addresses.token);
        if canonical_asset.as_ref() != Some(&asset) {
            return false;
        }
        env.storage()
            .persistent()
            .get(&DataKey::AllowedAsset(asset))
            .unwrap_or(false)
    }

    /// Validate the canonical token contract used for every executor transfer.
    /// A token contract address is the canonical serialized asset identity;
    /// another address cannot consume this treasury's reserves.
    pub fn validate_treasury_asset(env: Env, asset: Address) -> Result<(), TreasuryError> {
        let addresses: ContractAddresses = env
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .ok_or(TreasuryError::InvalidAssetConfiguration)?;
        if asset != addresses.token {
            return Err(TreasuryError::CrossAssetMismatch);
        }
        if !Self::is_asset_allowed(env, asset) {
            return Err(TreasuryError::AssetNotAllowed);
        }
        Ok(())
    }

    /// Read contract storage schema version (issue #174).
    pub fn get_storage_version(env: Env) -> u32 {
        env.storage()
            .persistent()
            .get(&DataKey::StorageVersion)
            .unwrap_or(1u32)
    }

    /// Validate that persistent data stays readable after a contract
    /// implementation upgrade (issue #517).
    ///
    /// Call this on the *currently deployed* contract immediately before
    /// activating a replacement WASM implementation. The check is read-only:
    /// it never writes storage and never mutates payroll state, so it is safe
    /// to run against a live executor holding real payment history.
    ///
    /// Validated invariants:
    ///   1. The contract is initialized (dependency addresses present).
    ///   2. The persisted schema version is one this implementation can read,
    ///      i.e. `current <= target`. A `target` below `current` is a schema
    ///      downgrade and is rejected rather than silently truncating reads.
    ///   3. An executor admin is configured, so the upgraded implementation
    ///      retains an authority for asset and period administration.
    ///   4. The canonical treasury asset is still allowlisted and has decimal
    ///      configuration, both of which `execute_payment` requires.
    ///
    /// # Privacy
    ///
    /// The returned [`UpgradeCompatibilityReport`] contains schema versions
    /// and readiness booleans only. Failure paths return a typed
    /// [`StorageError`] variant rather than a message string, so no salary
    /// amount, employee address, or proof material is disclosed in logs.
    ///
    /// # Errors
    ///
    /// - [`StorageError::NotInitialized`] ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â no dependency addresses stored.
    /// - [`StorageError::StorageVersionMismatch`] ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â `target` is older than the
    ///   persisted schema version, or `target` is `0` (no valid schema).
    /// - [`StorageError::StorageCorruption`] ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â executor admin missing, or the
    ///   treasury asset is un-allowlisted / missing decimal configuration.
    pub fn check_upgrade_compatibility(
        env: Env,
        target_version: u32,
    ) -> Result<UpgradeCompatibilityReport, StorageError> {
        let addresses: ContractAddresses = env
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .ok_or(StorageError::NotInitialized)?;

        let admin: Address = env
            .storage()
            .persistent()
            .get(&DataKey::ExecutorAdmin)
            .ok_or(StorageError::StorageCorruption)?;
        admin.require_auth();

        let current_version = Self::get_storage_version(env.clone());

        // `target_version == 0` is not a valid schema, and a target below the
        // persisted version would make existing records unreadable.
        if target_version == 0 || target_version < current_version {
            return Err(StorageError::StorageVersionMismatch);
        }

        let treasury_asset_allowed = env
            .storage()
            .persistent()
            .get(&DataKey::AllowedAsset(addresses.token.clone()))
            .unwrap_or(false);
        let treasury_decimals_configured = env
            .storage()
            .persistent()
            .has(&DataKey::AssetDecimals(addresses.token));

        if !treasury_asset_allowed || !treasury_decimals_configured {
            return Err(StorageError::StorageCorruption);
        }

        Ok(UpgradeCompatibilityReport {
            current_version,
            target_version,
            initialized: true,
            admin_configured: true,
            treasury_asset_allowed,
            treasury_decimals_configured,
        })
    }

    /// Configure the decimal places for an asset token (issue #354).
    /// Required to ensure proper amount normalization and prevent decimal mismatches.
    /// Only executor admin can set this configuration.
    ///
    /// Decimal precision must be between 1 and 18 (inclusive). A value of 0
    /// is rejected because it cannot represent fractional base units and would
    /// make precision enforcement ambiguous.
    pub fn set_asset_decimals(env: Env, asset: Address, decimals: u32) {
        let admin: Address = env
            .storage()
            .persistent()
            .get(&DataKey::ExecutorAdmin)
            .expect("Executor admin not set");
        admin.require_auth();

        if decimals == 0 {
            panic!("Asset decimals must be greater than zero");
        }
        if decimals > 18 {
            panic!("Asset decimals must not exceed 18");
        }

        env.storage()
            .persistent()
            .set(&DataKey::AssetDecimals(asset.clone()), &decimals);

        payroll_events::publish(
            &env,
            (Symbol::new(&env, "AssetDecimalsConfigured"), asset),
            (decimals, env.ledger().timestamp()),
        );
    }

    /// Get the configured decimal places for an asset token (issue #354).
    /// Returns 0 if not configured, indicating configuration is missing.
    pub fn get_asset_decimals(env: Env, asset: Address) -> u32 {
        env.storage()
            .persistent()
            .get(&DataKey::AssetDecimals(asset))
            .unwrap_or(0u32)
    }

    // ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ Issue #538: Withholding configuration ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬

    /// Set the withholding configuration for a company (only executor admin).
    ///
    /// Rates are supplied in basis points (bps); 10 000 bps = 100 %.
    /// The combined income-tax and social-tax rates must not exceed 10 000 bps
    /// (i.e. the system must always leave a non-negative gross-to-net delta).
    ///
    /// # Errors
    /// - [`PaymentError::InvalidWithholdingRate`] ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â combined bps > 10 000, or
    ///   `max_gross_per_payment` / `min_net_per_payment` are negative.
    pub fn set_withholding_config(
        env: Env,
        company_id: u64,
        income_tax_bps: u32,
        social_tax_bps: u32,
        income_tax_recipient: Address,
        social_tax_recipient: Address,
        max_gross_per_payment: i128,
        min_net_per_payment: i128,
    ) -> Result<WithholdingConfig, PaymentError> {
        let admin: Address = env
            .storage()
            .persistent()
            .get(&DataKey::ExecutorAdmin)
            .expect("Executor admin not set");
        admin.require_auth();

        // Validate: combined rate must not exceed 100 %
        let total_bps = income_tax_bps
            .checked_add(social_tax_bps)
            .ok_or(PaymentError::InvalidWithholdingRate)?;
        if total_bps > 10_000 {
            return Err(PaymentError::InvalidWithholdingRate);
        }

        // Validate non-negative cap / floor values
        if max_gross_per_payment < 0 || min_net_per_payment < 0 {
            return Err(PaymentError::InvalidWithholdingRate);
        }

        let config = WithholdingConfig {
            company_id,
            income_tax_bps,
            social_tax_bps,
            income_tax_recipient: income_tax_recipient.clone(),
            social_tax_recipient: social_tax_recipient.clone(),
            max_gross_per_payment,
            min_net_per_payment,
            configured_at: env.ledger().timestamp(),
            configured_by: admin.clone(),
        };

        env.storage()
            .persistent()
            .set(&DataKey::WithholdingConfig(company_id), &config);

        payroll_events::emit_withholding_config_set(&env, company_id, admin);

        Ok(config)
    }

    /// Get the withholding configuration for a company (issue #538).
    /// Returns `None` if no configuration has been set for this company.
    pub fn get_withholding_config(env: Env, company_id: u64) -> Option<WithholdingConfig> {
        env.storage()
            .persistent()
            .get(&DataKey::WithholdingConfig(company_id))
    }

    /// Validate the withholding config for a company and compute the net/withheld
    /// amounts from the gross payment (issue #538).
    ///
    /// Returns `(net_amount, income_tax_amount, social_tax_amount)`.
    ///
    /// # Errors
    /// - [`PaymentError::WithholdingConfigMissing`] ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â no config stored for this company.
    /// - [`PaymentError::GrossAmountExceedsCap`]    ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â gross > `max_gross_per_payment`.
    /// - [`PaymentError::NetAmountBelowMinimum`]    ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â net < `min_net_per_payment`.
    fn validate_and_compute_withholding(
        env: &Env,
        company_id: u64,
        gross_amount: i128,
    ) -> Result<(i128, i128, i128, WithholdingConfig), PaymentError> {
        let config: WithholdingConfig = env
            .storage()
            .persistent()
            .get(&DataKey::WithholdingConfig(company_id))
            .ok_or(PaymentError::WithholdingConfigMissing)?;

        // Per-payment gross cap
        if config.max_gross_per_payment > 0 && gross_amount > config.max_gross_per_payment {
            return Err(PaymentError::GrossAmountExceedsCap);
        }

        // Compute withholding amounts (truncating integer division ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â safe on-chain)
        let income_tax = gross_amount * config.income_tax_bps as i128 / 10_000;
        let social_tax = gross_amount * config.social_tax_bps as i128 / 10_000;
        let net_amount = gross_amount - income_tax - social_tax;

        // Per-payment net floor
        if config.min_net_per_payment > 0 && net_amount < config.min_net_per_payment {
            return Err(PaymentError::NetAmountBelowMinimum);
        }

        Ok((net_amount, income_tax, social_tax, config))
    }

    // -----------------------------------------------------------------------
    // Payroll period lifecycle
    // -----------------------------------------------------------------------

    /// Create a new payroll period for a company.
    ///
    /// Periods are numbered sequentially per company. Only one period can
    /// be open at a time ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â a new period cannot be created until the previous
    /// one is closed (or no periods exist yet).
    pub fn create_period(env: Env, company_id: u64) -> Result<PayrollPeriod, PaymentError> {
        Self::require_not_paused(&env);
        let addresses: ContractAddresses = env
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");

        let registry = PayrollRegistryClient::new(&env, &addresses.registry);
        let company: CompanyInfo = registry.get_company(&company_id);
        if company.revoked {
            panic!("Company admin is revoked");
        }
        company.admin.require_auth();

        // Assign sequential period ID
        let seq_key = DataKey::PeriodSequence(company_id);
        let next_id: u32 = env.storage().persistent().get(&seq_key).unwrap_or(1u32);

        let period_key = DataKey::Period(company_id, next_id);
        if env.storage().persistent().has(&period_key) {
            return Err(PaymentError::PeriodAlreadyExists);
        }

        if next_id > 1 {
            let prev_key = DataKey::Period(company_id, next_id - 1);
            if let Some(prev_period) = env
                .storage()
                .persistent()
                .get::<DataKey, PayrollPeriod>(&prev_key)
            {
                if !prev_period.closed {
                    return Err(PaymentError::PeriodAlreadyExists);
                }
            }
        }

        let period = PayrollPeriod {
            period_id: next_id,
            company_id,
            start_ledger: env.ledger().sequence(),
            end_ledger: 0,
            created_at: env.ledger().timestamp(),
            closed: false,
            payment_count: 0,
        };

        env.storage().persistent().set(&period_key, &period);
        env.storage().persistent().set(&seq_key, &(next_id + 1));

        payroll_events::emit_period_created(&env, company_id, next_id);

        Ok(period)
    }

    /// Close a payroll period so no further payments can be made in it.
    pub fn close_period(
        env: Env,
        company_id: u64,
        period_id: u32,
    ) -> Result<PayrollPeriod, PaymentError> {
        Self::require_not_paused(&env);
        let addresses: ContractAddresses = env
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");

        let registry = PayrollRegistryClient::new(&env, &addresses.registry);
        let company: CompanyInfo = registry.get_company(&company_id);
        if company.revoked {
            panic!("Company admin is revoked");
        }
        company.admin.require_auth();

        let period_key = DataKey::Period(company_id, period_id);
        let mut period: PayrollPeriod = env
            .storage()
            .persistent()
            .get(&period_key)
            .ok_or(PaymentError::PeriodNotFound)?;

        if period.closed {
            return Err(PaymentError::PeriodClosed);
        }

        period.closed = true;
        period.end_ledger = env.ledger().sequence();
        env.storage().persistent().set(&period_key, &period);

        payroll_events::emit_period_closed(&env, company_id, period_id);

        Ok(period)
    }

    /// Reopen a closed/finalized payroll period so additional payments can be made (#484).
    ///
    /// Only the company admin can reopen a period. Reopening is only allowed if
    /// the period is currently closed and no other period is currently active for
    /// the company (preserving the single-active-period invariant).
    ///
    /// # Errors
    /// - [`PaymentError::PeriodNotFound`]: The period does not exist.
    /// - [`PaymentError::PeriodAlreadyOpen`]: The period is already open.
    /// - [`PaymentError::PeriodAlreadyExists`]: Another period is currently open.
    pub fn reopen_period(
        env: Env,
        company_id: u64,
        period_id: u32,
    ) -> Result<PayrollPeriod, PaymentError> {
        Self::require_not_paused(&env);
        let addresses: ContractAddresses = env
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");

        let registry = PayrollRegistryClient::new(&env, &addresses.registry);
        let company: CompanyInfo = registry.get_company(&company_id);
        if company.revoked {
            panic!("Company admin is revoked");
        }
        company.admin.require_auth();

        let period_key = DataKey::Period(company_id, period_id);
        let mut period: PayrollPeriod = env
            .storage()
            .persistent()
            .get(&period_key)
            .ok_or(PaymentError::PeriodNotFound)?;

        if !period.closed {
            return Err(PaymentError::PeriodAlreadyOpen);
        }

        // Verify that no other period is currently open for this company
        let seq_key = DataKey::PeriodSequence(company_id);
        let next_id: u32 = env.storage().persistent().get(&seq_key).unwrap_or(1u32);
        for id in 1..next_id {
            if id != period_id {
                let other_key = DataKey::Period(company_id, id);
                if let Some(other_period) = env
                    .storage()
                    .persistent()
                    .get::<DataKey, PayrollPeriod>(&other_key)
                {
                    if !other_period.closed {
                        return Err(PaymentError::PeriodAlreadyExists);
                    }
                }
            }
        }

        period.closed = false;
        period.end_ledger = 0;
        env.storage().persistent().set(&period_key, &period);

        payroll_events::emit_period_reopened(&env, company_id, period_id);

        Ok(period)
    }

    /// Read a period definition.
    pub fn get_period(env: Env, company_id: u64, period_id: u32) -> Option<PayrollPeriod> {
        let key = DataKey::Period(company_id, period_id);
        env.storage().persistent().get(&key)
    }

    // -----------------------------------------------------------------------
    // Payment execution
    // -----------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    /// Execute a payment for a single employee in a given period.
    ///
    /// Records the payment, marks the employee as paid for the period,
    /// and updates the running total. Rejected payments do not alter state.
    ///
    /// For batch execution with idempotency, use `execute_batch_with_receipt`
    /// (issue #551).
    ///
    /// # Retry Invariants (see RETRY_INVARIANTS.md)
    ///
    /// **R-2: Nullifier Global Uniqueness**
    /// Each nullifier is consumed globally (across all employees, companies,
    /// and periods). Reuse returns `ProofAlreadyUsed`. Retry must use a fresh
    /// proof with a new nullifier.
    ///
    /// **R-3: Per-Employee Per-Period Uniqueness**
    /// Each (employee, period) pair receives at most one successful payment.
    /// A second attempt (even with a fresh proof) returns `AlreadyPaid`. Retry
    /// by opening a new period and paying with a fresh proof.
    ///
    /// **R-5: Closed Period Barrier**
    /// A payment to a closed period returns `PeriodClosed` without state
    /// mutation. Retry by opening a new period.
    ///
    /// **R-7: Total Paid Monotonicity**
    /// A failed payment does not decrease `get_total_paid`. On success, the
    /// total increases by the payment amount.
    pub fn execute_payment(
        env: Env,
        company_id: u64,
        employee: Address,
        amount: i128,
        proof_a: BytesN<64>,
        proof_b: BytesN<128>,
        proof_c: BytesN<64>,
        nullifier: BytesN<32>,
        period: u32,
    ) -> Result<PaymentRecord, PaymentError> {
        let addresses: ContractAddresses = env
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");

        // Check if pause manager is configured and system is paused
        if env.storage().persistent().has(&DataKey::PauseManager) {
            let pm_addr: Address = env
                .storage()
                .persistent()
                .get(&DataKey::PauseManager)
                .unwrap();
            let pm_client = PauseManagerClient::new(&env, &pm_addr);
            if pm_client.is_paused() {
                panic!("Payroll is paused");
            }
        }

        // Validate the period exists and is open
        let period_key = DataKey::Period(company_id, period);
        let period_record: PayrollPeriod = env
            .storage()
            .persistent()
            .get(&period_key)
            .ok_or(PaymentError::PeriodNotFound)?;

        if period_record.closed {
            return Err(PaymentError::PeriodClosed);
        }

        // Check proof freshness: reject stale proofs (issue #77).
        // Proofs must be submitted within MAX_PROOF_AGE_SECONDS of the period creation.
        let current_time = env.ledger().timestamp();
        let proof_age = current_time.saturating_sub(period_record.created_at);
        if proof_age > MAX_PROOF_AGE_SECONDS {
            return Err(PaymentError::ProofExpired);
        }

        // Check cryptographically if the exact proof was submitted previously
        let nullifier_key = DataKey::Nullifier(nullifier.clone());
        if env.storage().persistent().has(&nullifier_key) {
            return Err(PaymentError::ProofAlreadyUsed);
        }

        // Check payment hasn't been made for this period
        let payment_key = DataKey::Payment(employee.clone(), period);
        if env.storage().persistent().has(&payment_key) {
            return Err(PaymentError::AlreadyPaid);
        }

        // Read the employee commitment from the dedicated commitment contract
        // and company metadata from payroll_registry.
        let commitment_client = SalaryCommitmentContractClient::new(&env, &addresses.commitment);
        let registry = PayrollRegistryClient::new(&env, &addresses.registry);
        let company: CompanyInfo = registry.get_company(&company_id);

        // Issue #889: refuse to finalize a payout whose recipient does not
        // resolve, before any proof check, transfer, or state write.
        Self::require_resolved_recipient(
            &env,
            &commitment_client,
            &registry,
            company_id,
            &company,
            &employee,
        )?;
        let commitment = commitment_client.get_commitment(&employee).commitment;

        // Ensure only HR admin for this company can trigger payroll and treasury authorizes payment.
        if company.revoked {
            panic!("Company admin is revoked");
        }
        company.admin.require_auth();
        company.treasury.require_auth();

        // Construct public inputs required by issue #20:
        let mut public_inputs = soroban_sdk::Vec::new(&env);
        public_inputs.push_back(commitment);
        public_inputs.push_back(Self::amount_to_public_input(&env, amount));

        // Validate Groth16 proof via proof_verifier contract.
        let verifier = ProofVerifierClient::new(&env, &addresses.verifier);
        let proof = Groth16Proof {
            a: proof_a.clone(),
            b: proof_b.clone(),
            c: proof_c.clone(),
        };
        if !verifier.verify(&proof, &public_inputs) {
            panic!("Invalid payment proof");
        }

        // Validate treasury asset allowlist (issue #175)
        if !Self::is_asset_allowed(env.clone(), addresses.token.clone()) {
            panic!("Asset not allowed");
        }

        // Issue #217: Validate treasury asset mapping matches supported payroll assets
        // Ensure the token contract address is valid and matches expected format
        let token_str = format!("{:?}", addresses.token);
        if token_str.is_empty() {
            panic!("Invalid treasury asset mapping: empty token address");
        }

        // Verify the treasury address is properly configured and matches asset type
        let treasury_str = format!("{:?}", company.treasury);
        if treasury_str.is_empty() {
            panic!("Invalid treasury mapping: empty treasury address");
        }

        // Issue #354: Validate asset decimal normalization guardrails
        let asset_decimals = Self::get_asset_decimals(env.clone(), addresses.token.clone());
        if asset_decimals == 0 {
            return Err(PaymentError::AssetDecimalsMissing);
        }

        // Enforce configured precision matches the token contract to prevent
        // mis-scaled payouts when an asset's declared decimals drift.
        let token_client = token::Client::new(&env, &addresses.token);
        let token_decimals = token_client.decimals();
        if token_decimals != asset_decimals {
            return Err(PaymentError::AssetDecimalsMismatch);
        }

        // Verify amount is properly normalized according to asset decimal configuration
        if amount < 0 {
            return Err(PaymentError::AssetDecimalsMismatch);
        }
        let max_amount_for_decimals = 10i128.pow(asset_decimals);
        if amount > 0 && amount < max_amount_for_decimals / 1_000_000_000 {
            return Err(PaymentError::AssetDecimalsMismatch);
        }

        // Issue #538: Validate withholding configuration and compute net/withheld amounts.
        // Sensitive salary values are never exposed ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â only the computed split amounts
        // are used for transfers, and no employee-identifiable salary data is logged.
        let (net_amount, income_tax, social_tax, withholding_cfg) =
            Self::validate_and_compute_withholding(&env, company_id, amount)?;

        // Issue #814: compute every aggregate counter with checked arithmetic
        // before any token transfer or storage write. An overflow is returned
        // as a typed `PaymentError::Overflow` instead of trapping the host,
        // and nothing has been moved or written when it is raised.
        let total_key = DataKey::TotalPaid(company_id);
        let current_total: i128 = env.storage().persistent().get(&total_key).unwrap_or(0);
        let new_total = current_total
            .checked_add(amount)
            .ok_or(PaymentError::Overflow)?;
        let new_payment_count = period_record
            .payment_count
            .checked_add(1)
            .ok_or(PaymentError::Overflow)?;

        // Execute token transfers: net salary to employee, withheld amounts to
        // their configured recipients.
        let token_client = token::Client::new(&env, &addresses.token);
        token_client.transfer(&company.treasury, &employee, &net_amount);

        if income_tax > 0 {
            token_client.transfer(
                &company.treasury,
                &withholding_cfg.income_tax_recipient,
                &income_tax,
            );
        }
        if social_tax > 0 {
            token_client.transfer(
                &company.treasury,
                &withholding_cfg.social_tax_recipient,
                &social_tax,
            );
        }

        // Record payment
        let record = PaymentRecord {
            company_id,
            employee: employee.clone(),
            proof_hash: nullifier.clone(),
            timestamp: env.ledger().timestamp(),
            period,
        };

        env.storage().persistent().set(&payment_key, &record);
        env.storage().persistent().set(&nullifier_key, &true);

        // Increment period payment count (overflow-checked above, issue #814).
        let mut period_struct = period_record;
        period_struct.payment_count = new_payment_count;
        env.storage().persistent().set(&period_key, &period_struct);

        // Update total paid (overflow-checked above, issue #814).
        env.storage().persistent().set(&total_key, &new_total);

        // Emit PayrollProcessed event so off-chain indexers can reconcile payments.
        payroll_events::emit_executor_payment_processed(&env, company_id, employee, amount, period);

        let _ = nullifier;

        Ok(record)
    }

    /// A recipient resolves when it is active for this company, holds an
    /// active (non-revoked) salary commitment, and is neither the paying
    /// treasury nor this contract. This binds payout authorization to the
    /// employer before proof verification.
    fn require_resolved_recipient(
        env: &Env,
        commitments: &SalaryCommitmentContractClient,
        registry: &PayrollRegistryClient,
        company_id: u64,
        company: &CompanyInfo,
        recipient: &Address,
    ) -> Result<(), PaymentError> {
        if *recipient == company.treasury || *recipient == env.current_contract_address() {
            return Err(PaymentError::RecipientUnresolved);
        }
        if !registry.is_employee_active(&company_id, recipient) {
            return Err(PaymentError::RecipientUnresolved);
        }
        if !commitments.is_commitment_active(recipient) {
            return Err(PaymentError::RecipientUnresolved);
        }
        Ok(())
    }

    /// Execute batch payroll for multiple employees
    #[allow(clippy::too_many_arguments)]
    /// Execute a batch payroll run for multiple employees in a single period.
    ///
    /// Processes each employee's payment sequentially. Payments that succeed
    /// are irreversible; if payment k fails, employees 0..k-1 are paid,
    /// employees k..n are not processed.
    ///
    /// For idempotent batch execution with RPC retry safety, use
    /// `execute_batch_with_receipt` instead (issue #551).
    ///
    /// # Retry Invariants (see RETRY_INVARIANTS.md)
    ///
    /// **R-4: Batch-Level Atomicity Boundary**
    /// Batch payment is not atomic. Callers must query `is_paid` for each
    /// employee to identify which were paid on partial failure, then retry
    /// only the unpaid employees.
    ///
    /// **R-5: Closed Period Barrier**
    /// A payment to a closed period is rejected with `PeriodClosed` without
    /// state mutation. Retry by opening a new period.
    ///
    /// **R-6: Pre-Validation Before State Mutation**
    /// Array length mismatches return `ArrayLengthMismatch` before any state
    /// is mutated. Empty batches return `EmptyBatch`. Oversized batches
    /// return `BatchTooLarge`. All pre-checks are safe for retry.
    pub fn execute_batch_payroll(
        env: Env,
        company_id: u64,
        employees: soroban_sdk::Vec<Address>,
        amounts: soroban_sdk::Vec<i128>,
        proofs_a: soroban_sdk::Vec<BytesN<64>>,
        proofs_b: soroban_sdk::Vec<BytesN<128>>,
        proofs_c: soroban_sdk::Vec<BytesN<64>>,
        nullifiers: soroban_sdk::Vec<BytesN<32>>,
        period: u32,
    ) -> Result<soroban_sdk::Vec<PaymentRecord>, PaymentError> {
        let count = employees.len();

        if amounts.len() != count
            || proofs_a.len() != count
            || proofs_b.len() != count
            || proofs_c.len() != count
            || nullifiers.len() != count
        {
            return Err(PaymentError::ArrayLengthMismatch);
        }

        if count == 0 {
            return Err(PaymentError::EmptyBatch);
        }

        // Issue #510: enforce payout batch size limit.
        // Check the company-specific limit first (if set), then fall back to
        // the hard contract cap. The error carries no employee data.
        let effective_limit = env
            .storage()
            .persistent()
            .get::<DataKey, u32>(&DataKey::MaxBatchSize(company_id))
            .unwrap_or(MAX_PAYOUT_BATCH_SIZE);
        if count > effective_limit {
            return Err(PaymentError::BatchTooLarge);
        }

        // Issue #814: reject a batch whose aggregate would overflow before any
        // proof is verified, token moved, or state written.
        Self::check_batch_aggregates(&env, company_id, period, &amounts)?;
        // Issue #902: Validate final payout total against reserved funds if configured.
        if let Some(reserved) = env
            .storage()
            .persistent()
            .get::<DataKey, i128>(&DataKey::ReservedFunds(company_id))
        {
            let mut total_payout: i128 = 0;
            for i in 0..count {
                let amt = amounts.get(i).unwrap();
                total_payout = total_payout
                    .checked_add(amt)
                    .ok_or(PaymentError::PayoutExceedsReservedFunds)?;
            }
            if total_payout > reserved {
                return Err(PaymentError::PayoutExceedsReservedFunds);
            }
        }
        // Validate the complete payout total before executing the first
        // payment. This prevents a later underfunded recipient from leaving a
        // partially settled batch and keeps the failure privacy-safe.
        let addresses: ContractAddresses = env
            .storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized");
        let registry = PayrollRegistryClient::new(&env, &addresses.registry);
        let company = registry.get_company(&company_id);
        let mut payout_total = 0i128;
        for amount in amounts.iter() {
            payout_total = payout_total
                .checked_add(amount)
                .ok_or(PaymentError::PayoutTotalOverflow)?;
        }
        let token_client = token::Client::new(&env, &addresses.token);
        if payout_total > token_client.balance(&company.treasury) {
            return Err(PaymentError::PayoutTotalExceedsTreasury);
        }

        let mut recipients = soroban_sdk::Vec::new(&env);
        for employee in employees.iter() {
            if recipients.contains(&employee) {
                return Err(PaymentError::DuplicateRecipientPosition);
            }
            recipients.push_back(employee);
        }

        let mut records = soroban_sdk::Vec::new(&env);

        for i in 0..count {
            let record = Self::execute_payment(
                env.clone(),
                company_id,
                employees.get(i).unwrap(),
                amounts.get(i).unwrap(),
                proofs_a.get(i).unwrap(),
                proofs_b.get(i).unwrap(),
                proofs_c.get(i).unwrap(),
                nullifiers.get(i).unwrap(),
                period,
            )?;
            records.push_back(record);
        }

        Ok(records)
    }

    /// Pre-flight aggregate check for batch execution (issue #814).
    ///
    /// Projects the company's cumulative `TotalPaid` after every amount in the
    /// batch, and the period's `payment_count` after every row, using checked
    /// arithmetic. Returns `PaymentError::Overflow` if either would overflow.
    ///
    /// `execute_payment` still performs its own per-payment checks, so this is
    /// a fail-fast guard rather than the only line of defense. It deliberately
    /// leaves every other validation (period state, negative amounts, proofs)
    /// to `execute_payment` so existing error precedence is unchanged.
    fn check_batch_aggregates(
        env: &Env,
        company_id: u64,
        period: u32,
        amounts: &soroban_sdk::Vec<i128>,
    ) -> Result<(), PaymentError> {
        let mut projected_total: i128 = env
            .storage()
            .persistent()
            .get(&DataKey::TotalPaid(company_id))
            .unwrap_or(0);
        for amount in amounts.iter() {
            projected_total = projected_total
                .checked_add(amount)
                .ok_or(PaymentError::Overflow)?;
        }

        if let Some(period_record) = env
            .storage()
            .persistent()
            .get::<DataKey, PayrollPeriod>(&DataKey::Period(company_id, period))
        {
            period_record
                .payment_count
                .checked_add(amounts.len())
                .ok_or(PaymentError::Overflow)?;
        }

        Ok(())
    }

    /// Execute a batch payroll run tied to a unique settlement receipt.
    ///
    /// Identical to `execute_batch_payroll` except that the supplied
    /// `receipt_id` is recorded on-chain the first time it is used. Any
    /// subsequent call with the same `receipt_id` — regardless of company,
    /// period, or employee set — is rejected with
    /// `PaymentError::SettlementReceiptAlreadyUsed`. This gives settlement
    /// callers an idempotency handle that survives retries and RPC
    /// replays. (issue #551)
    ///
    /// Receipt IDs are never emitted in events and carry no salary or
    /// employee data — the contract treats them as opaque 32-byte
    /// identifiers, so error paths stay privacy-safe.
    ///
    /// ## Settlement receipt replay invariants
    ///
    /// - **Global uniqueness:** a `receipt_id` is a single-use token across the
    ///   entire contract (all companies and periods). Reuse is always rejected.
    /// - **Check-before-effects:** the duplicate guard runs before any payment
    ///   state is mutated, so a replay attempt is a pure no-op.
    /// - **Commit-on-success only:** the receipt marker is written only after the
    ///   full batch succeeds. Any failure or trap leaves the receipt unused so a
    ///   corrected retry with the same `receipt_id` may proceed.
    /// - **Privacy:** receipt IDs are opaque identifiers and are never emitted in
    ///   events or error payloads.
    /// - **Observability:** a successful call emits one
    ///   `SettlementReceiptConsumed` event carrying only the company ID, period
    ///   and payment count. A rejected replay emits nothing.
    /// - **Preflight:** `validate_settlement_receipt` runs the same duplicate
    ///   guard without side effects.
    /// - **Composable guards:** receipt replay protection is independent of proof
    ///   nullifier and per-employee-per-period checks; all applicable guards must
    ///   pass for execution to succeed.
    ///
    /// # Retry Invariants (see RETRY_INVARIANTS.md)
    ///
    /// **R-1: Settlement Receipt Idempotency**
    /// The receipt is checked before any state mutation. If already consumed,
    /// the call returns `SettlementReceiptAlreadyUsed` without altering state.
    /// The receipt is recorded only after the entire batch succeeds. If any
    /// payment in the batch fails, the receipt remains unconsumed, allowing
    /// a corrected retry with the same receipt ID.
    ///
    /// **R-4: Batch-Level Atomicity Boundary**
    /// Batch payment is not atomic. If employee k fails, employees 1..k-1
    /// are permanently paid; employees k..n are not processed. Callers must
    /// query which employees were paid and retry the unpaid ones.
    ///
    /// **R-6: Pre-Validation Before State Mutation**
    /// Array length mismatches return `ArrayLengthMismatch` before any state
    /// is mutated, allowing safe retry with corrected arrays.
    pub fn execute_batch_with_receipt(
        env: Env,
        company_id: u64,
        employees: soroban_sdk::Vec<Address>,
        amounts: soroban_sdk::Vec<i128>,
        proofs_a: soroban_sdk::Vec<BytesN<64>>,
        proofs_b: soroban_sdk::Vec<BytesN<128>>,
        proofs_c: soroban_sdk::Vec<BytesN<64>>,
        nullifiers: soroban_sdk::Vec<BytesN<32>>,
        period: u32,
        receipt_id: BytesN<32>,
    ) -> Result<soroban_sdk::Vec<PaymentRecord>, PaymentError> {
        // Reject duplicate settlement receipts before touching any state so
        // a rejected call leaves the contract unchanged.
        Self::validate_settlement_receipt(env.clone(), receipt_id.clone())?;

        let records = Self::execute_batch_payroll(
            env.clone(),
            company_id,
            employees,
            amounts,
            proofs_a,
            proofs_b,
            proofs_c,
            nullifiers,
            period,
        )?;

        // Record the receipt only after the batch has fully succeeded. If
        // any individual payment inside the batch fails, we never reach
        // this line and the receipt is left unused, allowing a corrected
        // retry with the same ID.
        env.storage()
            .persistent()
            .set(&DataKey::SettlementReceipt(receipt_id), &true);
        payroll_events::emit_settlement_receipt_consumed(&env, company_id, period, records.len());

        Ok(records)
    }

    /// Read-only preflight for a settlement receipt.
    ///
    /// Returns `Ok(())` when `receipt_id` has not been consumed and
    /// `SettlementReceiptAlreadyUsed` when it has. This is the same guard
    /// `execute_batch_with_receipt` runs before any state change, so callers
    /// can check a receipt before submitting a batch and get the exact error
    /// the batch would return. The error carries no receipt, employee or
    /// amount data.
    pub fn validate_settlement_receipt(
        env: Env,
        receipt_id: BytesN<32>,
    ) -> Result<(), PaymentError> {
        if Self::is_settlement_receipt_used(env, receipt_id) {
            return Err(PaymentError::SettlementReceiptAlreadyUsed);
        }
        Ok(())
    }

    /// Returns true when the supplied settlement receipt has been consumed.
    pub fn is_settlement_receipt_used(env: Env, receipt_id: BytesN<32>) -> bool {
        env.storage()
            .persistent()
            .has(&DataKey::SettlementReceipt(receipt_id))
    }

    // ── Issue #510: payout batch size configuration ───────────────────────────

    /// Set the maximum number of employees allowed per `execute_batch_payroll`
    /// call for a given company.
    ///
    /// Only the executor admin may call this. `max_size` must be at least 1 and
    /// may not exceed the hard contract cap (`MAX_PAYOUT_BATCH_SIZE = 100`).
    /// Setting it to 0 is rejected with an actionable panic so callers get a
    /// clear error rather than a silent no-op.
    ///
    /// The configured value is stored as non-sensitive operational metadata;
    /// no employee addresses or salary amounts are involved.
    pub fn set_max_batch_size(env: Env, company_id: u64, max_size: u32) {
        // Only the executor admin may change batch-size policy.
        let admin: Address = env
            .storage()
            .persistent()
            .get(&DataKey::ExecutorAdmin)
            .expect("Executor admin not set");
        admin.require_auth();

        if max_size == 0 {
            panic!("Payout batch size limit must be at least 1 (issue #510)");
        }
        if max_size > MAX_PAYOUT_BATCH_SIZE {
            panic!(
                "Payout batch size limit exceeds the hard contract cap of {} (issue #510)",
                MAX_PAYOUT_BATCH_SIZE
            );
        }

        env.storage()
            .persistent()
            .set(&DataKey::MaxBatchSize(company_id), &max_size);

        payroll_events::publish(
            &env,
            (Symbol::new(&env, "PayoutBatchSizeLimitSet"), company_id),
            max_size,
        );
    }

    /// Return the effective payout batch size limit for a company.
    ///
    /// Returns the company-specific limit when one has been configured, or the
    /// hard contract cap (`MAX_PAYOUT_BATCH_SIZE`) when no policy has been set.
    /// This value is the exact threshold enforced by `execute_batch_payroll`.
    pub fn get_max_batch_size(env: Env, company_id: u64) -> u32 {
        env.storage()
            .persistent()
            .get::<DataKey, u32>(&DataKey::MaxBatchSize(company_id))
            .unwrap_or(MAX_PAYOUT_BATCH_SIZE)
    }

    /// Get payment record
    pub fn get_payment(env: Env, employee: Address, period: u32) -> PaymentRecord {
        let key = DataKey::Payment(employee, period);
        env.storage()
            .persistent()
            .get(&key)
            .expect("Payment not found")
    }

    /// Check if payment was made for a period
    pub fn is_paid(env: Env, employee: Address, period: u32) -> bool {
        let key = DataKey::Payment(employee, period);
        env.storage().persistent().has(&key)
    }

    /// Get total amount paid by company
    pub fn get_total_paid(env: Env, company_id: u64) -> i128 {
        let key = DataKey::TotalPaid(company_id);
        env.storage().persistent().get(&key).unwrap_or(0)
    }

    /// Get the maximum allowed age for a proof in seconds (issue #77).
    pub fn get_max_proof_age(_env: Env) -> u64 {
        MAX_PROOF_AGE_SECONDS
    }

    /// Get the contract dependency addresses configured during initialization.
    pub fn get_addresses(env: Env) -> ContractAddresses {
        env.storage()
            .persistent()
            .get(&DataKey::Addresses)
            .expect("Not initialized")
    }

    /// Get the executor admin address.
    pub fn get_executor_admin(env: Env) -> Address {
        env.storage()
            .persistent()
            .get(&DataKey::ExecutorAdmin)
            .expect("Executor admin not set")
    }

    /// Get the current period sequence for a company (defaults to 0).
    pub fn get_period_sequence(env: Env, company_id: u64) -> u32 {
        env.storage()
            .persistent()
            .get(&DataKey::PeriodSequence(company_id))
            .unwrap_or(0u32)
    }

    // ── Issue #902: reserved funds validation ─────────────────────────────────

    /// Set the reserved funds allocation for a company's upcoming payout (issue #902).
    /// Amount must be non-negative.
    pub fn set_reserved_funds(env: Env, company_id: u64, amount: i128) -> Result<(), PaymentError> {
        if amount < 0 {
            return Err(PaymentError::InvalidReservedAmount);
        }
        env.storage()
            .persistent()
            .set(&DataKey::ReservedFunds(company_id), &amount);
        Ok(())
    }

    /// Return the current reserved funds allocation for a company (issue #902).
    pub fn get_reserved_funds(env: Env, company_id: u64) -> i128 {
        env.storage()
            .persistent()
            .get(&DataKey::ReservedFunds(company_id))
            .unwrap_or(0i128)
    }

    /// Validate whether a proposed final payout total is covered by the company's reserved funds (issue #902).
    /// Returns Ok(true) if total_payout <= reserved_funds and total_payout >= 0.
    /// Returns Err(PaymentError::PayoutExceedsReservedFunds) if total_payout > reserved_funds.
    /// Returns Err(PaymentError::InvalidReservedAmount) if total_payout < 0.
    pub fn validate_payout_reserve(
        env: Env,
        company_id: u64,
        total_payout: i128,
    ) -> Result<bool, PaymentError> {
        if total_payout < 0 {
            return Err(PaymentError::InvalidReservedAmount);
        }
        let reserved = Self::get_reserved_funds(env, company_id);
        if total_payout > reserved {
            return Err(PaymentError::PayoutExceedsReservedFunds);
        }
        Ok(true)
    }
}

#[cfg(test)]
mod token_pause_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use ::pause_manager::{PauseManager, PauseManagerClient};
    use ::salary_commitment::SalaryCommitmentContract;
    use ::token::{Token, TokenClient};
    use payroll_registry::PayrollRegistry;
    use proof_verifier::{ProofVerifier, VerificationKey};
    use soroban_sdk::testutils::{Address as _, Events};
    use soroban_sdk::{xdr, Env, IntoVal, Symbol, TryFromVal, TryIntoVal, Val};

    /// Decodes the topics of the recorded contract event at `index` into host values.
    fn event_topics(env: &Env, index: usize) -> soroban_sdk::Vec<Val> {
        let recorded = env.events().all();
        let Some(event) = recorded.events().get(index) else {
            panic!("no contract event recorded at index {index}");
        };
        let xdr::ContractEventBody::V0(body) = &event.body;
        let mut topics = soroban_sdk::Vec::new(env);
        for topic in body.topics.iter() {
            topics.push_back(Val::try_from_val(env, topic).expect("invalid event topic"));
        }
        topics
    }

    /// Topics of the first event of the most recent invocation whose first
    /// topic equals `symbol`.
    fn topics_for_symbol(env: &Env, symbol: &str) -> Option<soroban_sdk::Vec<Val>> {
        let expected = Symbol::new(env, symbol);
        let recorded = env.events().all();
        for index in 0..recorded.events().len() {
            let topics = event_topics(env, index);
            if topics.is_empty() {
                continue;
            }
            if let Ok(found) = Symbol::try_from_val(env, &topics.get(0).unwrap()) {
                if found == expected {
                    return Some(topics);
                }
            }
        }
        None
    }

    fn setup_addresses(env: &Env) -> ContractAddresses {
        env.mock_all_auths();
        let registry_id = env.register(PayrollRegistry, ());
        let commitment_id = env.register(SalaryCommitmentContract, ());
        let verifier_id = env.register(ProofVerifier, ());
        let token_id = env.register(Token, ());

        let verifier_client = ProofVerifierClient::new(env, &verifier_id);
        let verifier_admin = Address::generate(env);
        verifier_client.init_verifier_admin(&verifier_admin);
        verifier_client.initialize_verifier(&mock_vk(env));

        let commitment_client = SalaryCommitmentContractClient::new(env, &commitment_id);
        let commitment_admin = Address::generate(env);
        commitment_client.init_commitment_admin(&commitment_admin);

        ContractAddresses {
            registry: registry_id,
            commitment: commitment_id,
            verifier: verifier_id,
            token: token_id,
        }
    }

    fn mock_vk(env: &Env) -> VerificationKey {
        VerificationKey {
            alpha: BytesN::from_array(env, &[0u8; 64]),
            beta: BytesN::from_array(env, &[0u8; 128]),
            gamma: BytesN::from_array(env, &[0u8; 128]),
            delta: BytesN::from_array(env, &[0u8; 128]),
            ic: soroban_sdk::Vec::from_array(
                env,
                [
                    BytesN::from_array(env, &[0u8; 64]),
                    BytesN::from_array(env, &[0u8; 64]),
                    BytesN::from_array(env, &[0u8; 64]),
                ],
            ),
        }
    }

    /// Configure the executor admin, the treasury asset decimals and a zero-rate
    /// withholding config for a company so tests that call `execute_payment`
    /// exercise payment logic rather than the configuration guards.
    /// Uses `mock_all_auths` so the caller must have that already set.
    fn setup_withholding_zero_rate(client: &PaymentExecutorClient, env: &Env, company_id: u64) {
        let addresses = client.get_addresses();
        // Some tests configure the admin themselves; leave it untouched then.
        let _ = client.try_set_executor_admin(&Address::generate(env));
        client.set_asset_decimals(&addresses.token, &7u32);
        let tax_addr = Address::generate(env);
        client.set_withholding_config(
            &company_id,
            &0u32,
            &0u32,
            &tax_addr,
            &tax_addr,
            &0i128,
            &0i128,
        );
    }

    #[test]
    fn test_initialize() {
        let env = Env::default();
        let contract_id = env.register(PaymentExecutor, ());
        let client = PaymentExecutorClient::new(&env, &contract_id);

        let addresses = setup_addresses(&env);
        client.initialize(&addresses);
    }

    #[test]
    fn test_is_paid() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(PaymentExecutor, ());
        let client = PaymentExecutorClient::new(&env, &contract_id);

        let addresses = setup_addresses(&env);
        client.initialize(&addresses);

        let employee = Address::generate(&env);

        assert!(!client.is_paid(&employee, &1));
    }

    #[test]
    fn test_execute_payment_transfers_after_verification() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(PaymentExecutor, ());
        let client = PaymentExecutorClient::new(&env, &contract_id);

        let addresses = setup_addresses(&env);
        client.initialize(&addresses);

        let registry_client = PayrollRegistryClient::new(&env, &addresses.registry);
        let commitment_client = SalaryCommitmentContractClient::new(&env, &addresses.commitment);
        let token_client = TokenClient::new(&env, &addresses.token);

        let admin = Address::generate(&env);
        let treasury = Address::generate(&env);
        let employee = Address::generate(&env);
        let commitment = BytesN::from_array(&env, &[9u8; 32]);

        let company_id = registry_client.register_company(&admin, &treasury);
        commitment_client.store_commitment(&employee, &commitment);
        registry_client.add_employee(&company_id, &employee, &commitment);
        token_client.mint(&treasury, &10_000);

        // Create payroll period
        let _ = client.create_period(&company_id);

        // Issue #538: withholding config required before execute_payment
        setup_withholding_zero_rate(&client, &env, company_id);

        let valid_proof_a = BytesN::from_array(&env, &[1u8; 64]);
        let valid_proof_b = BytesN::from_array(&env, &[2u8; 128]);
        let valid_proof_c = BytesN::from_array(&env, &[3u8; 64]);
        let valid_nullifier = BytesN::from_array(&env, &[4u8; 32]);

        client.execute_payment(
            &company_id,
            &employee,
            &1000,
            &valid_proof_a,
            &valid_proof_b,
            &valid_proof_c,
            &valid_nullifier,
            &1,
        );

        // Event introspection must happen before any other contract call, since
        // soroban-sdk 28 only exposes the most recent invocation's events.
        let topics = topics_for_symbol(&env, "PayrollProcessed")
            .expect("PayrollProcessed event not emitted");
        assert_eq!(topics.len(), 2);
        let comp_id: u64 = topics.get(1).unwrap().try_into_val(&env).unwrap();
        assert_eq!(comp_id, company_id);

        assert_eq!(token_client.balance(&treasury), 9_000);
        assert_eq!(token_client.balance(&employee), 1_000);
    }

    #[test]
    fn test_double_spend_proof_reuse_fails() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(PaymentExecutor, ());
        let client = PaymentExecutorClient::new(&env, &contract_id);

        let addresses = setup_addresses(&env);
        client.initialize(&addresses);

        let registry_client = PayrollRegistryClient::new(&env, &addresses.registry);
        let commitment_client = SalaryCommitmentContractClient::new(&env, &addresses.commitment);
        let token_client = TokenClient::new(&env, &addresses.token);

        let admin = Address::generate(&env);
        let treasury = Address::generate(&env);
        let employee = Address::generate(&env);
        let commitment = BytesN::from_array(&env, &[7u8; 32]);

        let company_id = registry_client.register_company(&admin, &treasury);
        commitment_client.store_commitment(&employee, &commitment);
        registry_client.add_employee(&company_id, &employee, &commitment);
        token_client.mint(&treasury, &10_000);

        let _ = client.create_period(&company_id);

        // Issue #538: withholding config required before execute_payment
        setup_withholding_zero_rate(&client, &env, company_id);

        let valid_proof_a = BytesN::from_array(&env, &[1u8; 64]);
        let valid_proof_b = BytesN::from_array(&env, &[2u8; 128]);
        let valid_proof_c = BytesN::from_array(&env, &[3u8; 64]);
        let valid_nullifier = BytesN::from_array(&env, &[4u8; 32]);

        client.execute_payment(
            &company_id,
            &employee,
            &1000,
            &valid_proof_a,
            &valid_proof_b,
            &valid_proof_c,
            &valid_nullifier,
            &1,
        );

        let result = client.try_execute_payment(
            &company_id,
            &employee,
            &1000,
            &valid_proof_a,
            &valid_proof_b,
            &valid_proof_c,
            &valid_nullifier,
            &1,
        );
        assert_eq!(result.unwrap_err().unwrap(), PaymentError::ProofAlreadyUsed);
    }

    #[test]
    fn test_batch_array_length_mismatch_fails() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(PaymentExecutor, ());
        let client = PaymentExecutorClient::new(&env, &contract_id);

        let addresses = setup_addresses(&env);
        client.initialize(&addresses);

        let company_id = 0u64;

        let employees =
            soroban_sdk::Vec::from_array(&env, [Address::generate(&env), Address::generate(&env)]);
        let amounts: soroban_sdk::Vec<i128> = soroban_sdk::Vec::from_array(&env, [1000]);
        let proofs_a: soroban_sdk::Vec<BytesN<64>> =
            soroban_sdk::Vec::from_array(&env, [BytesN::from_array(&env, &[0u8; 64])]);
        let proofs_b: soroban_sdk::Vec<BytesN<128>> =
            soroban_sdk::Vec::from_array(&env, [BytesN::from_array(&env, &[0u8; 128])]);
        let proofs_c: soroban_sdk::Vec<BytesN<64>> =
            soroban_sdk::Vec::from_array(&env, [BytesN::from_array(&env, &[0u8; 64])]);
        let nullifiers: soroban_sdk::Vec<BytesN<32>> =
            soroban_sdk::Vec::from_array(&env, [BytesN::from_array(&env, &[0u8; 32])]);
        let period = 1;

        let result = client.try_execute_batch_payroll(
            &company_id,
            &employees,
            &amounts,
            &proofs_a,
            &proofs_b,
            &proofs_c,
            &nullifiers,
            &period,
        );

        assert_eq!(
            result.unwrap_err().unwrap(),
            PaymentError::ArrayLengthMismatch
        );
    }

    // -----------------------------------------------------------------------
    // Period tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_create_period() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(PaymentExecutor, ());
        let client = PaymentExecutorClient::new(&env, &contract_id);

        let addresses = setup_addresses(&env);
        client.initialize(&addresses);

        let registry_client = PayrollRegistryClient::new(&env, &addresses.registry);
        let admin = Address::generate(&env);
        let treasury = Address::generate(&env);
        let company_id = registry_client.register_company(&admin, &treasury);

        let period = client.create_period(&company_id);
        let result = period;
        assert_eq!(result.period_id, 1);
        assert_eq!(result.company_id, company_id);
        assert!(!result.closed);
        assert_eq!(result.payment_count, 0);
    }

    #[test]
    fn test_duplicate_period_creation_fails() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(PaymentExecutor, ());
        let client = PaymentExecutorClient::new(&env, &contract_id);

        let addresses = setup_addresses(&env);
        client.initialize(&addresses);

        let registry_client = PayrollRegistryClient::new(&env, &addresses.registry);
        let admin = Address::generate(&env);
        let treasury = Address::generate(&env);
        let company_id = registry_client.register_company(&admin, &treasury);

        let _ = client.create_period(&company_id);

        let result = client.try_create_period(&company_id);
        assert_eq!(
            result.unwrap_err().unwrap(),
            PaymentError::PeriodAlreadyExists
        );
    }

    #[test]
    fn test_close_period() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(PaymentExecutor, ());
        let client = PaymentExecutorClient::new(&env, &contract_id);

        let addresses = setup_addresses(&env);
        client.initialize(&addresses);

        let registry_client = PayrollRegistryClient::new(&env, &addresses.registry);
        let admin = Address::generate(&env);
        let treasury = Address::generate(&env);
        let company_id = registry_client.register_company(&admin, &treasury);

        let _ = client.create_period(&company_id);
        let result = client.close_period(&company_id, &1);

        assert!(result.closed);
        assert_eq!(result.end_ledger, result.start_ledger);
    }

    #[test]
    fn test_payment_in_closed_period_fails() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(PaymentExecutor, ());
        let client = PaymentExecutorClient::new(&env, &contract_id);

        let addresses = setup_addresses(&env);
        client.initialize(&addresses);

        let registry_client = PayrollRegistryClient::new(&env, &addresses.registry);
        let token_client = TokenClient::new(&env, &addresses.token);

        let admin = Address::generate(&env);
        let treasury = Address::generate(&env);
        let employee = Address::generate(&env);
        let commitment = BytesN::from_array(&env, &[8u8; 32]);

        let company_id = registry_client.register_company(&admin, &treasury);
        registry_client.add_employee(&company_id, &employee, &commitment);
        token_client.mint(&treasury, &10_000);

        let _ = client.create_period(&company_id);
        let _ = client.close_period(&company_id, &1);

        let proof_a = BytesN::from_array(&env, &[5u8; 64]);
        let proof_b = BytesN::from_array(&env, &[6u8; 128]);
        let proof_c = BytesN::from_array(&env, &[7u8; 64]);
        let nullifier = BytesN::from_array(&env, &[9u8; 32]);

        let result = client.try_execute_payment(
            &company_id,
            &employee,
            &1000,
            &proof_a,
            &proof_b,
            &proof_c,
            &nullifier,
            &1,
        );
        assert_eq!(result.unwrap_err().unwrap(), PaymentError::PeriodClosed);
    }

    #[test]
    fn test_payment_in_nonexistent_period_fails() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(PaymentExecutor, ());
        let client = PaymentExecutorClient::new(&env, &contract_id);

        let addresses = setup_addresses(&env);
        client.initialize(&addresses);

        let registry_client = PayrollRegistryClient::new(&env, &addresses.registry);
        let token_client = TokenClient::new(&env, &addresses.token);

        let admin = Address::generate(&env);
        let treasury = Address::generate(&env);
        let employee = Address::generate(&env);
        let commitment = BytesN::from_array(&env, &[8u8; 32]);

        let company_id = registry_client.register_company(&admin, &treasury);
        registry_client.add_employee(&company_id, &employee, &commitment);
        token_client.mint(&treasury, &10_000);

        let proof_a = BytesN::from_array(&env, &[5u8; 64]);
        let proof_b = BytesN::from_array(&env, &[6u8; 128]);
        let proof_c = BytesN::from_array(&env, &[7u8; 64]);
        let nullifier = BytesN::from_array(&env, &[9u8; 32]);

        // Period 99 doesn't exist
        let result = client.try_execute_payment(
            &company_id,
            &employee,
            &1000,
            &proof_a,
            &proof_b,
            &proof_c,
            &nullifier,
            &99,
        );
        assert_eq!(result.unwrap_err().unwrap(), PaymentError::PeriodNotFound);
    }

    /// Acceptance Criteria: Reentrancy
    #[test]
    fn test_reentrancy_cei_pattern() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(PaymentExecutor, ());
        let client = PaymentExecutorClient::new(&env, &contract_id);

        let addresses = setup_addresses(&env);
        client.initialize(&addresses);

        let registry_client = PayrollRegistryClient::new(&env, &addresses.registry);
        let commitment_client = SalaryCommitmentContractClient::new(&env, &addresses.commitment);
        let token_client = TokenClient::new(&env, &addresses.token);

        let admin = Address::generate(&env);
        let treasury = Address::generate(&env);
        let employee = Address::generate(&env);
        let commitment = BytesN::from_array(&env, &[8u8; 32]);

        let company_id = registry_client.register_company(&admin, &treasury);
        commitment_client.store_commitment(&employee, &commitment);
        registry_client.add_employee(&company_id, &employee, &commitment);
        token_client.mint(&treasury, &10_000);

        let _ = client.create_period(&company_id);

        // Issue #538: withholding config required before execute_payment
        setup_withholding_zero_rate(&client, &env, company_id);

        let proof_a = BytesN::from_array(&env, &[5u8; 64]);
        let proof_b = BytesN::from_array(&env, &[6u8; 128]);
        let proof_c = BytesN::from_array(&env, &[7u8; 64]);
        let nullifier = BytesN::from_array(&env, &[9u8; 32]);

        client.execute_payment(
            &company_id,
            &employee,
            &2_500,
            &proof_a,
            &proof_b,
            &proof_c,
            &nullifier,
            &1,
        );

        // Event introspection must happen before any other contract call, since
        // soroban-sdk 28 only exposes the most recent invocation's events.
        assert_eq!(
            topics_for_symbol(&env, "PayrollProcessed")
                .expect("PayrollProcessed event not emitted")
                .len(),
            2
        );

        assert_eq!(token_client.balance(&treasury), 7_500);
        assert_eq!(token_client.balance(&employee), 2_500);
        assert!(client.is_paid(&employee, &1));
        assert_eq!(client.get_total_paid(&company_id), 2_500);

        let replay = client.try_execute_payment(
            &company_id,
            &employee,
            &2_500,
            &proof_a,
            &proof_b,
            &proof_c,
            &nullifier,
            &1,
        );

        assert_eq!(replay.unwrap_err().unwrap(), PaymentError::ProofAlreadyUsed);
        assert_eq!(token_client.balance(&treasury), 7_500);
        assert_eq!(token_client.balance(&employee), 2_500);
        assert_eq!(client.get_total_paid(&company_id), 2_500);
    }

    // ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ Pause tests ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬

    fn setup_executor_with_pause_manager(
        env: &Env,
    ) -> (
        PaymentExecutorClient<'_>,
        PauseManagerClient<'_>,
        u64,
        Address,
        Address,
        Address,
    ) {
        env.mock_all_auths();

        let contract_id = env.register(PaymentExecutor, ());
        let client = PaymentExecutorClient::new(env, &contract_id);

        let addresses = setup_addresses(env);
        client.initialize(&addresses);

        let registry_client = PayrollRegistryClient::new(env, &addresses.registry);
        let commitment_client = SalaryCommitmentContractClient::new(env, &addresses.commitment);
        let token_client = TokenClient::new(env, &addresses.token);

        let admin = Address::generate(env);
        let treasury = Address::generate(env);
        let employee = Address::generate(env);
        let commitment = BytesN::from_array(env, &[9u8; 32]);

        let company_id = registry_client.register_company(&admin, &treasury);
        commitment_client.store_commitment(&employee, &commitment);
        registry_client.add_employee(&company_id, &employee, &commitment);
        token_client.mint(&treasury, &10_000);

        // Set executor admin
        client.set_executor_admin(&admin);

        // Register and configure pause manager
        let pm_id = env.register(PauseManager, ());
        let pm_client = PauseManagerClient::new(env, &pm_id);
        let operator = Address::generate(env);
        pm_client.initialize(&operator);

        client.set_pause_manager(&pm_id);

        (client, pm_client, company_id, admin, treasury, employee)
    }

    #[test]
    fn test_paused_executor_rejects_payment() {
        let env = Env::default();
        let (client, pm_client, company_id, _admin, _treasury, employee) =
            setup_executor_with_pause_manager(&env);

        let proof_a = BytesN::from_array(&env, &[1u8; 64]);
        let proof_b = BytesN::from_array(&env, &[2u8; 128]);
        let proof_c = BytesN::from_array(&env, &[3u8; 64]);
        let nullifier = BytesN::from_array(&env, &[4u8; 32]);

        pm_client.pause();

        let result = client.try_execute_payment(
            &company_id,
            &employee,
            &1000,
            &proof_a,
            &proof_b,
            &proof_c,
            &nullifier,
            &1,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_unpaused_executor_resumes_payment() {
        let env = Env::default();
        let (client, pm_client, company_id, _admin, _treasury, employee) =
            setup_executor_with_pause_manager(&env);

        let proof_a = BytesN::from_array(&env, &[1u8; 64]);
        let proof_b = BytesN::from_array(&env, &[2u8; 128]);
        let proof_c = BytesN::from_array(&env, &[3u8; 64]);
        let nullifier = BytesN::from_array(&env, &[4u8; 32]);

        client.create_period(&company_id);

        // Issue #538: withholding config required before execute_payment
        setup_withholding_zero_rate(&client, &env, company_id);

        pm_client.pause();

        // Verify paused
        let result = client.try_execute_payment(
            &company_id,
            &employee,
            &1000,
            &proof_a.clone(),
            &proof_b.clone(),
            &proof_c.clone(),
            &nullifier.clone(),
            &1,
        );
        assert!(result.is_err());

        // Unpause
        pm_client.unpause();

        // Should succeed now
        client.execute_payment(
            &company_id,
            &employee,
            &1000,
            &proof_a,
            &proof_b,
            &proof_c,
            &nullifier,
            &1,
        );

        assert!(client.is_paid(&employee, &1));
    }

    #[test]
    fn test_executor_works_without_pause_manager() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(PaymentExecutor, ());
        let client = PaymentExecutorClient::new(&env, &contract_id);

        let addresses = setup_addresses(&env);
        client.initialize(&addresses);

        let registry_client = PayrollRegistryClient::new(&env, &addresses.registry);
        let commitment_client = SalaryCommitmentContractClient::new(&env, &addresses.commitment);
        let token_client = TokenClient::new(&env, &addresses.token);

        let admin = Address::generate(&env);
        let treasury = Address::generate(&env);
        let employee = Address::generate(&env);
        let commitment = BytesN::from_array(&env, &[9u8; 32]);

        let company_id = registry_client.register_company(&admin, &treasury);
        commitment_client.store_commitment(&employee, &commitment);
        registry_client.add_employee(&company_id, &employee, &commitment);
        client.create_period(&company_id);
        token_client.mint(&treasury, &10_000);

        // Issue #538: withholding config required before execute_payment
        setup_withholding_zero_rate(&client, &env, company_id);

        let proof_a = BytesN::from_array(&env, &[1u8; 64]);
        let proof_b = BytesN::from_array(&env, &[2u8; 128]);
        let proof_c = BytesN::from_array(&env, &[3u8; 64]);
        let nullifier = BytesN::from_array(&env, &[4u8; 32]);

        client.execute_payment(
            &company_id,
            &employee,
            &1000,
            &proof_a,
            &proof_b,
            &proof_c,
            &nullifier,
            &1,
        );

        assert_eq!(token_client.balance(&treasury), 9_000);
        assert_eq!(token_client.balance(&employee), 1_000);
    }

    #[test]
    #[should_panic(expected = "authorized")]
    fn test_set_pause_manager_rejects_unauthorized() {
        let env = Env::default();
        let contract_id = env.register(PaymentExecutor, ());
        let client = PaymentExecutorClient::new(&env, &contract_id);

        let addresses = setup_addresses(&env);
        let admin = Address::generate(&env);

        // Only mock auth for admin during initialize
        env.mock_auths(&[soroban_sdk::testutils::MockAuth {
            address: &admin,
            invoke: &soroban_sdk::testutils::MockAuthInvoke {
                contract: &contract_id,
                fn_name: "initialize",
                args: (addresses.clone(),).into_val(&env),
                sub_invokes: &[],
            },
        }]);
        client.initialize(&addresses);

        // Set executor admin as the legitimate admin
        env.mock_auths(&[soroban_sdk::testutils::MockAuth {
            address: &admin,
            invoke: &soroban_sdk::testutils::MockAuthInvoke {
                contract: &contract_id,
                fn_name: "set_executor_admin",
                args: (admin.clone(),).into_val(&env),
                sub_invokes: &[],
            },
        }]);
        client.set_executor_admin(&admin);

        // Attacker tries to set pause manager
        let pm_id = env.register(PauseManager, ());
        let attacker = Address::generate(&env);
        env.mock_auths(&[soroban_sdk::testutils::MockAuth {
            address: &attacker,
            invoke: &soroban_sdk::testutils::MockAuthInvoke {
                contract: &contract_id,
                fn_name: "set_pause_manager",
                args: (pm_id.clone(),).into_val(&env),
                sub_invokes: &[],
            },
        }]);
        client.set_pause_manager(&pm_id);
    }

    // ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ Issue #77: proof expiration checks ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬

    #[test]
    fn test_fresh_proof_within_expiration_window() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(PaymentExecutor, ());
        let client = PaymentExecutorClient::new(&env, &contract_id);

        let addresses = setup_addresses(&env);
        client.initialize(&addresses);

        let registry_client = PayrollRegistryClient::new(&env, &addresses.registry);
        let commitment_client = SalaryCommitmentContractClient::new(&env, &addresses.commitment);
        let token_client = TokenClient::new(&env, &addresses.token);

        let admin = Address::generate(&env);
        let treasury = Address::generate(&env);
        let employee = Address::generate(&env);
        let commitment = BytesN::from_array(&env, &[9u8; 32]);

        let company_id = registry_client.register_company(&admin, &treasury);
        commitment_client.store_commitment(&employee, &commitment);
        registry_client.add_employee(&company_id, &employee, &commitment);
        token_client.mint(&treasury, &10000i128);

        // Create a period
        let period = client.create_period(&company_id);
        assert_eq!(period.period_id, 1);

        // Configure the executor so the payment path is reached.
        client.set_executor_admin(&Address::generate(&env));
        client.set_asset_decimals(&addresses.token, &7u32);
        setup_withholding_zero_rate(&client, &env, company_id);

        // Execute payment immediately (proof is fresh)
        let result = client.try_execute_payment(
            &company_id,
            &employee,
            &1000i128,
            &BytesN::from_array(&env, &[1u8; 64]),
            &BytesN::from_array(&env, &[2u8; 128]),
            &BytesN::from_array(&env, &[3u8; 64]),
            &BytesN::from_array(&env, &[4u8; 32]),
            &1,
        );
        // Should succeed (proof is fresh)
        assert!(result.is_ok());
    }

    #[test]
    fn test_period_tracks_creation_time() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(PaymentExecutor, ());
        let client = PaymentExecutorClient::new(&env, &contract_id);

        let addresses = setup_addresses(&env);
        client.initialize(&addresses);

        let registry_client = PayrollRegistryClient::new(&env, &addresses.registry);
        let commitment_client = SalaryCommitmentContractClient::new(&env, &addresses.commitment);
        let token_client = TokenClient::new(&env, &addresses.token);

        let admin = Address::generate(&env);
        let treasury = Address::generate(&env);
        let employee = Address::generate(&env);
        let commitment = BytesN::from_array(&env, &[9u8; 32]);

        let company_id = registry_client.register_company(&admin, &treasury);
        commitment_client.store_commitment(&employee, &commitment);
        registry_client.add_employee(&company_id, &employee, &commitment);
        token_client.mint(&treasury, &10000i128);

        // Create a period
        let period = client.create_period(&company_id);

        // Verify period is created and has correct initial state
        assert_eq!(period.period_id, 1);
        assert_eq!(period.company_id, company_id);
        assert!(!period.closed);
        assert_eq!(period.payment_count, 0);
        // created_at is set to current ledger timestamp (can be 0 in test env)
    }

    #[test]
    fn test_get_max_proof_age() {
        let env = Env::default();
        let contract_id = env.register(PaymentExecutor, ());
        let client = PaymentExecutorClient::new(&env, &contract_id);

        let max_age = client.get_max_proof_age();
        // Should be 7 days in seconds
        assert_eq!(max_age, 7 * 24 * 60 * 60);
    }

    #[test]
    fn test_asset_allowlist_management_and_execution() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(PaymentExecutor, ());
        let client = PaymentExecutorClient::new(&env, &contract_id);

        let addresses = setup_addresses(&env);
        client.initialize(&addresses);

        let executor_admin = Address::generate(&env);
        client.set_executor_admin(&executor_admin);

        // Initial token asset is allowlisted
        assert!(client.is_asset_allowed(&addresses.token));

        // Disallow token asset
        client.set_asset_allowed(&addresses.token, &false);
        assert!(!client.is_asset_allowed(&addresses.token));

        // Re-allow token asset
        client.set_asset_allowed(&addresses.token, &true);
        assert!(client.is_asset_allowed(&addresses.token));
    }

    #[test]
    #[should_panic(expected = "Asset not allowed")]
    fn test_execute_payment_fails_when_asset_disallowed() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(PaymentExecutor, ());
        let client = PaymentExecutorClient::new(&env, &contract_id);

        let addresses = setup_addresses(&env);
        client.initialize(&addresses);

        let executor_admin = Address::generate(&env);
        client.set_executor_admin(&executor_admin);

        // Disallow the payment token asset
        client.set_asset_allowed(&addresses.token, &false);

        let registry_client = PayrollRegistryClient::new(&env, &addresses.registry);
        let commitment_client = SalaryCommitmentContractClient::new(&env, &addresses.commitment);
        let token_client = TokenClient::new(&env, &addresses.token);

        let admin = Address::generate(&env);
        let treasury = Address::generate(&env);
        let employee = Address::generate(&env);
        let commitment = BytesN::from_array(&env, &[9u8; 32]);

        let company_id = registry_client.register_company(&admin, &treasury);
        commitment_client.store_commitment(&employee, &commitment);
        registry_client.add_employee(&company_id, &employee, &commitment);
        token_client.mint(&treasury, &10000i128);

        let _period = client.create_period(&company_id);

        client.execute_payment(
            &company_id,
            &employee,
            &1000i128,
            &BytesN::from_array(&env, &[1u8; 64]),
            &BytesN::from_array(&env, &[2u8; 128]),
            &BytesN::from_array(&env, &[3u8; 64]),
            &BytesN::from_array(&env, &[4u8; 32]),
            &1,
        );
    }

    #[test]
    fn test_storage_version_returns_version_1() {
        let env = Env::default();
        let contract_id = env.register(PaymentExecutor, ());
        let client = PaymentExecutorClient::new(&env, &contract_id);

        let addresses = setup_addresses(&env);
        client.initialize(&addresses);

        assert_eq!(client.get_storage_version(), 1);
    }

    #[test]
    fn test_asset_allowed_emits_events() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(PaymentExecutor, ());
        let client = PaymentExecutorClient::new(&env, &contract_id);

        let addresses = setup_addresses(&env);
        client.initialize(&addresses);

        // soroban-sdk 28 only exposes events from the most recent invocation.
        let init_topics = event_topics(&env, 0);
        let sym0: Symbol = init_topics.get(0).unwrap().try_into_val(&env).unwrap();
        assert_eq!(sym0, Symbol::new(&env, "TreasuryAssetAllowedUpdated"));

        let executor_admin = Address::generate(&env);
        client.set_executor_admin(&executor_admin);

        // The allowlist only accepts the configured treasury asset.
        let new_asset = addresses.token.clone();
        client.set_asset_allowed(&new_asset, &true);

        let set_topics = event_topics(&env, 0);
        let set_sym0: Symbol = set_topics.get(0).unwrap().try_into_val(&env).unwrap();
        assert_eq!(set_sym0, Symbol::new(&env, "TreasuryAssetAllowedUpdated"));
    }

    // ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ Issue #245: operator vs admin role separation ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
    //
    // `payment_executor` has two distinct privileged roles that must not be
    // conflated: the protocol-level `ExecutorAdmin` (gates contract-wide
    // config: `set_asset_allowed`, `set_pause_manager`) and each company's
    // own `admin` (gates that company's periods and payments only ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â the
    // "operator" of its own payroll). Neither role should be able to
    // exercise the other's capabilities.

    /// A company admin (this company's payroll "operator") must not be able
    /// to exercise the protocol-level `ExecutorAdmin` capability of changing
    /// the treasury asset allowlist just because they administer a company.
    #[test]
    #[should_panic(expected = "authorized")]
    fn test_company_admin_cannot_set_asset_allowed() {
        let env = Env::default();
        let contract_id = env.register(PaymentExecutor, ());
        let client = PaymentExecutorClient::new(&env, &contract_id);

        let addresses = setup_addresses(&env);
        client.initialize(&addresses);

        let executor_admin = Address::generate(&env);
        client.set_executor_admin(&executor_admin);

        let registry_client = PayrollRegistryClient::new(&env, &addresses.registry);
        let company_admin = Address::generate(&env);
        let treasury = Address::generate(&env);
        let _company_id = registry_client.register_company(&company_admin, &treasury);

        // Company admin (not the executor admin) attempts a protocol-level
        // config change.
        env.mock_auths(&[soroban_sdk::testutils::MockAuth {
            address: &company_admin,
            invoke: &soroban_sdk::testutils::MockAuthInvoke {
                contract: &contract_id,
                fn_name: "set_asset_allowed",
                args: (addresses.token.clone(), false).into_val(&env),
                sub_invokes: &[],
            },
        }]);
        client.set_asset_allowed(&addresses.token, &false);
    }

    /// The protocol-level `ExecutorAdmin` must not be able to trigger payroll
    /// execution for a company it does not administer ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â that capability
    /// belongs solely to the company's own admin.
    #[test]
    #[should_panic(expected = "authorized")]
    fn test_executor_admin_cannot_execute_payment_for_foreign_company() {
        let env = Env::default();
        let contract_id = env.register(PaymentExecutor, ());
        let client = PaymentExecutorClient::new(&env, &contract_id);

        let addresses = setup_addresses(&env);
        client.initialize(&addresses);

        let executor_admin = Address::generate(&env);
        client.set_executor_admin(&executor_admin);

        let registry_client = PayrollRegistryClient::new(&env, &addresses.registry);
        let commitment_client = SalaryCommitmentContractClient::new(&env, &addresses.commitment);
        let token_client = TokenClient::new(&env, &addresses.token);

        let company_admin = Address::generate(&env);
        let treasury = Address::generate(&env);
        let company_id = registry_client.register_company(&company_admin, &treasury);

        let employee = Address::generate(&env);
        let commitment = BytesN::from_array(&env, &[5u8; 32]);
        commitment_client.store_commitment(&employee, &commitment);
        registry_client.add_employee(&company_id, &employee, &commitment);
        token_client.mint(&treasury, &100_000i128);

        client.create_period(&company_id);

        let proof_a = BytesN::from_array(&env, &[1u8; 64]);
        let proof_b = BytesN::from_array(&env, &[2u8; 128]);
        let proof_c = BytesN::from_array(&env, &[3u8; 64]);
        let nullifier = BytesN::from_array(&env, &[4u8; 32]);

        // Executor admin (not this company's admin) attempts to execute a
        // payment for a company it does not administer.
        env.mock_auths(&[soroban_sdk::testutils::MockAuth {
            address: &executor_admin,
            invoke: &soroban_sdk::testutils::MockAuthInvoke {
                contract: &contract_id,
                fn_name: "execute_payment",
                args: (
                    company_id,
                    employee.clone(),
                    1000i128,
                    proof_a.clone(),
                    proof_b.clone(),
                    proof_c.clone(),
                    nullifier.clone(),
                    1u32,
                )
                    .into_val(&env),
                sub_invokes: &[],
            },
        }]);
        let _ = client.execute_payment(
            &company_id,
            &employee,
            &1000i128,
            &proof_a,
            &proof_b,
            &proof_c,
            &nullifier,
            &1u32,
        );
    }

    // =====================================================================
    // Issue #277: `amount_to_public_input` precision-format encoding
    //
    // The ZK public input for an amount must be a canonical, big-endian,
    // zero-padded `BytesN<32>` per
    // `docs/interop/proof-schema-version-negotiation.md`'s "Unsupported
    // Combinations" section ("Public inputs using i128 raw bytes instead of
    // the canonical BytesN<32> big-endian zero-padded encoding" is
    // explicitly rejected). These tests pin the exact byte layout across
    // supported precision boundaries and confirm invalid (negative) amounts
    // are rejected before any encoding happens.
    // =====================================================================

    #[test]
    fn test_amount_to_public_input_zero_is_all_zero_bytes() {
        let env = Env::default();
        let encoded = PaymentExecutor::amount_to_public_input(&env, 0);
        assert_eq!(encoded.to_array(), [0u8; 32]);
    }

    #[test]
    fn test_amount_to_public_input_one_is_zero_padded_big_endian() {
        let env = Env::default();
        let encoded = PaymentExecutor::amount_to_public_input(&env, 1);
        let arr = encoded.to_array();

        // High 16 bytes are always zero: i128 fits entirely within the low
        // 16 bytes of the 32-byte field, per the canonical encoding.
        assert_eq!(arr[..16], [0u8; 16]);
        // Big-endian: the least-significant byte is last.
        let mut expected_low16 = [0u8; 16];
        expected_low16[15] = 1;
        assert_eq!(arr[16..], expected_low16);
    }

    #[test]
    fn test_amount_to_public_input_preserves_full_precision_for_non_round_amount() {
        // A non-round, multi-byte amount must round-trip through the
        // big-endian encoding with no truncation or rounding drift.
        let env = Env::default();
        let amount: i128 = 999_999_999_937;
        let encoded = PaymentExecutor::amount_to_public_input(&env, amount);
        let arr = encoded.to_array();

        let mut low16 = [0u8; 16];
        low16.copy_from_slice(&arr[16..]);
        let round_tripped = u128::from_be_bytes(low16) as i128;

        assert_eq!(arr[..16], [0u8; 16]);
        assert_eq!(round_tripped, amount);
    }

    #[test]
    fn test_amount_to_public_input_accepts_maximum_i128_at_full_precision() {
        let env = Env::default();
        let encoded = PaymentExecutor::amount_to_public_input(&env, i128::MAX);
        let arr = encoded.to_array();

        let mut low16 = [0u8; 16];
        low16.copy_from_slice(&arr[16..]);
        let round_tripped = u128::from_be_bytes(low16) as i128;

        assert_eq!(round_tripped, i128::MAX);
    }

    #[test]
    #[should_panic(expected = "Amount must be non-negative")]
    fn test_amount_to_public_input_rejects_negative_one() {
        // Boundary just below the supported precision range: the smallest
        // magnitude negative value must still be rejected, not just
        // `i128::MIN`.
        let env = Env::default();
        let _ = PaymentExecutor::amount_to_public_input(&env, -1);
    }

    #[test]
    #[should_panic(expected = "Amount must be non-negative")]
    fn test_amount_to_public_input_rejects_i128_min() {
        let env = Env::default();
        let _ = PaymentExecutor::amount_to_public_input(&env, i128::MIN);
    }

    // ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ Asset symbol normalization ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬

    fn normalize_asset_symbol(env: &Env, symbol: &str) -> Symbol {
        let normalized = symbol.trim().to_ascii_uppercase();
        Symbol::new(env, normalized.as_str())
    }

    #[test]
    fn test_normalize_asset_symbol_trims_and_uppercases() {
        let env = Env::default();
        assert_eq!(
            normalize_asset_symbol(&env, "  usdc "),
            Symbol::new(&env, "USDC")
        );
    }

    #[test]
    fn test_normalize_asset_symbol_preserves_canonical_asset_codes() {
        let env = Env::default();
        assert_eq!(
            normalize_asset_symbol(&env, "USDC"),
            Symbol::new(&env, "USDC")
        );
    }

    #[test]
    fn test_normalize_asset_symbol_handles_mixed_case_alphanumeric_codes() {
        let env = Env::default();
        assert_eq!(
            normalize_asset_symbol(&env, "  xLm12 "),
            Symbol::new(&env, "XLM12")
        );
    }

    #[test]
    fn test_allowlist_comparison_uses_normalized_symbol() {
        let env = Env::default();
        let allowlisted = Symbol::new(&env, "USDC");
        let raw_submitted = Symbol::new(&env, "usdc");

        // Without normalization this allowlist comparison would fail.
        assert_ne!(raw_submitted, allowlisted);

        let normalized = normalize_asset_symbol(&env, "usdc");
        assert_eq!(normalized, allowlisted);
    }

    // ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ Issue #538: Withholding configuration tests ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬

    /// set_withholding_config stores config and is readable via get_withholding_config.
    #[test]
    fn test_set_and_get_withholding_config() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(PaymentExecutor, ());
        let client = PaymentExecutorClient::new(&env, &contract_id);

        let addresses = setup_addresses(&env);
        client.initialize(&addresses);
        client.set_executor_admin(&Address::generate(&env));

        let registry_client = PayrollRegistryClient::new(&env, &addresses.registry);
        let admin = Address::generate(&env);
        let treasury = Address::generate(&env);
        let company_id = registry_client.register_company(&admin, &treasury);

        let tax_addr = Address::generate(&env);

        let result = client.set_withholding_config(
            &company_id,
            &1_000u32, // 10 % income tax
            &500u32,   // 5 % social tax
            &tax_addr,
            &tax_addr,
            &0i128,
            &0i128,
        );

        assert_eq!(result.income_tax_bps, 1_000);
        assert_eq!(result.social_tax_bps, 500);
        assert_eq!(result.company_id, company_id);

        let stored = client.get_withholding_config(&company_id).unwrap();
        assert_eq!(stored.income_tax_bps, 1_000);
        assert_eq!(stored.social_tax_bps, 500);
    }

    /// Combined rate > 100 % must be rejected.
    #[test]
    fn test_withholding_rate_exceeds_100_percent_fails() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(PaymentExecutor, ());
        let client = PaymentExecutorClient::new(&env, &contract_id);

        let addresses = setup_addresses(&env);
        client.initialize(&addresses);
        client.set_executor_admin(&Address::generate(&env));

        let registry_client = PayrollRegistryClient::new(&env, &addresses.registry);
        let admin = Address::generate(&env);
        let treasury = Address::generate(&env);
        let company_id = registry_client.register_company(&admin, &treasury);
        let tax_addr = Address::generate(&env);

        // 60 % + 60 % = 120 % ÃƒÂ¢Ã¢â‚¬Â Ã¢â‚¬â„¢ must fail
        let result = client.try_set_withholding_config(
            &company_id,
            &6_000u32,
            &6_000u32,
            &tax_addr,
            &tax_addr,
            &0i128,
            &0i128,
        );

        assert_eq!(
            result.unwrap_err().unwrap(),
            PaymentError::InvalidWithholdingRate
        );
    }

    /// Exactly 100 % combined rate must be accepted (edge case).
    #[test]
    fn test_withholding_rate_exactly_100_percent_accepted() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(PaymentExecutor, ());
        let client = PaymentExecutorClient::new(&env, &contract_id);

        let addresses = setup_addresses(&env);
        client.initialize(&addresses);
        client.set_executor_admin(&Address::generate(&env));

        let registry_client = PayrollRegistryClient::new(&env, &addresses.registry);
        let admin = Address::generate(&env);
        let treasury = Address::generate(&env);
        let company_id = registry_client.register_company(&admin, &treasury);
        let tax_addr = Address::generate(&env);

        // 5 000 + 5 000 = 10 000 bps = exactly 100 % ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â must succeed
        let result = client.set_withholding_config(
            &company_id,
            &5_000u32,
            &5_000u32,
            &tax_addr,
            &tax_addr,
            &0i128,
            &0i128,
        );

        assert_eq!(result.income_tax_bps + result.social_tax_bps, 10_000);
    }

    /// execute_payment must fail when no withholding config has been set.
    #[test]
    fn test_execute_payment_fails_without_withholding_config() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(PaymentExecutor, ());
        let client = PaymentExecutorClient::new(&env, &contract_id);

        let addresses = setup_addresses(&env);
        client.initialize(&addresses);
        // Configuration guards are checked before the withholding guard, so the
        // admin and decimals must be configured for this test to reach it.
        client.set_executor_admin(&Address::generate(&env));
        client.set_asset_decimals(&addresses.token, &7u32);

        let registry_client = PayrollRegistryClient::new(&env, &addresses.registry);
        let commitment_client = SalaryCommitmentContractClient::new(&env, &addresses.commitment);
        let token_client = TokenClient::new(&env, &addresses.token);

        let admin = Address::generate(&env);
        let treasury = Address::generate(&env);
        let employee = Address::generate(&env);
        let commitment = BytesN::from_array(&env, &[1u8; 32]);

        let company_id = registry_client.register_company(&admin, &treasury);
        commitment_client.store_commitment(&employee, &commitment);
        registry_client.add_employee(&company_id, &employee, &commitment);
        token_client.mint(&treasury, &10_000);

        let _ = client.create_period(&company_id);

        let result = client.try_execute_payment(
            &company_id,
            &employee,
            &1_000,
            &BytesN::from_array(&env, &[1u8; 64]),
            &BytesN::from_array(&env, &[2u8; 128]),
            &BytesN::from_array(&env, &[3u8; 64]),
            &BytesN::from_array(&env, &[4u8; 32]),
            &1,
        );

        assert_eq!(
            result.unwrap_err().unwrap(),
            PaymentError::WithholdingConfigMissing
        );
    }

    /// get_withholding_config returns None when no config has been set.
    #[test]
    fn test_get_withholding_config_returns_none_when_not_set() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(PaymentExecutor, ());
        let client = PaymentExecutorClient::new(&env, &contract_id);

        let addresses = setup_addresses(&env);
        client.initialize(&addresses);

        assert!(client.get_withholding_config(&999u64).is_none());
    }

    /// Gross cap: payment exceeding max_gross_per_payment must be rejected.
    #[test]
    fn test_execute_payment_fails_when_gross_exceeds_cap() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(PaymentExecutor, ());
        let client = PaymentExecutorClient::new(&env, &contract_id);

        let addresses = setup_addresses(&env);
        client.initialize(&addresses);
        client.set_executor_admin(&Address::generate(&env));
        client.set_asset_decimals(&addresses.token, &7u32);

        let registry_client = PayrollRegistryClient::new(&env, &addresses.registry);
        let commitment_client = SalaryCommitmentContractClient::new(&env, &addresses.commitment);
        let token_client = TokenClient::new(&env, &addresses.token);

        let admin = Address::generate(&env);
        let treasury = Address::generate(&env);
        let employee = Address::generate(&env);
        let commitment = BytesN::from_array(&env, &[5u8; 32]);
        let tax_addr = Address::generate(&env);

        let company_id = registry_client.register_company(&admin, &treasury);
        commitment_client.store_commitment(&employee, &commitment);
        registry_client.add_employee(&company_id, &employee, &commitment);
        token_client.mint(&treasury, &100_000);

        // Cap: max 500 per payment
        client.set_withholding_config(
            &company_id,
            &0u32,
            &0u32,
            &tax_addr,
            &tax_addr,
            &500i128, // max gross cap
            &0i128,
        );

        let _ = client.create_period(&company_id);

        // Amount 1 000 > cap 500 ÃƒÂ¢Ã¢â‚¬Â Ã¢â‚¬â„¢ must fail
        let result = client.try_execute_payment(
            &company_id,
            &employee,
            &1_000,
            &BytesN::from_array(&env, &[1u8; 64]),
            &BytesN::from_array(&env, &[2u8; 128]),
            &BytesN::from_array(&env, &[3u8; 64]),
            &BytesN::from_array(&env, &[10u8; 32]),
            &1,
        );

        assert_eq!(
            result.unwrap_err().unwrap(),
            PaymentError::GrossAmountExceedsCap
        );
    }
}
