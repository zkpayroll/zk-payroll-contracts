//! Salary commitment uniqueness within a payroll batch (#1173, #1175).
//!
//! The salary commitment contract already rejects binding one commitment
//! value to two employees (#242). This module is the payroll-side guard: a
//! batch is rejected before any proof is verified or any transfer is made if
//! two of its entries resolve to the same commitment, which would otherwise
//! let one salary proof pay out twice (for example through legacy data that
//! predates #242, or a misconfigured commitment contract).
//!
//! Privacy: neither the duplicate commitment, its position, nor the affected
//! employees are reported. The rejection is a stable, data-free message, and
//! the success event `("payroll", "commitment_uniqueness_verified")` carries
//! only `(run_id, checked)`.

use soroban_sdk::{BytesN, Env, Vec};

/// Why a batch failed the commitment uniqueness check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum CommitmentUniquenessError {
    /// Two batch entries resolve to the same salary commitment.
    DuplicateCommitment = 1,
}

impl CommitmentUniquenessError {
    pub fn code(self) -> u32 {
        self as u32
    }

    /// Stable, data-free panic message for contract entrypoints.
    pub fn message(self) -> &'static str {
        match self {
            Self::DuplicateCommitment => {
                "Duplicate salary commitment: each batch entry must use a distinct commitment"
            }
        }
    }
}

/// Return `true` iff any commitment appears more than once.
///
/// Quadratic, which is fine for the contract's batch ceiling of 50 entries.
pub fn has_duplicate_commitment(commitments: &Vec<BytesN<32>>) -> bool {
    let len = commitments.len();
    for i in 0..len {
        let current = commitments.get_unchecked(i);
        for j in (i + 1)..len {
            if commitments.get_unchecked(j) == current {
                return true;
            }
        }
    }
    false
}

/// Require every commitment in `commitments` to be distinct.
///
/// On success emits `("payroll", "commitment_uniqueness_verified")` with
/// `(run_id, checked)`. On failure emits nothing and returns
/// [`CommitmentUniquenessError::DuplicateCommitment`].
pub fn require_unique_commitments(
    e: &Env,
    run_id: u64,
    commitments: &Vec<BytesN<32>>,
) -> Result<(), CommitmentUniquenessError> {
    if has_duplicate_commitment(commitments) {
        return Err(CommitmentUniquenessError::DuplicateCommitment);
    }
    payroll_events::emit_commitment_uniqueness_verified(e, run_id, commitments.len());
    Ok(())
}
