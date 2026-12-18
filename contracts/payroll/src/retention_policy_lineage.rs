//! Retention policy revision lineage (#1069).
//!
//! Every change to the retention policy is recorded as a numbered revision
//! that names the revision it replaced:
//!
//! ```text
//! revision 1 (parent 0) -> revision 2 (parent 1) -> ... -> head
//! ```
//!
//! Revision `0` is the implicit baseline: the policy written at
//! initialization, before any lineage existed. It has no stored record.
//!
//! # Invariants
//!
//! - **Linear history.** Revision `n` always has parent `n - 1`. Revisions are
//!   never skipped, reordered, or rewritten.
//! - **Optimistic concurrency.** A strict revision
//!   (`revise_retention_policy`) must name the current head as its expected
//!   parent. A change prepared against an older head is rejected as stale
//!   instead of silently overwriting a policy the author never saw.
//! - **Every revision changes the policy.** Re-submitting the current policy
//!   is rejected by the strict path and is a no-op for the legacy setter.
//! - **Monotonic time.** A revision is never recorded before its parent.
//! - **No drift.** The head revision's `policy_ref` must equal the hash of the
//!   policy actually stored. A mismatch means the policy was written outside
//!   the lineage.
//!
//! # Privacy
//!
//! Records hold only revision numbers, a timestamp, and `policy_ref`, the
//! sha256 of the policy's XDR encoding (the same reference the config audit
//! ledger uses). Errors are unit-only codes with fixed messages.

use soroban_sdk::{contracterror, contracttype, BytesN, Env};

/// Most links one `verify_lineage` call will walk.
pub const MAX_LINEAGE_PAGE: u32 = 50;

/// Storage keys for the retention policy lineage.
///
/// Kept apart from `DataKey`, which is past the Soroban contract-spec ceiling
/// for enum cases.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RetentionLineageKey {
    /// Current head revision number. Absent means `0` (baseline only).
    Head,
    /// Record for one revision (`>= 1`).
    Revision(u32),
}

/// One recorded retention policy revision.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetentionPolicyRevision {
    /// This revision's number, starting at 1.
    pub revision: u32,
    /// Revision this one replaced; always `revision - 1`.
    pub parent_revision: u32,
    /// sha256 of the policy's XDR encoding.
    pub policy_ref: BytesN<32>,
    /// Ledger timestamp at which the revision was recorded.
    pub recorded_at: u64,
}

/// Why a retention policy revision or lineage check was rejected (#1069).
///
/// Codes are append-only in the 10690–10699 range.
#[contracterror]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum RetentionLineageError {
    /// The expected parent is not the current head. Re-read the head and
    /// rebase the change on it.
    StaleParentRevision = 10690,
    /// The submitted policy is identical to the current one.
    UnchangedPolicy = 10691,
    /// The revision counter cannot be advanced further.
    RevisionOverflow = 10692,
    /// A revision in the walked range has no stored record.
    MissingRevision = 10693,
    /// A revision does not link to its parent (wrong parent number, out of
    /// order timestamps, or no policy change between them).
    BrokenLineage = 10694,
    /// The head revision does not match the stored policy.
    PolicyDrift = 10695,
    /// The requested range is empty, above the head, or larger than
    /// [`MAX_LINEAGE_PAGE`].
    InvalidRange = 10696,
    /// The caller is not the configured payroll admin.
    Unauthorized = 10697,
    /// Payroll has not been initialized.
    NotInitialized = 10698,
}

impl RetentionLineageError {
    /// Fixed, data-free message for logs and SDKs.
    pub fn message(self) -> &'static str {
        match self {
            Self::StaleParentRevision => {
                "Stale retention policy revision: rebase the change on the current head"
            }
            Self::UnchangedPolicy => "Retention policy unchanged: nothing to revise",
            Self::RevisionOverflow => "Retention policy revision counter exhausted",
            Self::MissingRevision => "Retention policy revision record missing",
            Self::BrokenLineage => "Retention policy revision does not link to its parent",
            Self::PolicyDrift => "Stored retention policy does not match the head revision",
            Self::InvalidRange => "Invalid retention policy lineage range",
            Self::Unauthorized => "Unauthorized",
            Self::NotInitialized => "Not initialized",
        }
    }
}

/// Current head revision; `0` while only the baseline policy exists.
pub fn head_revision(e: &Env) -> u32 {
    e.storage()
        .persistent()
        .get(&RetentionLineageKey::Head)
        .unwrap_or(0)
}

/// Stored record for `revision`, if any.
pub fn get_revision(e: &Env, revision: u32) -> Option<RetentionPolicyRevision> {
    if revision == 0 {
        return None;
    }
    e.storage()
        .persistent()
        .get(&RetentionLineageKey::Revision(revision))
}

/// Decide whether a new revision may be appended, without writing anything.
///
/// Returns the number the new revision will get.
pub fn check_append(
    head: u32,
    expected_parent: u32,
    current_policy_ref: &BytesN<32>,
    new_policy_ref: &BytesN<32>,
) -> Result<u32, RetentionLineageError> {
    if expected_parent != head {
        return Err(RetentionLineageError::StaleParentRevision);
    }
    if new_policy_ref == current_policy_ref {
        return Err(RetentionLineageError::UnchangedPolicy);
    }
    head.checked_add(1)
        .ok_or(RetentionLineageError::RevisionOverflow)
}

/// Check that `child` correctly links to `parent`.
///
/// `parent` is `None` only when `child` is revision 1, whose parent is the
/// unrecorded baseline.
pub fn validate_link(
    child: &RetentionPolicyRevision,
    parent: Option<&RetentionPolicyRevision>,
) -> Result<(), RetentionLineageError> {
    if child.revision == 0 || child.parent_revision != child.revision - 1 {
        return Err(RetentionLineageError::BrokenLineage);
    }
    match parent {
        None if child.parent_revision == 0 => Ok(()),
        None => Err(RetentionLineageError::MissingRevision),
        Some(parent) => {
            if parent.revision != child.parent_revision
                || parent.recorded_at > child.recorded_at
                || parent.policy_ref == child.policy_ref
            {
                Err(RetentionLineageError::BrokenLineage)
            } else {
                Ok(())
            }
        }
    }
}

/// Append a revision on top of `expected_parent` and emit
/// `("payroll", "retention_policy_revised")`.
///
/// Call after the new policy has been stored. Writes nothing on error.
pub fn append_revision(
    e: &Env,
    expected_parent: u32,
    current_policy_ref: &BytesN<32>,
    new_policy_ref: &BytesN<32>,
) -> Result<RetentionPolicyRevision, RetentionLineageError> {
    let head = head_revision(e);
    let revision = check_append(head, expected_parent, current_policy_ref, new_policy_ref)?;
    let record = RetentionPolicyRevision {
        revision,
        parent_revision: head,
        policy_ref: new_policy_ref.clone(),
        recorded_at: e.ledger().timestamp(),
    };
    validate_link(&record, get_revision(e, head).as_ref())?;
    e.storage()
        .persistent()
        .set(&RetentionLineageKey::Revision(revision), &record);
    e.storage()
        .persistent()
        .set(&RetentionLineageKey::Head, &revision);
    payroll_events::emit_retention_policy_revised(e, revision, head);
    Ok(record)
}

/// Verify up to `limit` links walking down from `from_revision`.
///
/// When `from_revision` is the head, the head is also checked against
/// `stored_policy_ref` to detect drift. Returns the number of links verified;
/// `0` when only the baseline exists. Read-only.
pub fn verify_lineage(
    e: &Env,
    stored_policy_ref: &BytesN<32>,
    from_revision: u32,
    limit: u32,
) -> Result<u32, RetentionLineageError> {
    let head = head_revision(e);
    if head == 0 && from_revision == 0 {
        return Ok(0);
    }
    if from_revision == 0 || from_revision > head || limit == 0 || limit > MAX_LINEAGE_PAGE {
        return Err(RetentionLineageError::InvalidRange);
    }

    let mut child = get_revision(e, from_revision).ok_or(RetentionLineageError::MissingRevision)?;
    if from_revision == head && child.policy_ref != *stored_policy_ref {
        return Err(RetentionLineageError::PolicyDrift);
    }

    let mut verified = 0u32;
    while verified < limit {
        let parent = if child.parent_revision == 0 {
            None
        } else {
            Some(
                get_revision(e, child.parent_revision)
                    .ok_or(RetentionLineageError::MissingRevision)?,
            )
        };
        validate_link(&child, parent.as_ref())?;
        verified += 1;
        match parent {
            Some(parent) => child = parent,
            None => break,
        }
    }
    Ok(verified)
}
