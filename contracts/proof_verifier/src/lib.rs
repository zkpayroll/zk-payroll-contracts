#![no_std]
#![allow(deprecated)]

use soroban_sdk::{contract, contracterror, contractimpl, contracttype, Bytes, BytesN, Env, Vec};

/// # Proof Input Validation Invariants
///
/// All proof verification in this module enforces the following invariants:
///
/// ## 1. **Public Input Count Must Match Verification Key**
///    - The number of public inputs plus one must equal `vk.ic.len()`
///    - Format: `public_inputs.len() + 1 == vk.ic.len()`
///    - Violation Result: `verify()` returns `false` (format rejection, not cryptographic)
///    - Rationale: Groth16 verification requires exact positional alignment with IC vector
///
/// ## 2. **Proof Digest Binding (Reference Mode Only)**
///    - When using `verify_with_reference()`, the proof bytes must exactly match the digest stored at registration
///    - Format: `sha256(proof) == reference.proof_hash`
///    - Violation Result: `verify_with_reference()` returns `false`
///    - Rationale: Prevents replay and proof mutation attacks; each reference authorizes specific proof material
///
/// ## 3. **Reference Expiry Window**
///    - A reference is valid from registration through `expires_at_ledger` (inclusive)
///    - Invalid from `expires_at_ledger + 1` onward
///    - Format: `ledger.sequence() <= reference.expires_at_ledger` for validity
///    - Violation Result: `verify_with_reference()` returns `false`
///    - Rationale: Enforces mandatory proof lifetime cap (~30 days); prevents indefinite authorization
///
/// ## 4. **Reference Revocation**
///    - A revoked reference may never authorize verification, regardless of expiry status
///    - Format: `reference.revoked == false` required for any verification
///    - Violation Result: `verify_with_reference()` returns `false`
///    - Rationale: Allows immediate cancellation of compromised or mistaken authorizations
///
/// ## 5. **No Private Data Exposure**
///    - Error messages must not leak employee identities, salary amounts, or raw proof material
///    - All rejection codes are generic (e.g., `ReferenceExpired`, `ReferenceRevoked`, `ProofMismatch`)
///    - Rationale: Preserves privacy in payroll contexts; operators can correlate events internally via audit logs
///
/// These invariants are enforced across all public entry points:
/// - `verify()` / `verify_payment_proof()`: inputs 1, 5
/// - `verify_with_reference()`: inputs 1-5
/// - `register_proof_reference()`: input 3 (TTL cap checked via `MAX_REFERENCE_TTL_LEDGERS`)
///
/// `validate_proof_inputs()` exposes the structural checks as typed
/// [`ProofError`] values without performing verification. Its error variants
/// are stable integers and never include proof bytes, public inputs, employee
/// identities, or salary amounts. The `verify*` entry points call the same
/// validation path and return `false` on rejection.

/// Groth16 proof components (G1 A, G2 B, G1 C) for BN254.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Groth16Proof {
    pub a: BytesN<64>,
    pub b: BytesN<128>,
    pub c: BytesN<64>,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationKey {
    pub alpha: BytesN<64>,
    pub beta: BytesN<128>,
    pub gamma: BytesN<128>,
    pub delta: BytesN<128>,
    pub ic: Vec<BytesN<64>>,
}

/// A registered reference to a specific proof, carrying an explicit expiry.
///
/// Issue #251: proof references authorize payroll actions and audit access,
/// so they must never remain usable past their expiration ledger. Following
/// the `audit_module` convention, a reference is valid while
/// `current_ledger_sequence <= expires_at_ledger` and it has not been
/// revoked.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofReference {
    /// SHA-256 of the exact proof bytes this reference authorizes. The
    /// digest is computed on-chain at registration so a reference can never
    /// be replayed against different proof material.
    pub proof_hash: BytesN<32>,
    pub registered_at_ledger: u32,
    /// First ledger sequence at which the reference is no longer usable.
    pub expires_at_ledger: u32,
    pub revoked: bool,
}

#[contracterror]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum ProofError {
    NotInitialized = 1,
    AlreadyInitialized = 2,
    ReferenceAlreadyExists = 3,
    ReferenceNotFound = 4,
    ReferenceExpired = 5,
    ReferenceRevoked = 6,
    InvalidExpiry = 7,
    ExpiryBeyondCap = 8,
    ProofMismatch = 9,
    /// The public input vector does not have the length the stored
    /// verification key expects (`vk.ic.len() - 1`) (issue #821). This means
    /// the proof was built for a different circuit or schema version, not
    /// that the proof itself is invalid. The error carries no input values.
    InvalidPublicInputLength = 10,
    /// Public input count does not match the active verification key.
    InvalidPublicInputCount = 10,
    /// No verification key has been registered in this verifier instance.
    VerifierNotInitialized = 11,
}

#[contracttype]
pub enum DataKey {
    VerificationKey,
    Admin,
    ProofReference(BytesN<32>),
}

/// Upper bound for a reference lifetime (~30 days of ledgers at 5s each).
/// Prevents an operator mistake from creating effectively eternal proofs.
pub const MAX_REFERENCE_TTL_LEDGERS: u32 = 518_400;

#[contract]
pub struct ProofVerifier;

#[contractimpl]
impl ProofVerifier {
    pub fn init_verifier_admin(env: Env, admin: soroban_sdk::Address) {
        if env.storage().persistent().has(&DataKey::Admin) {
            panic!("Already initialized");
        }
        env.storage().persistent().set(&DataKey::Admin, &admin);
    }

    pub fn get_verifier_admin(env: Env) -> soroban_sdk::Address {
        env.storage()
            .persistent()
            .get(&DataKey::Admin)
            .expect("Not initialized")
    }

    pub fn initialize_verifier(env: Env, vk: VerificationKey) {
        Self::require_admin(&env);

        if env.storage().persistent().has(&DataKey::VerificationKey) {
            panic!("Verifier already initialized");
        }
        env.storage()
            .persistent()
            .set(&DataKey::VerificationKey, &vk);
    }

    pub fn get_verification_key(env: Env) -> VerificationKey {
        env.storage()
            .persistent()
            .get(&DataKey::VerificationKey)
            .expect("Verifier not initialized")
    }

    /// Validate structural proof inputs without running verification.
    ///
    /// Returns a stable, privacy-safe error for an uninitialized verifier or
    /// a public input count that does not match the active verification key.
    /// No proof material, public input values, employee identities, or salary
    /// amounts are included in the error.
    pub fn validate_proof_inputs(
        env: Env,
        public_inputs: Vec<BytesN<32>>,
    ) -> Result<(), ProofError> {
        Self::validated_vk(&env, &public_inputs).map(|_| ())
    }

    pub fn verify(env: Env, proof: Groth16Proof, public_inputs: Vec<BytesN<32>>) -> bool {
        let proof_bytes = Self::pack_groth16_proof(&env, &proof);
        Self::verify_payment_proof(env, proof_bytes, public_inputs)
    }

    pub fn verify_payment_proof(
        env: Env,
        proof: BytesN<256>,
        public_inputs: Vec<BytesN<32>>,
    ) -> bool {
        let vk: VerificationKey = env
            .storage()
            .persistent()
            .get(&DataKey::VerificationKey)
            .expect("Verifier not initialized");

        // Same rule as `validate_public_inputs`; the bool API keeps returning
        // `false` (never panics) on a length mismatch.
        if Self::check_public_input_len(&vk, &public_inputs).is_err() {
            return false;
        }
        let vk = match Self::validated_vk(&env, &public_inputs) {
            Ok(vk) => vk,
            Err(_) => return false,
        };

        Self::simulated_verify_groth16(&env, &vk, proof, public_inputs)
    }

    /// Check the public input length against the stored verification key
    /// before verifying a proof (issue #821).
    ///
    /// A Groth16 verification key has one `IC` point per public input plus
    /// the constant term `IC[0]`, so exactly `vk.ic.len() - 1` inputs are
    /// accepted. Returns that count on success.
    ///
    /// Errors:
    /// - [`ProofError::NotInitialized`]: no verification key is stored.
    /// - [`ProofError::InvalidPublicInputLength`]: too few, too many, or no
    ///   inputs. This includes a key with an empty `ic`, which no input
    ///   vector can satisfy.
    ///
    /// Only lengths are compared, and the error carries no input values, so
    /// callers can report why a payment was rejected without exposing
    /// commitments or amounts. `verify` and `verify_payment_proof` apply the
    /// same rule and keep returning `false`.
    pub fn validate_public_inputs(
        env: Env,
        public_inputs: Vec<BytesN<32>>,
    ) -> Result<u32, ProofError> {
        let vk: VerificationKey = env
            .storage()
            .persistent()
            .get(&DataKey::VerificationKey)
            .ok_or(ProofError::NotInitialized)?;
        Self::check_public_input_len(&vk, &public_inputs)
    }

    // ------------------------------------------------------------------
    // Proof reference expiry (issue #251)
    // ------------------------------------------------------------------

    /// Register an expiring reference to `proof`.
    ///
    /// Expiry rules:
    /// - `expires_at_ledger` must be strictly greater than the current
    ///   ledger sequence (`ProofError::InvalidExpiry` otherwise).
    /// - The resulting time-to-live may not exceed
    ///   [`MAX_REFERENCE_TTL_LEDGERS`] (`ProofError::ExpiryBeyondCap`).
    /// - Each `ref_id` can be registered only once
    ///   (`ProofError::ReferenceAlreadyExists`).
    ///
    /// Emits a `ProofRefRegistered` event on success.
    pub fn register_proof_reference(
        env: Env,
        admin: soroban_sdk::Address,
        ref_id: BytesN<32>,
        proof: BytesN<256>,
        expires_at_ledger: u32,
    ) -> Result<ProofReference, ProofError> {
        admin.require_auth();

        if env
            .storage()
            .persistent()
            .has(&DataKey::ProofReference(ref_id.clone()))
        {
            return Err(ProofError::ReferenceAlreadyExists);
        }

        let current = env.ledger().sequence();
        if expires_at_ledger <= current {
            return Err(ProofError::InvalidExpiry);
        }
        if expires_at_ledger.saturating_sub(current) > MAX_REFERENCE_TTL_LEDGERS {
            return Err(ProofError::ExpiryBeyondCap);
        }

        let reference = ProofReference {
            proof_hash: Self::proof_digest(&env, &proof),
            registered_at_ledger: current,
            expires_at_ledger,
            revoked: false,
        };

        env.storage()
            .persistent()
            .set(&DataKey::ProofReference(ref_id.clone()), &reference);

        env.events().publish(
            (soroban_sdk::Symbol::new(&env, "ProofRefRegistered"), ref_id),
            (expires_at_ledger,),
        );

        Ok(reference)
    }

    /// Revoke a reference before its expiry. Revocation is permanent: an
    /// expired-and-then-revoked reference stays rejected either way.
    ///
    /// Emits a `ProofRefRevoked` event on success.
    pub fn revoke_proof_reference(
        env: Env,
        admin: soroban_sdk::Address,
        ref_id: BytesN<32>,
    ) -> Result<(), ProofError> {
        admin.require_auth();

        let key = DataKey::ProofReference(ref_id.clone());
        let mut reference: ProofReference = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(ProofError::ReferenceNotFound)?;
        reference.revoked = true;
        env.storage().persistent().set(&key, &reference);

        env.events().publish(
            (soroban_sdk::Symbol::new(&env, "ProofRefRevoked"), ref_id),
            (),
        );

        Ok(())
    }

    /// Return the stored reference record.
    pub fn get_proof_reference(env: Env, ref_id: BytesN<32>) -> Result<ProofReference, ProofError> {
        env.storage()
            .persistent()
            .get(&DataKey::ProofReference(ref_id))
            .ok_or(ProofError::ReferenceNotFound)
    }

    /// Whether `ref_id` currently authorizes actions: registered, not
    /// revoked, and not yet expired.
    ///
    /// Boundary semantics (matching `audit_module` view keys): a reference
    /// remains usable through the ledger whose sequence equals
    /// `expires_at_ledger`; from `expires_at_ledger + 1` onward it is
    /// expired.
    pub fn is_proof_reference_valid(env: Env, ref_id: BytesN<32>) -> bool {
        match env
            .storage()
            .persistent()
            .get::<DataKey, ProofReference>(&DataKey::ProofReference(ref_id))
        {
            Some(reference) => Self::reference_is_current(&env, &reference).is_ok(),
            None => false,
        }
    }

    /// Verify a proof through its registered reference (issue #251).
    ///
    /// This is the enforcement point for expiry-sensitive consumers: unlike
    /// [`verify_payment_proof`], a missing, expired, or revoked reference —
    /// or proof bytes that differ from the ones the reference was created
    /// for — makes verification fail without authorizing anything.
    ///
    /// Returns `false` (rather than panicking) so cross-contract callers can
    /// treat an unusable reference uniformly as "not authorized".
    pub fn verify_with_reference(
        env: Env,
        ref_id: BytesN<32>,
        proof: BytesN<256>,
        public_inputs: Vec<BytesN<32>>,
    ) -> bool {
        let reference: ProofReference = match env
            .storage()
            .persistent()
            .get(&DataKey::ProofReference(ref_id))
        {
            Some(reference) => reference,
            None => return false,
        };
        if Self::reference_is_current(&env, &reference).is_err() {
            return false;
        }
        if reference.proof_hash != Self::proof_digest(&env, &proof) {
            return false;
        }
        Self::verify_payment_proof(env, proof, public_inputs)
    }

    /// A reference is current while unrevoked and not past its expiry
    /// ledger. Following `audit_module`'s convention, expiry starts at
    /// `sequence() > expires_at_ledger`.
    /// Load the verification key only after structural validation succeeds.
    ///
    /// Keeping this private lets the public validator and the `verify*` entry
    /// points share one persistent storage read per verification.
    fn validated_vk(
        env: &Env,
        public_inputs: &Vec<BytesN<32>>,
    ) -> Result<VerificationKey, ProofError> {
        let vk: VerificationKey = env
            .storage()
            .persistent()
            .get(&DataKey::VerificationKey)
            .ok_or(ProofError::VerifierNotInitialized)?;

        if public_inputs.len().saturating_add(1) != vk.ic.len() {
            return Err(ProofError::InvalidPublicInputCount);
        }

        Ok(vk)
    }

    fn reference_is_current(env: &Env, reference: &ProofReference) -> Result<(), ProofError> {
        if reference.revoked {
            return Err(ProofError::ReferenceRevoked);
        }
        if env.ledger().sequence() > reference.expires_at_ledger {
            return Err(ProofError::ReferenceExpired);
        }
        Ok(())
    }

    /// `inputs.len() + 1 == vk.ic.len()`, computed without overflow.
    fn check_public_input_len(
        vk: &VerificationKey,
        public_inputs: &Vec<BytesN<32>>,
    ) -> Result<u32, ProofError> {
        let len = public_inputs.len();
        if len.checked_add(1) == Some(vk.ic.len()) {
            Ok(len)
        } else {
            Err(ProofError::InvalidPublicInputLength)
        }
    }

    fn proof_digest(env: &Env, proof: &BytesN<256>) -> BytesN<32> {
        env.crypto()
            .sha256(&Bytes::from_array(env, &proof.to_array()))
            .into()
    }

    fn pack_groth16_proof(env: &Env, proof: &Groth16Proof) -> BytesN<256> {
        let mut buf = [0u8; 256];
        buf[..64].copy_from_slice(&proof.a.to_array());
        buf[64..192].copy_from_slice(&proof.b.to_array());
        buf[192..256].copy_from_slice(&proof.c.to_array());
        BytesN::from_array(env, &buf)
    }

    fn simulated_verify_groth16(
        _env: &Env,
        _vk: &VerificationKey,
        _proof: BytesN<256>,
        _public_inputs: Vec<BytesN<32>>,
    ) -> bool {
        true
    }

    fn require_admin(env: &Env) {
        let admin: soroban_sdk::Address = env
            .storage()
            .persistent()
            .get(&DataKey::Admin)
            .expect("Not initialized");
        admin.require_auth();
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod expiry_tests;

#[cfg(test)]
mod input_length_tests;
mod truncated_inputs_tests;
