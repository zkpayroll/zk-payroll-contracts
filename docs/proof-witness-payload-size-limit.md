# Proof Witness Payload Size Limit

The `proof_verifier` contract enforces an upper bound on the size of the
proof witness — the `public_inputs` vector passed to `verify`,
`verify_payment_proof`, `verify_with_reference`, and
`validate_proof_inputs` — before doing any other work on it.

## Why this exists

The contract already rejects a public input count that does not exactly
match the registered verification key (`ProofError::InvalidPublicInputCount`,
`public_inputs.len() + 1 == vk.ic.len()`). That check is necessary but not
sufficient on its own: it only runs *after* the full `public_inputs` vector
has already been received and deserialized, so a caller can still submit a
pathologically large witness vector before it gets rejected. The new size
cap is checked first, rejecting an oversized payload outright rather than
only catching it once its exact length is already known to be wrong.

## How it works

`MAX_PUBLIC_INPUTS` (`64`) bounds `public_inputs.len()` for every entry
point that accepts a witness. It is checked first inside the shared
`validated_vk` helper, before the verifier-initialization check and before
the exact-count check against the active verification key:

```rust
if public_inputs.len() > MAX_PUBLIC_INPUTS {
    return Err(ProofError::PublicInputsTooLarge);
}
```

`64` is set generously above any realistic circuit's public input count —
the contract's own test verification key uses two or three inputs — so no
legitimate proof is ever close to the cap.

## Error reference

| Variant | Code | Returned by |
| --- | --- | --- |
| `PublicInputsTooLarge` | `12` | `validate_proof_inputs`, `verify`, `verify_payment_proof` (as `false`), `verify_with_reference` (as `false`) |

As with every other `ProofError` variant, the error carries no proof bytes,
public input values, employee identities, or salary amounts — only the
stable integer code.

## Related behavior

See the "Proof Input Validation Invariants" doc comment at the top of
`contracts/proof_verifier/src/lib.rs` for the full set of invariants this
contract enforces, including reference expiry and revocation.
