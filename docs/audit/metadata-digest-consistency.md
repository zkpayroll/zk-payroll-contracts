# Metadata Digest Consistency

Contract metadata digests are the on-chain anchor for off-chain payroll records. This document describes how digests are created, updated, referenced by audits, and checked during settlement, and what integrators must do to keep them consistent.

## Digest Definition

The canonical input is `PayrollMetadataPreimage`:

| Field | Type | Meaning |
| --- | --- | --- |
| `schema_version` | `u32` | Version of the metadata schema. |
| `period` | `Symbol` | Payroll period label. |
| `company_id` | `BytesN<32>` | Opaque company identifier. |
| `employee_batch_hash` | `BytesN<32>` | Digest of the canonical employee-batch data. |
| `commitment_root` | `BytesN<32>` | Root digest of the associated commitment references. |

`compute_payroll_metadata_hash` hashes the bytes
`"zk-payroll-metadata-v1" || XDR(PayrollMetadataPreimage)` with SHA-256. XDR
fixes field ordering and encoding; the domain separator prevents this digest
from being confused with hashes used by other payroll features. SDKs should
construct this contract type and call the helper rather than concatenating
fields or selecting a separate serialization.

## Creation Path

1. The caller builds a `PayrollMetadataPreimage` using the canonical field values.
2. The caller invokes `commit_payroll_metadata`, which computes and pre-commits
   the digest in one call. `compute_payroll_metadata_hash` is available for
   read-only client-side verification.
3. The caller binds the committed digest to the run with `set_run_metadata`.

A caller can recompute the digest on-chain or off-chain from the same
`PayrollMetadataPreimage`. The preimage remains off-chain; only the digest is
stored, so sensitive payroll records are not exposed.

## Update Path

Metadata is bound through the pre-commit flow:

1. Construct the canonical preimage.
2. Call `commit_payroll_metadata` to hash and pre-commit it.
3. Bind it to the payroll run with `set_run_metadata`.

The commit is one-time-use and cannot be rebound. The previous digest is not
retained by the contract; integrators that need a history of metadata versions
must record the digest history off-chain and include it in audit materials.

## Audit References

Audit records reference the digest that was effective at the time of the audited action. Because the contract only stores the current digest, an audit of a past action must reference the digest recorded at that time, not the digest currently stored. Audit records that reference the current digest for a past action are inconsistent and will fail verification when the metadata has since changed.

## Settlement Checks

Settlement verifies that the digest supplied by the settlement caller matches the digest stored for the payroll. If the digests match, settlement proceeds. If they do not match, settlement fails with a metadata digest mismatch error and no funds are moved.

The failure is deterministic: the same payroll and the same wrong digest always produce the same rejection, and a correct digest always passes the check. This allows integrators to retry settlement with the correct digest without changing any on-chain state.

## Consistent Cases

A metadata digest is consistent when the bytes used to compute it are the same bytes that were stored or referenced. Tests must confirm:

- A payroll created with a digest accepts the same digest at settlement.
- An update that sets a new digest accepts that new digest at settlement.
- An audit record that references the digest effective at the audited action verifies successfully.
- Repeated computation of the digest from the same metadata yields the same value.

## Mismatched Cases

A test must confirm that mismatched digests fail predictably:

- Settlement with a digest different from the stored digest fails and moves no funds.
- Settlement with a digest from a previous metadata version fails after an update.
- An audit record that references a superseded digest for a current action fails verification.
- A digest computed from non-canonical metadata bytes does not match the canonical digest.

## Integrator Expectations

Integrators must:

1. Serialize metadata in the canonical form before computing a digest.
2. Persist the canonical metadata bytes alongside every digest they submit.
3. Record the digest history so audits can reference the digest effective at the audited action.
4. Supply the currently stored digest when calling settlement.
5. Treat a metadata digest mismatch as a retryable error only after correcting the digest or the metadata, never by retrying the same wrong digest.

## Test Locations

Digest consistency tests live under `tests/metadata/`. Contract side digest storage and comparison logic live under `contracts/**`. This document is the audit reference for the expected behavior exercised by those tests.
