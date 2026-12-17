# Contracts Workspace

This directory contains every Soroban WASM contract in the ZK Payroll suite, plus
shared crates (`events`, `shared_errors`) and integration tests. Use this guide
when setting up a local environment, running contract tests, or preparing a
testnet/mainnet deployment.

## Contract crates

| Crate | Purpose |
|-------|---------|
| `payroll_registry` | Company registration and employee roster |
| `salary_commitment` | Poseidon salary commitments and nullifiers |
| `proof_verifier` | On-chain Groth16 verification |
| `payment_executor` | Private payment execution with withholding validation |
| `payroll` | Payroll run lifecycle and treasury |
| `pause_manager` | Global pause / unpause control |
| `audit_module` | Compliance and selective disclosure |
| `events` | Shared `emit_*` helpers for stable event shapes |
| `integration_tests` | Cross-contract end-to-end tests |

Build all WASM artifacts from the repository root:

```bash
stellar contract build
```

---

## Environment variables

Soroban contracts themselves do **not** read process environment variables at
runtime — configuration is passed through contract initialization and storage.
The variables below are used by **local tooling, shell scripts, and CI** when
building, testing, and deploying.

### Deployment and CLI operations

Set these in your shell before running deploy, invoke, or verification commands.
Names follow [docs/deployment.md](../docs/deployment.md),
[docs/deployment-verification.md](../docs/deployment-verification.md), and
[scripts/demo.sh](../scripts/demo.sh).

| Variable | Required | Example | Purpose |
|----------|----------|---------|---------|
| `NETWORK` | Yes (deploy/invoke) | `testnet` | Target Stellar network name registered in the CLI |
| `SOURCE` | Yes (deploy/invoke) | `admin` | Local signing identity name (`stellar keys ls`) |
| `TOKEN_ID` | After token deploy | `C…` | Soroban token contract ID |
| `REGISTRY_ID` | After registry deploy | `C…` | `payroll_registry` contract ID |
| `COMMITMENT_ID` | After commitment deploy | `C…` | `salary_commitment` contract ID |
| `VERIFIER_ID` | After verifier deploy | `C…` | `proof_verifier` contract ID |
| `PAUSE_ID` | After pause manager deploy | `C…` | `pause_manager` contract ID |
| `EXECUTOR_ID` | After executor deploy | `C…` | `payment_executor` contract ID |
| `PAYROLL_ID` | After payroll deploy | `C…` | `payroll` contract ID |
| `AUDIT_ID` | After audit deploy | `C…` | `audit_module` contract ID |
| `COMPANY_ID` | After company registration | `0` | Numeric company ID returned by `register_company` |

Minimal export example:

```bash
export NETWORK=testnet
export SOURCE=admin
export REGISTRY_ID=<REGISTRY_CONTRACT_ID>
export COMMITMENT_ID=<COMMITMENT_CONTRACT_ID>
export COMPANY_ID=0
```

Confirm you are on the intended network before sending transactions:

```bash
echo "Deploying to: $NETWORK"
stellar network ls
```

### Local development and testing

| Variable | Required | Example | Purpose |
|----------|----------|---------|---------|
| `RUST_BACKTRACE` | No | `1` | Print full Rust backtraces when a test panics or traps |
| `CARGO_MANIFEST_DIR` | No (set by Cargo) | — | Cargo sets this automatically; integration proof helpers use it to locate `circuits/generate_proof.js` |

Enable backtraces when debugging contract panics:

```bash
# Linux / macOS
export RUST_BACKTRACE=1
cargo test -p payroll_registry

# Windows PowerShell
$env:RUST_BACKTRACE = "1"
cargo test -p payroll_registry
```

### Demo script (`scripts/demo.sh`)

The demo script generates and exports key material for a testnet walkthrough.
These are **not** required for normal `cargo test` runs.

| Variable | Set by | Purpose |
|----------|--------|---------|
| `ADMIN_SECRET` / `ADMIN_PUBLIC` | `demo.sh` | Admin signing key and address |
| `EMPLOYEE_SECRET` / `EMPLOYEE_PUBLIC` | `demo.sh` | Demo employee key and address |
| `TREASURY_SECRET` / `TREASURY_PUBLIC` | `demo.sh` | Treasury funding key and address |

---

## Local test setup expectations

### Prerequisites

| Requirement | Verify with |
|-------------|---------------|
| Rust 1.74+ with `wasm32-unknown-unknown` | `rustup target add wasm32-unknown-unknown` |
| Stellar / Soroban CLI v21+ | `stellar --version` |
| Node.js 18+ (optional) | `node --version` |

Node.js is **optional** for most unit tests. Integration tests that call
`circuits/generate_proof.js` skip gracefully when Node.js is missing.

### Build WASM before integration tests

Integration tests load compiled `.wasm` files from `target/wasm32-unknown-unknown/release/`.
If those artifacts are missing, tests fail with a “no such file” error.

```bash
stellar contract build
cargo test --workspace
```

### Test tiers

| Tier | Command | What it covers |
|------|---------|----------------|
| Unit / contract | `cargo test -p payroll_registry` | In-memory Soroban host, mocked auth |
| Event schema snapshots | `cargo test -p event_schema_snapshots` | Stable event topic/payload shapes |
| Cancellation / treasury release | `cargo test --locked -p integration_tests --test cancellation_treasury_release` | [Cleanup, release authorization, isolation, and boundaries](../docs/testing/cancellation-treasury-release.md) using in-memory contracts |
| Workspace | `cargo test --workspace` | All crates including migration and access-control suites |

Most contract unit tests call `env.mock_all_auths()` — they do **not** require
exported contract IDs or network access.

### ZK proof tests

Dynamic proof generation tests (`contracts/integration_tests`) need:

1. Node.js on `PATH`
2. `circuits/generate_proof.js` present at the workspace root
3. Optional: completed Circom/snarkjs trusted setup (see [CONTRIBUTING.md](../CONTRIBUTING.md#zk-trusted-setup-ptau))

When prerequisites are missing, those tests emit a stderr warning and skip rather
than failing CI.

---

## Privacy: do not put secrets in environment variables

### Employer-scoped import references

External employee reference IDs are indexed within the salary commitment
contract instance, which is the employer payroll scope. Duplicate IDs assigned
to two employees in that scope are rejected with a generic error. Updating an
employee's ID releases the old ID for reassignment. Keep these IDs
non-sensitive (for example, an HR employee code); rejected calls do not include
the submitted ID or any salary or employee data in their error message.

Never export the following into shell history, CI logs, or `.env` files checked
into git:

- Raw salary amounts or blinding factors
- Private signing keys or mnemonics (use `stellar keys` identities instead)
- Groth16 proving keys or ptau ceremony artifacts with contributor entropy

On-chain events and commitments expose **Poseidon hashes only** — salary values
are not recoverable from environment configuration or emitted event payloads.

---

## Commitment rotation controls (`salary_commitment` — issue #520)

A payroll run locks each employee's commitment when it executes, so the value a
settled payroll record was paid against cannot be silently changed afterwards.
That protection also means a routine compensation change (raise, bonus,
correction) after a settlement used to have no supported path: the admin had to
`unlock_commitment_updates` first, leaving the approved binding unprotected
between two separate transactions.

`rotate_approved_commitment` rotates a locked commitment in a single authorized
call and **keeps the lock in place**.

### Entry-points

| Entry-point | Commitment state | Lock after call | Use case |
|-------------|------------------|-----------------|----------|
| `rotate_commitment` | unlocked | unchanged (stays unlocked) | Pre-approval compensation change |
| `rotate_approved_commitment` | locked (approved / settled) | **retained** | Post-settlement compensation change |
| `can_rotate_approved_commitment` | — | — | Read-only: would the rotation succeed now? |

### Why the settled record stays valid

- The outgoing commitment value is archived into the employee's
  `CommitmentHistory`, so it remains queryable via `get_commitment_history`.
- Retired values stay permanently reserved (issue #242): a value that has ever
  been bound to an employee can never be re-bound, so a settled payroll record
  always resolves to exactly one commitment revision.
- Uniqueness is global: two employees cannot hold the same value even when
  their salaries match. `compute_commitment` is deterministic in
  `(salary, blinding_factor)`, so use a fresh blinding factor per employee.
  `is_commitment_in_use(commitment)` is a read-only preflight that reports
  whether a value is reserved without revealing which employee holds it.
- `version` keeps increasing monotonically across both rotations and updates,
  so audit tooling can order commitment revisions.

### Invoking it

```bash
stellar contract invoke \
  --id "$COMMITMENT_ID" \
  --source "$SOURCE" \
  --network "$NETWORK" \
  -- rotate_approved_commitment \
  --employee "$EMPLOYEE_ADDR" \
  --new_commitment "$NEW_COMMITMENT_HEX"
```

### Error reference

| Error | Cause | Resolution |
|-------|-------|------------|
| `"Commitment is not locked: use rotate_commitment to rotate an unlocked commitment"` | No approved/settled payroll run is bound to this commitment | Use `rotate_commitment` |
| `"Commitment not found"` | The employee has no stored commitment | `store_commitment` first |
| `"New commitment must differ from the current commitment"` | No-op rotation (the new value equals the active one) | Generate a fresh commitment off-chain |
| `"Commitment already in use: ..."` | The new value is already bound to an employee, active or archived | Generate a fresh commitment; retired values are never released |
| Host `authorized` failure | Not signed by the commitment admin | Sign with the admin from `get_commitment_admin` |

All error messages are privacy-safe: they never echo commitment values, salary
amounts, blinding factors, or employee details beyond the address the admin
already supplied.

### Manual QA (success path and edge case)

1. **Success path** — store a commitment, `lock_commitment_updates`, then
   `rotate_approved_commitment`: `get_commitment` returns the new value with an
   incremented `version` and `revoked = false`, `is_commitment_locked` is still
   `true`, and `get_commitment_history` contains the retired value.
2. **Edge case** — call `rotate_approved_commitment` with the *current* value:
   the call fails with `"New commitment must differ from the current
   commitment"` and the stored commitment, version, lock, and history are all
   unchanged.

```bash
cargo test -p salary_commitment rotate_approved_commitment
```

---

## Verification checklist (manual QA)

Use these steps to confirm your local setup without running the full workspace
test suite.

### Success path

1. `rustup target add wasm32-unknown-unknown`
2. `stellar contract build` completes without errors
3. `cargo test -p payroll_registry` passes
4. (Optional) `export RUST_BACKTRACE=1` then re-run a failing test for detail

### Failure path

1. Remove WASM artifacts: `cargo clean`
2. Run `cargo test -p integration_tests` **without** rebuilding
3. **Expected:** tests fail with missing `.wasm` file errors
4. **Fix:** run `stellar contract build` and retry

### Edge case — optional Node.js toolchain

1. Ensure `node` is **not** on `PATH` (or rename temporarily)
2. Run integration proof helper tests
3. **Expected:** tests skip with a warning about Node.js; other tests still pass

---

## Withholding configuration (`payment_executor` — issue #538)

Every company must have a `WithholdingConfig` set before payments can be executed.
This ensures clear operational states and prevents silent no-op payroll flows.

### Overview

`WithholdingConfig` stores per-company tax deduction rates and recipient addresses.
Rates are expressed in **basis points** (bps): `10 000 bps = 100 %`.
Sensitive salary values are never stored in the config — only rate parameters and
recipient wallet addresses.

### Setting up withholding (executor admin only)

```bash
stellar contract invoke \
  --id "$EXECUTOR_ID" \
  --source "$SOURCE" \
  --network "$NETWORK" \
  -- set_withholding_config \
    --company_id 0 \
    --income_tax_bps 1000 \
    --social_tax_bps 500 \
    --income_tax_recipient "$TAX_AUTHORITY_ADDR" \
    --social_tax_recipient "$SOCIAL_FUND_ADDR" \
    --max_gross_per_payment 0 \
    --min_net_per_payment 0
```

| Field | Description |
|-------|-------------|
| `income_tax_bps` | Income-tax rate in bps (e.g. `1000` = 10 %). |
| `social_tax_bps` | Social/statutory-tax rate in bps (e.g. `500` = 5 %). |
| `income_tax_recipient` | Wallet address that receives withheld income tax. |
| `social_tax_recipient` | Wallet address that receives withheld social tax. |
| `max_gross_per_payment` | Per-payment gross cap (0 = no cap). |
| `min_net_per_payment` | Per-payment net floor; rejected if net falls below this (0 = no floor). |

The combined `income_tax_bps + social_tax_bps` must not exceed `10 000`; an
`InvalidWithholdingRate` error is returned otherwise.

### How payments are split

When `execute_payment` runs, the gross `amount` from the ZK proof is split on-chain:

```
net_amount   = gross_amount - income_tax - social_tax
income_tax   = gross_amount × income_tax_bps / 10 000
social_tax   = gross_amount × social_tax_bps / 10 000
```

Three token transfers are issued from the company treasury:
1. `net_amount` → employee
2. `income_tax` → `income_tax_recipient` (skipped when zero)
3. `social_tax` → `social_tax_recipient` (skipped when zero)

### Error reference

| Error | Code | Meaning |
|-------|------|---------|
| `WithholdingConfigMissing` | 13 | No config set for this company. |
| `InvalidWithholdingRate` | 14 | Combined bps > 10 000 or negative cap/floor. |
| `NetAmountBelowMinimum` | 15 | Net after deductions < `min_net_per_payment`. |
| `GrossAmountExceedsCap` | 16 | Gross amount > `max_gross_per_payment`. |

---

## Audit hold release authorization (`payroll` — issue #546)

A payroll run can be placed on an **audit hold** — an explicit operational
state that blocks finalization while a compliance or audit question is
resolved, without touching committed payroll data or reserved funds. A held run
keeps its pending/executed record; only `finalize_payroll_run` is rejected until
an authorized address releases the hold. Cancellation and other escape hatches
remain available, mirroring the dispute-freeze design (#342).

### Authorization model

- The contract **admin** may place or release holds implicitly.
- The admin may grant additional **audit-hold authorities** with
  `add_audit_hold_authority`; `remove_audit_hold_authority` revokes them.
- `is_audit_hold_authority` reports whether an address may act.
- Both authority changes are recorded in the configuration audit trail under the
  `audit_hold_authority` key.

### Operations

```bash
# Place a hold on a run (admin or granted authority).
stellar contract invoke --id "$PAYROLL_ID" --source "$SOURCE" --network "$NETWORK" \
  -- place_audit_hold \
    --caller "$ADMIN_ADDR" \
    --run_id 42 \
    --reason_code AUDIT_REVIEW

# Release the hold with a mandatory, opaque reason code.
stellar contract invoke --id "$PAYROLL_ID" --source "$SOURCE" --network "$NETWORK" \
  -- release_audit_hold \
    --caller "$AUDITOR_ADDR" \
    --run_id 42 \
    --release_reason AUDIT_CLEARED
```

### Validation and errors

| Condition | Panic message |
|-----------|---------------|
| Caller lacks authority | `Unauthorized: caller is not an authorized audit hold authority` |
| Empty reason / release reason | `Symbol cannot be empty` |
| Unknown run | `Run not found` |
| Hold already active | `Run already has an active audit hold` |
| Release with no hold | `Audit hold not found` |
| Release an already-released hold | `Audit hold is not active` |
| Finalize while held | `Run is under an active audit hold` |

### Privacy

Hold records and events carry only an opaque `run_id`, opaque reason codes, and
actor addresses. `AuditHold` events (`audit_hold_placed`, `audit_hold_released`,
`audit_hold_authority_added`, `audit_hold_authority_removed`) never include
salary amounts, employee identities, or commitment data.

### Read helpers

| Function | Returns |
|----------|---------|
| `get_audit_hold(run_id)` | Full `AuditHold` record, if any. |
| `is_run_on_audit_hold(run_id)` | `true` while the hold is active. |
| `is_audit_hold_authority(address)` | `true` for admin or granted authority. |

### QA

1. **Main path** — prepare a run, `place_audit_hold`, confirm
   `finalize_payroll_run` is rejected, `release_audit_hold`, then finalize
   succeeds.
2. **Failure path** — an address with no authority calls `release_audit_hold`
   and is rejected with the authorization error above.
3. **Edge case** — releasing an already-released hold panics with
   `Audit hold is not active`; placing a hold while one is active panics with
   `Run already has an active audit hold`.
## Payout batch size limits (issue #510)

`execute_batch_payroll` enforces a configurable per-company ceiling on the
number of employees in a single batch. This prevents oversized payroll
submissions from exhausting on-chain resources and causing unintended
cost spikes.

### Hard cap

The contract always enforces a hard ceiling of **100 employees per batch**
(`MAX_PAYOUT_BATCH_SIZE`). This cap applies even when no per-company policy
has been configured. It cannot be raised via any admin call.

### Per-company policy

The executor admin can set a tighter limit per company:

```bash
stellar contract invoke \
  --id "$EXECUTOR_ID" \
  --source "$SOURCE" \
  --network "$NETWORK" \
  -- set_max_batch_size \
    --company_id 0 \
    --max_size 25
```

Read the current effective limit back:

```bash
stellar contract invoke \
  --id "$EXECUTOR_ID" \
  --source "$SOURCE" \
  --network "$NETWORK" \
  -- get_max_batch_size \
    --company_id 0
```

| Field | Description |
|-------|-------------|
| `company_id` | Numeric company ID (returned by `register_company`). |
| `max_size` | Maximum employees per batch (1–100 inclusive). |

### Behaviour

- When no policy is configured the effective limit is the hard cap (100).
- `max_size = 0` is rejected; `max_size > 100` is rejected.
- Limits are scoped per company; changing one company's limit does not
  affect another.
- Batches that exceed the limit are rejected immediately with
  `PaymentError::BatchTooLarge` (error code 18). The error carries no
  employee addresses or salary amounts, keeping failure paths privacy-safe.
- `execute_batch_with_receipt` enforces the same limit as
  `execute_batch_payroll`.

### Error reference

| Error | Code | Meaning |
|-------|------|---------|
| `BatchTooLarge` | 18 | Employee count exceeds the configured or default batch size limit. |

---

## Minimum payout amount threshold (issue #514)

The payroll contract enforces a configurable minimum payout amount threshold for individual payments in a payroll batch. This guardrail prevents accidental or malicious payments below a policy floor while preserving backward compatibility when no threshold is set.

### Overview

The minimum payout threshold is a per-company configuration that applies to each individual payout amount in a batch. The check runs before proof verification and treasury transfers, so violations are caught early without consuming gas for expensive operations.

### Setting the threshold (payroll admin only)

```bash
stellar contract invoke \
  --id "$PAYROLL_ID" \
  --source "$SOURCE" \
  --network "$NETWORK" \
  -- set_minimum_payout_amount \
    --minimum_amount 1000000
```

Read the current threshold back:

```bash
stellar contract invoke \
  --id "$PAYROLL_ID" \
  --source "$SOURCE" \
  --network "$NETWORK" \
  -- get_minimum_payout_amount
```

| Field | Description |
|-------|-------------|
| `minimum_amount` | Minimum allowed payout amount (in smallest token units). Set to `0` to disable enforcement. |

### Behaviour

- **Default**: When no threshold is configured, the effective minimum is `0` (disabled). Existing deployments and workflows continue unchanged.
- **Inclusive boundary**: Payouts with `amount >= minimum_amount` succeed. Payouts with `amount < minimum_amount` are rejected.
- **Scope**: The threshold applies to each individual payout in a batch, not to the batch total.
- **Authorization**: Only the configured payroll admin may set or update the threshold.
- **Negative values**: Setting a negative threshold is rejected with a panic.
- **Disabling**: Set `minimum_amount = 0` to disable enforcement while keeping the getter available for inspection.

### Privacy-safe failure handling

When a batch contains an amount below the threshold:

- The entire batch is rejected with the generic panic message: `Payout amount below minimum threshold`
- The emitted `min_payout_violation` event contains only the configured threshold value
- The actual payout amount, employee address, and proof contents are **not** exposed in errors or events
- The dry-run preflight (`dry_run_batch_process_payroll`) returns `PayrollFailureReason::AmountBelowMinimum` (code 17) without revealing which specific payout violated the threshold

### Dry-run preflight integration

Off-chain clients can call `dry_run_batch_process_payroll` before submitting a real batch. If any payout is below the threshold, the returned `PayrollDryRunReport` includes `AmountBelowMinimum` in its `blockers` list, allowing dashboards to surface actionable feedback without displaying sensitive payroll values.

### Error reference

| Failure Reason | Code | Meaning |
|----------------|------|---------|
| `AmountBelowMinimum` | 17 | One or more payout amounts is below the configured minimum threshold. |

---

## Related guides

| Guide | When to use it |
|-------|----------------|
| [tests/README.md](tests/README.md) | Common test panics and HostError debugging |
| [CONTRIBUTING.md](../CONTRIBUTING.md) | Full contributor setup, pre-commit hooks, ZK ceremony |
| [docs/troubleshooting-soroban-build.md](../docs/troubleshooting-soroban-build.md) | Build and optimize failures |
| [docs/deployment-verification.md](../docs/deployment-verification.md) | Post-deploy smoke tests using `$NETWORK` / `$SOURCE` |


## Latest approved payroll revision query (issue #864)

The registry exposes get_latest_approved_revision(company_id) as a
read-only metadata query. It returns None until a revision has been recorded,
then returns the latest monotonically increasing revision number, approval
timestamp, and approving company admin. Only the active company admin may
record a non-zero revision, and stale or repeated revision numbers are rejected.

The query is deliberately privacy-safe: it does not return employee identities,
salary amounts, commitments, or payroll row data. Integrators should treat the
revision as a change-detection pointer, not as a replacement for the payroll
contract's approval workflow.


## Issued auditor grants and cancellation events (#813, #818)

Delegated auditor grants are bounded by the scope and expiry ceiling captured
when the grant is issued. Extending an existing delegated grant beyond that
ceiling returns GrantExpansionNotAllowed; revoke and issue a new grant when
additional access is explicitly required. This keeps existing grants from
silently acquiring broader or longer-lived access after issuance.

Payroll cancellation events publish only the run ID and cancelling admin.
Amounts, employee counts, draft hashes, and free-form cancellation reasons are
kept out of the public event payload. Operational cancellation details remain
available through the authorized cancellation-status record.


## Fallback funding simulation (`payroll` — issue #787)

Employers and payroll operators can configure a fallback funding source to be
consulted if the primary funding source has insufficient liquidity or is
unready:

- `set_fallback_funding_source(source)`: Configures a `FundingSourceChoice`
  (`ContractTreasury` or `DirectBalance`).
- `get_fallback_funding_source()`: Returns the configured fallback source or `None`.
- `remove_fallback_funding_source()`: Clears the configured fallback source.
- `simulate_funding_fallback(employer_addr, total_amount)`: Pre-flight simulation
  that checks primary readiness and, if inadequate, evaluates fallback readiness.
  Returns `FallbackSimulationResult` detailing primary readiness, fallback
  readiness, whether the fallback was evaluated, and whether the payout can be
  satisfied.
- `simulate_explicit_fallback(employer_addr, fallback_source, total_amount)`:
  Simulates execution against an explicitly provided fallback source without
  requiring persistent storage updates.


## Explicit treasury reserve authorizers (`treasury_isolation` — issue #819)

Reserved funds in treasury isolation require explicit authorization before release:

- `set_reserve_authorizer(reserve_id, authorizer)`: Assigns a dedicated
  authorizing identity for a specific reserve ID (requires admin authorization).
- `remove_reserve_authorizer(reserve_id, authorizer)`: Revokes a designated
  reserve authorizer.
- `is_reserve_authorizer(reserve_id, authorizer)`: Read-only query checking if an
  address is authorized for a reserve.
- `release_reserve(reserve_id, amount, destination)`: Now verifies caller
  authorization (`require_auth`) and enforces that the caller is either the
  contract admin or an explicitly designated authorizer for that `reserve_id`.
  Unauthorized callers are rejected with `TreasuryIsolationError::Unauthorized`.


## Settlement token interface validation (`settlement_window` — issue #824)

Settlement payout execution validates token interfaces before payouts are committed:

- `validate_payout_token(token_addr)`: Verifies that the payout token implements
  standard SEP-41 interface methods (`decimals`, `name`, `symbol`), or has an
  active administrative interface override. Unsupported tokens are rejected with
  `SettlementError::UnsupportedTokenInterface`.
- `set_token_interface_support(token_addr, is_supported)`: Administrative control
  to register or override interface support for non-standard or wrapped token
  contracts.
- `check_settlement_payout(token_addr, company_id, run_id)`: Unified preflight
  check validating both current window/schedule execution timing and token interface
  support in a single call.


