# Event schema fixtures

This directory pins the wire shape of every Soroban event emitted through
`payroll_events` (`contracts/events/src/lib.rs`). See the
[human-readable event registry](../../../../contracts/events/EVENT_REGISTRY.md)
for the supported topic tuples and payload versions. Each file is a JSON map,
keyed `"<contract-domain>.<event>`, of the topics and payload fields that
event is expected to publish:

```json
"payroll.deposit": {
  "schema_version": 1,
  "topics": [
    { "type": "Symbol", "value": "payroll" },
    { "type": "Symbol", "value": "deposit" }
  ],
  "data": [
    { "name": "from", "type": "Address" },
    { "name": "amount", "type": "i128" },
    { "name": "deposit_id", "type": "BytesN<32>" }
  ]
}
```

- `topics` are positional. A `Symbol` topic records its exact `value`
  because it *is* part of the contract (SDKs filter on it). A topic that
  carries a per-invocation identifier (`Address`, `u64`, ...) only records
  its `type`, since the value is naturally dynamic.
- `data` is also positional — Soroban events don't carry field names on the
  wire — `name` here is documentation for the humans and tools consuming
  the event; only `type` (and field order/count) is actually enforced.
- `schema_version` is a per-event, repo-only counter. It is **not** part of
  the on-chain payload; consumers key off event name plus shape. Bump it
  whenever you deliberately change that event's topics or data, so a
  changelog entry / consumer migration is easy to find in git blame.

## Running the tests

The event schema snapshot tests are run with:

```sh
cargo test -p event_schema_snapshots
```

To run a single domain's tests or a specific case, use a test filter:

```sh
cargo test -p event_schema_snapshots payroll       # all payroll tests
cargo test -p event_schema_snapshots case_deposit  # specific scenario
```

## Privacy expectations

When adding or updating fixtures, use only dummy data — no real addresses,
names, or secrets. `Address` values should come from a test keypair or be
clearly fake. This repo is public and fixtures are read by many tools.

## How the tests use this

`tests/event_schema/src/<domain>.rs` has one `[#test]` per contract domain.
Each test:

1. Calls the real `payroll_events::emit_*`  helper with fixture input values,
   inside a registered dummy contract frame.
2. Asserts the published **topics** equal the exact tuple the emitter
   constructs (`assert_eq`! on the whole `Vec<Val>` — order, count, and
   values all have to match).
3. Decodes the published **data** into the exact Rust type the emitter
   passed in and asserts it back against the input values. If a field is
   added, removed, reordered, or retyped, this decode fails (or the
   `assert_eq` after it fails).
4. Builds an `EventSchema` description of what it just observed and
   compares the whole domain's map against the checked-in fixture here.

Any of those three checks failing means the event's shape drifted from what
this fixture says a consumer can rely on.

## Updating a fixture on an intentional change

1. Change the `emit_*` helper in `contracts/events/src/lib.rs` as needed.
2. Update (or add) the corresponding `case_*` function in
   `tests/event_schema/src/<domain>.rs` so it constructs/decodes the new
   shape — the compiler will point you at every call site and decode that
   needs updating.
3. **Bump `schema_version`** for every changed event in the fixture file.
4. Update the fixture's `topics`/`data` entries to match the new shape.
5. Run `cargo test -p event_schema_snapshots` and confirm it's green.
6. Call out the schema change (event name, old/new shape, new version) in
   the PR description so SDK/dashboard/indexer owners can update their
   parsers before this lands.

Do not bump `schema_version` for a change that only affects this
repo's tests (e.g. reordering `case_*` calls) — only for an actual change
to what gets published on-chain.

## Validating and enforcing version compatibility

The snapshot tests above catch a shape change if the fixture and the
currently-emitted event disagree. They cannot, by themselves, catch an
author who changes an event's shape, updates the fixture to match, and
simply forgets to bump `schema_version` — both sides of that comparison
would already agree.

`tests/event_schema/src/compatibility.rs` adds the missing piece:
`check_event_compatibility(event, old, new)` compares two `EventSchema`
snapshots of the same event and flags it as incompatible if the shape
changed without a version bump, or if the version decreased. It doesn't
read git history itself — pass it whatever two snapshots you want to
compare (e.g. a baseline you've pinned by hand vs. the current fixture).

`tests/event_schema/src/release_readiness.rs` runs this (and other
sanity checks — positive `schema_version`, unique data field names, no
event key owned by two domains, release-critical payroll events present)
against every checked-in fixture on every `cargo test` run, so these
invariants are enforced continuously rather than only validated on demand.

## Employer onboarding fixtures

`employer_onboarding.json` pins the cross-contract event shapes that SDK and
dashboard consumers rely on during company registration and employee onboarding.
See `tests/event_schema/src/employer_onboarding.rs` and
`contracts/payroll_registry/tests/employer_onboarding_events.rs` for the
success, failure, and ordering checks that guard these integration points.

## Adding a new event

1. Add the `emit_*` helper to `contracts/events/src/lib.rs`.
2. Add a `case_*` function for it in the right `tests/event_schema/src/<domain>.rs`
   (or create a new domain module + fixture file for a new contract), following
   the existing cases as a template. Name the function descriptively:
   `case_<event_name>_<scenario>`, e.g. `case_deposit_happy_path` or
   `case_deposit_empty_amount`.
3. Add its entry to the fixture JSON with `schema_version: 1`.
4. Run `cargo test -p event_schema_snapshots`.
