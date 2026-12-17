# Stale Policy Revision Protection

Quorum approval payloads include `policy_version`. Before consuming a quorum,
the payroll contract compares that field with the active organization policy
revision and rejects a mismatch without consuming the payload or emitting a
consumption event.

The effective initial revision is `1`. The current admin advances it with
`migrate_organization_policy(new_version, reason)`. A migration must use a
strictly greater version and a non-empty reason; the contract stores the new
version and the latest migration metadata. `get_organization_policy_version`
and `get_organization_policy_migration` expose that state for clients.

After a policy migration, approvals created under the previous revision must
be regenerated with the new `policy_version`. The comparison is exact, so
both stale lower versions and unsupported future versions fail closed. The
migration record contains only versions, timestamp, admin, and a short reason.