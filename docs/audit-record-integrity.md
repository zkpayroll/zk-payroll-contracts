# Audit Record Integrity Verification

`AuditModule::verify_audit_record_integrity(record)` checks whether every field
of a supplied `AuditLogEntry` matches a record still retained on-chain for that
company. It is read-only and permissionless. It returns `false` for modified,
unknown, or pruned records; it emits no events and stores no additional data.

The scan is bounded by `MAX_AUDIT_LOG_ENTRIES` (1,000). Since old records are
pruned as new entries are written, this entrypoint verifies current retained
history only. It does not establish the authenticity of off-chain records that
have already been pruned.

Use the record returned by `query_by_company`, `query_by_employee`, or
`query_by_period` as input. A `true` result means the supplied fields match a
canonical retained record exactly. Audit records contain only auditor/company
metadata, scope, timestamp, and match status; salary data is not included.