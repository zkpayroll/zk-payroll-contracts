# Payout failure reason readiness

Payout failures should expose only a short, stable reason code. The code is
validated before it is emitted, and the event must not include salary,
employee, proof, or free-form diagnostic data.

## Required sequence

1. Validate the reason code against the payroll module's allowlist.
2. Reject unknown codes without mutating release or reservation state.
3. Emit the validated code through the events module.
4. Keep release readiness checks ahead of payout execution.
5. Cover success, unknown-code rejection, and repeated-failure retry paths.

This contract keeps #1240 validation, #1241 event emission, #1242 regression
coverage, and #1243 release-readiness enforcement aligned.
