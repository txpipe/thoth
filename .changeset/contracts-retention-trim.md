---
'@txpipe/thoth-contracts': minor
---

The attestation module seals a `retentionPeriod` in seconds and adds
`trimClaim(nullifier)`, which removes a vaulted claim once the block time has
reached `windowEnd + freshnessWindow + retentionPeriod`. Trimming reads no
witness, so anyone can call it; it fails with `Unknown claim` for a nullifier
not in the vault and `Unexpired claim` before the retention period ends. A
trimmed claim can no longer be opened or resubmitted. Embedding contracts must
set the new sealed field in their constructor: an unset sealed field defaults
to `0`, which makes claims removable as soon as they are no longer submittable.
`trimClaim` proves at `k = 8`, 219 rows.
