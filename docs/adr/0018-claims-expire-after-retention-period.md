# Claims expire after a retention period

Status: accepted

The [claims vault](0016-claims-vault-keyed-by-the-nullifier.md) is the replay
check: an entry under a nullifier is the record that its observation was
accepted, so deleting it early would let the observation be submitted again.
`verifyAttestation` rejects a claim once the block time reaches
`windowEnd + freshnessWindow` (`"Window too old"`), so after that the entry is
no longer needed for replay protection.

The contract seals a `retentionPeriod` in seconds next to `freshnessWindow`
and `maxWindow`. `trimClaim(nullifier)` removes the entry once the block time
has reached `windowEnd + freshnessWindow + retentionPeriod`; before that it
fails with `"Unexpired claim"`, and an unknown nullifier with `"Unknown claim"`.
A zero retention period makes a claim removable exactly when it stops being
submittable. The circuit reads no witness, so anyone can trim; the nullifier
is already the vault key, so nothing new is disclosed.

Removal is safe because the two checks meet at the same boundary. Submission
requires `blockTimeLt(windowEnd + freshnessWindow)`; trimming requires
`blockTimeGte(windowEnd + freshnessWindow + retentionPeriod)`. Since
`retentionPeriod >= 0`, the trim time is never before the submission cutoff,
and the comparisons leave no block time where a claim is both submittable and
trimmable. The sum is cast to `Uint<64>`; an overflow fails the cast instead
of wrapping, so it can never make a claim trimmable.

The argument relies on exact, non-decreasing block time. `blockTimeGte` and
`blockTimeLt` read only `secondsSinceEpoch` from the block context, not
`secondsSinceEpochErr` or `lastBlockTime`
([ledger context](https://github.com/midnightntwrk/midnight-ledger/blob/main/onchain-runtime/src/context.rs)).
The node sets it from `pallet_timestamp` and carries a 30-second `tblock_err`
the comparisons ignore
([node](https://github.com/midnightntwrk/midnight-node/blob/main/pallets/midnight/src/lib.rs));
Substrate's timestamp pallet requires each block time to be at least the
previous one plus `MinimumPeriod`, so it cannot move backwards
([timestamp pallet](https://github.com/paritytech/polkadot-sdk/blob/master/substrate/frame/timestamp/src/lib.rs)).
The proof also binds the comparison result: the node rejects a transcript
whose claimed read differs from its block context, so a caller cannot present
an older time. The comparisons are exact, so no margin is added; a future
tolerance would require one.

Consequences:

- The vault stops growing without bound: an app can remove entries once their
  observations can no longer be replayed.
- Every embedding contract must set `retentionPeriod` in its constructor. An
  unset sealed field defaults to `0`, which makes claims removable as soon as
  they stop being submittable; the example and the mocks seal a value.
- A trimmed claim is gone for its holder too. The retention period is how long
  an app promises a claim stays openable; a holder must open it before then.
