# @txpipe/thoth-contracts

## 0.2.0

### Minor Changes

- 714f758: The registry checks exactly `N` signatures, each named by its registry slot, instead of one signature per slot. Implement a new witness, `getSignatures`, that returns `N` entries `{ registryIndex, signature }` in strictly increasing slot order, and return only the claim from `getAttestationWitness`; send no dummy for a slot that did not sign. Each signature is verified with the standard library's `jubjubSchnorrVerify` against its slot's key, and which slots signed stays private. A zero threshold fails with `Threshold must be positive`, a repeated or out-of-order slot with `Registry slots not increasing`, a slot at or past `M` with `Registry slot out of range`, an empty slot with `Empty registry slot`, and a signature that does not verify with `Insufficient valid signatures`. `countValidSignatures` is replaced by `requireSignatures<N>`. `verifyAttestation` falls to 12,177 rows on the numeric mock and 14,123 on the bytes mock.
- 6ae2ac3: The claims vault is keyed by the claim's nullifier. `verifyAttestation` rejects a nullifier already in the vault with `Observation replay` and vaults the claim under it; the `nullifiers` ledger, the `computeId` circuit and the commitment randomness are gone, so `getAttestationWitness` returns `[claim, signatures]`. `openClaim(nullifier)` takes the nullifier (`nullifierOf(claim)` from `@txpipe/thoth-core/claim`) and returns the claim's `Observation`, without `holder` or `version`; a claim that does not hash to it fails with `Claim does not match nullifier`. `verifyAttestation` proves at `k = 14` on both mocks and opening a numeric claim at `k = 13`.
- 99d076b: `holderCommitment(secret)` is the SHA-256 of the 22-byte tag `thoth:holder-commit:v1`, then the secret: one SHA-256 block instead of two, about 1,850 fewer rows in `verifyAttestation`. A claim whose holder was committed with an earlier release fails with `Holder mismatch`; recompute it with `holderCommitmentOf` from the matching `@txpipe/thoth-core` release.
- 75dacfc: Attestors sign seven fields: the claim's version, the layout (`V` and `B`), the nullifier and the holder. `buildMessage` returns a `Vector<7, Field>`, and the message length is no longer a module parameter: embed `attestation<V, B, N, M>` and `attestor_registry<M>`. `verifyAttestation` proves at `k = 15` instead of `k = 17`, with a 49 MB proving key instead of 197 MB. A signature made for the old message no longer verifies.
- c9e6c7e: A byte slot is one `Bytes<32>` with one presence flag. Embed `attestation<V, W, N, M>`, where `W` is the byte-slot count (it was the half count `B = 2W`); `Claim` and `Observation` carry `byteValues: Vector<W, Bytes<32>>` and `bytePresent: Vector<W, Boolean>`. A predicate compares `byteValues[i]` to a `Bytes<32>` directly, so opening a byte value proves at `k = 14` instead of `k = 15`. The message signs `W`, the nullifier hashes each value whole, and an absent byte slot must be all zero (`Absent slot has nonzero value`). A signature made for the old shape no longer verifies.

## 0.1.0

### Minor Changes

- 4bca1e3: First release under the `@txpipe/thoth-*` names.
