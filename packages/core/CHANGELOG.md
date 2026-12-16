# @txpipe/thoth-core

## 0.2.0

### Minor Changes

- 99d076b: `holderCommitmentOf` returns the SHA-256 of the 22-byte tag `thoth:holder-commit:v1`, then the secret, equal to the contract's new `holderCommitment`. A holder commitment made with an earlier release no longer matches the contract.
- 75dacfc: `claimToMessage` returns the seven fields the contract's `buildMessage` rebuilds: the claim's version, its layout, its nullifier and its holder. The new `nullifierOf` returns the claim's nullifier, the SHA-256 of its observation identity, equal to the contract's. A signature made over the old message no longer verifies.
- c9e6c7e: `ContractClaim` carries `byteValues` (one 32-byte value per byte slot) and one `bytePresent` flag per slot, matching the contract's new `Claim`; `toContractClaim` no longer splits a value into halves. `claimToMessage` signs the byte-slot count `W`, and `nullifierOf` hashes each byte value whole, so both change for any claim with a byte slot.

## 0.1.0

### Minor Changes

- 4bca1e3: First release under the `@txpipe/thoth-*` names.
