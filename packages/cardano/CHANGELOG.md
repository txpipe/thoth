# @txpipe/thoth-cardano

## 0.2.0

### Minor Changes

- 75dacfc: The attestors sign the seven-field message of `@txpipe/thoth-contracts`: the claim's version, its layout, its nullifier and its holder. Their signatures verify only against a contract built from the matching `@txpipe/thoth-contracts` release.
- c9e6c7e: `byteSlots` is the contract's `#W`, its byte-slot count. The attestors sign the message of a claim whose byte slots travel whole; their signatures verify only against a contract built from the matching `@txpipe/thoth-contracts` release.

### Patch Changes

- Updated dependencies [734e80e]
- Updated dependencies [714f758]
- Updated dependencies [99d076b]
- Updated dependencies [75dacfc]
- Updated dependencies [c9e6c7e]
  - @txpipe/thoth-client@0.2.0
  - @txpipe/thoth-core@0.2.0
  - @txpipe/thoth-attestor@0.1.1

## 0.1.0

### Minor Changes

- 4bca1e3: First release under the `@txpipe/thoth-*` names.

### Patch Changes

- Updated dependencies [4bca1e3]
  - @txpipe/thoth-core@0.1.0
  - @txpipe/thoth-attestor@0.1.0
  - @txpipe/thoth-client@0.1.0
