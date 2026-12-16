# @txpipe/thoth-client

## 0.2.0

### Minor Changes

- 714f758: Add `slotSignaturesOf(collected)`, which names each collected signature by its registry slot, in slot order, as the `{ registryIndex, signature }` entries a contract's `getSignatures` witness returns. It throws a `RangeError` if a slot is not an integer in `[0, 65535]`, the contract's `Uint<16>` range, or two attestations name one slot. `buildTrustedSet` also caps `registrySize` at `65536` to match that range.

### Patch Changes

- 734e80e: `buildTrustedSet` returns a frozen copy of the trusted set, so changing the
  input array or its member objects after the call no longer bypasses validation.
- Updated dependencies [99d076b]
- Updated dependencies [75dacfc]
- Updated dependencies [c9e6c7e]
  - @txpipe/thoth-core@0.2.0

## 0.1.0

### Minor Changes

- 4bca1e3: First release under the `@txpipe/thoth-*` names.

### Patch Changes

- Updated dependencies [4bca1e3]
  - @txpipe/thoth-core@0.1.0
