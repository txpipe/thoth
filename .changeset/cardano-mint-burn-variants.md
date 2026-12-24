---
'@txpipe/thoth-cardano': minor
---

Add the `mint` and `burn` policy variants to `cardano@1` for certifying Cardano native-asset mints and burns from a transaction's `mint` field (`MintPolicy`, `BurnPolicy`, `MintLocator`, `MintObservation`, `MintSubject`, `cardanoAssetNameHashOf`, `cardanoMintSaltOf`, `cardanoBurnSaltOf`, and `readMintObservation`).

Breaking: replace `read` on `cardanoAttestor` with a per-variant `reader: CardanoReader` (`{ output?, mint? }`), and export `createDolosReader(source)` from `@txpipe/thoth-cardano/dolos` to wire both variants. `cardanoClient.init` now statically narrows `read` and `collect` by `policy.kind`, and `OutputPolicy.slots` narrows to `OutputSlot` (`OutputFact`) so output policies statically reject mint/burn facts.
