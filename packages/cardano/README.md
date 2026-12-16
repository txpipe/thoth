# @txpipe/thoth-cardano

The cardano@1 [chain-event kind](https://github.com/txpipe/thoth/blob/main/CONTEXT.md#kinds) for Thoth, which attests Cardano outputs and native-asset mints or burns, for dApp developers who act on Cardano events and for the operators who run their attestors.

> **In development.** Thoth is unaudited and has [known security issues](https://github.com/txpipe/thoth/issues?q=is%3Aissue+is%3Aopen+label%3Asecurity). Don't use it to protect real value. The claim format may still change.

## Install

```bash
npm install @txpipe/thoth-cardano zod
```

It needs `zod@^4.6.7` as a peer dependency.

## Usage

Describe the event you watch as a policy, then hash it. The hash is the `policyHash` your contract seals.

For a watched output (`kind: 'output'`):

```ts
import { cardanoPolicyHashOf, type CardanoPolicy } from '@txpipe/thoth-cardano';

const policy: CardanoPolicy = {
  kind: 'output',
  network: 'preprod',
  networkMagic: 1, // preprod's fixed magic; preview is 2, mainnet 764824073
  confirmationDepth: 30,
  address: 'addr_test1…', // the script address you watch
  slots: [
    { name: 'blockTime', slot: 0 },
    { name: 'slot', slot: 1 },
    { name: 'blockNumber', slot: 2 },
    { name: 'lovelace', slot: 3 },
    { name: 'outputIndex', slot: 4 },
  ],
};

const policyHash = cardanoPolicyHashOf(policy); // 32 bytes
```

For a native-asset mint or burn (`kind: 'mint'` or `kind: 'burn'`):

```ts
import { cardanoPolicyHashOf, type MintPolicy } from '@txpipe/thoth-cardano';

const mintPolicy: MintPolicy = {
  kind: 'mint', // use 'burn' with fact 'burned' for net negative mints
  network: 'preprod',
  networkMagic: 1,
  confirmationDepth: 30,
  asset: {
    policyId: 'ab…', // 56 lowercase hex characters (28 bytes)
    // Optional: omit to accept any token under policyId, or set '' for the empty asset name.
    assetName: 'cd…',
  },
  slots: [
    { name: 'blockTime', slot: 0 },
    { name: 'blockNumber', slot: 1 },
    { name: 'minted', slot: 2 },
    { name: 'assetNameHash', slot: 3 }, // byte slots follow numeric slots
  ],
};

const mintPolicyHash = cardanoPolicyHashOf(mintPolicy); // 32 bytes
```

The `slots` list says which claim slot each fact fills: numeric facts fill the contract's numeric slots, and byte facts (`txHash`, `blockHash`, `addressHash` for `output`; `txHash`, `blockHash`, `policyId`, `assetNameHash` for `mint` and `burn`) fill the byte slots after them. Each fact and each slot index may be declared once.

To run an attestor, give it a signing key and a per-variant `CardanoReader` (`{ output?, mint? }`) bound to your own Cardano endpoint:

```ts
import { cardanoAttestor } from '@txpipe/thoth-cardano/attestor';
import { createDolosReader, createDolosSource } from '@txpipe/thoth-cardano/dolos';

const source = createDolosSource({ uri: 'http://localhost:50051' }); // your UTxO-RPC endpoint

const attestor = cardanoAttestor({
  id: 'cardano-preview-1',
  keyPair, // the attestor's signing key
  reader: createDolosReader(source),
});
```

`createDolosReader(source)` wires both `output` (`readOutputObservation`) and `mint` (`readMintObservation`, shared by `mint` and `burn`). Pass only `{ output }` or `{ mint }` if an attestor serves one variant; requests for an unconfigured variant fail closed before reading. Both readers check the response's transaction hash against the locator before reading anything else. The source is still trusted to describe its own chain; the block it reports is bound into the subject (ADR 0003).

The evidence a client sends is only a [locator](https://github.com/txpipe/thoth/blob/main/CONTEXT.md#kinds): `{ txHash, outputIndex }` for `output`, or `{ txHash, policyId, assetName }` for `mint` and `burn`. The attestor re-reads the event and its block and derives every field that describes the event from that read; the app id, holder and slot counts come from the proposal.

A dApp reads the event once and collects a threshold of attestations. The [dApp integration guide](https://github.com/txpipe/thoth/blob/main/packages/cardano/docs/dapp-integration.md) covers the client setup, the read's trust boundary, the policy slot map, the failure reasons `collect` reports, and the contract side.

## Concepts

- [Policy](https://github.com/txpipe/thoth/blob/main/CONTEXT.md#the-claim): the network, its magic, depth, variant pins (`address` and optional `asset` for `output`; `asset` for `mint` and `burn`), and slot map. `cardanoPolicyHashOf(policy)` is the claim's `policyHash`.
- [Policy variant](https://github.com/txpipe/thoth/blob/main/CONTEXT.md#kinds): one event shape the policy can describe, tagged by `kind`. `cardano@1` ships three variants: `output`, `mint`, and `burn`.
- [Law](https://github.com/txpipe/thoth/blob/main/CONTEXT.md#kinds): `cardano@1`, the kind's tag. It covers one chain, Cardano, and its hashes include the tag.
- [Observation](https://github.com/txpipe/thoth/blob/main/CONTEXT.md#the-claim): the event (`output` or `mint`) and block an attestor read. The claim is derived from it; the client never supplies it.
- [Evidence](https://github.com/txpipe/thoth/blob/main/CONTEXT.md#roles): the locator `{ txHash, outputIndex }` for `output`, or `{ txHash, policyId, assetName }` for `mint` and `burn`. It points at the event without carrying its values.
- [Subject](https://github.com/txpipe/thoth/blob/main/CONTEXT.md#the-claim): the event's identity as 32-byte fields. `OutputSubject` carries `[networkMagic, txHash, outputIndex, blockHash]`; `MintSubject` carries `[networkMagic, txHash, policyId, assetNameHash, blockHash]`.
- [Window](https://github.com/txpipe/thoth/blob/main/CONTEXT.md#the-claim): the event's block time.
- [Confirmation depth](https://github.com/txpipe/thoth/blob/main/CONTEXT.md#the-claim): the number of blocks the event's block must sit below the chain tip before the attestor signs. It is part of the policy.
- [Holder](https://github.com/txpipe/thoth/blob/main/CONTEXT.md#the-claim): a per-claim commitment from `holderCommitmentOf(secret)`.

## Guarantees and limits

What the policy checks:

- `kind` names a known variant (`output`, `mint`, or `burn`). An unknown kind fails and lists the valid kinds.
- `network` is one of `mainnet`, `preview`, `preprod`, `devnet`.
- `networkMagic` is a positive integer up to 2^32−1. For `mainnet`, `preview` and `preprod` it must be the fixed magic: 764824073, 2 and 1. For `devnet` it must not be one of those public magics.
- For `output`, `address` is a bech32 payment address for that network: `addr1…` for mainnet, `addr_test1…` for the testnets and devnet. The prefix and charset are checked, and the address is lowercased.
- For `mint` and `burn`, `asset.policyId` is 56 lowercase hex characters (28 bytes), and optional `asset.assetName` is 0 to 64 even-length lowercase hex characters (0 to 32 bytes). Setting `assetName: ''` pins Cardano's empty asset name; omitting it allows any token under `policyId`.
- Each variant accepts only its own facts (`mint` rejects `burned` and output-only facts; `burn` rejects `minted` and output-only facts; `output` rejects mint and burn facts).
- Each slot index and each fact name is used once in the policy.
- The policy hash commits to every field, including `kind`, `network`, and `confirmationDepth`.

What the attestor checks:

- `cardanoAttestor` requires at least one reader method in `reader` at construction, and fails closed before reading when a request's variant has no configured reader.
- Evidence matches the policy's variant (`OutputLocator` for `output`, `MintLocator` for `mint` and `burn`) and is strict; an `observation` key, cross-variant fields, or a mint/burn locator outside `policy.asset` are refused before the attestor reads anything.
- For `output`, the observed output's `txHash` and `outputIndex` equal the locator, its `address` and `networkMagic` equal the policy, and any pinned `asset` is present.
- For `mint` and `burn`, the observed mint's `txHash`, `policyId`, and `assetName` equal the locator, its `policyId` (and `assetName` when pinned) and `networkMagic` equal the policy, and its signed quantity matches the variant (`quantity > 0` for `mint`, `quantity < 0` for `burn`, with `|quantity| <= 2^64 - 1`).
- `readMintObservation` fails closed if `tx.mint` has zero matches for `(policyId, assetName)`, more than one entry for `(policyId, assetName)`, or a zero quantity.
- The event's block sits at least `confirmationDepth` blocks below the tip at read time.
- The claim's `policyHash` is the policy's hash, its version is `1`, its window is the block's time, and its subject, salt, values, byte values, and `present` flags are the ones derived from the observation.
- A claim carries at most 64 numeric and 64 byte slots (`CARDANO_LIMITS`); a larger proposal is refused before its arrays are parsed.

What the client checks:

- `cardanoClient.init` statically narrows `read` and `collect` to the policy variant's locator and observation types.
- It validates the locator (and for `mint` and `burn`, checks the locator against `policy.asset` before reading), reads the event once, and checks its own read against the locator and the policy before it asks any attestor, so a wrong event or cross-variant mismatch fails fast with that reason.
- It does not check depth: that is the attestors' alone, since two tips can differ without a fork.
- A collection returns as soon as the threshold signs, reports each failed attestor with a safe reason (`attestation` or `timeout`, never remote error text), bounds its own read by the deadline, and bounds each attempt by `attestorTimeoutMs` and the deadline.

What the policy does not check, and what your app must do:

- **The claim certifies an observation, not ownership.** Any observer can request an attestation for the same event. For `mint` and `burn`, the attestor reads only the transaction's `mint` field — not recipient output addresses, spent inputs, datums, redeemers, or transaction metadata. If your predicate grants something per event, bind the claimant in your circuit.
- **The address must match the network.** The `output` policy checks the prefix, not the network behind it.
- **A testnet address does not say which testnet it is.** Preview and preprod use the same prefix, so an address cannot tell them apart. The attestor compares the node's network magic with `network` before it signs (preview 2, preprod 1, mainnet 764824073).
- **A devnet policy works only on an undeployed network.** Its magic is set by that network, so no public network can serve it. Don't seal a devnet hash on a public contract, and point your attestors at the network the policy names. The policy can't enforce either.
- **The attestor trusts its own read.** `reader` is operator configuration; point it at your own independent Cardano source (ADR 0003).
- **`confirmationDepth: 0` is accepted.** An attestation at depth 0 can later be rolled back, and the claim stays on the ledger. Set a depth that covers the risk you accept, and bound the block number or slot in your predicate.
- **The window is the block time, not the attestation time.** Set your `freshnessWindow` to cover the depth wait, the attestation round trips, proof generation and Midnight inclusion, or the claim expires before submission.
- **The salt is public.** Anyone can recompute it from the event, so an observer who suspects an event can confirm the link to a nullifier.
- **One event mints one claim per app and policy.** Replays are stopped by the nullifier. A reorged event is a new fact, so key once-per-event state on `txHash` and `outputIndex` for outputs, or `txHash`, `policyId`, and `assetNameHash` for mints and burns — not on `subjectHash`.

## Design decisions

- **Separate `mint` and `burn` variants instead of one signed quantity.** Numeric claim slots carry unsigned `Uint<64>`, so `mint` requires `quantity > 0` and exposes `minted`, while `burn` requires `quantity < 0` and exposes `burned` (`-quantity`). Separate variants keep policy hashes and salt domains (`thoth:cardano-mint-salt:v1` vs `thoth:cardano-burn-salt:v1`) disjoint, so a burn can never satisfy a mint policy or collide with a mint nullifier.
- **`assetNameHash` and a 5-field mint subject.** `cardanoAssetNameHashOf` hashes the asset name's exact 0-to-32 raw bytes with `persistentHash`, so `""`, `"00"`, and `"0000"` stay distinct without trailing-zero collisions or an extra length slot. `policyId` is 28 raw bytes left-aligned and zero-padded to 32 bytes, giving `MintSubject` 5 × 32-byte fields (160 bytes = 3 SHA-256 blocks, matching `OutputSubject`'s proving cost).
- **Per-variant `CardanoReader` seam.** `cardanoAttestor` takes `reader: { output?, mint? }` instead of one union-typed read function. Operators can serve a single variant or all variants without writing a runtime dispatcher, and unconfigured variants fail closed before reading. `createDolosReader(source)` wires both readers over one UTxO-RPC source.
- **Depth is policy, not law.** Each app sets its own confirmation depth in the policy, so the law does not change when apps need different finality ([ADR 0014](https://github.com/txpipe/thoth/blob/main/docs/adr/0014-chain-event-kinds.md)).
- **One law per chain, one policy variant per event shape.** Adding an event shape adds a variant, not a law, so other chains' hashes never change ([ADR 0014](https://github.com/txpipe/thoth/blob/main/docs/adr/0014-chain-event-kinds.md)).
- **The salt is public, which diverges from ADR 0012.** Chain values are public, so a secret salt would only hide the event linkage ([ADR 0014](https://github.com/txpipe/thoth/blob/main/docs/adr/0014-chain-event-kinds.md), [ADR 0012](https://github.com/txpipe/thoth/blob/main/docs/adr/0012-nullifier-hashes-a-secret-attestor-derived-salt.md)).
- **The watched address is a policy pin and an `addressHash` fact.** The policy hash seals the address the attestors enforce; the `addressHash` fact carries the same address into the claim, so an app's predicate can read it in-circuit.
- **The window is the event's block time, which diverges from ADR 0005.** Every attestor derives the same window from the block, so they sign the same message ([ADR 0014](https://github.com/txpipe/thoth/blob/main/docs/adr/0014-chain-event-kinds.md), [ADR 0005](https://github.com/txpipe/thoth/blob/main/docs/adr/0005-window-is-when-the-attestor-observed.md)).
- **No witness binds the claim context, which diverges from ADR 0011.** The attestor reads the chain itself, and the window follows from the event, so nothing the client chooses can move it ([ADR 0014](https://github.com/txpipe/thoth/blob/main/docs/adr/0014-chain-event-kinds.md), [ADR 0011](https://github.com/txpipe/thoth/blob/main/docs/adr/0011-evidence-binds-the-claim-context.md)).
- **Evidence is a locator, not the payload.** The client points at an event; the attestor re-reads it and derives every field that describes the event, so client input can only choose what to attest, never what the claim says ([ADR 0014](https://github.com/txpipe/thoth/blob/main/docs/adr/0014-chain-event-kinds.md), [ADR 0007](https://github.com/txpipe/thoth/blob/main/docs/adr/0007-no-evidence-commitment.md)).
- **The first reader speaks UTxO-RPC.** `@txpipe/thoth-cardano/dolos` reads events from a UTxO-RPC endpoint such as Dolos, with no EffectStream node in between. The attestor's `CardanoReader` and the client's `read` accept any function returning the variant's observation, so a reader over another source, such as Blockfrost or Ogmios, plugs in without a change to the law or the policy hash.
- **Each variant is additive.** The variant tag is part of the policy hash, so a new variant does not change existing hashes. See [adding a variant](https://github.com/txpipe/thoth/blob/main/packages/cardano/docs/adding-a-variant.md).

## Links

- [Thoth (repo root)](https://github.com/txpipe/thoth): overall architecture and docs
- [CONTEXT.md](https://github.com/txpipe/thoth/blob/main/CONTEXT.md): the glossary
- [docs/DESIGN.md](https://github.com/txpipe/thoth/blob/main/docs/DESIGN.md): the architecture and the claim
- [docs/kind-author-guide.md](https://github.com/txpipe/thoth/blob/main/docs/kind-author-guide.md): how to add a kind
- [docs/adr/0014-chain-event-kinds.md](https://github.com/txpipe/thoth/blob/main/docs/adr/0014-chain-event-kinds.md): the chain-event kind contract
- [dApp integration guide](https://github.com/txpipe/thoth/blob/main/packages/cardano/docs/dapp-integration.md): client setup, the policy slot map, collecting a threshold, handing the claim to the contract, and the live check
- [Adding a variant](https://github.com/txpipe/thoth/blob/main/packages/cardano/docs/adding-a-variant.md): how to add an event shape to this package
- [`@txpipe/thoth-core`](https://github.com/txpipe/thoth/tree/main/packages/core): the claim and `policyHashOf`
