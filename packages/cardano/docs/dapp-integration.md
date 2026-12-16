# @txpipe/thoth-cardano dApp integration

How to act on a Cardano event from a Midnight dApp: set up the client, write
the policy, collect a threshold of attestations, and hand the claim to the
contract. The [package README](../README.md) defines the
[terms](../README.md#concepts) and lists the
[checks and limits](../README.md#guarantees-and-limits); this guide is the
walkthrough.

## Client setup

`cardanoClient.init` takes:

- **`trusted`.** The attestors your app pins, built with
  `@txpipe/thoth-client`'s `buildTrustedSet({ registrySize, attestors })`. `registrySize` is your
  contract's `#M`; each member pairs an attestor's descriptor with the
  `registryIndex` of its key in the deployed registry. The attestor does not
  choose its slot.
- **`transport`.** How the client reaches each attestor. You supply an
  `AttestorTransport`; the
  [@txpipe/thoth-client README](../../client/README.md#usage) gives the recipe.
  JSON carries neither bigint nor bytes, so the recipe tags them with `toJson`
  and `fromJson`; your attestor's server must decode with the same pair, or
  every reply fails the claim or signature check.
- **`verifier`.** The signature verifier. For Jubjub Schnorr, use
  `jubjubVerifier` from `@txpipe/thoth-client/jubjub`.
- **`policy`.** The one policy every attestor in the set enforces; see
  [The policy](#the-policy). Its hash is signed into every claim, and your
  contract must seal it.
- **`appId`.** The 32 bytes naming your app, signed into every claim.
- **`valueSlots`.** Your contract's `#V`, the numeric slot count, up to 64.
- **`byteSlots`.** Optional: your contract's `#W`, the number of 32-byte byte
  values you measure, up to 64. Defaults to `0`.
- **`read`.** Your own read of the event, narrowed statically by `policy.kind`
  (`OutputLocator` → `OutputObservation` for `output`; `MintLocator` →
  `MintObservation` for `mint` and `burn`). `collect` stops waiting for it at
  `expiresAt` and throws `expired`; a read it abandons keeps running until your
  provider settles it.

A complete setup:

```ts
import { buildTrustedSet } from '@txpipe/thoth-client';
import { jubjubVerifier } from '@txpipe/thoth-client/jubjub';
import { cardanoClient } from '@txpipe/thoth-cardano/client';
import { createDolosSource, readOutputObservation } from '@txpipe/thoth-cardano/dolos';

const source = createDolosSource({ uri: 'http://localhost:50051' }); // your UTxO-RPC endpoint

const client = cardanoClient.init({
  trusted: buildTrustedSet({
    registrySize: 3, // the contract's #M
    attestors: [
      { attestor: descriptorA, registryIndex: 0 },
      { attestor: descriptorB, registryIndex: 1 },
    ],
  }),
  transport, // the @txpipe/thoth-client README recipe
  verifier: jubjubVerifier,
  policy, // see The policy below
  appId, // 32 bytes
  valueSlots: 3, // the contract's #V
  byteSlots: 1, // the contract's #W, one byte value
  read: (locator) => readOutputObservation({ source, ...locator }),
});
```

`createDolosSource` builds a reader over a UTxO-RPC endpoint. Use
`readOutputObservation` for `output` policies, and `readMintObservation` for
`mint` and `burn` policies: each reads one transaction, its block and the tip
in one call and returns the variant's validated observation. A different
provider works if it returns the same `OutputObservation` or `MintObservation`.

Both readers check the response's transaction hash against the locator, so an
endpoint that answers with a different transaction is caught before anything is
read. The source is still trusted to describe its own chain
([ADR 0003](../../../docs/adr/0003-colluding-attestors-out-of-scope.md)): the
block it reports is bound into the subject, and each attestor derives the claim
again from its own read, so a client endpoint that invents a block yields a
claim the attestors refuse.

## The policy

`CardanoPolicy` is a union over three variants: `output`, `mint`, and `burn`.

An `output` policy watches one output at one address:

```ts
import { cardanoPolicyHashOf, type OutputPolicy } from '@txpipe/thoth-cardano';

const policy: OutputPolicy = {
  kind: 'output',
  network: 'preview',
  networkMagic: 2, // preview 2, preprod 1, mainnet 764824073
  confirmationDepth: 30,
  address: 'addr_test1…', // the address you watch
  slots: [
    { slot: 0, name: 'blockTime' },
    { slot: 1, name: 'blockNumber' },
    { slot: 2, name: 'lovelace' },
    { slot: 3, name: 'txHash' }, // byte slots start at #V = 3
  ],
};

const policyHash = cardanoPolicyHashOf(policy); // seal this in the contract
```

A `mint` or `burn` policy watches a transaction's `mint` field under one
minting policy id (with an optional `assetName` pin):

```ts
import { cardanoPolicyHashOf, type MintPolicy } from '@txpipe/thoth-cardano';

const mintPolicy: MintPolicy = {
  kind: 'mint', // or 'burn' with fact 'burned'
  network: 'preview',
  networkMagic: 2,
  confirmationDepth: 30,
  asset: {
    policyId: 'ab…', // 56 lowercase hex characters (28 bytes)
    assetName: 'cd…', // optional: omit for any token under policyId, '' for the empty name
  },
  slots: [
    { slot: 0, name: 'blockTime' },
    { slot: 1, name: 'blockNumber' },
    { slot: 2, name: 'minted' },
    { slot: 3, name: 'assetNameHash' }, // byte slots start at #V = 3
  ],
};

const mintPolicyHash = cardanoPolicyHashOf(mintPolicy);
```

`slots` is an array of `{ slot, name }` entries:

- **`output` numeric facts** fill the first `#V` slots: `blockTime`, `slot`,
  `blockNumber`, `lovelace`, `outputIndex`, and `assetQuantity`, which also
  needs the policy's `asset` pin.
- **`output` byte facts** fill `#V .. #V+W-1`: `txHash`, `blockHash`, and
  `addressHash`.
- **`mint` and `burn` numeric facts** fill the first `#V` slots: `blockTime`,
  `slot`, `blockNumber`, and `minted` (for `mint`, net positive quantity) or
  `burned` (for `burn`, positive magnitude of a net negative quantity).
- **`mint` and `burn` byte facts** fill `#V .. #V+W-1`: `txHash`, `blockHash`,
  `policyId` (28 bytes left-aligned, zero-padded to 32 bytes), and
  `assetNameHash` (see [Design decisions](../README.md#design-decisions)).
- Each slot index and each fact name appears once. The parser sorts the entries
  by slot, so the order you write them in does not change the hash.
- A slot you do not declare is signed absent: `present` is false and the value
  is zero. All facts are opt-in: a pinned-asset mint policy measuring only
  `minted` deploys with `#V = 1, #W = 0`.

`cardanoPolicyHashOf` parses the policy and hashes it under the `cardano@1` law
and the claim wire version, so the hash commits to every field, including
`networkMagic` and `confirmationDepth`. The contract seals that hash; a claim
under any other policy is rejected. The README's
[Guarantees and limits](../README.md#guarantees-and-limits) lists the field
checks, from the fixed public magics to the address prefix and the duplicate
slot rules.

`cardanoClient.init` rejects a policy whose slots do not fit `valueSlots` and
`byteSlots`, so a policy that parses can still fail at init.

## Collecting a threshold

```ts
import { holderCommitmentOf } from '@txpipe/thoth-core/claim-context';

const attestment = await client.collect(
  { txHash, outputIndex }, // or { txHash, policyId, assetName } for mint/burn
  {
    holder: holderCommitmentOf(secret), // 32 random bytes, fresh per claim
    expiresAt: Date.now() + 60_000,
    threshold: 2, // the contract's #N
    attestorTimeoutMs: 5_000,
  },
);
```

The client reads the event once, derives `windowStart = windowEnd = block.time`,
and every attestor derives the same window from its own read and refuses a
proposal that differs.

The options:

- **`holder`.** A 32-byte commitment from a fresh secret,
  `holderCommitmentOf(secret)`. Keep the secret: the contract binds the vaulted
  claim to it, and opening the claim needs it.
- **`expiresAt`.** A local deadline in Unix milliseconds, not signed. It
  bounds the attestor attempts but not your read.
- **`threshold`.** The number of distinct registry slots that must sign; set
  it to your contract's `#N`.
- **`attestorTimeoutMs`.** The limit for one attestor, covering the transport
  and verification. An attempt is also cut at `expiresAt`.
- **`attestorIds`.** Optional candidate ids in contact order; defaults to the
  trusted set's order. The set must supply at least `threshold` distinct slots.

`collect` reads once, checks its read against the locator and the policy,
derives the claim, and asks the candidates until `threshold` replies verify
against that claim and their pinned keys. It returns `{ claim, collected,
failures }`. `collected` is sorted by registry slot, and each entry carries its
`attestation.signature` and the `registryIndex` it answered from. `failures`
lists the attestors that failed along the way. The client does not check depth;
that is the attestors' alone (see [Depth and finality](#depth-and-finality)).

A collection that cannot reach the threshold throws `CardanoThresholdError`
with a `reason`:

- **`invalid-options`.** The options are malformed or cannot supply `threshold`
  distinct slots: a holder that is not 32 bytes, a non-positive threshold or
  timeout, or unknown ids. It is a bug in the call; fix it instead of retrying.
- **`expired`.** The deadline passed before or during the call. Retry with a
  later deadline only if the event can still land inside the contract's
  `freshnessWindow`: the window is the block time, so every retry spends the
  claim's remaining life.
- **`threshold`.** The candidates ran out before enough signatures verified.
  Read `failures` to choose between a retry and surfacing the problem.

Each failure is `{ registryIndex, reason }` with one of two reasons:

- **`timeout`.** The attestor did not answer inside its limit or the call
  deadline. Retry, possibly with a larger `attestorTimeoutMs` or a later
  `expiresAt`.
- **`attestation`.** The transport failed, the reply did not verify, or the
  attestor signed another claim. A transient transport error may pass on a
  retry. A block that is not deep enough is also this reason, because the
  attestor rejects before it signs, so a first attempt right after the event
  may fail until the chain advances. Repeated `attestation` failures across
  the set mean the attestors are down, on another network, or reading a
  different event; surface that.

No remote error text crosses the boundary: a failed attestor is one of these
two reasons and its slot. Instrument your transport if you need the cause. A
read that throws, or a claim derivation that fails, throws out of `collect`
unchanged; those are your provider's errors, not threshold failures.

## Handing it to the contract

`attestment.claim` is the claim every collected attestor signed, and
`attestment.collected` holds exactly `threshold` attestations, sorted by the
registry slot each answered from.

```ts
import { slotSignaturesOf } from '@txpipe/thoth-client';
import { nullifierOf, toContractClaim } from '@txpipe/thoth-core/claim';

// In your contract's getAttestationWitness:
return [privateState, toContractClaim(attestment.claim)];

// In your contract's getSignatures:
return [privateState, slotSignaturesOf(attestment.collected)];

// Off-chain, the vault key your predicate opens the claim with:
const nullifier = nullifierOf(attestment.claim);
```

`getAttestationWitness` returns the claim in the contract's shape, and
`getSignatures` returns exactly N signatures, each named by its registry slot,
in slot order. Send no placeholder for a slot you did not collect: the
contract takes N signatures, so set `threshold` to its N.

`verifyAttestation` rebuilds the signed message with `buildMessage`, verifies
each signature against the key of the slot it names, without revealing which
slots signed, and checks the policy hash, holder, window and nullifier before
it vaults the claim under its nullifier.
Pass `nullifier` to your predicate circuit, which opens the claim with
`openClaim(nullifier)` and the holder secret. The
[contracts README](../../contracts/README.md#guarantees-and-limits) lists every
check.

- **Seal the policy hash.** Insert `cardanoPolicyHashOf(policy)` into the
  constructor's `policyHashes` set with `disclose`. A claim under another
  policy is rejected before the signatures are checked.
- **Size the module to the slot map.** `#V` is your numeric slot count and
  `#W` your byte slot count ([attestation header](../../contracts/attestation.compact)).
  For the policy above, `#V` is 3 and `#W` is 1. The client's
  `valueSlots` must equal `#V`, and `byteSlots` must equal `#W`. `init`
  checks that the slot map fits, not that it matches the deployed contract.
- **Bind the holder in the predicate.** `verifyAttestation` checks
  `claim.holder == holderCommitment(getHolderSecret())` and vaults the claim
  under that holder, so only the secret's owner can submit it. That is not
  ownership of the event: any observer can collect a claim for the same event.
  If your predicate grants the event to a user, bind the claimant in your own
  state, keyed on the vault pseudonym that the module's `holderOf(secret)`
  returns.
- **Size `freshnessWindow` to the claim's age.** `windowStart` and `windowEnd`
  are both the block time, and the contract accepts the claim while block time
  is strictly before `windowEnd + freshnessWindow`. By submission the block is
  already `confirmationDepth` blocks old, plus the attestation round trips,
  proving and Midnight inclusion; size the window to cover all of that or the
  claim expires. A zero-width window fits `maxWindow` 0 when the contract
  accepts only cardano claims.
- **Key once-per-event state on the event's identity, not `subjectHash`.** The
  nullifier stops a second acceptance of the same observation, but a reorg
  moves the block and changes the subject, so the re-claimed event is a new
  claim. Key your own once-per-event state on `txHash` and `outputIndex` for
  `output` policies, or `txHash`, `policyId`, and `assetNameHash` for `mint`
  and `burn` policies.
- **`addressHash` and `assetNameHash` carry variable-length fields in-circuit.**
  For `output`, `addressHash` holds `cardanoAddressHashOf(address)` (the
  circuit hash of the lowercase bech32 string at its exact byte length). For
  `mint` and `burn`, `assetNameHash` holds `cardanoAssetNameHashOf(assetName)`
  (see [Design decisions](../README.md#design-decisions)). Recompute either hash
  with the exact byte length in-circuit.

The [contracts README](../../contracts/README.md) covers the module, the
parameters and `openClaim`. The
[acceptance test](../../contracts/test/acceptance-cardano.test.ts) is the
worked seam: two cardano attestors read one event, the client collects the
threshold, and the simulator accepts `toContractClaim`'s output.

## Depth and finality

Set the policy's `confirmationDepth` to the finality you accept. The attestor
checks it against its own tip before signing; the client does not check depth,
because its tip can differ. Depth `0` is accepted and carries the most rollback
risk, so measure `blockNumber` or `slot` and bound it in the predicate if you
need stronger finality. The README lists depth `0` under
[Guarantees and limits](../README.md#guarantees-and-limits);
[ADR 0014](../../../docs/adr/0014-chain-event-kinds.md) has the reasoning.

## Privacy

The salt is public, so a pending submission reveals the event it attests. One
event also mints one claim per app and policy, so an observer can race the first
acceptance: if your predicate grants the event to a user, bind the claimant;
otherwise first-come-first-served is the semantics you chose. The README's
[Guarantees and limits](../README.md#guarantees-and-limits) lists these limits.

## Live check

The live check reads one event from a real UTxO-RPC endpoint, runs one
attestor over that read, and collects a 1-of-1 claim through the client. It
skips unless `DOLOS_URL` names an endpoint, so `npm test` stays offline. Run it
from the repo root after building the packages:

```bash
npm run build
DOLOS_URL=http://localhost:50051 \
  npx vitest run packages/cardano/test/live.test.ts
```

A hosted endpoint takes its key in a header; `DOLOS_HEADERS` is a JSON object
sent on every call:

```bash
DOLOS_URL=https://cardano-preview.utxorpc-m1.demeter.run \
DOLOS_HEADERS='{"dmtr-api-key":"…"}' \
  npx vitest run packages/cardano/test/live.test.ts
```

The endpoint must retain the event's block: a Dolos in ledger-only or
sliding-history mode may not serve it. The default event is the preview
transaction in the recorded fixture; `CARDANO_TX_HASH` and
`CARDANO_OUTPUT_INDEX` name another one, and `CARDANO_CONFIRMATION_DEPTH` sets
the policy depth (default `0`). To also run the live mint/burn check against
that endpoint, set `CARDANO_MINT_TX_HASH`, `CARDANO_MINT_POLICY_ID`, and
optionally `CARDANO_MINT_ASSET_NAME` (defaults to `""`).

The check covers the live read, policy derivation, signing and client
verification. It does not check agreement between independent sources or an
N-of-M set; the
[acceptance test](../../contracts/test/acceptance-cardano.test.ts) covers
those offline.

## Links

- [Package README](../README.md): the policy, the attestor, the guarantees and
  the limits
- [@txpipe/thoth-client README](../../client/README.md): `buildTrustedSet`, the
  transport recipe and its `toJson`/`fromJson` pair
- [@txpipe/thoth-contracts README](../../contracts/README.md): the attestation
  module, its parameters and its checks
- [attestation.compact](../../contracts/attestation.compact): the `Claim`
  struct, `buildMessage` and the wire layout
- [ADR 0014](../../../docs/adr/0014-chain-event-kinds.md): the chain-event kind
  contract
- [CONTEXT.md](../../../CONTEXT.md): the glossary
- [cardano acceptance test](../../contracts/test/acceptance-cardano.test.ts):
  the end-to-end seam
- [Adding a variant](./adding-a-variant.md): how to add an event shape to this
  package
