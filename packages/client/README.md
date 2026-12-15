# @txpipe/thoth-client

The dApp side of Thoth, for kind authors writing a kind's client and for apps that use one: the attestors an app pins, the interface to reach them, and the check every returned attestation passes before it is collected.

> **In development.** Thoth is unaudited and has [known security issues](https://github.com/txpipe/thoth/issues?q=is%3Aissue+is%3Aopen+label%3Asecurity). Don't use it to protect real value. The claim format may still change.

## Install

```bash
npm install @txpipe/thoth-client zod
```

It needs `zod@^4.6.7` as a peer dependency.

## Usage

A kind's client does three things with this package: build the trusted set from the app's registry, reach one attestor through a transport it supplies, and vet the attestation that comes back. A dApp then names the collected signatures by their slots for the contract.

```ts
import type { JubjubPoint, JubjubSchnorrSignature } from '@midnight-ntwrk/compact-runtime';
import {
  type AttestorTransport,
  buildTrustedSet,
  memberOf,
  resolveAttestation,
  slotSignaturesOf,
} from '@txpipe/thoth-client';
import { jubjubVerifier } from '@txpipe/thoth-client/jubjub';

// The app assigns each attestor the index of its key in the deployed registry.
const trusted = buildTrustedSet({
  registrySize: 3, // the contract's #M
  attestors: [
    { attestor: alice, registryIndex: 0 },
    { attestor: bob, registryIndex: 2 },
  ],
}); // throws InvalidTrustedSetError

// JSON carries neither bigint nor bytes, so tag them; the attestor's server must use the same pair.
const toJson = (value: unknown): string =>
  JSON.stringify(value, (_, v) =>
    typeof v === 'bigint'
      ? { $bigint: v.toString() }
      : v instanceof Uint8Array
        ? { $bytes: [...v] }
        : v,
  );
const fromJson = (text: string) =>
  JSON.parse(text, (_, v) =>
    v?.$bigint !== undefined
      ? BigInt(v.$bigint)
      : v?.$bytes !== undefined
        ? Uint8Array.from(v.$bytes)
        : v,
  );

// Your kind's client supplies the transport; this package only defines the interface.
const transport: AttestorTransport<MyDefinition, JubjubPoint, JubjubSchnorrSignature> = {
  async request(attestor, input) {
    const res = await fetch(`${attestor.id}/attest`, { method: 'POST', body: toJson(input) });
    if (!res.ok) throw new Error(`attestor ${attestor.id} rejected: ${res.status}`);
    return fromJson(await res.text());
  },
};

// Ask one attestor, then vet its answer before collecting it.
const member = memberOf(trusted, 'alice'); // throws AttestorNotInTrustedSetError
const attestation = await transport.request(member.attestor, input);
const collected = await resolveAttestation({
  trusted,
  member,
  attestation,
  expectedClaim: claim, // the parsed claim you asked for
  verifier: jubjubVerifier,
}); // throws AttestationMismatchError

// Your collect gathers N of these. A dApp names their signatures by slot, in
// slot order, for its contract's getSignatures witness.
const signatures = slotSignaturesOf(gathered); // gathered: the N collected attestations
```

`attestorOf(trusted, id)` returns the descriptor alone and `attestorIdsOf(trusted)` lists every member's id. The errors come from `@txpipe/thoth-client/errors`; each carries the attestor's id, and `AttestationMismatchError` and `InvalidTrustedSetError` add a `reason` naming the failed check.

## Concepts

- [Attestor](https://github.com/txpipe/thoth/blob/main/CONTEXT.md#roles): an entity that verifies evidence under a policy and signs a claim. Its descriptor (`id`, keyless `definition`, `publicKey`) comes from [`@txpipe/thoth-core`](https://github.com/txpipe/thoth/tree/main/packages/core).
- [Trusted set](https://github.com/txpipe/thoth/blob/main/CONTEXT.md#signing-and-collection): the app's pinned attestors, each with its registry slot. `TrustedSet` in code; each member is a `TrustedAttestor`.
- [Registry slot](https://github.com/txpipe/thoth/blob/main/CONTEXT.md#signing-and-collection): the position of an attestor's key in the app's [registry](https://github.com/txpipe/thoth/blob/main/CONTEXT.md#on-chain). `registryIndex` in code, bounded by `registrySize`, the contract's `#M`.
- [Attestation](https://github.com/txpipe/thoth/blob/main/CONTEXT.md#signing-and-collection): the signed artifact one attestor returns, with the claim, the message, its public key and its signature. `CollectedAttestation` pairs one with the slot it answered from, and `slotSignaturesOf` turns a set of them into the contract's `SlotSignature` entries.

## Guarantees and limits

- `buildTrustedSet` rejects a registry size outside `[1, 65536]` (the range of the contract's `Uint<16>` slots), an empty set, duplicate ids, duplicate public keys, duplicate slots and slots outside `[0, registrySize)`, so a `TrustedSet` is valid by construction. It may pin fewer attestors than the registry holds. The returned set, its `attestors` array and each member object are a frozen copy of what was validated, so later edits to the input array or member objects do not change the set. Each member's `attestor` descriptor is shared by reference and not frozen; do not mutate descriptors after pinning them.
- `resolveAttestation` checks that the member is in the trusted set, that the returned key is the pinned key, that the claim equals the parsed claim you asked for, that the message encodes that claim, and that the signature verifies. A verifier that throws counts as an invalid signature. It compares schema outputs and does not apply input transforms again.
- `registryIndex` is app-owned and names each signature. The contract takes exactly `N` `{ registryIndex, signature }` entries in increasing slot order and verifies each signature against `keys[registryIndex]`; the signed message binds no slot, registry or contract. You assign each attestor the index of its key in your deployed registry; a wrong slot is not detected here, only by the contract. `slotSignaturesOf` sorts by slot and throws a `RangeError` for a slot outside the contract's `Uint<16>` range (`[0, 65535]`) or two entries for one slot; never name or order a signature by anything else.
- `slotSignaturesOf` does not count: pass it exactly the threshold's attestations, as a kind's `collect` returns them. The contract rejects any other number.
- The threshold and the registry are enforced by the contract, not here. This package vets one attestation at a time; the kind's client drives the fan-out and the threshold.
- No transport is included. The kind's client or the app supplies one and decodes wire values into the typed `Attestation` before vetting.
- Honest attestors are assumed. Vetting proves who signed, not that what they signed is true; N colluding attestors can certify a false claim (ADR 0003).

## Design decisions

- **Registry slots belong to the trusted set, not to the attestor.** One attestor serves many apps at different slots, so each app records the slot its own registry assigned. `resolveAttestation` takes the trusted member itself, so a result only carries a slot the set assigned, and transports see only the descriptor.
- **Signatures are verified before collection.** A broken or malicious transport could otherwise return a forged signature with the right key and message, and the transaction would fail after submission and cost fees.
- **The verifier is pluggable, and the main entry point imports no crypto library.** `@txpipe/thoth-client/jubjub` ships the contracts' Jubjub Schnorr scheme on Compact runtime `0.21.0`, the version the contracts pin.
- **The response carries no kind label.** The pinned definition is the kind; for zkFetch the signed policy hash commits to the law tag, policy and wire version ([ADR 0002](https://github.com/txpipe/thoth/blob/main/docs/adr/0002-no-kind-on-chain-policy-hash.md)).

## Links

- [Thoth (repo root)](https://github.com/txpipe/thoth): overall architecture and docs
- [docs/DESIGN.md](https://github.com/txpipe/thoth/blob/main/docs/DESIGN.md): architecture overview and flow
- [docs/kind-author-guide.md](https://github.com/txpipe/thoth/blob/main/docs/kind-author-guide.md): how to add an attestor kind on top of this package
- [ADR 0003](https://github.com/txpipe/thoth/blob/main/docs/adr/0003-colluding-attestors-out-of-scope.md): colluding attestors are out of scope
- [`@txpipe/thoth-core`](https://github.com/txpipe/thoth/tree/main/packages/core): `AttestorDescriptor`, `Attestation`, `AttestationInput`
- [`@txpipe/thoth-attestor`](https://github.com/txpipe/thoth/tree/main/packages/attestor): the attestor-side `Attestor.attest` that `AttestorTransport` mirrors
- [`@txpipe/thoth-zk-tls`](https://github.com/txpipe/thoth/tree/main/packages/zk-tls): the zkFetch kind, a client built on this package
- [`@txpipe/thoth-contracts`](https://github.com/txpipe/thoth/tree/main/packages/contracts): the on-chain registry that verifies each signature against the slot it names
