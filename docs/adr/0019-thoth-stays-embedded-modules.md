# Thoth stays embedded modules until cross-contract calls carry private data

Status: accepted

Thoth ships as Compact modules that an app embeds in its own contract, and
deploys no contract of its own. Ledger 9 added contract-to-contract calls, so
the question comes up: why not one Thoth contract that every app calls? A
cross-contract call cannot carry what `verifyAttestation` reads.

`verifyAttestation` takes the claim, the `N` signatures and the holder secret
through the witnesses `getAttestationWitness`, `getSignatures` and
`getHolderSecret`. In a cross-contract call every argument crosses the
disclosure boundary, and a circuit reached through a contract value cannot call
a witness, directly or indirectly: it does not satisfy the contract type. A
shared Thoth contract called by an app contract would therefore receive the
claim, the signatures and the holder secret as public arguments. That publishes
the claim's values, the attestors that signed, and the holder secret that opens
the claim: it defeats the privacy the modules exist to provide.

Beyond privacy, a shared contract has three problems:

- The dApp ships the called contract's compiled module anyway: the runtime
  resolves a contract reference through a module provider the app supplies.
- A cross-contract call carries the proof of the circuit it calls, so the app
  pays to prove that circuit as well as its own.
- `#V`, `#W`, `#N` and `#M` are compile-time parameters, so one shared contract
  would fix one claim layout, threshold and registry size for every app.

The question reopens when the ledger lets cross-contract calls carry private
arguments, private returns and witnesses in the called circuit. That is phase 2
of [MPS-0021](https://github.com/midnightntwrk/midnight-improvement-proposals/blob/main/mps/mps-0021-phase2-contract-to-contract.md),
which is Proposed.

Considered options:

- A shared Thoth contract that vaults the claim. The user calls it directly, so
  the claim, the signatures and the holder secret stay witnesses; it verifies
  the claim and vaults it under the nullifier. The app contract checks vault
  membership through a cross-contract call and opens the claim from its own
  witness; the only argument that crosses the call is the public nullifier. It
  could serve key rotation (#21) and policy changes (#135), because the
  registry and the accepted policies become ledger state. It is rejected for
  now: it makes the registry shared and mutable, so an app no longer pins its
  own attestors, threshold and policies at deploy, and whoever can write the
  registry decides what every app trusts. It also keeps one fixed layout,
  threshold and registry size for every app. It is not built or tested.

