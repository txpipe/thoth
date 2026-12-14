Thoth workshop speech

Introduction

[Slide: title, status, one line.]

Hey everyone. Thanks for coming. I'm [name], and today I want to talk about Thoth, an attestation layer for Midnight.

In this presentation I'll explain the problem from which Thoth was born, the design, and how to use it. At the end we'll show a demo that uses Thoth to implement a voting dApp based on GitHub organization membership.

Who we are

[Slide: TxPipe logo and one line.]

TxPipe builds open-source infrastructure for Cardano and Midnight, and Thoth is part of that work.

The problem

[Slide: witness diagram — the contract can keep data private but cannot tell whether it is real.]

A Midnight contract can use data external to the blockchain if it comes locally from the user's machine through a witness. That data is usually private. It can be a secret key the user generates and provides, and it is never meant to be published on-chain.

[Slide: self-attestation — the caller manufactures the value.]

But what if we want the contract to know a fact? It could be a private fact, like a balance, or it could be public, like a game score. Nothing stops us from manufacturing a fact and feeding it directly to the contract. That problem is called self-attestation.

A witness proves that the user knows a value. It does not prove where the value came from. That is the boundary we are trying to move.

[Slide: single oracle — one key, one point of failure, sees the request.]

For a public fact we could rely on an oracle. That gives us a signature, but it also gives us a single point of failure. The oracle sees the request, and whoever runs it decides what is true.

[Slide: three requirements — proof of source, several signers, privacy.]

What we want is for contracts to tell that a fact is real and comes from a legitimate source, with multiple independent entities vouching for it, without the fact ever going on-chain.

Our solution: Thoth

[Slide: the pitch — a contract accepts a fact only when N of M attestors sign the same claim; the values stay private.]

This is where Thoth comes in.

Thoth is an attestation layer for Midnight. A contract accepts a fact only when it has been signed by at least N of M trusted attestors. The fact arrives as private data through a witness, and the contract verifies the signatures in-circuit.

[Slide: two lanes — TypeScript libraries off-chain, two Compact modules on-chain.]

Technically, Thoth is a set of TypeScript libraries and two Compact modules. The libraries handle evidence, attestation and collection off-chain. The Compact side has two modules: the attestation module verifies the claim and its N-of-M signatures, and the registry module holds the keys those signatures are checked against.

[Slide: what goes on-chain — the commitment and the nullifier, not the values.]

The values themselves never go on-chain. The contract stores a commitment and a nullifier. The commitment lets the app open the claim later. The nullifier stops the same observation from being accepted twice.

Then the app's own circuits run their predicates over the values.

An attestation layer over Midnight

[Slide: "The claim" — a signed receipt. One line: a claim states what was observed.]

Take a simple example: a voting contract that only lets members of an organization vote.

[Slide: the example as a small flow — voter → GitHub API → attestor → voting contract. Keep it secondary; the next slide is the point.]

Thoth is built around one object: the claim. The claim is a signed statement of what was observed. In the example, it says: this account was an active member of this organization, at this time, under these rules.

[Slide: four boxes. "Which app? Under what rules?" → app id, policy hash. "What was observed, and when?" → window, values, present. "What is it about?" → subject hash. "Who can use it?" → holder, salt. The questions are the headline; the field names are small.]

The claim answers four questions, and each answer is a field the contract checks.

Which app is it for, and under what rules was it observed? What was observed, and when? What is it about? Who can use it?

[Slide: the claim as one flat vector of fields. Caption: "the entire signed message; no unsigned side channel."]

All of those answers are fields of the signed message. If the contract checks it, an attestor signed it.

Attestors certify facts, not decisions. The claim says the account was a member. The voting contract decides whether that vote counts.

Roles

[Slide: one slide — three columns: client, attestor, contract; what each sees, holds and decides.]

The client is the dApp. It obtains evidence, requests attestations, collects signatures, and submits the claim to the contract. It assigns each attestor its registry slot, the position of its key in the contract's registry, and fixes the holder and window before collecting.

The attestor is an independent operator. It verifies evidence under a policy and signs the claim it derives. It never learns how the claim is used, and one attestor can serve many apps.

The contract pins the attestors' keys and the threshold at deploy. It keeps the registry, verifies the claim and its signatures in-circuit, validates the app id, policy hash, window, holder secret and replay, and stores accepted claims behind a commitment.

The contract does not run the predicate. It exposes the vaulted claim to the app's own circuits, and the app decides what the fact means.

Notice what each role does not learn. The attestor does not learn how the claim is used. The contract does not see the raw evidence. The user's credentials do not reach the witness, the attestor, or the chain.

The threshold is sealed in the contract at deploy. The client mirrors it for collection, but the contract is what enforces it.

Policies

[Slide: policy anatomy — allowed hosts, disclosure rules, slot map, body rule; the hash seals it.]

A policy is what one attestation must satisfy. It says which hosts are allowed, which fields are disclosed, how a string becomes a value, and which slot it fills.

The claim carries no kind. The policy hash stands in for it. Its hash commits to the kind tag, the versioned name of the kind, the policy and the wire version. The contract seals a set of accepted policy hashes.

A requester cannot swap in a laxer policy. And a new kind needs no contract change: you seal its hash.

Every attestor in a trusted set must enforce the same policy. If they do not, their messages differ and never reach the threshold.

Implementation: the attestor

[Slide: one slide — law vs instance, then the attestor's checklist.]

A kind is a law: schemas for its policy, evidence and claim; a verify step; and a message encoding. A law is keyless and shareable.

An attestor is one instance of a law plus a signing key. The descriptor you hand to dApps drops the key, so it cannot sign. The instance builder takes the public key and the signer from one key pair, so an instance cannot sign under a key that is not its own.

The attestor checks, in order: who signed the evidence, or which proof root it comes from; the evidence itself; whether it matches the policy; whether the observation is inside the window; whether the subject and salt match what the evidence fixes; and whether the values and present flags say exactly what was shown.

Then the attestor signs the claim it derived, not the claim the client proposed. The proposal supplies the app id, the holder, the window where the evidence binds it, and the slot counts.

In zkFetch, the salt, the value that feeds the nullifier, is the claim context digest the witnesses signed. Evidence signed for one holder cannot become a claim for another. That binding stops a stolen proof from being replayed under a new holder.

Kinds: zkFetch

[Slide: prover → witness → attestor; secret headers redacted; witnesses must agree.]

zkFetch proves an HTTPS response. The witness is the party that runs the fetch and signs what it saw. The prover is the client-side component that talks to the witness. Each attestor trusts exactly one witness, by address, and the client runs one prover per attestor.

Credentials are secret headers. The token is redacted in the TLS transcript; the witness never sees it. The user authenticates to the API, and the token does not go to the attestor, the witness, or the chain.

The policy pins the host, the disclosure rules, the slot parse rules, and the body rule. Regexes are written for RE2; the prover refuses to run without it, and every witness must run it too.

Before asking any attestor, the client requires every witness to agree. Then it counts only signatures over one exact message, so disagreeing witnesses fail closed instead of picking one.

Client side

[Slide: one slide — trusted set with registry slots; collect, vet, place signatures.]

On the client, the trusted set is built from your registry size and the descriptors you pin. It rejects duplicate ids, duplicate keys, duplicate slots, and slots outside the registry.

The client checks every returned attestation before collecting it: the pinned key, the expected claim, the message encoding and the signature. A broken transport cannot make you submit a forged signature.

The threshold and the registry are enforced by the contract. The client cannot read the contract's N, so you set the threshold in your collection options and keep it aligned.

Then place each signature at its registry slot. Never by reply order. The slot is assigned by your app, not by the attestor; one attestor can serve many apps at different slots.

The code maps each collected attestation to its registry slot, and fills an unqueried slot with a dummy signature. An empty slot never counts toward N.

Configuring the contract

[Slide: embed and seal — module parameters, constructor seals.]

On the contract, embed two modules. The attestation module verifies the message and the threshold. The registry module holds the keys.

The attestation module takes five numbers: the signed-message length, the number of numeric value slots, the number of byte halves, the threshold N, and the signature count M. The byte halves are twice the number of byte values, because each 32-byte value is two 16-byte halves. The slide has the exact formula.

In the constructor, seal the app id, the freshness window, the max window, the accepted policy hashes, and the registry keys. The registry rejects duplicate keys and a second initialization.

[Slide: verification circuit checklist, then vault.]

The verification circuit checks the version, the app id, the policy hash, N signatures by slot, absent slots zero, the window, the holder secret and replay. Then it vaults the claim under a commitment.

The ledger also stores the vault pseudonym and the window. It does not store the values.

The window check is stricter than it looks. The claim's window must not be inverted, must not exceed the max window, and the block time must be at or after the window start and before the window end plus the freshness window.

The absent-slot rule is where honest mistakes happen. A measured zero is valid, but its present flag must be true. An absent slot must carry zero. The contract rejects anything else.

[Slide: source binding is the app's predicate — recompute subjectHash in-circuit.]

Here is the part people miss: the module does not check the source. The subject hash is signed, but the contract does not compare it. Source binding is the app's job.

Your predicate takes the subject as private input, recomputes the hash in-circuit, and pins only the fields you need.

[Slide: the other predicate rules — present, holder, salt, one-per-fact — are in the contracts README.]

Set up

[Slide: install, versions, quickstart, guides; status.]

To run this today: install the package, pin Compact 0.36.1 and compact-runtime 0.21.0. The quickstart is the acceptance test: two zkFetch witnesses, two attestors, a 2-of-3 claim, and the contract simulator.

The guides are in the repo: the contracts README, the zkFetch dApp guide, the attestor guide, and the kind author guide.

Remember the status: in development, unaudited. Don't protect real value.

Live example (optional)

[Slide: optional demo — what you're about to see.]

Include this section only if the demo is ready. If it is not, end the talk after Set up. The talk stands alone without it.

What the demo shows

[Slide: three things to watch — token local, same claim, sealed policy and org.]

This is the voting app from the example. You paste a GitHub token, the app proves your membership in an organization, and your vote goes to a contract on [network].

The attestors are real, the proof server is real, and the network is real, so there will be waits.

Three things to watch. The token stays local; it goes into the request as a secret header and never reaches the witness. The attestors must sign the same claim; if they disagree, the vote does not go through. And the contract accepts only the sealed policy and the org the predicate pins.

[DEMO — confirm app labels, network, attestor count, and whether the app keys one vote per account on the GitHub login.]

Live walkthrough

[Slide: walkthrough beats, with the current step highlighted.]

[DEMO — follow the app. Replace the bracketed labels with its own.]

Connect the wallet. This is the dApp's identity on the network.

Paste the GitHub token. The dApp uses it locally to authenticate the request.

Prove membership. The witness fetches the org membership endpoint and signs the response. This is the zkFetch proof; it takes about [n] seconds.

Collect signatures. Each attestor verifies the evidence and signs the claim. We need [N] of [M].

Submit. The wallet proves the contract circuit and sends the transaction. The verification circuit takes about 9 seconds warm.

Wait for inclusion. [Network] takes about [n] seconds.

Read the result.

If a wait runs long, narrate the stage: this is the proof being generated, or this is the network including the transaction. The wait is part of the lesson.

What just happened

[Slide: claim fields, nullifier, app state.]

The policy hash is sealed in the contract. The claim carries the membership state and the account identifier. The signatures sit at the registry slots. The nullifier is on-chain; the values are not.

The vote itself is app state. [DEMO — if the app keeps its own one-vote-per-account set: say that the app also keeps its own record of who has voted, and that this is not Thoth's nullifier. The nullifier stops the same observation from being accepted twice; one vote per account is application logic. If it does not, say that one vote per account would be the app's own state, and that the nullifier alone does not give it to you.]

What did not go on-chain: the token, the login, the membership response.

Close and Q&A

[Slide: three takeaways and links.]

Three things to take away.

A witness is private, not true. N of M attestors plus a sealed policy hash gives you assurance without a single oracle. The values stay private, and the nullifier stays public.

Thoth is in development. The v0 milestone is the work before the first tag, Next is what comes after, and frozen is for ideas we are not doing yet. The docs site, the design doc, the kind author guide and the ADRs are in the repo.

Thank you. I'll take questions.

Q&A backup

Why not just use a single oracle?

A single signature is fine when one authority is genuinely enough. Thoth targets the case where it is not: several independent operators vouch for the same claim, and the contract enforces the threshold. If one signature is enough, the registry and threshold are redundant; a plain signature checked in a witness function does the job.

What stops N attestors from colluding?

Nothing on-chain. Colluding attestors are out of scope. The app pins operators it believes are honest and independent; the design makes that assumption explicit. The same assumption underlies any threshold.

Why is the nullifier public? Doesn't it leak the fact?

It leaks what the kind's salt allows. In zkFetch the salt is the claim context digest, which follows the holder and window the client binds before proving, so an outsider cannot confirm a guessed value. In a chain-event kind the values are public anyway, so the salt is public and the nullifier reveals the event. The contracts README lists exactly what the ledger makes public.

Can I rotate an attestor without redeploying?

No. The registry keys are sealed at deploy. Rotating an attestor means deploying a new contract. That is a deliberate trade: no admin key can rewrite the trust set.

Can I use a different chain or a different source?

Yes. A kind is a law: evidence schema, policy schema, derivation, verification and message. A new kind needs no contract change. You seal its policy hash. The kind author guide walks through it, and cardano@1 is the worked example for a chain-event kind.

Why is the zk-tls package AGPL?

It links Reclaim Protocol's attestor-core, which is AGPL-3.0-only. The rest of Thoth is Apache-2.0. If AGPL does not fit your app, do not include that package, or get a commercial license from Reclaim.

Is this audited?

No. It is in development and unaudited, with known security issues. Do not use it to protect real value. The claim format may still change.

