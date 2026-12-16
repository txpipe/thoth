---
marp: true
theme: thoth
size: 16:9
paginate: true
---

<!-- _class: cover first -->

<img src="./assets/thoth-logo-white.svg" class="logo" width="260" alt="Thoth logo" />

<p class="sub">An attestation layer for <span class="accent-c">Midnight</span></p>

<div class="built-by">
  <span>Built by TxPipe</span>
  <img src="./assets/txpipe.svg" alt="TxPipe logo" />
</div>

<!--
Hey everyone. Thanks for coming. I'm Lola, and with Nico here today we want to talk to you about Thoth, which is an attestation layer for Midnight.

In this presentation I'll explain the problem from which Thoth was born, the design, and how to use it. At the end we'll show a demo that uses Thoth to implement a voting dApp based on organization membership.
-->

---

<!-- _class: sparse -->

## TxPipe

<p class="bigline">Open-source <span class="accent-c">blockchain</span> infrastructure.</p>

<!--
We're from TxPipe, we build open-source infrastructure for blockchains, and Thoth is part of that work.
-->

---

<!-- _class: sparse -->

## Witnesses: private, but not <span class="accent">provably real</span>

<div class="flow" style="margin-top:40px;">
  <div class="box panel">
    <div class="t">User's machine</div>
    <div class="d">secret key, local data</div>
  </div>
  <div class="arrow">→</div>
  <div class="box panel cyan">
    <div class="t">Witness</div>
    <div class="d">private input</div>
  </div>
  <div class="arrow">→</div>
  <div class="box panel">
    <div class="t">Contract</div>
    <div class="d">uses it in-circuit</div>
  </div>
</div>

<!--
We know that a Midnight contract can use data that is external to the blockchain if it comes locally from the user's machine through a witness. That data is usually private. It can be a secret key the user generates and provides, and it is never meant to be published on-chain.
-->

---

<!-- _class: sparse -->
<span class="kicker">THE PROBLEM</span>
# <span class="accent">Self-attestation</span>

<div class="flow" style="margin-top:40px;">
  <div class="box panel pink">
    <div class="t">Caller</div>
    <div class="d">manufactures the "fact"</div>
  </div>
  <div class="arrow">→</div>
  <div class="box panel">
    <div class="t">Witness</div>
    <div class="d">passes it through</div>
  </div>
  <div class="arrow">→</div>
  <div class="box panel">
    <div class="t">Contract</div>
    <div class="d">believes it</div>
  </div>
</div>

<p class="bigline" style="margin-top:56px;">A witness proves you <span class="accent-c">know a value</span>.<br>Not <span class="accent">where it came from</span>.</p>

<!--
But what if we want the contract to know a fact? It could be a private fact, like a balance, or it could be public, like a game score. Nothing stops us from manufacturing a fact and feeding it directly to the contract. That problem is called self-attestation.

A witness proves that the user knows a value. It does not prove where the value came from. That is the boundary we are trying to move.
-->

---

<!-- _class: sparse -->

## The single-oracle answer

<div class="flow" style="margin-top:40px; align-items:stretch;">
  <div class="box panel pink" style="text-align:left; flex:1;">
    <div class="t">Oracle</div>
    <ul class="checklist small" style="margin:16px 0 0;">
      <li>One point of failure</li>
      <li>Sees the request</li>
      <li>Decides <strong>what is true</strong></li>
    </ul>
  </div>
  <div class="arrow">→</div>
  <div class="box panel" style="flex:1;">
    <div class="t">Contract</div>
    <div class="d">one signature</div>
  </div>
</div>

<!--
For a public fact we could solve this by using an oracle. That gives us a signature, one confirmation, but it also gives us a single point of failure. The oracle sees the request, and whoever runs it decides what is true.
-->

---

<!-- _class: sparse -->

## What we actually want

<div class="cols" style="margin-top:50px;">
  <div class="col panel">
    <h3>Proof of source</h3>
    <p class="small">real, legitimate source</p>
  </div>
  <div class="col panel">
    <h3>Several signers</h3>
    <p class="small">independent vouching</p>
  </div>
  <div class="col panel cyan">
    <h3>Privacy</h3>
    <p class="small">fact never on-chain</p>
  </div>
</div>

<!--
What we want is for contracts to be able to tell that a fact is real and comes from a legitimate source, with multiple independent entities vouching for it, without the fact ever going on-chain.
-->

---

<!-- _class: cover -->

<span class="kicker">Our solution</span>

# <span class="threshold">N of M attestation</span>

<p class="sub" style="font-size:34px; color:var(--ink);">
A contract accepts a fact only when <span class="accent">N of M trusted attestors</span><br>sign the same claim.
</p>

<!--
This is where Thoth comes in.

Thoth is an attestation layer for Midnight. A contract accepts a fact only when it has been verified and signed by at least N of M trusted attestors, that is the fact has been attested by them.
The fact arrives as private data through a witness, and the contract verifies both the fact and the signatures in-circuit, without revealing the data itself.
-->

---

<!-- _class: sparse -->

## Where Thoth runs

<div class="cols" style="margin-top:40px;">
  <div class="col panel">
    <h3>Off-chain · TypeScript</h3>
    <ul class="small">
      <li>Evidence</li>
      <li>Attestation</li>
      <li>Collection</li>
    </ul>
  </div>
  <div class="col panel">
    <h3>On-chain · Compact</h3>
    <ul class="small">
      <li><strong>Attestation:</strong> claim + sets threshold</li>
      <li><strong>Registry:</strong> keys + checks signatures</li>
    </ul>
  </div>
</div>

<!--
Technically, Thoth is a set of TypeScript libraries and two Compact modules. The libraries handle evidence, attestation and collection off-chain. The Compact side has two modules: the attestation module sets the threshold and verifies claims, and the registry module holds the attestors keys, checks the signatures and checks that the threshold is met.
-->

---

<!-- _class: sparse -->

## The claim

<p class="bigline">A <span class="accent">signed statement</span> of what was observed.</p>

<p class="muted small" style="margin-top:20px;">“This account was an active member of this organization, at this time, under these rules.”</p>

<div class="flow" style="margin-top:48px;">
  <div class="box panel"><div class="t small">Voter</div></div>
  <div class="arrow">→</div>
  <div class="box panel"><div class="t small">GitHub API</div></div>
  <div class="arrow">→</div>
  <div class="box panel"><div class="t small">Attestor</div></div>
  <div class="arrow">→</div>
  <div class="box panel"><div class="t small">Voting contract</div></div>
</div>

<!--
Thoth is built around one object: the claim. The claim is a signed statement of what was observed.
Take a simple example: a voting contract that only lets members of an organization vote.
Then the claim says: this account was an active member of this organization, at this time, under these rules.
-->

---

<!-- _class: sparse -->

## Claims answer four questions

<div class="grid2" style="margin-top:36px;">
  <div class="panel">
    <h3>Which app? Under what rules?</h3>
    <p class="mono small">app id · policy hash</p>
  </div>
  <div class="panel">
    <h3>What was observed, and when?</h3>
    <p class="mono small">values · present · window</p>
  </div>
  <div class="panel">
    <h3>What is it about?</h3>
    <p class="mono small">subject hash</p>
  </div>
  <div class="panel">
    <h3>Who can use it?</h3>
    <p class="mono small">holder · salt</p>
  </div>
</div>

<p class="bigline" style="margin-top:28px;">All four are fields of one <span class="accent">signed message</span>.</p>

<!--
Let's get technical for a bit. Claims answer four questions.

The app id says which app the claim is for, and the policy hash commits to the exact rules it was observed under. The contract only accepts policy hashes it sealed at deploy time.

The values say what was observed, and the window says when. The claim carries the observed values as slots of an array.
and present marks which slots were actually measured. A measured zero still counts, an absent slot does not. (to differentiate between a measured 0 and an absent value)
The window pins the time interval when the observation should have happened.

The subject hash says who or what the claim is about, without revealing it. It represents the event's identity.

The holder and the salt say who can use the claim: the holder binds it to one user, and the salt is one deterministic input to the nullifier, so the same observation yields the same nullifier, and only the one who knows the salt can use the claim.

All of those answers are fields of one signed message, which is a signature over a vector of Fields technically, and this is what the conytract actually receives and checks.
For more details on this, you can check out the docs in the repo.
-->

---

<!-- _class: sparse -->

## What goes on-chain

<div class="cols" style="margin-top:40px;">
  <div class="col panel">
    <h3>Commitment</h3>
    <p class="small">Opens the claim later</p>
  </div>
  <div class="col panel">
    <h3>Nullifier</h3>
    <p class="small">No double acceptance</p>
  </div>
</div>

<p class="bigline" style="margin-top:56px;">The <span class="accent">values</span> never go on-chain.</p>

<p class="muted">Your app's circuits run the predicates.</p>

<!--
The values themselves never go on-chain. The contract stores a commitment of the claim and the previously mentioned nullifier. The commitment lets the app open the claim to use it later. The nullifier stops the same observation from being accepted twice.

Then your app's own circuits run their predicates over the claim's values.
-->

---

<!-- _class: sparse -->

## Policy

<div class="cols" style="margin-top:12px;">
  <div class="col grow panel">
    <h3>The policy pins</h3>
    <ul class="small">
      <li>Which <strong>source</strong> to observe</li>
      <li>What gets <strong>disclosed</strong></li>
      <li>How evidence becomes <strong>values</strong></li>
      <li>Which <strong>slot</strong> each value fills</li>
    </ul>
  </div>
  <div class="col grow panel">
    <h3>Evidence</h3>
    <p class="small">Information that gets validated through the policy</p>
    <ul class="small">
      <li><strong>Signed proof</strong></li>
      <li><strong>Locator</strong></li>
    </ul>
  </div>
</div>

- The contract seals accepted policy hashes.
- Either all attestors enforce the <strong>same policy</strong> for a claim or the threshold is never reached.

<!--
Another important concept that ties everything together is the policies.
A policy is the rulebook one attestation must satisfy. It says which source to observe, what gets disclosed, how evidence become values, and more. The exact rules depend on the kind of attestation.

Evidence is information that attestors verify to attest a claim. It can be a proof of something, like an https request, as we will see in the zk-tls kind, or it can be a "locator" which means its a way to find an event, like a UTxO reference can locate a UTxO.

The claim shape itself is universal. The policy hash acts as an identifier of an attestation kind. Your contract stores a set of its accepted policy hashes, so a requester cannot swap in a different policy. And for new facts the contract does not change, the policy hash is sealed into the contract as is.

Every attestor must enforce the same policy for a given claim. If they do not, their messages differ and never reach the threshold.
-->

---

## Roles

<div class="cols" style="margin-top:34px;">
  <div class="col panel">
    <h3>Client</h3>
    <ul class="small">
      <li>Gathers evidence,
      collects attestations and
      submits them into the contract</li>
      <li>Fixes holder + window</li>
    </ul>
  </div>
  <div class="col panel">
    <h3>Attestor</h3>
    <ul class="small">
      <li>Verifies evidence under a policy</li>
      <li>Signs the claim it derives</li>
      <li>Never learns the use</li>
    </ul>
  </div>
  <div class="col panel">
    <h3>Contract</h3>
    <ul class="small">
      <li>Pins keys + threshold <strong>at deploy</strong></li>
      <li>Verifies claims and signatures in-circuit</li>
      <li>Vaults accepted claims</li>
    </ul>
  </div>
</div>

<p class="muted small" style="margin-top:32px;">Attestors certify facts, not decisions. Your app's circuits decide what a fact means.</p>

<!--
There are three roles: the attestor, the client and the contract.
The client is the dApp. It obtains evidence, requests attestations and submits the claim to the contract.

The attestor is an independent operator. It verifies evidence under a policy and signs the claim it derives. It never learns how the claim is used.

The contract pins the attestors' keys and the threshold at deploy. Then, it verifies the claims and their signatures in-circuit, and stores accepted claims behind a commitment.

The contract does not run any predicates. Your app decides what the claims means.

Notice that the attestor does not learn how the claim is used. The contract does not see the raw evidence. The user's credentials do not reach the witness, the attestor, or the chain.

The attestation threshold is sealed in the contract at deploy. The client mirrors it for collection, but the contract is what enforces it.

So let's get a bit deeper into each of these roles.
-->

---

## The attestor

<div class="cols" style="margin-top:14px;">
  <div class="col panel">
    <h3>Kind = the rules</h3>
    <p class="small"></p>
    <p class="small">What is valid evidence? <br>How does it become a claim?<br><strong>Keyless</strong></p>
  </div>
  <div class="col panel">
    <h3>Attestor = the rules + a key</h3>
    <p class="small">One key pair → signer</p>
    <p class="small">Derives the <strong>claim to sign</strong></p>
  </div>
</div>

<p class="small" style="margin-top:18px;"><strong>What it checks:</strong></p>

<ul class="checklist small" style="margin-top:8px;">
  <li>Evidence signer / proof root</li>
  <li>Policy match · window</li>
  <li>Subject · salt · values · present</li>
</ul>

<!--
An attestor is an independent operator capable of verifying evidence and signing a claim.

A kind is a family of attestors that follow the same rules: like the schemas for accepted policies, evidence and claim; how evidence is verified, and how it becomes a claim.
A kind is keyless.

An attestor is an instance of a kind plus its signing key. The instance builder takes the public key and the signer from one key pair, so an instance cannot sign under a key that is not its own.

The attestor receives evidence and a proposed claim from the client and validates it.
The validations an attestor makes also vary depending on the kind, but in general it checks that the source of the evidence is valid, like the signer of the proof is authorized, or that the event locator exists, then it checks the evidence against the given policy, whether the source is the expected one, the observation is within the window, the values match the evidence, etc.

Then the attestor signs the claim it derived, with some fields like the app id, the holder and the window supplied by the proposal claim, as these values can not be inferred by the attestor.
Evidence signed for one holder cannot become a claim for another. That binding stops a stolen proof from being replayed under a new holder.
-->

---

<!-- _class: sparse -->

## The client

<p class="small" style="margin-top:8px;">The dApp's half: it decides who to trust, what types of facts it needs and how they are used in-contract.</p>

<ul class="checklist" style="margin-top:20px;">
  <li>Builds the set of its <strong>trusted attestors</strong></li>
  <li>Write each claim's <strong>policy</strong></li>
  <li>Vet every <strong>attestation</strong> before collecting</li>
  <li><strong>Submit</strong> to the contract through the witness</li>
</ul>

<!--
The client is the dApp side. It's responsabilities at initialization are deciding who it trusts, writing the policies that will shape each claim and configuring the contract.

The trusted set is comprised of the descriptors of known attestors.

Once the dApp is up and running, when it needs a fact it requests an attestation. The client checks every returned attestation before collecting it: the pinned key, the expected claim, the message encoding and the signature.
Then the client submits the claim along with the collected signatures to the contract through the witness, it everything is okay it gets accepted and stored.

The threshold and the registry are enforced by the contract. But the client cannot read the contract's threshold, so you set it in your collection options and keep it aligned.
-->

---

<!-- _class: sparse -->

## Configuring the contract

<div class="cols" style="margin-top:36px; min-height:360px;">
  <div class="col panel">
    <h3>Attestation module<br> 4 generic arguments</h3>
    <ul class="small mono">
      <li>value slots</li>
      <li>bytes slots</li>
      <li>threshold N</li>
      <li>registry size M</li>
    </ul>
  </div>
  <div class="col panel">
    <h3>Constructor seals</h3>
    <ul class="small mono">
      <li>app id</li>
      <li>freshness + max window</li>
      <li>policy hashes</li>
      <li>registry keys</li>
    </ul>
  </div>
</div>

<!--
A dApp can use Thoth by embedding the modules into their own top-level module, and configuring them.

The attestation module takes four arguments: the number of numeric value slots, the number of byte slots, the threshold N, and the registry size M.

The attestation module verifies the claim. The registry module holds the keys and verifies that the threshold is met, by checking that the signatures are valid.

In the constructor, seal the app id, the freshness window, the max window, the accepted policy hashes, and the registry keys. The registry rejects duplicate keys and a second initialization.
-->

---

<!-- _class: sparse -->

## Kinds: zk-tls

<div class="flow" style="margin-top:36px;">
  <div class="box panel">
    <div class="t">Prover</div>
    <div class="d">Holds the credentials, drives the fetch</div>
  </div>
  <div class="arrow">→</div>
  <div class="box panel cyan">
    <div class="t">Witness</div>
    <div class="d">Fetches and signs what it saw</div>
  </div>
  <div class="arrow">→</div>
  <div class="box panel">
    <div class="t">Attestor</div>
    <div class="d">Verifies the evidence, signs the claim</div>
  </div>
</div>

- Credentials stay <strong>secret</strong>.
- The <strong>body rule</strong> says which parts of the response become values.
- Disclosure rules are expressed with regexes.
- All witnesses must sign the <strong>same observation</strong>.

<!--
zk-tls proves an HTTPS response, using Reclaim Protocol's zkFetch sdk. This kind is useful for facts that come from an API, and when the response includes sensitive information, because it allows one to decide precisely which values are shown in the response and the rest of it is not disclosed.
The witness is the party that runs the fetch and signs what it saw, according to a set of disclosure rules. The prover is the client-side component that talks to the witness. Each attestor trusts exactly one witness, by address.

Credentials stay secret. The token is redacted in the TLS transcript; so the witness never sees it.

The policy pins the host, the disclosure rules and which values within the response become a part of the claim.

Before asking any attestor, the client requires every witness to sign the same observation. Then it counts signatures over one exact message, so disagreeing witnesses do not count.

In zk-tls, the salt, the value that feeds the nullifier, is a hash of the claim context the witnesses signed (it includes the subjectHash, the policyHash, the holder, and others)
-->

---

<!-- _class: sparse -->

## Kinds: cardano@1

<div class="flow" style="margin-top:36px;">
  <div class="box panel">
    <div class="t">Cardano chain</div>
    <div class="d">one watched address</div>
  </div>
  <div class="arrow">→</div>
  <div class="box panel cyan">
    <div class="t">Attestor</div>
    <div class="d">reads the chain, signs the claim</div>
  </div>
  <div class="arrow">→</div>
  <div class="box panel">
    <div class="t">Claim</div>
    <div class="d">what the output says</div>
  </div>
</div>

- Attests <strong>one UTxO</strong> at an Cardano address.
- The policy pins: <strong>network, confirmation depth and address</strong>.
- The <strong>slot map</strong>: lovelace/asset amount, block time, block number and output index.
- Evidence is a <strong>locator</strong>; the attestor re-reads it from its own source.

<p class="muted small" style="margin-top:20px;">For Midnight apps that act on Cardano deposits.</p>

<!--
cardano@1 is a chain-event kind: it attests UTxOs at a watched Cardano address.

The client sends only a locator, an output reference (a transaction hash plus an output index) and the attestor re-reads that output and its block from its own Cardano source, a UTxO-RPC endpoint such as Dolos in the shipped reader. Every field that describes the event is derived by the attestor from that read, so what the client sends can choose what to attest but never what the claim says.

The policy pins the network, the confirmation depth and the address. Confirmation depth is how the kind avoids attesting an output that can still be rolled back. The slot map says which fact fills which slot: the lovelace amount, block time, block number and output index, transaction hash, block hash and address hash.
-->

---

<!-- _class: sparse -->

## Set up

<div class="cols" style="margin-top:36px;">
  <div class="col panel">
    <h3>Install</h3>
    <p class="small mono">npm install @txpipe/thoth-core</p>
    <p class="small mono">npm install @txpipe/thoth-contracts</p>
    <p class="small mono">npm install @txpipe/thoth-zk-tls</p>
    <p class="small mono">npm install @txpipe/thoth-cardano</p>
  </div>
  <div class="col panel">
    <h3>Pin versions</h3>
    <p class="small mono">Compact <span class="accent-c">0.36.1</span> <br>compact-runtime <span class="accent-c">0.21.0</span></p>
  </div>
</div>

<!--
To run this today: install the packages, pin Compact 0.36.1 and compact-runtime 0.21.0. The quickstart is the acceptance test: two zkFetch witnesses, two attestors, a 2-of-3 claim, and the contract simulator.

The guides are in the repo: the contracts README, the zk-tls dApp guide, the cardano guide, the attestor guide, and the kind author guide.

Remember that Thoth is still in development and therefore unaudited. Expect breaking changes.
-->

---

<!-- _class: sparse -->

## Live example: voting dApp

<!--
Thank you. I'll take questions. The docs site, the design doc, the kind author guide and the ADRs are all in the repo.
-->

---

<!-- _class: sparse -->

## Thank you!

### release 0.2.0 out now.

<p class="bigline">Any questions?</p>

<p class="muted" style="margin-top:40px;">For docs, guides and more, check <strong>github.com/txpipe/thoth</strong></p>

<!--
Thank you. I'll take questions. The docs site, the design doc, the kind author guide and the ADRs are all in the repo.
-->

---

<!-- _class: backup -->

<span class="kicker">Q&A backup · 1/3</span>

**Why not a single oracle?** — Fine when one authority is enough; then a plain signature in a witness function does the job.

**What stops N attestors from colluding?** — Nothing on-chain. You pin operators you believe are independent.

**Why is the nullifier public?** — It leaks only what the kind's salt allows. The contracts README lists exactly what the ledger makes public.

<!--
Why not just use a single oracle? A single signature is fine when one authority is genuinely enough. Thoth targets the case where it is not: several independent operators vouch for the same claim, and the contract enforces the threshold. If one signature is enough, the registry and threshold are redundant; a plain signature checked in a witness function does the job.

What stops N attestors from colluding? Nothing on-chain. Colluding attestors are out of scope. The app pins operators it believes are honest and independent; the design makes that assumption explicit. The same assumption underlies any threshold.

Why is the nullifier public? Doesn't it leak the fact? It leaks what the kind's salt allows. In zkFetch the salt is the claim context digest, which follows the holder and window the client binds before proving, so an outsider cannot confirm a guessed value. In a chain-event kind the values are public anyway, so the salt is public and the nullifier reveals the event. The contracts README lists exactly what the ledger makes public.
-->

---

<!-- _class: backup -->

<span class="kicker">Q&A backup · 2/3</span>

**Rotate an attestor without redeploying?** — No. Keys are sealed at deploy — no admin key can rewrite the trust set.

**Different chain or source?** — Yes. A kind is a law; seal its policy hash. cardano@1 is the worked example.

**Why is zk-tls AGPL?** — It links Reclaim's attestor-core (AGPL-3.0-only). The rest is Apache-2.0.

**Audited?** — No. In development, unaudited. Don't protect real value.

<!--
Can I rotate an attestor without redeploying? No. The registry keys are sealed at deploy. Rotating an attestor means deploying a new contract. That is a deliberate trade: no admin key can rewrite the trust set.

Can I use a different chain or a different source? Yes. A kind is a law: evidence schema, policy schema, derivation, verification and message. A new kind needs no contract change. You seal its policy hash. The kind author guide walks through it, and cardano@1 is the worked example for a chain-event kind.

Why is the zk-tls package AGPL? It links Reclaim Protocol's attestor-core, which is AGPL-3.0-only. The rest of Thoth is Apache-2.0. If AGPL does not fit your app, do not include that package, or get a commercial license from Reclaim.

Is this audited? No. It is in development and unaudited, with known security issues. Do not use it to protect real value. The claim format may still change.
-->

---

<!-- _class: backup -->

<span class="kicker">Q&A backup · 3/3</span>

**Does the contract check where a fact came from?** — No. The subject hash is signed, but the module never compares it: binding the source is your predicate's job. Take the subject as private input, recompute the hash in-circuit, and pin only the fields you need.

<!--
The module does not check the source. The subject hash is signed, but the contract does not compare it. Source binding is the app's job.

Your predicate takes the subject as private input, recomputes the hash in-circuit, and pins only the fields you need.
-->
