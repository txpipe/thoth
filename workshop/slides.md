---
marp: true
theme: thoth
size: 16:9
paginate: true
---

<!-- _class: cover -->

<img src="./assets/thoth-logo-white.svg" class="logo" width="260" alt="Thoth logo" />

<p class="sub">An attestation layer for <span class="accent-c">Midnight</span></p>

<span class="status">In development - unaudited</span>

<!--
Hey everyone. Thanks for coming. I'm [name], and today I want to talk about Thoth, an attestation layer for Midnight.

In this presentation I'll explain the problem from which Thoth was born, the design, and how to use it. At the end we'll show a demo that uses Thoth to implement a voting dApp based on GitHub organization membership.
-->

---

<!-- _class: sparse -->

## TxPipe

<p class="bigline">Open-source infrastructure for <span class="accent-c">Cardano</span> and <span class="accent-c">Midnight</span>.</p>

<!--
TxPipe builds open-source infrastructure for Cardano and Midnight, and Thoth is part of that work.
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
A Midnight contract can use data external to the blockchain if it comes locally from the user's machine through a witness. That data is usually private. It can be a secret key the user generates and provides, and it is never meant to be published on-chain.
-->

---

<!-- _class: sparse -->

## Self-attestation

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
For a public fact we could rely on an oracle. That gives us a signature, but it also gives us a single point of failure. The oracle sees the request, and whoever runs it decides what is true.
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
What we want is for contracts to tell that a fact is real and comes from a legitimate source, with multiple independent entities vouching for it, without the fact ever going on-chain.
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

Thoth is an attestation layer for Midnight. A contract accepts a fact only when it has been signed by at least N of M trusted attestors. The fact arrives as private data through a witness, and the contract verifies the signatures in-circuit.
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
      <li><strong>Attestation:</strong>  claim + sets threshold</li>
      <li><strong>Registry:</strong> keys + checks signatures</li>
    </ul>
  </div>
</div>

<!--
Technically, Thoth is a set of TypeScript libraries and two Compact modules. The libraries handle evidence, attestation and collection off-chain. The Compact side has two modules: the attestation module sets the threshold and verifies claims, and the registry module holds the attestors keys, checks the signatures and that the threshold is met.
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
    <p class="mono small">window · values · present</p>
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

<!--
Claims answer four questions, and each answer is a field the contract checks.

The app id says which app the claim is for, and the policy hash commits to the exact rules it was observed under — the contract only accepts policy hashes it sealed at deploy.

The window, the values and the present flags say what was observed, and when. The window pins the time interval, the values carry the observed facts slot by slot, and present marks which slots were actually measured — a measured zero still counts, an absent slot does not.

The subject hash says who or what the claim is about, without revealing it.

The holder and the salt say who can use the claim: the holder binds it to one user, and the salt is the value that feeds the nullifier, so the same observation cannot be accepted twice.
-->

---

<!-- _class: sparse -->

## Everything the contract checks is signed

<p class="bigline">All four answers are fields of one <span class="accent">signed message</span>.</p>

<p style="margin-top:24px;">If the contract checks it, an attestor signed it — <em>there is no unsigned side channel</em>.</p>

<blockquote style="margin-top:44px;">Attestors certify <strong>facts</strong>, not decisions.</blockquote>

<!--
All of those answers are fields of the signed message, which is a signature over a vector of Fields. If the contract checks it, an attestor signed it.

Attestors certify facts, not decisions. The claim says the account was a member. The voting contract decides whether that vote counts.
-->

---

<!-- _class: sparse -->

## What goes on-chain

<div class="cols" style="margin-top:40px;">
  <div class="col panel">
    <h3>Commitment</h3>
    <p class="small">opens the claim later</p>
  </div>
  <div class="col panel">
    <h3>Nullifier</h3>
    <p class="small">no double acceptance</p>
  </div>
</div>

<p class="bigline" style="margin-top:56px;">The <span class="accent">values</span> never go on-chain.</p>

<p class="muted">Your app's circuits run the predicates.</p>

<!--
The values themselves never go on-chain. The contract stores a commitment and a nullifier. The commitment lets the app open the claim later. The nullifier stops the same observation from being accepted twice.

Then the app's own circuits run their predicates over the values.
-->

---

## Roles

<div class="cols" style="margin-top:34px;">
  <div class="col panel">
    <h3>Client</h3>
    <ul class="small">
      <li>gathers evidence,
      collects attestations,
      submits them into the contract</li>
      <li>assigns <span class="mono">registry slots</span></li>
      <li>fixes holder + window</li>
    </ul>
  </div>
  <div class="col panel">
    <h3>Attestor</h3>
    <ul class="small">
      <li>verifies evidence under a policy</li>
      <li>signs the claim it derives</li>
      <li>never learns the use</li>
    </ul>
  </div>
  <div class="col panel">
    <h3>Contract</h3>
    <ul class="small">
      <li>pins keys + threshold <strong>at deploy</strong></li>
      <li>verifies claims and signatures in-circuit</li>
      <li>vaults accepted claims</li>
    </ul>
  </div>
</div>

<p class="muted small" style="margin-top:32px;">The contract does not run the predicate, the app's circuits do.</p>

<!--
The client is the dApp. It obtains evidence, requests attestations, collects signatures, and submits the claim to the contract. It assigns each attestor its registry slot, the position of its key in the contract's registry, and fixes the holder and window before collecting.

The attestor is an independent operator. It verifies evidence under a policy and signs the claim it derives. It never learns how the claim is used, and one attestor can serve many apps.

The contract pins the attestors' keys and the threshold at deploy. It keeps the registry, verifies the claim and its signatures in-circuit, validates the app id, policy hash, window, holder secret and replay, and stores accepted claims behind a commitment.

The contract does not run the predicate. It exposes the vaulted claim to the app's own circuits, and the app decides what the fact means.

Notice what each role does not learn. The attestor does not learn how the claim is used. The contract does not see the raw evidence. The user's credentials do not reach the witness, the attestor, or the chain.

The threshold is sealed in the contract at deploy. The client mirrors it for collection, but the contract is what enforces it.
-->

---

<!-- _class: sparse -->

## Policies

<div class="cols" style="margin-top:12px;">
  <div class="col grow panel">
    <h3>One attestation must satisfy</h3>
    <ul class="small">
      <li>what was <strong>observed</strong></li>
      <li>how raw strings become <strong>values</strong></li>
      <li>which <span class="mono">slot</span> each value fills</li>
      <li>what gets <strong>disclosed</strong></li>
    </ul>
  </div>
  <div class="col panel">
    <h3>The hash seals:</h3>
    <ul class="small">
      <li>Kind tag</li>
      <li>Policy</li>
      <li>Wire version</li>
    </ul>
    <p class="small">Contract seals <strong>accepted policy hashes</strong></p>
  </div>
</div>

- A new kind seal its hash, no contract change needed.
- Either all attestors enforce the <strong>same policy</strong> or the threshold is never reached.

<!--
A policy is what one attestation must satisfy. It says what the observation is, how raw strings become values, which slot each value fills, and what gets disclosed. The exact rules depend on the kind — zkFetch pins the host and the body parsing, for example.

The claim carries no kind. The policy hash stands in for it. Its hash commits to the kind tag, the versioned name of the kind, the policy and the wire version. The contract seals a set of accepted policy hashes.

A requester cannot swap in a laxer policy. And a new kind needs no contract change: you seal its hash.

Every attestor in a trusted set must enforce the same policy for a given claim. If they do not, their messages differ and never reach the threshold.
-->

---

## The attestor

<div class="cols" style="margin-top:14px;">
  <div class="col panel">
    <h3>Kind = the rules</h3>
    <p class="small">valid evidence · how it becomes a claim<br><em>keyless, shareable</em></p>
  </div>
  <div class="col panel">
    <h3>Attestor = the rules + a key</h3>
    <p class="small">descriptor <strong>drops the key</strong><br>one key pair → signer</p>
  </div>
</div>

<p class="small" style="margin-top:18px;"><strong>What it checks, in order</strong></p>

<ul class="checklist small" style="margin-top:8px;">
  <li>evidence signer / proof root</li>
  <li>policy match · window</li>
  <li>subject · salt · values · present</li>
</ul>

<p class="muted small" style="margin-top:10px;"><span class="mono">present</span> = this slot was measured — the value can still be zero.</p>

<p class="small" style="margin-top:14px;">Signs the claim <strong>it derived</strong>, not the one the client proposed.</p>

<!--
A kind is the rulebook: schemas for its policy, evidence and claim; a verify step; and a message encoding. It is keyless and shareable.

An attestor is one instance of a law plus a signing key. The descriptor you hand to dApps drops the key, so it cannot sign. The instance builder takes the public key and the signer from one key pair, so an instance cannot sign under a key that is not its own.

The attestor checks, in order: who signed the evidence, or which proof root it comes from; the evidence itself; whether it matches the policy; whether the observation is inside the window; whether the subject and salt match what the evidence fixes; and whether the values and present flags say exactly what was shown.

Then the attestor signs the claim it derived, not the claim the client proposed. The proposal supplies the app id, the holder, the window where the evidence binds it, and the slot counts.

In zkFetch, the salt, the value that feeds the nullifier, is the claim context digest the witnesses signed. Evidence signed for one holder cannot become a claim for another. That binding stops a stolen proof from being replayed under a new holder.
-->

---

<!-- _class: sparse -->

## Kinds: zkFetch

<div class="flow" style="margin-top:36px;">
  <div class="box panel">
    <div class="t">Prover</div>
    <div class="d">holds the credentials, drives the fetch</div>
  </div>
  <div class="arrow">→</div>
  <div class="box panel cyan">
    <div class="t">Witness</div>
    <div class="d">fetches and signs what it saw</div>
  </div>
  <div class="arrow">→</div>
  <div class="box panel">
    <div class="t">Attestor</div>
    <div class="d">verifies the evidence, signs the claim</div>
  </div>
</div>

- Credentials go into <strong>secret headers</strong>: they are redacted.
- The <strong>body rule</strong> says which parts of the response become values.
- Rules are expressed with regexes for <span class="mono">RE2</span>.
- All witnesses must sign the <strong>same observation</strong>, otherwise <em>fail closed</em>.

<!--
zkFetch proves an HTTPS response. The witness is the party that runs the fetch and signs what it saw. The prover is the client-side component that talks to the witness. Each attestor trusts exactly one witness, by address, and the client runs one prover per attestor.

Credentials are secret headers. The token is redacted in the TLS transcript; the witness never sees it. The user authenticates to the API, and the token does not go to the attestor, the witness, or the chain.

The policy pins the host, the disclosure rules, the slot parse rules, and the body rule. Regexes are written for RE2; the prover refuses to run without it, and every witness must run it too.

Before asking any attestor, the client requires every witness to sign the same observation. Then it counts only signatures over one exact message, so disagreeing witnesses fail closed instead of picking one.
-->

---

<!-- _class: sparse -->

## Collecting signatures

<ul class="checklist" style="margin-top:24px;">
  <li><strong>Build the trusted set</strong> — registry size + pinned descriptors; rejects duplicates</li>
  <li><strong>Vet every attestation</strong> — key, claim, encoding, signature — before collecting</li>
  <li><strong>Place each signature at its registry slot</strong> — never reply order</li>
  <li><strong>Fill empty slots with dummies</strong> — never counts toward N</li>
  <li><strong>Submit</strong></li>
</ul>

<p class="muted small" style="margin-top:16px;">The threshold: you set it — the contract enforces it.</p>

<!--
On the client, the trusted set is built from your registry size and the descriptors you pin. It rejects duplicate ids, duplicate keys, duplicate slots, and slots outside the registry.

The client checks every returned attestation before collecting it: the pinned key, the expected claim, the message encoding and the signature. A broken transport cannot make you submit a forged signature.

The threshold and the registry are enforced by the contract. The client cannot read the contract's N, so you set the threshold in your collection options and keep it aligned.

Then place each signature at its registry slot. Never by reply order. The slot is assigned by your app, not by the attestor; one attestor can serve many apps at different slots.

The code maps each collected attestation to its registry slot, and fills an unqueried slot with a dummy signature. An empty slot never counts toward N.
-->

---

<!-- _class: sparse -->

## Configuring the contract

<div class="cols" style="margin-top:36px; min-height:360px;">
  <div class="col panel">
    <h3>Attestation module: 5 generic arguments</h3>
    <ul class="small mono">
      <li>message length</li>
      <li>value slots</li>
      <li>byte halves</li>
      <li>threshold N</li>
      <li>signature count M</li>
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

<p class="muted small" style="margin-top:26px;">byte halves = 2 × byte values <span class="mono">(32-byte value = two 16-byte halves)</span></p>

<!--
On your contract, embed two modules. The attestation module verifies the message and the threshold. The registry module holds the keys.

The attestation module takes five arguments: the signed-message length, the number of numeric value slots, the number of byte halves, the threshold N, and the signature count M. The byte halves are twice the number of byte values, because each 32-byte value is two 16-byte halves. The slide has the exact formula.

In the constructor, seal the app id, the freshness window, the max window, the accepted policy hashes, and the registry keys. The registry rejects duplicate keys and a second initialization.
-->

---

<!-- _class: sparse -->

## Source binding is <span class="accent">your</span> predicate

<div class="flow" style="margin-top:48px;">
  <div class="box panel cyan">
    <div class="t">Attestors</div>
    <div class="d">sign the subject hash</div>
  </div>
  <div class="arrow">→</div>
  <div class="box panel">
    <div class="t">Your circuit</div>
    <div class="d">recomputes it from the private subject</div>
  </div>
  <div class="arrow">→</div>
  <div class="box panel">
    <div class="t">Match</div>
    <div class="d">the claim is bound to the source</div>
  </div>
</div>

<p class="muted small" style="margin-top:24px;">The module never sees your source — it only checks what you pin.</p>

<!--
Here is the part people miss: the module does not check the source. The subject hash is signed, but the contract does not compare it. Source binding is the app's job.

Your predicate takes the subject as private input, recomputes the hash in-circuit, and pins only the fields you need.

Set up is next.
-->

---

<!-- _class: sparse -->

## Set up

<div class="cols" style="margin-top:36px;">
  <div class="col panel">
    <h3>Install</h3>
    <p class="small mono">npm install @txpipe/thoth-contracts</p>
  </div>
  <div class="col panel">
    <h3>Pin versions</h3>
    <p class="small mono">Compact <span class="accent-c">0.36.1</span> · runtime <span class="accent-c">0.21.0</span></p>
  </div>
</div>

<p class="small" style="margin-top:30px;">Guides: <strong>contracts README</strong> · <strong>zkFetch dApp</strong> · <strong>attestor</strong> · <strong>kind author</strong> — github.com/txpipe/thoth</p>

<span class="status">In development - unaudited - don't use it to protect real value</span>

<!--
To run this today: install the package, pin Compact 0.36.1 and compact-runtime 0.21.0. The quickstart is the acceptance test: two zkFetch witnesses, two attestors, a 2-of-3 claim, and the contract simulator.

The guides are in the repo: the contracts README, the zkFetch dApp guide, the attestor guide, and the kind author guide.

Remember the status: in development, unaudited. Don't protect real value.
-->

---

<!-- _class: sparse -->

## Live example: what you're about to see

<p class="small" style="margin-top:20px;">Paste a GitHub token → the app proves org membership → your vote goes to a contract on <span class="ph">[network]</span>.</p>

<div class="cols" style="margin-top:36px;">
  <div class="col panel cyan"><h3>Token stays local</h3><p class="small">never reaches the witness</p></div>
  <div class="col panel"><h3>Same claim</h3><p class="small">or the vote fails</p></div>
  <div class="col panel"><h3>Sealed policy & org</h3><p class="small">only what the predicate pins</p></div>
</div>

<p class="muted small" style="margin-top:30px;"><span class="ph">[DEMO — confirm app labels, network, attestor count, one-vote-per-account]</span></p>

<!--
This is the voting app from the example. You paste a GitHub token, the app proves your membership in an organization, and your vote goes to a contract on [network].

The attestors are real, the proof server is real, and the network is real, so there will be waits.

Three things to watch. The token stays local; it goes into the request as a secret header and never reaches the witness. The attestors must sign the same claim; if they disagree, the vote does not go through. And the contract accepts only the sealed policy and the org the predicate pins.

[DEMO — confirm app labels, network, attestor count, and whether the app keys one vote per account on the GitHub login.]
-->

---

<!-- _class: sparse -->

## Live walkthrough

<div class="cols" style="margin-top:28px; gap:24px;">
  <div class="col">
    <div class="panel"><p class="small" style="margin:0;"><span class="mono accent-c">1</span> &nbsp;Connect the wallet</p></div>
    <div class="panel"><p class="small" style="margin:0;"><span class="mono accent-c">2</span> &nbsp;Paste the GitHub token</p></div>
    <div class="panel"><p class="small" style="margin:0;"><span class="mono accent-c">3</span> &nbsp;Prove membership <span class="muted">· <span class="ph">[n]</span> s</span></p></div>
    <div class="panel"><p class="small" style="margin:0;"><span class="mono accent-c">4</span> &nbsp;Collect signatures <span class="muted">· <span class="ph">[N]</span>/<span class="ph">[M]</span></span></p></div>
  </div>
  <div class="col">
    <div class="panel"><p class="small" style="margin:0;"><span class="mono accent-c">5</span> &nbsp;Submit <span class="muted">· circuit ≈ 9 s warm</span></p></div>
    <div class="panel"><p class="small" style="margin:0;"><span class="mono accent-c">6</span> &nbsp;Wait for inclusion <span class="muted">· <span class="ph">[n]</span> s</span></p></div>
    <div class="panel"><p class="small" style="margin:0;"><span class="mono accent-c">7</span> &nbsp;Read the result</p></div>
  </div>
</div>

<p class="muted small" style="margin-top:28px;">Narrate the waits — they are part of the lesson.</p>

<!--
[DEMO — follow the app. Replace the bracketed labels with its own.]

Connect the wallet. This is the dApp's identity on the network.

Paste the GitHub token. The dApp uses it locally to authenticate the request.

Prove membership. The witness fetches the org membership endpoint and signs the response. This is the zkFetch proof; it takes about [n] seconds.

Collect signatures. Each attestor verifies the evidence and signs the claim. We need [N] of [M].

Submit. The wallet proves the contract circuit and sends the transaction. The verification circuit takes about 9 seconds warm.

Wait for inclusion. [Network] takes about [n] seconds.

Read the result.

If a wait runs long, narrate the stage: this is the proof being generated, or this is the network including the transaction. The wait is part of the lesson.
-->

---

<!-- _class: sparse -->

## What just happened

<div class="cols" style="margin-top:36px;">
  <div class="col panel">
    <h3>On-chain</h3>
    <ul class="small">
      <li>policy hash <strong>sealed</strong></li>
      <li>membership state + account id</li>
      <li>signatures at <span class="mono">registry slots</span></li>
      <li>the <strong>nullifier</strong></li>
    </ul>
  </div>
  <div class="col panel cyan">
    <h3>Never on-chain</h3>
    <ul class="small">
      <li>the token</li>
      <li>the login</li>
      <li>the membership response</li>
    </ul>
  </div>
</div>

<p class="muted small" style="margin-top:30px;">The vote itself is app state — <span class="ph">[one-vote-per-account is not Thoth's nullifier]</span>.</p>

<!--
The policy hash is sealed in the contract. The claim carries the membership state and the account identifier. The signatures sit at the registry slots. The nullifier is on-chain; the values are not.

The vote itself is app state. [DEMO — if the app keeps its own one-vote-per-account set: say that the app also keeps its own record of who has voted, and that this is not Thoth's nullifier. The nullifier stops the same observation from being accepted twice; one vote per account is application logic. If it does not, say that one vote per account would be the app's own state, and that the nullifier alone does not give it to you.]

What did not go on-chain: the token, the login, the membership response.
-->

---

<!-- _class: sparse -->

## Thank you

<p class="bigline">I'll take questions.</p>

<p class="muted" style="margin-top:40px;">Docs site · design doc · kind author guide · ADRs — all in the repo.</p>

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
Backup answers, first half. Why not just use a single oracle? A single signature is fine when one authority is genuinely enough. Thoth targets the case where it is not: several independent operators vouch for the same claim, and the contract enforces the threshold. If one signature is enough, the registry and threshold are redundant; a plain signature checked in a witness function does the job.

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
Backup answers, second half. Can I rotate an attestor without redeploying? No. The registry keys are sealed at deploy. Rotating an attestor means deploying a new contract. That is a deliberate trade: no admin key can rewrite the trust set.

Can I use a different chain or a different source? Yes. A kind is a law: evidence schema, policy schema, derivation, verification and message. A new kind needs no contract change. You seal its policy hash. The kind author guide walks through it, and cardano@1 is the worked example for a chain-event kind.

Why is the zk-tls package AGPL? It links Reclaim Protocol's attestor-core, which is AGPL-3.0-only. The rest of Thoth is Apache-2.0. If AGPL does not fit your app, do not include that package, or get a commercial license from Reclaim.

Is this audited? No. It is in development and unaudited, with known security issues. Do not use it to protect real value. The claim format may still change.
-->

---

<!-- _class: backup -->

<span class="kicker">Q&A backup · 3/3 — circuit details</span>

<div class="cols" style="margin-top:40px;">
  <div class="col panel">
    <h3>Window check</h3>
    <p class="small">not inverted · within max · block time inside window + freshness</p>
  </div>
  <div class="col panel">
    <h3>Absent-slot rule</h3>
    <p class="small">measured zero ⇒ <span class="mono">present = true</span><br>absent slot ⇒ zero</p>
  </div>
</div>

<p class="muted small" style="margin-top:24px;">Ledger stores pseudonym + window — not the values.</p>

<!--
The verification circuit checks the version, the app id, the policy hash, N signatures by slot, absent slots zero, the window, the holder secret and replay. Then it vaults the claim under a commitment. The ledger also stores the vault pseudonym and the window — it does not store the values.

The window check is stricter than it looks. The claim's window must not be inverted, must not exceed the max window, and the block time must be at or after the window start and before the window end plus the freshness window.

The absent-slot rule is where honest mistakes happen. A measured zero is valid, but its present flag must be true. An absent slot must carry zero. The contract rejects anything else.
-->
