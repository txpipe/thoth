# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Primary: Midnight dApp developers — workshop attendees evaluating Thoth and then integrating it into their own contracts. Secondary: attestor operators who run independent signing services.

## Product Purpose

Thoth is a private N-of-M attestation system for Midnight: TypeScript libraries plus two Compact modules that let a contract accept a fact only when N of M trusted attestors sign the same claim. The fact arrives as private data through a witness, signatures are verified in-circuit, and the values never go on-chain. Success is a workshop attendee leaving able to run the quickstart and understanding the purpose of Thoth.

## Positioning

Attestors certify facts, not decisions: a claim is a canonical signed statement of what was observed, the source is bound by an in-circuit subject hash, and no single oracle decides what is true. A neighboring product could not truthfully copy the combination of N-of-M threshold signing over a flat signed message with the values kept off-chain.

## Operating Context

Developers meet Thoth through a workshop talk (this deck), the repo docs (contracts README, zkFetch dApp guide, attestor guide, kind author guide), and a quickstart that doubles as the acceptance test (two zkFetch witnesses, two attestors, a 2-of-3 claim, contract simulator).

## Capabilities and Constraints

- Attestor kinds are pluggable: zkFetch (zk-TLS) is the shipped kind, cardano@1 is the worked chain-event example.
- The contract seals attestor keys, threshold and accepted policy hashes at deploy; no admin key can rewrite the trust set.
- In development and unaudited; not for protecting real value.
- Runs pinned to Compact compiler 0.36.1 and compact-runtime 0.21.0.

## Brand Commitments

- The ibis "Thoth" logo (`workshop/assets/thoth-logo-white.svg`) is the identity mark.

## Evidence on Hand

- A working repo: contracts with passing simulator tests, attestor SDK, client package, zk-tls and cardano kinds (see AGENTS.md).
- The workshop deck itself (`workshop/slides.md`) and spoken script (`speech.md`).
- No testimonials, customers, or benchmarks exist; none may be fabricated.

## Product Principles

- Privacy by default: values stay off-chain; only commitments and nullifiers are public.
- Trust is explicit and sealed: keys, threshold and policies are pinned at deploy, never rotated silently.
- Certify facts, not decisions: the app's own circuits own the predicate.
- Honesty over hype: status and limits are stated plainly everywhere the product appears.
