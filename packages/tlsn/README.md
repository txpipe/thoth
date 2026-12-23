# @txpipe/thoth-tlsn

The tlsn@1 [kind](../../CONTEXT.md#kinds): the zkFetch kind's policy and disclosure rules with a [TLSNotary](https://tlsnotary.org) session as the evidence and built-in [hidden params](../../CONTEXT.md#the-claim). It is for dApp developers who want TLSNotary evidence or private URL path segments for a web fact, and for the operators who run its attestors and notaries. It is a prototype.

> **In development.** Thoth is unaudited and has [known security issues](https://github.com/txpipe/thoth/issues?q=is%3Aissue+is%3Aopen+label%3Asecurity). Don't use it to protect real value. The claim format may still change.

## Install

The package is private and not published. Build it, and its native tool, from a checkout of this repo:

```bash
git clone https://github.com/txpipe/thoth && cd thoth
npm install && npm run build
npm run build:native --workspace=packages/tlsn   # needs Rust; builds native/target/release/thoth-tlsn
```

The `thoth-tlsn` binary is the TLSNotary side: a notary, the MPC-TLS prover, and the presentation and hidden-param verifier. The attestor and the client call it as a subprocess.

## Usage

Write the policy as you would for zkFetch. The same object is valid for both kinds:

```ts
import type { TlsnPolicy } from '@txpipe/thoth-tlsn';
import { tlsnPolicyHashOf } from '@txpipe/thoth-tlsn';
import { zkFetchPolicyHashOf } from '@txpipe/thoth-zk-tls';

const policy: TlsnPolicy = {
  allowedHosts: ['api.example.com'],
  slots: [
    { slot: 0, name: 'balance', parse: 'int' },
    { slot: 1, name: 'tier', parse: 'bytes' },
  ],
  responseMatches: [
    { type: 'regex', value: '"balance":(?<balance>\\d+)' },
    { type: 'regex', value: '"tier":"(?<tier>[^"]+)"' },
  ],
  responseRedactions: [{ jsonPath: '$.balance' }, { jsonPath: '$.tier' }],
  bodyPolicy: 'ignored',
};

// Seal the hash of each kind you accept. Each kind signs only its own.
const policyHashes = [tlsnPolicyHashOf(policy), zkFetchPolicyHashOf(policy)];
```

Each operator runs one notary and one attestor that pins that notary's key:

```bash
thoth-tlsn notary --listen 0.0.0.0:7047 --signing-key "$NOTARY_KEY"   # prints its notaryKey
```

```ts
import { tlsnAttestor } from '@txpipe/thoth-tlsn/attestor';
import { nativePresentationVerifier } from '@txpipe/thoth-tlsn/verifier';

const attestor = tlsnAttestor({
  id: 'tlsn-example-1',
  keyPair, // the attestor's signing key, not the notary's
  notaryKey: { alg: 'k256', key: '03…' }, // what the notary printed
  verifier: nativePresentationVerifier({ binary: '/usr/local/bin/thoth-tlsn' }),
});
```

On the client, call `collect` with a `presentationVerifier` and one prover per attestor. To keep a path segment private from every notary, every attestor and the Midnight ledger, write `{}` in the URL and pass its value in `hidden`:

```ts
import { tlsnClient, tlsnProver } from '@txpipe/thoth-tlsn/client';
import { nativePresentationVerifier } from '@txpipe/thoth-tlsn/verifier';

const client = tlsnClient.init({
  trusted,
  transport,
  verifier: jubjubVerifier,
  policy,
  appId,
  valueSlots: 1,
  byteSlots: 1,
  presentationVerifier: nativePresentationVerifier({ binary: 'thoth-tlsn' }),
  provers: {
    'tlsn-example-1': tlsnProver({ binary: 'thoth-tlsn', notary: 'notary-1.example:7047' }),
    'tlsn-example-2': tlsnProver({ binary: 'thoth-tlsn', notary: 'notary-2.example:7047' }),
  },
});

const { claim, collected, failures, hiddenOpenings } = await client.collect(
  {
    url: 'https://api.example.com/path/{}/baba',
    hidden: [{ value: accountId }],
    secretHeaders: { Authorization: `Bearer ${token}` },
  },
  {
    holder: holderCommitmentOf(secret),
    windowStart,
    windowEnd,
    threshold: 2,
    expiresAt: Date.now() + 120_000,
    attestorTimeoutMs: 60_000,
  },
);
```

Each entry of `hiddenOpenings` holds `{ value, salt, commit }`. The client generates a fresh 32-byte `salt` per hidden param per `collect` call (or uses the `salt` you supply) and shares it across that call's notary sessions so every attestor derives the same `commit` and signs the same claim. Keep `hiddenOpenings` on the client: pass `commit` as private input when your contract binds `subjectHash`, or pass `value` (zero-padded to 64 bytes) and `salt` when your contract opens the commitment with `persistentHash` of `struct HiddenParam { tag: Bytes<21>; value: Bytes<64>; salt: Bytes<32>; }`. See [`examples/tlsn_hidden_param_app.compact`](../contracts/examples/tlsn_hidden_param_app.compact).

## Concepts

- [Attestor](../../CONTEXT.md#roles): verifies the presentation and any hidden-param proofs, reads the redacted response under the policy, and signs the claim.
- [Notary](../../CONTEXT.md#roles): runs MPC-TLS with the prover and signs the attestation behind a presentation. It sees no plaintext. Each attestor pins one notary's key.
- [Presentation](../../CONTEXT.md#roles): the evidence. It carries the notary-signed attestation, the server's identity, and the transcript bytes the prover reveals, alongside any hidden-param proofs.
- [Hidden param](../../CONTEXT.md#the-claim): one whole URL path segment of 1–64 bytes from `[0-9A-Za-z_-]` whose value stays unrevealed in the sent transcript and is committed in the subject as `SHA256("thoth:hidden-param:v1" || value zero-padded to 64 || salt[32])`.
- [Disclosure rules](../../CONTEXT.md#the-claim): `responseRedactions` choose what the prover reveals; `responseMatches` read the disclosed values from it. They mean what they mean under zkFetch.
- [Claim context](../../CONTEXT.md#the-claim): the policy, subject, holder and window. The notary signs its digest as the `thoth.claim-context` attestation extension, and the digest is the claim's salt.
- [Subject](../../CONTEXT.md#the-claim): `[method, host, path, body, ...hiddenCommits]`, each a 32-byte value (`sha256` of each request part, with each hidden param written `{}` in `path`, followed by each hidden param's 32-byte commitment in order of appearance). With no hidden params it equals the zkFetch subject.

## Guarantees and limits

The prover reveals what Reclaim's prover reveals: the request without its secret header values and hidden params, and from the response the status line, the blank line that ends the headers, the `Date`, `Content-Type` and `Transfer-Encoding` lines, the chunk framing, and each redaction's slice. A `jsonPath` reveals the selected property's key and value. With no redactions, the whole response is revealed. The rest of the response, the secret header values and the hidden params never leave the prover's machine in clear.

Before any evidence leaves the client machine, `collect` verifies each presentation locally and checks that no secret header value appears in any revealed byte. It also recomputes the claim context digest from the observed request (template path and proven hidden commits) and requires it to equal the digest the client asked the notary to sign.

The attestor checks, in order:

- **Pinned notary key and presentation cryptography.** The native verifier compares the presentation's key with the attestor's pinned `notaryKey` before calling `Presentation::verify`. It caps declared transcript lengths before reading them, verifies the notary signature, server certificate chain and transcript proof, and checks every hidden-param proof against its sent-direction SHA-256 commitment (contiguous, 1–64 bytes, inside `sent`, disjoint from revealed bytes, sorted and non-touching, count equal to supplied proofs and at most 8).
- **Hidden-param proof structure.** A proof is prover-supplied, so the verifier requires it to have exactly the structure an honest proof has for that length before the proof library verifies it. After the proof library accepts, the verifier compares the returned public inputs with `(H, C)`.
- **Request line and hidden-param positions.** `readRequest` splits line 0 at its two revealed spaces into method, target and version, and requires every byte outside the target to be revealed. It allows unrevealed runs only as whole path segments before `?` (1–64 bytes, at most 8), builds the template (`{}`) and probe (`0`) directly from bytes and mask, checks canonical URL form on the probe (`pathname + search === probe`), and requires the read ranges to equal the verifier's proven ranges.
- **Policy, window and claim derivation.** The server is an allowed host or a subdomain of one, and the request opens with `Host` (the server, no port) then `Connection: close`. The body satisfies `bodyPolicy`, the response is a 2xx, every response match holds on the redacted text (hidden bytes as `*`, RE2 `sgiu`), and every required slot is certifiable. The notary signed this claim's claim context digest, its connection time is inside the window, and the proposal matches the derived claim.

Reveals and disclosed values match zkFetch byte for byte; [`packages/zk-tls/test/tlsn-parity.test.ts`](../zk-tls/test/tlsn-parity.test.ts) runs Reclaim's own prover and witness code against this package on the same bytes.

What the package does not guarantee, and what your app must handle:

- **Residual risk in the hidden-param proof library.** Hidden-param proofs use Spartan2 (`0.9.0`), which is young and unaudited. The structure check removes structural mismatches before the library verifies a proof, not the possibility of a bug in the proof library. Hidden params must not protect real value.
- **Length and position of each hidden param are visible.** Notaries and attestors see the exact byte length and URL position of every hidden param. A sequential numeric identifier leaks its magnitude through its length.
- **Salt entropy and reuse.** A caller-supplied `salt` must be 32 uniformly random bytes; a guessable salt lets anyone who sees the commitment test candidate values. Reusing a salt for the same value across two claims produces the same commitment and links them, so omit `salt` unless you intentionally want deterministic commitments.
- **Subject binding is opt-in in the contract.** A contract that binds `subjectHash` pins the exact template path (such as `/path/{}/baba`) and the hidden-param commitments. A contract that does not check `subjectHash` accepts any path on the allowed hosts, with or without hidden params.
- **One hidden-param charset only.** The attestor enforces only `[0-9A-Za-z_-]` of 1–64 bytes so a hidden param cannot alter which resource the URL addresses. Finer rules (digits only, a UUID, exact length or equality) belong in your contract's circuit by opening `commit`.
- **Response echoing.** If the target server echoes a hidden param's value inside a response slice that `responseRedactions` reveals, the attestor sees it there. Choose redactions that exclude echoed identifiers.
- **Secret header values.** A hidden header value has no proof about its bytes and could hold a line break the attestor cannot see; the package does not claim request smuggling protection beyond line 0.
- **`xPath` redactions and ports are refused.** tlsn@1 reveals by `jsonPath` and `regex` only, and requests go to port 443 because TLSNotary attests the server name rather than the TCP port.
- **`bodyPolicy: 'ignored'` requires an empty body.** The attestor sees the body the prover sent, so there is no unbound body to send.
- **The attestor sees the redacted response.** Under zkFetch the witness sees it and the attestor sees only the disclosed values; here the notary sees nothing in clear and the attestor sees what the witness would.
- **TLS 1.2 with ECDHE over P-256 only.** MPC cost grows with the transcript: the prover's defaults are 4 KiB sent and 16 KiB received. Notary collusion is out of scope ([ADR 0003](../../docs/adr/0003-colluding-attestors-out-of-scope.md)).

### Hidden-param proving and verifying cost

Each distinct hidden-param length runs a transparent setup in-process (no disk cache); `verify` also builds one honest reference proof per distinct length for the structure check. Measured on one Linux x86_64 machine in release mode (`cargo build --release`), one hidden param:

| Value length | R1CS constraints | Cold prove (`setup + prove`) | Cold verify (`setup + ref + verify`) | Proof size |
| ------------ | ---------------- | ---------------------------- | ------------------------------------ | ---------- |
| 1 byte       | 73,830           | ~240 ms                      | ~266 ms                              | 77,920 B   |
| 36 bytes     | 76,764           | ~206 ms                      | ~237 ms                              | 77,920 B   |
| 39 bytes     | 77,016           | ~192 ms                      | ~212 ms                              | 77,920 B   |
| 40 bytes     | 96,118           | ~210 ms                      | ~234 ms                              | 77,920 B   |
| 64 bytes     | 103,902          | ~221 ms                      | ~245 ms                              | 77,920 B   |

Every length from 1 to 64 bytes pads to the same constraint power of two (`2^17`), so timings and proof sizes stay nearly flat across the range. Within one `prove` or `verify` call, repeated hidden params of the same length reuse the in-memory keys and reference structure (~95 ms to prove, ~25 ms to verify).

## Design decisions

- **One law with and without hidden params.** Hidden params are a property of the request, like secret headers, so `tlsn@1` keeps zkFetch's policy schema unchanged. See [ADR 0018](../../docs/adr/0018-tlsnotary-kind.md).
- **Same policy, separate hash.** A policy hashes under its kind's law tag, so a contract that seals both hashes accepts a claim from either kind, while a threshold never mixes the two. See [ADR 0018](../../docs/adr/0018-tlsnotary-kind.md).
- **Whole-segment positional `{}` with one charset.** Restricting hidden params to whole path segments of `[0-9A-Za-z_-]` prevents path traversal and smuggling without putting template rules in the policy, and makes zero-padding in `HiddenParam` injective without a length byte.
- **Per-length transparent circuit with no disk cache.** Specializing the circuit per length lets bellpepper's fixed-length SHA-256 gadget do both hashes with no dynamic shifting and no on-disk key state, behind a two-function module (`prove`, `verify`).
- **One URL parser in TypeScript.** `parseTlsnUrl` validates every URL with WHATWG `URL` without ever passing `{}` to it, and the Rust prover receives `host` and `target` on stdin and sends them verbatim.
- **`collect` is the client workflow.** The client exposes `collect`, which manages per-collection salts, exact local claim-context verification and returned openings in one call.
- **The attestor plays the witness.** It runs the zkFetch witness's response check on the revealed bytes itself, rather than trusting a notary to.
- **The native tool is a subprocess.** TLSNotary and the proof library are Rust, so the package calls the `thoth-tlsn` binary with all request secrets passed over stdin rather than argv.

## Links

- [TLSNotary](https://tlsnotary.org) and its [Rust library](https://github.com/tlsnotary/tlsn), pinned at `v0.1.0-beta.1`
- [@txpipe/thoth-zk-tls](../zk-tls/README.md), the zkFetch kind whose policy and disclosure rules this kind mirrors
- [Hidden-param example contract](../contracts/examples/tlsn_hidden_param_app.compact)
- [Adding an attestor kind](../../docs/kind-author-guide.md)
- [ADR 0018: a TLSNotary kind](../../docs/adr/0018-tlsnotary-kind.md)
- [NOTICE](NOTICE): third-party licenses for the native tool (TLSNotary, Spartan2, bellpepper)
