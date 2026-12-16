# @txpipe/thoth-zk-tls

## 0.2.0

### Minor Changes

- 75dacfc: The attestors sign the seven-field message of `@txpipe/thoth-contracts`: the claim's version, its layout, its nullifier and its holder. Their signatures verify only against a contract built from the matching `@txpipe/thoth-contracts` release.
- c9e6c7e: `byteSlots` is the contract's `#W`, its byte-slot count. The attestors sign the message of a claim whose byte slots travel whole; their signatures verify only against a contract built from the matching `@txpipe/thoth-contracts` release.
- 330fbb6: Refuse non-canonical `allowedHosts` entries (including Unicode internationalized
  names, non-canonical IPv6 literals, leading port zeros, percent-escapes and
  alternate IPv4 notations) with an error naming the canonical WHATWG host to
  write, so a policy never commits to an entry that cannot match an attested URL.
- da85ac1: `assertEvidenceMatchesPolicy` refuses a signed URL whose request target the
  witness and the subject would spell differently, so the client and the attestor
  refuse it before an attestor signs. It refuses a `#`, more than one `?`, a `{`
  or `}` (or `%7B`/`%7D`) in the path, and a query that URL parsing would
  respell, such as a raw space, `'`, non-ASCII or control character in the
  query; the error names the spelling to write. Write a literal `?`, `#` or space
  as `%3F`, `%23` or `%20`, and a path brace as `%7b` or `%7d`.

### Patch Changes

- 670ea3d: Run the zkFetch prover on `@reclaimprotocol/attestor-core` 5.2.0 and
  `@reclaimprotocol/tls` 0.2.0. If you self-host witnesses, run the 5.2.0 release:
  every witness in a trusted set must match the client's attestor-core version.
- 1098f31: `zkFetchProver` reports a witness that rejects the auth request
  (`ERROR_AUTHENTICATION_FAILED`) or the session it opens (`ERROR_BAD_REQUEST`
  while connecting) as `transport`, so `collect` names these failures `transport`
  instead of `evidence`, as the README says.
- 714f758: The README hands the collected signatures to the contract with `slotSignaturesOf` from `@txpipe/thoth-client`.
- Updated dependencies [734e80e]
- Updated dependencies [714f758]
- Updated dependencies [99d076b]
- Updated dependencies [75dacfc]
- Updated dependencies [c9e6c7e]
  - @txpipe/thoth-client@0.2.0
  - @txpipe/thoth-core@0.2.0
  - @txpipe/thoth-attestor@0.1.1

## 0.1.0

### Minor Changes

- 4bca1e3: First release under the `@txpipe/thoth-*` names.

### Patch Changes

- Updated dependencies [4bca1e3]
  - @txpipe/thoth-core@0.1.0
  - @txpipe/thoth-attestor@0.1.0
  - @txpipe/thoth-client@0.1.0
