---
'@txpipe/thoth-zk-tls': minor
'@txpipe/thoth-contracts': patch
---

A zkFetch policy slot can now read a claim value from a named public request
header (`header`), so an account or record selector the response does not return
can reach the claim. The header name is an HTTP token, case-insensitive, and
lowercased in the policy hash; existing policy hashes are unchanged. The client
refuses to prove when a policy header is in `secretHeaders`, absent from
`publicHeaders` (unless the slot is `optional`), or differs from the header the
witness signed. The attestor reads the value from the witness-signed
`claim.parameters.headers`, rejects duplicate names, non-string values and
control characters, and refuses `{{param}}` templates or `*` in a bound header.
A header value is public to every attestor, so use a selector, never a
credential. `VerifiedEvidence` gains a required `signedHeaders` map, so code
that builds one by hand must add it. The dApp guide's "Header slots" section
covers the request and the client responsibilities.
