---
'@txpipe/thoth-zk-tls': patch
---

`zkFetchClient` parses its policy once, at `init`, with `parseZkFetchPolicy`.
`proveReq` and `collect` read that parse, so they compile no policy regex with
RE2, however many attestors or attempts they run. Calling
`buildClaimProposal` or `bindRequestToClaimContext` directly still parses and
checks the policy you pass, once per call.
