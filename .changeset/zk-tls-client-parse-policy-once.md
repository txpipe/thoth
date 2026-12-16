---
'@txpipe/thoth-zk-tls': patch
---

`zkFetchClient` parses its policy once, at `init`, with `parseZkFetchPolicy`.
`proveReq` and `collect` read that parse, so they compile no policy regex with
RE2, however many attestors or attempts they run. They also keep the policy
and config `init` checked: changing the config object after `init`, or the
policy a transport is sent, changes nothing the client proves or signs.
