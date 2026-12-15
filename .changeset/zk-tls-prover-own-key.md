---
'@txpipe/thoth-zk-tls': patch
---

The zkFetch client counts a prover as configured only when it is a defined, own
entry of the `provers` map. A trusted attestor whose id is an `Object.prototype`
key, such as `constructor` or `toString`, with no prover of its own now fails
`zkFetchClient.init` with `no prover configured for attestor <id>`. The
evidence map `proveReq` returns holds each attestor's evidence as an own entry,
so an attestor named `__proto__` no longer replaces its prototype.
