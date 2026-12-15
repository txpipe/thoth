---
'@txpipe/thoth-zk-tls': patch
---

The zkFetch client counts a prover as configured only when it is an own entry
of the `provers` map. A trusted attestor whose id is an `Object.prototype` key,
such as `constructor` or `toString`, with no prover of its own now fails
`zkFetchClient.init` with `no prover configured for attestor <id>`.
