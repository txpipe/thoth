---
'@txpipe/thoth-zk-tls': patch
---

`zkFetchProver` reports a witness that rejects the auth request
(`ERROR_AUTHENTICATION_FAILED`) or the session it opens (`ERROR_BAD_REQUEST`
while connecting) as `transport`, so `collect` names these failures `transport`
instead of `evidence`, as the README says.
