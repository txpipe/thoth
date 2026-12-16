---
'@txpipe/thoth-zk-tls': minor
---

`assertEvidenceMatchesPolicy` refuses a signed URL whose request target the
witness and the subject would spell differently, so the client and the attestor
refuse it before an attestor signs. It refuses a `#`, more than one `?`, a `{`
or `}` (or `%7B`/`%7D`) in the path, and a path and query that URL parsing
would respell, such as a raw space, `'`, non-ASCII or control character in the
query; the error names the spelling to write. Write a literal `?`, `#` or space
as `%3F`, `%23` or `%20`, and a path brace as `%7b` or `%7d`.
