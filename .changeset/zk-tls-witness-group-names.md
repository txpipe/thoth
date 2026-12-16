---
'@txpipe/thoth-zk-tls': minor
---

Refuse a policy whose `regex` response matches declare the same named group
twice, or declare a group a plain object inherits (`constructor`, `toString`,
`__proto__`, …). The witness refuses both on every prove, so the policy schema
now reports them on the offending match's `value` when you parse the policy.

A `regex` match that compiles only just under RE2's size limit is refused too,
since the schema cannot read its named groups.
