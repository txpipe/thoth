---
'@txpipe/thoth-zk-tls': minor
---

Refuse non-canonical `allowedHosts` entries (including Unicode internationalized
names, non-canonical IPv6 literals, leading port zeros, percent-escapes and
alternate IPv4 notations) with an error naming the canonical WHATWG host to
write, so a policy never commits to an entry that cannot match an attested URL.
