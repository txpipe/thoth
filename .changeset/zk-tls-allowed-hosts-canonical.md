---
'@txpipe/thoth-zk-tls': patch
---

Canonicalize `allowedHosts` entries in the WHATWG host form the attested URL
carries, so an internationalized name or a long-form IPv6 literal matches, and
refuse spellings `URL` would rewrite instead of committing to an entry that can
never match.
