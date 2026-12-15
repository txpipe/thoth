---
'@txpipe/thoth-client': patch
---

`buildTrustedSet` returns a frozen copy of the trusted set, so changing the
input array or its member objects after the call no longer bypasses validation.
