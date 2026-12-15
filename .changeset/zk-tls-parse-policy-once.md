---
'@txpipe/thoth-zk-tls': minor
---

The zkFetch attestor parses the request's policy once per `attest` call instead
of four times. A `regex` response match now compiles with RE2 twice per
`attest` (once to check it, once to read its named groups) instead of eight
times, and a redaction regex once instead of four times. The new
`parseZkFetchPolicy(policy, limits?)` parses a policy once and returns its
checks (`assertEvidenceMatches`, `claimContextDigestOf`, `deriveClaim`,
`policyHash`); `assertEvidenceMatchesPolicy`, `zkFetchPolicyHashOf`,
`zkFetchClaimContextDigestOf` and `deriveClaimFromEvidence` still parse their
own input. `assertPolicySlotsInRange` now takes any value with the policy's
`slots`.
