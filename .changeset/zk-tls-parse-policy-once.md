---
'@txpipe/thoth-zk-tls': minor
---

The zkFetch attestor parses the request's policy once per `attest` call, so it
compiles each policy regex with RE2 once instead of four times. The new
`parseZkFetchPolicy(policy, limits?)` parses a policy once and returns its
checks (`assertEvidenceMatches`, `claimContextDigestOf`, `deriveClaim`,
`policyHash`); `assertEvidenceMatchesPolicy`, `zkFetchPolicyHashOf`,
`zkFetchClaimContextDigestOf` and `deriveClaimFromEvidence` still parse their
own input. `assertPolicySlotsInRange` now takes any value with the policy's
`slots`.
