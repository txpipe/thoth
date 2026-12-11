---
'@txpipe/thoth-zk-tls': minor
---

Parse the request's policy once per `attest` call. The attestor runs its policy checks and claim derivation against the policy it already parsed with its limits, instead of parsing it four times per request and compiling every regex on each parse. `parseZkFetchPolicy` marks a parsed policy and `ensureParsedZkFetchPolicy` reuses it, so the exported `assertEvidenceMatchesParsedPolicy`, `zkFetchClaimContextDigestOfParsed` and `deriveClaimFromParsedPolicy` parse any unmarked policy rather than skipping validation.
