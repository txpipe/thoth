// Live cross-witness check: two real Reclaim witnesses fetch the same request,
// sign its claim context digest, and must derive one claim — once
// numeric-only, once with a byte value slot, and once with a public header
// slot through the full client and attestor pipeline.
// Opt-in through `WITNESS_URLS`, skipped otherwise (`npm test` stays offline
// and deterministic). See "Live check" in
// `packages/zk-tls/docs/attestor-guide.md`.
import type { KeyPair } from '@txpipe/thoth-attestor';
import { descriptorOf } from '@txpipe/thoth-attestor';
import { buildTrustedSet } from '@txpipe/thoth-client';
import type { FlatMessage } from '@txpipe/thoth-core/claim';
import { claimToMessage } from '@txpipe/thoth-core/claim';
import {
  assertEvidenceMatchesPolicy,
  deriveClaimFromEvidence,
  parseDisclosedValue,
  ZK_FETCH_CLAIM_CONTEXT_KEY,
  type ZkFetchEvidence,
  type ZkFetchPolicy,
  zkFetchClaimContextDigestOf,
  zkFetchEvidenceSchema,
  zkFetchPolicyHashOf,
} from '@txpipe/thoth-zk-tls';
import {
  assertClaimMatchesContext,
  verifyZkFetchProof,
  zkFetchAttestor,
} from '@txpipe/thoth-zk-tls/attestor';
import type { ZkFetchRequest } from '@txpipe/thoth-zk-tls/client';
import { zkFetchClient } from '@txpipe/thoth-zk-tls/client';
import { zkFetchProver } from '@txpipe/thoth-zk-tls/prover';
import { describe, expect, it } from 'vitest';

/** The app id every claim in this suite is for. */
const APP_ID = new Uint8Array(32).fill(0xa1);
/** The holder every claim in this suite is for. */
const HOLDER = new Uint8Array(32).fill(0xc1);

const WITNESS_URLS = (process.env.WITNESS_URLS ?? '')
  .split(',')
  .map((url) => url.trim())
  .filter((url) => url !== '');
const TARGET_URL = process.env.LIVE_URL ?? 'https://api.github.com/repos/txpipe/dolos';
const HEADER_URL = process.env.HEADER_URL ?? 'https://httpbin.org/headers';
const HEADER_VALUE = 'thoth-live-account';

const RESPONSE_MATCH = { type: 'regex' as const, value: '"stargazers_count":\\s*(?<stars>\\d+)' };
const RESPONSE_REDACTION = { regex: '"stargazers_count":\\s*\\d+' };
const NAME_MATCH = { type: 'regex' as const, value: '"full_name":\\s*"(?<name>[^"]+)"' };
const NAME_REDACTION = { regex: '"full_name":\\s*"[^"]*"' };
const HEADER_MATCH = {
  type: 'regex' as const,
  value: '"(?i:X-Account)":\\s*"(?<echoed>[^"]+)"',
};
const HEADER_REDACTION = { regex: '"(?i:X-Account)":\\s*"[^"]*"' };

const policy: ZkFetchPolicy = {
  allowedHosts: ['api.github.com'],
  slots: [{ slot: 0, name: 'stars', parse: 'int' }],
  responseMatches: [RESPONSE_MATCH],
  responseRedactions: [RESPONSE_REDACTION],
  bodyPolicy: 'ignored',
};

// V = 1 numeric slot (stars) then W = 1 byte slot (the repo's "owner/repo").
const mixedPolicy: ZkFetchPolicy = {
  allowedHosts: ['api.github.com'],
  slots: [
    { slot: 0, name: 'stars', parse: 'int' },
    { slot: 1, name: 'name', parse: 'bytes' },
  ],
  responseMatches: [RESPONSE_MATCH, NAME_MATCH],
  responseRedactions: [RESPONSE_REDACTION, NAME_REDACTION],
  bodyPolicy: 'ignored',
};

// V = 0 numeric slots, W = 1 byte slot: the public header value. The response
// echo is a separate signed disclosure, not a claim slot.
const headerPolicy: ZkFetchPolicy = {
  allowedHosts: [new URL(HEADER_URL).hostname],
  slots: [{ slot: 0, name: 'account', parse: 'bytes', header: 'x-account' }],
  responseMatches: [HEADER_MATCH],
  responseRedactions: [HEADER_REDACTION],
  bodyPolicy: 'ignored',
};

/**
 * Prove `request` with every configured witness, under the claim context
 * digest of `signedPolicy`, {@link HOLDER} and a window fixed up front, and
 * verify each response.
 *
 * @param request — the request every witness must fetch verbatim.
 * @returns the verified views and the window.
 */
const proveAndVerify = async (request: ZkFetchRequest, signedPolicy: ZkFetchPolicy) => {
  const now = BigInt(Math.floor(Date.now() / 1000));
  const windowStart = now - 60n;
  const windowEnd = now + 600n;
  const digest = zkFetchClaimContextDigestOf({
    policy: signedPolicy,
    request: { method: request.method ?? 'GET', url: request.url, body: request.body },
    holder: HOLDER,
    windowStart,
    windowEnd,
  });
  const bound = {
    ...request,
    context: { ...request.context, [ZK_FETCH_CLAIM_CONTEXT_KEY]: digest },
  };
  const evidences = await Promise.all(
    WITNESS_URLS.map((witnessUrl) => zkFetchProver({ witnessUrl }).prove(bound)),
  );
  const verified = await Promise.all(evidences.map((evidence) => verifyZkFetchProof(evidence)));
  return { verified, windowStart, windowEnd };
};

type FakePublicKey = { id: string };
type FakeSignature = string;

const fakeVerifier = {
  verify: (_key: FakePublicKey, message: FlatMessage, signature: FakeSignature) =>
    signature === `sig:${message.length}`,
};

const fakeKey = (id: string): KeyPair<FakePublicKey, FakeSignature, FlatMessage> => ({
  publicKey: { id },
  signer: { sign: (message: FlatMessage): FakeSignature => `sig:${message.length}` },
});

/** The zero-padded UTF-8 bytes of a claim byte value. */
const padded = (value: string): Uint8Array => {
  const out = new Uint8Array(32);
  out.set(new TextEncoder().encode(value));
  return out;
};

/** The witness address endpoint next to its WebSocket endpoint. */
const witnessAddressOf = async (witnessUrl: string): Promise<string> => {
  const url = new URL(witnessUrl);
  url.protocol = url.protocol === 'wss:' ? 'https:' : 'http:';
  url.pathname = '/address';
  url.search = '';
  const response = await fetch(url);
  if (!response.ok) {
    throw new Error(`witness address endpoint returned ${response.status}`);
  }
  const body = (await response.json()) as { address?: unknown };
  if (typeof body.address !== 'string') {
    throw new Error('witness address endpoint returned no address');
  }
  return body.address;
};

describe.skipIf(WITNESS_URLS.length < 2)('live witnesses', () => {
  it('agree on one claim over a shared fetch', async () => {
    const request = {
      url: TARGET_URL,
      method: 'GET' as const,
      context: { label: 'thoth-live-check' },
      // Reveal only the star count: whole responses carry per-request headers
      // (rate limits, dates, request ids) that make witnesses disagree.
      responseMatches: [RESPONSE_MATCH],
      responseRedactions: [RESPONSE_REDACTION],
    };
    const { verified, windowStart, windowEnd } = await proveAndVerify(request, policy);
    for (const view of verified) {
      assertEvidenceMatchesPolicy(view, policy);
    }

    expect(new Set(verified.map((view) => view.claim.identifier)).size).toBe(1);

    const messages = verified.map((view) => {
      const claim = deriveClaimFromEvidence({
        verified: view,
        policy,
        appId: APP_ID,
        holder: HOLDER,
        valueSlots: 1,
        windowStart,
        windowEnd,
      });
      // A real witness keeps the client's context keys next to its own.
      assertClaimMatchesContext({ claim, verified: view, policy });
      return claimToMessage(claim);
    });
    expect(new Set(messages.map((message) => message.join(','))).size).toBe(1);

    // The star count is mutable, so assert it is present and sane, not exact.
    const stars = verified.map((view) =>
      parseDisclosedValue(view.disclosedValues.stars ?? '', 'int'),
    );
    expect(stars.every((value) => value !== null && value > 0n)).toBe(true);
  }, 180_000);

  it('agree on one claim carrying a byte value', async () => {
    const request = {
      url: TARGET_URL,
      method: 'GET' as const,
      context: { label: 'thoth-live-bytes-check' },
      responseMatches: [RESPONSE_MATCH, NAME_MATCH],
      responseRedactions: [RESPONSE_REDACTION, NAME_REDACTION],
    };
    const { verified, windowStart, windowEnd } = await proveAndVerify(request, mixedPolicy);
    for (const view of verified) {
      assertEvidenceMatchesPolicy(view, mixedPolicy);
    }

    expect(new Set(verified.map((view) => view.claim.identifier)).size).toBe(1);

    const claims = verified.map((view) => {
      const claim = deriveClaimFromEvidence({
        verified: view,
        policy: mixedPolicy,
        appId: APP_ID,
        holder: HOLDER,
        valueSlots: 1,
        byteSlots: 1,
        windowStart,
        windowEnd,
      });
      assertClaimMatchesContext({ claim, verified: view, policy: mixedPolicy });
      return claim;
    });
    const messages = claims.map((claim) => claimToMessage(claim));
    expect(new Set(messages.map((message) => message.join(','))).size).toBe(1);

    // The byte slot is present and carries the zero-padded UTF-8 of the
    // disclosed full name ("owner/repo"), identical across witnesses.
    const names = verified.map((view) =>
      parseDisclosedValue(view.disclosedValues.name ?? '', 'bytes'),
    );
    expect(names.every((name) => name !== null)).toBe(true);
    for (const claim of claims) {
      expect(claim.present).toEqual([true, true]);
    }
    const derived = claims.map((claim) => claim.byteValues[0]);
    expect(derived.map((value) => Buffer.from(value ?? []).toString('hex'))).toEqual(
      names.map((name) => Buffer.from(name ?? []).toString('hex')),
    );
  }, 180_000);

  it('collects a threshold over a claim carrying a public header value', async () => {
    const operators = await Promise.all(
      WITNESS_URLS.map(async (witnessUrl, index) => {
        const id = `live-attestor-${index}`;
        const witnessAddress = await witnessAddressOf(witnessUrl);
        return {
          id,
          witnessUrl,
          attestor: zkFetchAttestor({ id, keyPair: fakeKey(id), witnessAddress }),
        };
      }),
    );
    const attestors = operators.map(({ attestor }) => attestor);
    const trusted = buildTrustedSet({
      registrySize: attestors.length,
      attestors: attestors.map((attestor, registryIndex) => ({
        attestor: descriptorOf(attestor),
        registryIndex,
      })),
    });
    const byId = new Map(attestors.map((attestor) => [attestor.id, attestor]));
    // Record the evidence the client forwards, so the test can check the
    // source's echo without putting it in the claim.
    const evidences: Record<string, ZkFetchEvidence> = {};
    const client = zkFetchClient.init({
      trusted,
      verifier: fakeVerifier,
      transport: {
        request: (descriptor, input) => {
          evidences[descriptor.id] = zkFetchEvidenceSchema.parse(input.evidence);
          const attestor = byId.get(descriptor.id);
          if (attestor === undefined) {
            throw new Error(`transport: unknown attestor ${descriptor.id}`);
          }
          return attestor.attest(input as Parameters<typeof attestor.attest>[0]);
        },
      },
      policy: headerPolicy,
      appId: APP_ID,
      valueSlots: 0,
      byteSlots: 1,
      provers: Object.fromEntries(
        operators.map(({ id, witnessUrl }) => [id, zkFetchProver({ witnessUrl })]),
      ),
    });

    const now = BigInt(Math.floor(Date.now() / 1000));
    const { claim, collected } = await client.collect(
      {
        url: HEADER_URL,
        method: 'GET',
        publicHeaders: { 'X-Account': HEADER_VALUE },
        context: { label: 'thoth-live-header-check' },
      },
      {
        holder: HOLDER,
        windowStart: now - 60n,
        windowEnd: now + 600n,
        expiresAt: Date.now() + 300_000,
        threshold: 2,
        attestorTimeoutMs: 120_000,
      },
    );

    expect(collected).toHaveLength(2);
    expect(claim.present).toEqual([true]);
    expect(claim.byteValues[0]).toEqual(padded(HEADER_VALUE));
    expect(claim.policyHash).toEqual(zkFetchPolicyHashOf(headerPolicy));

    for (const evidence of Object.values(evidences)) {
      const verified = await verifyZkFetchProof(evidence);
      expect(verified.signedHeaders.get('x-account')).toBe(HEADER_VALUE);
      expect(verified.disclosedValues.echoed).toBe(HEADER_VALUE);
    }
  }, 360_000);
});
