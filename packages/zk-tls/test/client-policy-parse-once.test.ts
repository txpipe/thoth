// Acceptance tests for single-pass policy parsing in `zkFetchClient`: `init` parses once,
// `collect` and `proveReq` compile zero policy regexes, and direct helpers still validate.

import { createRequire } from 'node:module';
import type { AttestationVerifier, AttestorTransport, TrustedSet } from '@txpipe/thoth-client';
import { buildTrustedSet } from '@txpipe/thoth-client';
import type { Claim } from '@txpipe/thoth-core/claim';
import { claimToMessage } from '@txpipe/thoth-core/claim';
import type { ZkFetchDefinition, ZkFetchEvidence, ZkFetchPolicy } from '@txpipe/thoth-zk-tls';
import type {
  ZkFetchAttestationInput,
  ZkFetchProver,
  ZkFetchRequest,
} from '@txpipe/thoth-zk-tls/client';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ZodError } from 'zod';
import { type TestWitness, testWitness } from './helpers/witness.js';

type Re2Constructor = new (source: string | RegExp, flags?: string) => RegExp;
type FakePublicKey = { readonly id: string };
type FakeSignature = string;

const require = createRequire(import.meta.url);
const re2Path = require.resolve('re2');
const compiledSources: string[] = [];

let originalRe2: Re2Constructor | undefined;
let zkTls: typeof import('@txpipe/thoth-zk-tls');
let zkTlsClient: typeof import('@txpipe/thoth-zk-tls/client');
let proposal: typeof import('../src/client/proposal.js');
let trusted: TrustedSet<ZkFetchDefinition, FakePublicKey>;

const APP_ID = new Uint8Array(32).fill(0xa1);
const HOLDER = new Uint8Array(32).fill(0xc1);
const BASE_TIMESTAMP_S = 1_786_000_000;
const BINDING = {
  holder: HOLDER,
  windowStart: BigInt(BASE_TIMESTAMP_S),
  windowEnd: BigInt(BASE_TIMESTAMP_S + 10),
};

const BALANCE_MATCH = '"balance":\\s*(?<balance>\\d+)';
const SCORE_MATCH = '"score":\\s*(?<score>[\\d.]+)';
const BALANCE_REDACTION = '"balance":\\s*\\d+';
const CONTAINS_GUARD = '"ok":true';
const POLICY_REGEXES = [BALANCE_MATCH, SCORE_MATCH, BALANCE_REDACTION] as const;

const POLICY: ZkFetchPolicy = {
  allowedHosts: ['api.example.com'],
  slots: [
    { slot: 0, name: 'balance', parse: 'int' },
    { slot: 1, name: 'score', parse: 'float', optional: true },
  ],
  bodyPolicy: 'ignored',
  responseMatches: [
    { type: 'regex', value: BALANCE_MATCH },
    { type: 'regex', value: SCORE_MATCH },
    { type: 'contains', value: CONTAINS_GUARD },
  ],
  responseRedactions: [{ regex: BALANCE_REDACTION }, { jsonPath: '$.score' }],
};

const REQUEST: ZkFetchRequest = {
  url: 'https://api.example.com/v1/account',
  method: 'GET',
  body: '',
};

const witnessById: Readonly<Record<string, TestWitness>> = {
  'attestor-0': testWitness(`0x${'11'.repeat(32)}`),
  'attestor-1': testWitness(`0x${'22'.repeat(32)}`),
  'attestor-2': testWitness(`0x${'33'.repeat(32)}`),
};

const fakeVerifier: AttestationVerifier<FakePublicKey, FakeSignature> = {
  verify: (publicKey, message, signature) =>
    signature === `sig:${publicKey.id}:${message.join(',')}`,
};

const countCompiles = (source: string): number =>
  compiledSources.filter((entry) => entry === source).length;

const expectAtMostOnePlainAndOnePrefixed = (sources: readonly string[]): void => {
  for (const source of sources) {
    const plain = countCompiles(source);
    const prefixed = countCompiles(`|${source}`);
    expect(plain, `plain RE2 compiles for ${source}`).toBeLessThanOrEqual(1);
    expect(prefixed, `|-prefixed RE2 compiles for ${source}`).toBeLessThanOrEqual(1);
    expect(plain + prefixed, `total RE2 compiles for ${source}`).toBeLessThanOrEqual(2);
  }
};

const collectOptions = () => ({
  ...BINDING,
  threshold: 2,
  expiresAt: Date.now() + 60_000,
  attestorTimeoutMs: 5_000,
});

const makeStubTransport = (
  options: {
    failAttestorIds?: ReadonlySet<string>;
    onRequest?: (attestorId: string, input: ZkFetchAttestationInput) => void;
  } = {},
): AttestorTransport<ZkFetchDefinition, FakePublicKey, FakeSignature> => ({
  async request(attestor, input) {
    options.onRequest?.(attestor.id, input);
    if (options.failAttestorIds?.has(attestor.id)) {
      throw new Error(`stub transport failure for ${attestor.id}`);
    }
    const claim = input.claim as Claim<number, number>;
    const message = attestor.definition.message(claim);
    return {
      claim,
      message,
      publicKey: attestor.publicKey,
      signature: `sig:${attestor.id}:${message.join(',')}`,
    };
  },
});

const observe = (
  witness: TestWitness,
  request: ZkFetchRequest,
  values: Readonly<Record<string, string>> = { balance: '42', score: '7.6' },
): Promise<ZkFetchEvidence> =>
  witness.sign({
    values,
    timestampS: BASE_TIMESTAMP_S,
    parameters: {
      url: request.url,
      method: request.method ?? 'GET',
      body: request.body ?? '',
      responseMatches: request.responseMatches ?? POLICY.responseMatches,
      responseRedactions: request.responseRedactions ?? POLICY.responseRedactions,
    },
    context: request.context,
  });

const proversWith = (
  options: {
    values?: (id: string) => Readonly<Record<string, string>>;
    onProve?: (id: string, request: ZkFetchRequest) => void;
  } = {},
): Record<string, ZkFetchProver> =>
  Object.fromEntries(
    Object.entries(witnessById).map(([id, witness]) => [
      id,
      {
        prove: (request: ZkFetchRequest) => {
          options.onProve?.(id, request);
          return observe(witness, request, options.values?.(id));
        },
      } satisfies ZkFetchProver,
    ]),
  );

beforeAll(async () => {
  originalRe2 = require(re2Path) as Re2Constructor;
  const cached = require.cache[re2Path];
  if (!cached) {
    throw new Error(`expected ${re2Path} in Node's require.cache`);
  }
  const countingRe2 = new Proxy(originalRe2, {
    construct(target, args: [string | RegExp, string?]) {
      const [source] = args;
      compiledSources.push(typeof source === 'string' ? source : source.source);
      return Reflect.construct(target, args, target) as RegExp;
    },
    apply(target, thisArg: unknown, args: [string | RegExp, string?]) {
      const [source] = args;
      compiledSources.push(typeof source === 'string' ? source : source.source);
      return Reflect.apply(target as unknown as (...callArgs: unknown[]) => RegExp, thisArg, args);
    },
  });
  cached.exports = countingRe2;

  zkTls = await import('@txpipe/thoth-zk-tls');
  zkTlsClient = await import('@txpipe/thoth-zk-tls/client');
  proposal = await import('../src/client/proposal.js');

  const stubDefinition: ZkFetchDefinition = {
    kind: zkTls.ZK_FETCH_LAW,
    policy: zkTls.zkFetchPolicySchema,
    evidence: zkTls.zkFetchEvidenceSchema,
    claim: zkTls.zkFetchClaimSchema,
    verify: async () => undefined,
    message: claimToMessage,
  };

  trusted = buildTrustedSet({
    registrySize: 3,
    attestors: Object.keys(witnessById).map((id, registryIndex) => ({
      attestor: {
        id,
        definition: stubDefinition,
        publicKey: { id },
      },
      registryIndex,
    })),
  });
});

afterAll(() => {
  const cached = require.cache[re2Path];
  if (cached && originalRe2) {
    cached.exports = originalRe2;
  }
});

describe('zkFetchClient single-pass policy parsing', () => {
  it('parses the policy once during init and refuses an invalid policy', () => {
    compiledSources.length = 0;

    zkTlsClient.zkFetchClient.init({
      trusted,
      transport: makeStubTransport(),
      verifier: fakeVerifier,
      policy: POLICY,
      appId: APP_ID,
      valueSlots: 3,
      provers: proversWith(),
    });

    expect(compiledSources.length).toBeGreaterThan(0);
    expectAtMostOnePlainAndOnePrefixed(POLICY_REGEXES);
    expect(countCompiles(CONTAINS_GUARD)).toBe(0);

    expect(() =>
      zkTlsClient.zkFetchClient.init({
        trusted,
        transport: makeStubTransport(),
        verifier: fakeVerifier,
        policy: {
          ...POLICY,
          responseMatches: [
            { type: 'regex', value: '(?<balance>\\d+)(?=foo)' },
            { type: 'regex', value: SCORE_MATCH },
          ],
        },
        appId: APP_ID,
        valueSlots: 3,
        provers: proversWith(),
      }),
    ).toThrow(ZodError);
  });

  it('compiles zero policy regexes during collect with threshold 2 of 3 when a spare runs', async () => {
    compiledSources.length = 0;

    const client = zkTlsClient.zkFetchClient.init({
      trusted,
      // Failing attestor-0 at transport means all three attempts run `buildClaimProposal`.
      transport: makeStubTransport({ failAttestorIds: new Set(['attestor-0']) }),
      verifier: fakeVerifier,
      policy: POLICY,
      appId: APP_ID,
      valueSlots: 3,
      provers: proversWith(),
    });

    // Confirm the RE2 wrapper observed `init` before clearing setup compiles.
    expect(compiledSources.length).toBeGreaterThan(0);
    compiledSources.length = 0;

    const first = await client.collect(REQUEST, collectOptions());
    expect(compiledSources).toEqual([]);
    expect(first.collected.map((entry) => entry.registryIndex)).toEqual([1, 2]);
    expect(first.failures).toEqual([{ registryIndex: 0, reason: 'attestation' }]);
    expect(first.claim.present).toEqual([true, true, false]);
    expect(first.claim.values).toEqual([42n, 8n, 0n]);

    // A second `collect` call on the same client also reuses the initial parse.
    const second = await client.collect(REQUEST, collectOptions());
    expect(compiledSources).toEqual([]);
    expect(second.collected.map((entry) => entry.registryIndex)).toEqual([1, 2]);
    expect(second.message).toEqual(first.message);
  });

  it('compiles zero policy regexes during collect when an attempt fails policy checks', async () => {
    compiledSources.length = 0;

    const client = zkTlsClient.zkFetchClient.init({
      trusted,
      transport: makeStubTransport(),
      verifier: fakeVerifier,
      policy: POLICY,
      appId: APP_ID,
      valueSlots: 3,
      provers: proversWith({
        // Missing required `balance` triggers a policy failure inside `buildClaimProposal`.
        values: (id): Record<string, string> =>
          id === 'attestor-0' ? { score: '7.6' } : { balance: '42', score: '7.6' },
      }),
    });

    expect(compiledSources.length).toBeGreaterThan(0);
    compiledSources.length = 0;

    const result = await client.collect(REQUEST, collectOptions());
    expect(compiledSources).toEqual([]);
    expect(result.collected.map((entry) => entry.registryIndex)).toEqual([1, 2]);
    expect(result.failures).toEqual([{ registryIndex: 0, reason: 'evidence' }]);
  });

  it('compiles zero policy regexes during proveReq across 3 attestors and attest()', async () => {
    compiledSources.length = 0;

    const client = zkTlsClient.zkFetchClient.init({
      trusted,
      transport: makeStubTransport(),
      verifier: fakeVerifier,
      policy: POLICY,
      appId: APP_ID,
      valueSlots: 3,
      provers: proversWith(),
    });

    expect(compiledSources.length).toBeGreaterThan(0);
    compiledSources.length = 0;

    const proved = await client.proveReq(REQUEST, BINDING);
    expect(compiledSources).toEqual([]);
    expect(Object.keys(proved.evidences).sort()).toEqual([
      'attestor-0',
      'attestor-1',
      'attestor-2',
    ]);

    const attestment = await proved.attest('attestor-0', 'attestor-2');
    expect(compiledSources).toEqual([]);
    expect(attestment.collected.map((entry) => entry.registryIndex)).toEqual([0, 2]);
    expect(attestment.claim).toEqual(proved.claim);
    expect(attestment.message).toEqual(proved.message);
  });
});

describe('zkFetchClient policy hash, claim context digest, and signed message parity', () => {
  it('matches zkFetchPolicyHashOf, zkFetchClaimContextDigestOf, and exported proposal helpers', async () => {
    const expectedPolicyHash = zkTls.zkFetchPolicyHashOf(POLICY);
    const expectedDigest = zkTls.zkFetchClaimContextDigestOf({
      policy: POLICY,
      request: {
        url: REQUEST.url,
        method: REQUEST.method ?? 'GET',
        body: REQUEST.body ?? '',
      },
      ...BINDING,
    });
    const boundDirectly = proposal.bindRequestToClaimContext(REQUEST, POLICY, BINDING);
    expect(boundDirectly.context?.[zkTls.ZK_FETCH_CLAIM_CONTEXT_KEY]).toBe(expectedDigest);

    const proveReqDigests: unknown[] = [];
    const collectDigests: unknown[] = [];

    const proveClient = zkTlsClient.zkFetchClient.init({
      trusted,
      transport: makeStubTransport(),
      verifier: fakeVerifier,
      policy: POLICY,
      appId: APP_ID,
      valueSlots: 3,
      provers: proversWith({
        onProve: (_id, req) => {
          proveReqDigests.push(req.context?.[zkTls.ZK_FETCH_CLAIM_CONTEXT_KEY]);
        },
      }),
    });
    const proved = await proveClient.proveReq(REQUEST, BINDING);
    const attestment = await proved.attest('attestor-0', 'attestor-1');

    const collectClient = zkTlsClient.zkFetchClient.init({
      trusted,
      transport: makeStubTransport(),
      verifier: fakeVerifier,
      policy: POLICY,
      appId: APP_ID,
      valueSlots: 3,
      provers: proversWith({
        onProve: (_id, req) => {
          collectDigests.push(req.context?.[zkTls.ZK_FETCH_CLAIM_CONTEXT_KEY]);
        },
      }),
    });
    const collected = await collectClient.collect(REQUEST, collectOptions());

    expect(proveReqDigests).toHaveLength(3);
    expect(proveReqDigests.every((digest) => digest === expectedDigest)).toBe(true);
    expect(collectDigests.length).toBeGreaterThanOrEqual(2);
    expect(collectDigests.every((digest) => digest === expectedDigest)).toBe(true);

    const evidence0 = proved.evidences['attestor-0'];
    expect(evidence0).toBeDefined();
    const directClaim = await proposal.buildClaimProposal({
      evidence: evidence0 as ZkFetchEvidence,
      policy: POLICY,
      appId: APP_ID,
      valueSlots: 3,
      ...BINDING,
    });

    expect(proved.claim.policyHash).toEqual(expectedPolicyHash);
    expect(proved.claim).toEqual(directClaim);
    expect(proved.message).toEqual(claimToMessage(directClaim));
    expect(attestment.message).toEqual(proved.message);

    expect(collected.claim.policyHash).toEqual(expectedPolicyHash);
    expect(collected.claim).toEqual(directClaim);
    expect(collected.message).toEqual(claimToMessage(directClaim));
    expect(
      collected.collected.every(
        (entry) =>
          entry.attestation.message.length === collected.message.length &&
          entry.attestation.message.every((field, i) => field === collected.message[i]),
      ),
    ).toBe(true);
  });

  it('ignores mutations to the caller policy object after init', async () => {
    const pinnedBody = '{"op":"read"}';
    const pinnedRequest: ZkFetchRequest = {
      url: 'https://api.example.com/v1/account',
      method: 'POST',
      body: pinnedBody,
    };
    const originalPolicy: ZkFetchPolicy = {
      ...structuredClone(POLICY),
      bodyPolicy: { sha256: zkTls.zkFetchBodyHashOf(pinnedBody) },
    };
    const mutablePolicy = {
      allowedHosts: [...originalPolicy.allowedHosts],
      slots: originalPolicy.slots.map((slot) => ({ ...slot })),
      responseMatches: originalPolicy.responseMatches.map((match) => ({ ...match })),
      responseRedactions: originalPolicy.responseRedactions.map((redaction) => ({ ...redaction })),
      bodyPolicy: { sha256: zkTls.zkFetchBodyHashOf(pinnedBody) },
      claimVersion: 1n,
    };

    const expectedPolicyHash = zkTls.zkFetchPolicyHashOf(originalPolicy);
    const expectedDigest = zkTls.zkFetchClaimContextDigestOf({
      policy: originalPolicy,
      request: { url: pinnedRequest.url, method: 'POST', body: pinnedBody },
      ...BINDING,
    });

    const seenRequests: ZkFetchRequest[] = [];
    const forwardedPolicies: ZkFetchPolicy[] = [];

    const client = zkTlsClient.zkFetchClient.init({
      trusted,
      transport: makeStubTransport({
        onRequest: (_id, input) => {
          forwardedPolicies.push(input.policy as ZkFetchPolicy);
        },
      }),
      verifier: fakeVerifier,
      policy: mutablePolicy,
      appId: APP_ID,
      valueSlots: 3,
      provers: proversWith({
        onProve: (_id, req) => {
          seenRequests.push(req);
        },
      }),
    });

    // Mutate every field of the caller's policy after `init`.
    mutablePolicy.allowedHosts[0] = 'evil.example.com';
    mutablePolicy.allowedHosts.push('other.example.com');
    const firstSlot = mutablePolicy.slots[0];
    if (firstSlot) {
      firstSlot.name = 'tampered';
    }
    const firstMatch = mutablePolicy.responseMatches[0];
    if (firstMatch) {
      firstMatch.value = '(?<balance>\\d+)(?=evil)';
    }
    mutablePolicy.responseRedactions.length = 0;
    mutablePolicy.bodyPolicy.sha256.fill(0);
    mutablePolicy.claimVersion = 99n;

    const proved = await client.proveReq(pinnedRequest, BINDING);
    await proved.attest('attestor-0', 'attestor-1');
    const collected = await client.collect(pinnedRequest, collectOptions());

    expect(seenRequests.length).toBeGreaterThanOrEqual(5);
    for (const req of seenRequests) {
      expect(req.context?.[zkTls.ZK_FETCH_CLAIM_CONTEXT_KEY]).toBe(expectedDigest);
      expect(req.responseMatches).toEqual(originalPolicy.responseMatches);
      expect(req.responseRedactions).toEqual(originalPolicy.responseRedactions);
    }

    expect(proved.claim.policyHash).toEqual(expectedPolicyHash);
    expect(proved.claim.version).toBe(1n);
    expect(proved.message).toEqual(claimToMessage(proved.claim));

    expect(collected.claim.policyHash).toEqual(expectedPolicyHash);
    expect(collected.claim.version).toBe(1n);
    expect(collected.message).toEqual(proved.message);

    expect(forwardedPolicies.length).toBeGreaterThanOrEqual(4);
    for (const forwarded of forwardedPolicies) {
      expect(forwarded.allowedHosts).toEqual(originalPolicy.allowedHosts);
      expect(zkTls.zkFetchPolicyHashOf(forwarded)).toEqual(expectedPolicyHash);
    }
  });
});

describe('exported proposal helpers still validate raw policies', () => {
  const { bodyPolicy: _omitted, ...policyWithoutBodyPolicy } = POLICY;

  const invalidPolicies: readonly {
    label: string;
    policy: ZkFetchPolicy;
    pattern: RegExp;
  }[] = [
    {
      label: 'a responseMatches regex RE2 does not compile',
      policy: {
        ...POLICY,
        responseMatches: [
          { type: 'regex', value: '(?<balance>\\d+)(?=foo)' },
          { type: 'regex', value: SCORE_MATCH },
        ],
      },
      pattern: /regex does not compile under RE2/,
    },
    {
      label: 'a responseRedactions regex RE2 does not compile',
      policy: {
        ...POLICY,
        responseRedactions: [{ regex: '(?=foo)' }],
      },
      pattern: /regex does not compile under RE2/,
    },
    {
      label: 'a slot no regex group names',
      policy: {
        ...POLICY,
        slots: [{ slot: 0, name: 'unmatched', parse: 'int' }],
      },
      pattern: /not a named group/,
    },
    {
      label: 'a missing bodyPolicy',
      policy: policyWithoutBodyPolicy as unknown as ZkFetchPolicy,
      pattern: /bodyPolicy/,
    },
  ];

  let validEvidence: ZkFetchEvidence;

  beforeAll(async () => {
    const bound = proposal.bindRequestToClaimContext(REQUEST, POLICY, BINDING);
    const witness = witnessById['attestor-0'];
    if (!witness) {
      throw new Error('missing witness for attestor-0');
    }
    validEvidence = await observe(witness, bound);
  });

  it('accepts a valid raw policy in buildClaimProposal and bindRequestToClaimContext', async () => {
    const bound = proposal.bindRequestToClaimContext(REQUEST, POLICY, BINDING);
    expect(bound.context?.[zkTls.ZK_FETCH_CLAIM_CONTEXT_KEY]).toBe(
      zkTls.zkFetchClaimContextDigestOf({
        policy: POLICY,
        request: { url: REQUEST.url, method: 'GET', body: '' },
        ...BINDING,
      }),
    );

    const claim = await proposal.buildClaimProposal({
      evidence: validEvidence,
      policy: POLICY,
      appId: APP_ID,
      valueSlots: 3,
      ...BINDING,
    });
    expect(claim.policyHash).toEqual(zkTls.zkFetchPolicyHashOf(POLICY));
    expect(claim.present).toEqual([true, true, false]);
    expect(claim.values).toEqual([42n, 8n, 0n]);
  });

  it.each(invalidPolicies)('buildClaimProposal refuses $label', async ({ policy, pattern }) => {
    const call = () =>
      proposal.buildClaimProposal({
        evidence: validEvidence,
        policy,
        appId: APP_ID,
        valueSlots: 3,
        ...BINDING,
      });
    await expect(call()).rejects.toThrow(ZodError);
    await expect(call()).rejects.toThrow(pattern);
  });

  it.each(invalidPolicies)('bindRequestToClaimContext refuses $label', ({ policy, pattern }) => {
    const call = () => proposal.bindRequestToClaimContext(REQUEST, policy, BINDING);
    expect(call).toThrow(ZodError);
    expect(call).toThrow(pattern);
  });
});
