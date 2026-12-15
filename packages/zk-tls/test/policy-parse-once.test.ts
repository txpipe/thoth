// Acceptance tests for single-pass policy parsing in `zkFetchAttestor`: one
// `attest` call compiles each policy regex at most twice, while exported helpers still validate.

import { createRequire } from 'node:module';
import { claimToMessage, type FlatMessage } from '@txpipe/thoth-core/claim';
import type { VerifiedEvidence, ZkFetchEvidence, ZkFetchPolicy } from '@txpipe/thoth-zk-tls';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ZodError } from 'zod';
import { type Observation, testWitness } from './helpers/witness.js';

type Re2Constructor = new (source: string | RegExp, flags?: string) => RegExp;

const require = createRequire(import.meta.url);
const re2Path = require.resolve('re2');
const compiledSources: string[] = [];

let originalRe2: Re2Constructor | undefined;
let zkTls: typeof import('@txpipe/thoth-zk-tls');
let zkTlsAttestor: typeof import('@txpipe/thoth-zk-tls/attestor');

const APP_ID = new Uint8Array(32).fill(0xa1);
const HOLDER = new Uint8Array(32).fill(0xc1);
const WINDOW = { windowStart: 1_786_000_000n, windowEnd: 1_786_000_010n };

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

const REQUEST = {
  url: 'https://api.example.com/v1/account',
  method: 'GET',
  body: '',
};

const PARAMETERS = {
  ...REQUEST,
  responseMatches: POLICY.responseMatches,
  responseRedactions: POLICY.responseRedactions,
};

const witness = testWitness(`0x${'11'.repeat(32)}`);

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

const observe = (overrides: Partial<Observation> = {}): Promise<ZkFetchEvidence> => {
  const parameters = overrides.parameters ?? PARAMETERS;
  const digest = zkTls.zkFetchClaimContextDigestOf({
    policy: POLICY,
    request: {
      url: String(parameters.url),
      method: String(parameters.method),
      body: String(parameters.body),
    },
    holder: HOLDER,
    ...WINDOW,
  });
  return witness.sign({
    values: { balance: '42', score: '7.6' },
    timestampS: 1_786_000_000,
    parameters,
    context: {
      intent: 'ab'.repeat(32),
      [zkTls.ZK_FETCH_CLAIM_CONTEXT_KEY]: digest,
    },
    ...overrides,
  });
};

const makeAttestor = () =>
  zkTlsAttestor.zkFetchAttestor({
    id: 'attestor-alice',
    keyPair: {
      publicKey: 'attestor-alice',
      signer: { sign: (message: FlatMessage): string => `sig:${message.join(',')}` },
    },
    witnessAddress: witness.address,
  });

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
  zkTlsAttestor = await import('@txpipe/thoth-zk-tls/attestor');
});

afterAll(() => {
  const cached = require.cache[re2Path];
  if (cached && originalRe2) {
    cached.exports = originalRe2;
  }
});

describe('zkFetchAttestor single-pass policy parsing', () => {
  it('compiles each policy regex at most once plain and once with | during a successful attest', async () => {
    const attestor = makeAttestor();
    const expectedPolicyHash = zkTls.zkFetchPolicyHashOf(POLICY);
    const evidence = await observe();
    const claim = zkTls.deriveClaimFromEvidence({
      verified: zkTls.parsedEvidenceView(evidence),
      policy: POLICY,
      appId: APP_ID,
      holder: HOLDER,
      valueSlots: 3,
      ...WINDOW,
    });

    // Confirm the RE2 wrapper is active before clearing setup compiles.
    expect(compiledSources.length).toBeGreaterThan(0);
    compiledSources.length = 0;

    const attestation = await attestor.attest({
      policy: POLICY,
      evidence,
      claim,
    } as unknown as Parameters<typeof attestor.attest>[0]);

    expectAtMostOnePlainAndOnePrefixed(POLICY_REGEXES);
    expect(countCompiles(CONTAINS_GUARD)).toBe(0);
    expect(attestation.claim.policyHash).toEqual(expectedPolicyHash);
    expect(attestation.claim.present).toEqual([true, true, false]);
    expect(attestation.claim.values).toEqual([42n, 8n, 0n]);
    expect(attestation.message).toEqual(claimToMessage(attestation.claim));
    expect(attestation.signature).toBe(`sig:${attestation.message.join(',')}`);
  });

  it('compiles each policy regex at most twice when evidence fails policy verification', async () => {
    const attestor = makeAttestor();
    const evidence = await observe({
      parameters: { ...PARAMETERS, url: 'https://evil.example.com/v1/account' },
    });
    const claim = zkTls.deriveClaimFromEvidence({
      verified: zkTls.parsedEvidenceView(evidence),
      policy: POLICY,
      appId: APP_ID,
      holder: HOLDER,
      valueSlots: 3,
      ...WINDOW,
    });

    expect(compiledSources.length).toBeGreaterThan(0);
    compiledSources.length = 0;

    await expect(
      attestor.attest({
        policy: POLICY,
        evidence,
        claim,
      } as unknown as Parameters<typeof attestor.attest>[0]),
    ).rejects.toThrow(/not in allowlist/);

    expectAtMostOnePlainAndOnePrefixed(POLICY_REGEXES);
  });

  it('compiles each policy regex at most twice when evidence fails claim-context verification', async () => {
    const attestor = makeAttestor();
    const evidence = await observe();
    const derived = zkTls.deriveClaimFromEvidence({
      verified: zkTls.parsedEvidenceView(evidence),
      policy: POLICY,
      appId: APP_ID,
      holder: HOLDER,
      valueSlots: 3,
      ...WINDOW,
    });
    const claim = { ...derived, holder: new Uint8Array(32).fill(0xc2) };

    expect(compiledSources.length).toBeGreaterThan(0);
    compiledSources.length = 0;

    await expect(
      attestor.attest({
        policy: POLICY,
        evidence,
        claim,
      } as unknown as Parameters<typeof attestor.attest>[0]),
    ).rejects.toThrow(/claim context digest/);

    expectAtMostOnePlainAndOnePrefixed(POLICY_REGEXES);
  });
});

describe('exported policy helpers still refuse invalid policies', () => {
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

  let verified: VerifiedEvidence;

  beforeAll(async () => {
    verified = zkTls.parsedEvidenceView(await observe());
  });

  it.each(invalidPolicies)('assertEvidenceMatchesPolicy refuses $label', ({ policy, pattern }) => {
    expect(() => zkTls.assertEvidenceMatchesPolicy(verified, policy)).toThrow(ZodError);
    expect(() => zkTls.assertEvidenceMatchesPolicy(verified, policy)).toThrow(pattern);
  });

  it.each(invalidPolicies)('zkFetchPolicyHashOf refuses $label', ({ policy, pattern }) => {
    expect(() => zkTls.zkFetchPolicyHashOf(policy)).toThrow(ZodError);
    expect(() => zkTls.zkFetchPolicyHashOf(policy)).toThrow(pattern);
  });

  it.each(invalidPolicies)('zkFetchClaimContextDigestOf refuses $label', ({ policy, pattern }) => {
    const call = () =>
      zkTls.zkFetchClaimContextDigestOf({
        policy,
        request: REQUEST,
        holder: HOLDER,
        ...WINDOW,
      });
    expect(call).toThrow(ZodError);
    expect(call).toThrow(pattern);
  });

  it.each(invalidPolicies)('deriveClaimFromEvidence refuses $label', ({ policy, pattern }) => {
    const call = () =>
      zkTls.deriveClaimFromEvidence({
        verified,
        policy,
        appId: APP_ID,
        holder: HOLDER,
        valueSlots: 3,
        ...WINDOW,
      });
    expect(call).toThrow(ZodError);
    expect(call).toThrow(pattern);
  });
});
