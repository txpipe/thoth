// `parseZkFetchPolicy`: one parse whose checks agree with the exported functions that
// each parse their own copy, and that nothing the caller changes afterwards reaches.
import {
  assertEvidenceMatchesPolicy,
  deriveClaimFromEvidence,
  parsedEvidenceView,
  parseZkFetchPolicy,
  ZK_FETCH_CLAIM_CONTEXT_KEY,
  ZK_FETCH_DEFAULT_LIMITS,
  type ZkFetchEvidence,
  type ZkFetchPolicy,
  zkFetchClaimContextDigestOf,
  zkFetchPolicyHashOf,
} from '@txpipe/thoth-zk-tls';
import { createZkFetchDefinition, zkFetchAttestor } from '@txpipe/thoth-zk-tls/attestor';
import { describe, expect, it } from 'vitest';
import { ZodError } from 'zod';
import { testWitness } from './helpers/witness.js';

const APP_ID = new Uint8Array(32).fill(0xa1);
const HOLDER = new Uint8Array(32).fill(0xc1);
const WINDOW = { windowStart: 1_786_000_000n, windowEnd: 1_786_000_010n };
const REQUEST = { url: 'https://api.example.com/v1/account', method: 'GET', body: '' };

const POLICY: ZkFetchPolicy = {
  allowedHosts: ['api.example.com'],
  slots: [{ slot: 0, name: 'balance', parse: 'int' }],
  bodyPolicy: 'ignored',
  responseMatches: [{ type: 'regex', value: '"balance":\\s*(?<balance>\\d+)' }],
  responseRedactions: [{ jsonPath: '$.balance' }],
};

const witness = testWitness(`0x${'22'.repeat(32)}`);

const observe = (): Promise<ZkFetchEvidence> =>
  witness.sign({
    values: { balance: '42' },
    timestampS: 1_786_000_005,
    parameters: {
      ...REQUEST,
      responseMatches: POLICY.responseMatches,
      responseRedactions: POLICY.responseRedactions,
    },
    context: {
      [ZK_FETCH_CLAIM_CONTEXT_KEY]: zkFetchClaimContextDigestOf({
        policy: POLICY,
        request: REQUEST,
        holder: HOLDER,
        ...WINDOW,
      }),
    },
  });

const derivation = (evidence: ZkFetchEvidence) => ({
  verified: parsedEvidenceView(evidence),
  appId: APP_ID,
  holder: HOLDER,
  valueSlots: 2,
  ...WINDOW,
});

describe('parseZkFetchPolicy', () => {
  it('hashes, digests, checks and derives as the exported functions do', async () => {
    const evidence = await observe();
    const parsed = parseZkFetchPolicy(POLICY);

    expect(parsed.policyHash()).toEqual(zkFetchPolicyHashOf(POLICY));
    expect(parsed.claimContextDigestOf({ request: REQUEST, holder: HOLDER, ...WINDOW })).toBe(
      zkFetchClaimContextDigestOf({ policy: POLICY, request: REQUEST, holder: HOLDER, ...WINDOW }),
    );
    expect(parsed.assertEvidenceMatches(parsedEvidenceView(evidence))).toBe('api.example.com');
    expect(parsed.deriveClaim(derivation(evidence))).toEqual(
      deriveClaimFromEvidence({ ...derivation(evidence), policy: POLICY }),
    );
  });

  it('derives the disclosed value into its slot', async () => {
    const claim = parseZkFetchPolicy(POLICY).deriveClaim(derivation(await observe()));
    expect(claim.present).toEqual([true, false]);
    expect(claim.values).toEqual([42n, 0n]);
  });

  it('gives each derived claim and each policyHash call its own bytes', async () => {
    const parsed = parseZkFetchPolicy(POLICY);
    const evidence = await observe();
    const first = parsed.deriveClaim(derivation(evidence));
    first.policyHash.fill(0);
    parsed.policyHash().fill(0);

    expect(parsed.deriveClaim(derivation(evidence)).policyHash).toEqual(
      zkFetchPolicyHashOf(POLICY),
    );
    expect(parsed.policyHash()).toEqual(zkFetchPolicyHashOf(POLICY));
  });

  it('keeps its checks on the policy it parsed when the caller changes its copy', async () => {
    const parsed = parseZkFetchPolicy(POLICY);
    const verified = parsedEvidenceView(await observe());
    const copy = parsed.policy as unknown as { allowedHosts: string[]; responseMatches: unknown[] };
    copy.allowedHosts[0] = 'evil.example.com';
    copy.responseMatches.length = 0;

    expect(parsed.assertEvidenceMatches(verified)).toBe('api.example.com');
    expect(parsed.policyHash()).toEqual(zkFetchPolicyHashOf(POLICY));
  });

  it('keeps its checks on the policy it parsed when the caller changes the input', async () => {
    const input = structuredClone(POLICY) as { allowedHosts: string[] } & ZkFetchPolicy;
    const parsed = parseZkFetchPolicy(input);
    input.allowedHosts[0] = 'evil.example.com';

    expect(parsed.assertEvidenceMatches(parsedEvidenceView(await observe()))).toBe(
      'api.example.com',
    );
  });

  it('refuses a policy over the given limits, and takes the same policy uncapped', () => {
    const limits = { ...ZK_FETCH_DEFAULT_LIMITS, allowedHosts: 1 };
    const policy = { ...POLICY, allowedHosts: ['api.example.com', 'example.org'] };

    expect(() => parseZkFetchPolicy(policy, limits)).toThrow(ZodError);
    expect(parseZkFetchPolicy(policy).policy.allowedHosts).toEqual([
      'api.example.com',
      'example.org',
    ]);
  });

  it('applies limits the caller changed after an earlier parse', () => {
    const limits = { ...ZK_FETCH_DEFAULT_LIMITS };
    const policy = { ...POLICY, allowedHosts: ['api.example.com', 'example.org'] };
    expect(parseZkFetchPolicy(policy, limits).policy.allowedHosts).toHaveLength(2);

    limits.allowedHosts = 1;
    expect(() => parseZkFetchPolicy(policy, limits)).toThrow(ZodError);
  });

  it('refuses a policy whose regex RE2 does not compile', () => {
    const policy = {
      ...POLICY,
      responseMatches: [{ type: 'regex', value: '(?<balance>\\d+)(?=x)' }],
    };
    expect(() => parseZkFetchPolicy(policy)).toThrow(/does not compile under RE2/);
  });

  it('checks evidence against the policy', async () => {
    const parsed = parseZkFetchPolicy({ ...POLICY, allowedHosts: ['example.org'] });
    const verified = parsedEvidenceView(await observe());
    expect(() => parsed.assertEvidenceMatches(verified)).toThrow(/not in allowlist/);
  });
});

describe('the zkFetch definition called directly', () => {
  const definition = createZkFetchDefinition({ witnessAddress: witness.address });

  it('parses a policy attest did not hand it', async () => {
    const evidence = await observe();
    const claim = deriveClaimFromEvidence({ ...derivation(evidence), policy: POLICY });
    await expect(definition.verify({ policy: POLICY, evidence, claim })).resolves.toBeUndefined();

    const unparsed = { ...POLICY, slots: [{ slot: 0, name: 'missing', parse: 'int' as const }] };
    await expect(definition.verify({ policy: unparsed, evidence, claim })).rejects.toThrow(
      ZodError,
    );
  });

  it('refuses evidence from another witness before it reads the policy', async () => {
    const evidence = await testWitness(`0x${'33'.repeat(32)}`).sign({
      values: { balance: '42' },
      timestampS: 1_786_000_005,
      parameters: REQUEST,
    });
    const claim = deriveClaimFromEvidence({ ...derivation(await observe()), policy: POLICY });
    const invalid = { ...POLICY, bodyPolicy: undefined } as unknown as ZkFetchPolicy;
    await expect(definition.verify({ policy: invalid, evidence, claim })).rejects.toThrow(
      /not this attestor's witness/,
    );
  });

  it('refuses evidence the policy does not allow', async () => {
    const evidence = await observe();
    const claim = deriveClaimFromEvidence({ ...derivation(evidence), policy: POLICY });
    expect(() => assertEvidenceMatchesPolicy(parsedEvidenceView(evidence), POLICY)).not.toThrow();
    await expect(
      definition.verify({ policy: { ...POLICY, allowedHosts: ['example.org'] }, evidence, claim }),
    ).rejects.toThrow(/not in allowlist/);
  });
});

describe('zkFetchAttestor', () => {
  it('refuses a policy whose regex RE2 does not compile', async () => {
    const attestor = zkFetchAttestor({
      id: 'attestor-alice',
      keyPair: { publicKey: 'attestor-alice', signer: { sign: () => 'signature' } },
      witnessAddress: witness.address,
    });
    const evidence = await observe();
    const claim = deriveClaimFromEvidence({ ...derivation(evidence), policy: POLICY });
    const policy = {
      ...POLICY,
      responseMatches: [{ type: 'regex', value: '"balance":\\s*(?<balance>\\d+)(?=x)' }],
    };
    await expect(
      attestor.attest({ policy, evidence, claim } as unknown as Parameters<
        typeof attestor.attest
      >[0]),
    ).rejects.toThrow(/does not compile under RE2/);
  });
});
