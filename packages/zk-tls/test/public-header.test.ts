// Unit tests for a claim value sourced from a public request header: the policy
// schema and hash, the signed-header view, derivation, and the attestor checks.

import { policyHashOf } from '@txpipe/thoth-core/claim-context';
import {
  assertEvidenceMatchesPolicy,
  deriveClaimFromEvidence,
  parsedEvidenceView,
  ZK_FETCH_CLAIM_CONTEXT_KEY,
  type ZkFetchEvidence,
  type ZkFetchPolicy,
  zkFetchPolicyHashOf,
  zkFetchPolicySchema,
} from '@txpipe/thoth-zk-tls';
import { assertClaimMatchesDisclosures } from '@txpipe/thoth-zk-tls/attestor';
import { describe, expect, it } from 'vitest';
import { testWitness } from './helpers/witness.js';

const APP_ID = new Uint8Array(32).fill(0xa1);
const HOLDER = new Uint8Array(32).fill(0xc1);
const TIMESTAMP = 1_786_122_944;
const DIGEST = 'cd'.repeat(32);

const witness = testWitness(`0x${'55'.repeat(32)}`);

/** A policy with one header slot and a harmless response guard. */
const headerPolicy = (slots: ZkFetchPolicy['slots']): ZkFetchPolicy => ({
  allowedHosts: ['api.stripe.com'],
  slots,
  responseMatches: [{ type: 'contains', value: 'ok' }],
  responseRedactions: [],
  bodyPolicy: 'ignored',
});

const accountSlot = (
  overrides: Partial<ZkFetchPolicy['slots'][number]> = {},
): ZkFetchPolicy['slots'][number] => ({
  slot: 1,
  name: 'account',
  parse: 'bytes',
  header: 'stripe-account',
  ...overrides,
});

/** Sign evidence for the same Stripe request, with the given headers. */
const evidenceWith = (headers?: Record<string, unknown>): Promise<ZkFetchEvidence> =>
  witness.sign({
    values: {},
    timestampS: TIMESTAMP,
    parameters: {
      url: 'https://api.stripe.com/v1/balance',
      method: 'GET',
      body: '',
      headers,
      responseMatches: [{ type: 'contains', value: 'ok' }],
      responseRedactions: [],
    },
    context: { [ZK_FETCH_CLAIM_CONTEXT_KEY]: DIGEST },
  });

const padded = (value: string): Uint8Array => {
  const out = new Uint8Array(32);
  out.set(new TextEncoder().encode(value));
  return out;
};

const derive = (
  evidence: ZkFetchEvidence,
  slots: ZkFetchPolicy['slots'],
  options: { valueSlots?: number; byteSlots?: number } = {},
) =>
  deriveClaimFromEvidence({
    verified: parsedEvidenceView(evidence),
    policy: headerPolicy(slots),
    appId: APP_ID,
    holder: HOLDER,
    valueSlots: options.valueSlots ?? 1,
    byteSlots: options.byteSlots ?? 1,
    windowStart: BigInt(TIMESTAMP),
    windowEnd: BigInt(TIMESTAMP + 60),
  });

describe('zkFetchPolicySchema header slots', () => {
  it('accepts a valid HTTP token and lowercases it', () => {
    const parsed = zkFetchPolicySchema.parse(
      headerPolicy([accountSlot({ header: 'Stripe-Account' })]),
    );
    expect(parsed.slots[0]?.header).toBe('stripe-account');
  });

  it.each(['', 'Stripe Account', 'Stripe:Account', 'Stripe\nAccount', 'Strípe-Account'])(
    'refuses %j as a header name',
    (header) => {
      expect(() => zkFetchPolicySchema.parse(headerPolicy([accountSlot({ header })]))).toThrow(
        /HTTP token/,
      );
    },
  );

  it('does not require the slot name to be a regex group', () => {
    expect(() =>
      zkFetchPolicySchema.parse(headerPolicy([accountSlot({ name: 'not-a-group' })])),
    ).not.toThrow();
  });

  it('still rejects length on a numeric rule', () => {
    expect(() =>
      zkFetchPolicySchema.parse(
        headerPolicy([{ slot: 0, name: 'count', parse: 'int', header: 'x-count', length: 2 }]),
      ),
    ).toThrow(/byte rules/);
  });
});

describe('zkFetchPolicyHashOf header slots', () => {
  it('hashes the header name case-insensitively', () => {
    const upper = headerPolicy([accountSlot({ header: 'Stripe-Account' })]);
    const lower = headerPolicy([accountSlot({ header: 'stripe-account' })]);
    expect(zkFetchPolicyHashOf(upper)).toEqual(zkFetchPolicyHashOf(lower));
  });

  it('changes when the header name changes', () => {
    const account = headerPolicy([accountSlot()]);
    const member = headerPolicy([accountSlot({ header: 'x-member-id' })]);
    expect(zkFetchPolicyHashOf(account)).not.toEqual(zkFetchPolicyHashOf(member));
  });

  it('includes the header in the canonical policy', () => {
    const normalized = {
      allowedHosts: ['api.stripe.com'],
      slots: [
        { slot: 1, name: 'account', parse: 'bytes', header: 'stripe-account', optional: false },
      ],
      responseMatches: [{ type: 'contains', value: 'ok' }],
      responseRedactions: [],
      bodyPolicy: 'ignored',
      claimVersion: 1n,
    };
    expect(zkFetchPolicyHashOf(headerPolicy([accountSlot()]))).toEqual(
      policyHashOf('zk-fetch@1', normalized, 1n),
    );
  });
});

describe('deriveClaimFromEvidence with a header slot', () => {
  it('reads the signed header, never the disclosed values or context', async () => {
    const evidence = await witness.sign({
      values: { account: 'from-context' },
      timestampS: TIMESTAMP,
      parameters: {
        url: 'https://api.stripe.com/v1/balance',
        method: 'GET',
        body: '',
        headers: { 'Stripe-Account': 'acct_header' },
        responseMatches: [{ type: 'contains', value: 'ok' }],
        responseRedactions: [],
      },
      context: { [ZK_FETCH_CLAIM_CONTEXT_KEY]: DIGEST },
    });
    const claim = derive(evidence, [accountSlot()]);
    expect(claim.present).toEqual([false, true]);
    expect(claim.byteValues[0]).toEqual(padded('acct_header'));
  });

  it('does not fill a header slot from a context value alone', async () => {
    const evidence = await witness.sign({
      values: { account: 'from-context' },
      timestampS: TIMESTAMP,
      parameters: {
        url: 'https://api.stripe.com/v1/balance',
        method: 'GET',
        body: '',
        headers: { accept: 'application/json' },
        responseMatches: [{ type: 'contains', value: 'ok' }],
        responseRedactions: [],
      },
      context: { [ZK_FETCH_CLAIM_CONTEXT_KEY]: DIGEST },
    });
    const verified = parsedEvidenceView(evidence);
    expect(verified.disclosedValues.account).toBe('from-context');
    expect(verified.signedHeaders.has('stripe-account')).toBe(false);
    expect(() => assertEvidenceMatchesPolicy(verified, headerPolicy([accountSlot()]))).toThrow(
      /header "stripe-account"/,
    );
    const claim = derive(evidence, [accountSlot()]);
    expect(claim.present).toEqual([false, false]);
    expect(claim.byteValues[0]).toEqual(new Uint8Array(32));
  });

  it('matches the header name case-insensitively', async () => {
    const evidence = await evidenceWith({ 'STRIPE-ACCOUNT': 'acct_case' });
    const claim = derive(evidence, [accountSlot({ header: 'stripe-account' })]);
    expect(claim.byteValues[0]).toEqual(padded('acct_case'));
  });

  it('applies the length pin and the optional rule', async () => {
    const evidence = await evidenceWith({ 'stripe-account': 'acct' });
    expect(derive(evidence, [accountSlot({ length: 4 })]).present).toEqual([false, true]);
    expect(derive(evidence, [accountSlot({ length: 5 })]).present).toEqual([false, false]);
    expect(derive(evidence, [accountSlot({ length: 5, optional: true })]).present).toEqual([
      false,
      false,
    ]);
  });

  it('signs an absent optional header unpresent', async () => {
    const claim = derive(await evidenceWith({ accept: 'application/json' }), [
      accountSlot({ optional: true }),
    ]);
    expect(claim.present).toEqual([false, false]);
    expect(claim.byteValues[0]).toEqual(new Uint8Array(32));
  });

  it('parses a numeric header under the same rules', async () => {
    const evidence = await evidenceWith({ 'x-count': '12' });
    const claim = derive(evidence, [{ slot: 0, name: 'count', parse: 'int', header: 'x-count' }], {
      valueSlots: 1,
      byteSlots: 0,
    });
    expect(claim.present).toEqual([true]);
    expect(claim.values[0]).toBe(12n);
  });
});

describe('signed header validation', () => {
  it.each([
    ['duplicate names', { 'Stripe-Account': 'a', 'stripe-account': 'b' }],
    ['a non-string value', { 'Stripe-Account': 42 }],
    ['a control character', { 'Stripe-Account': 'a\nb' }],
  ])('rejects %s', async (_name, headers) => {
    const evidence = await evidenceWith(headers);
    expect(() => parsedEvidenceView(evidence)).toThrow(/header/);
  });

  it('allows a wildcard in an unbound header', async () => {
    const evidence = await evidenceWith({ accept: '*/*', 'stripe-account': 'acct' });
    expect(
      assertEvidenceMatchesPolicy(parsedEvidenceView(evidence), headerPolicy([accountSlot()])),
    ).toBe('api.stripe.com');
  });

  it.each(['acct*', 'acct{{param}}'])('refuses %j in a bound header', async (value) => {
    const evidence = await evidenceWith({ 'stripe-account': value });
    expect(() =>
      assertEvidenceMatchesPolicy(parsedEvidenceView(evidence), headerPolicy([accountSlot()])),
    ).toThrow(/bound header/);
  });

  it('fails a required header the evidence did not sign', async () => {
    const evidence = await evidenceWith({ accept: 'application/json' });
    expect(() =>
      assertEvidenceMatchesPolicy(parsedEvidenceView(evidence), headerPolicy([accountSlot()])),
    ).toThrow(/header "stripe-account"/);
  });
});

describe('assertClaimMatchesDisclosures with a header slot', () => {
  it('accepts the derived value and rejects another one', async () => {
    const evidence = await evidenceWith({ 'stripe-account': 'acct' });
    const verified = parsedEvidenceView(evidence);
    const policy = headerPolicy([accountSlot()]);
    const claim = derive(evidence, [accountSlot()]);
    expect(() =>
      assertClaimMatchesDisclosures({
        claim,
        disclosures: verified.disclosedValues,
        signedHeaders: verified.signedHeaders,
        policy,
      }),
    ).not.toThrow();
    expect(() =>
      assertClaimMatchesDisclosures({
        claim: { ...claim, byteValues: [padded('other')] },
        disclosures: verified.disclosedValues,
        signedHeaders: verified.signedHeaders,
        policy,
      }),
    ).toThrow(/does not match/);
  });
});
