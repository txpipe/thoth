// The client keeps the policy and config it checked at `init`: a transport that changes the
// policy it forwards, or a caller that changes the config later, changes nothing it signs.

import type { AttestationVerifier, AttestorTransport } from '@txpipe/thoth-client';
import { buildTrustedSet } from '@txpipe/thoth-client';
import type { Claim } from '@txpipe/thoth-core/claim';
import { claimToMessage } from '@txpipe/thoth-core/claim';
import type { ZkFetchDefinition, ZkFetchPolicy } from '@txpipe/thoth-zk-tls';
import {
  ZK_FETCH_CLAIM_CONTEXT_KEY,
  ZK_FETCH_LAW,
  zkFetchClaimSchema,
  zkFetchEvidenceSchema,
  zkFetchPolicyHashOf,
  zkFetchPolicySchema,
} from '@txpipe/thoth-zk-tls';
import type {
  ZkFetchAttestationInput,
  ZkFetchClientConfig,
  ZkFetchProver,
  ZkFetchRequest,
} from '@txpipe/thoth-zk-tls/client';
import { zkFetchClient } from '@txpipe/thoth-zk-tls/client';
import { describe, expect, it } from 'vitest';
import { bindRequestToClaimContext } from '../src/client/proposal.js';
import { testWitness } from './helpers/witness.js';

type PublicKey = { readonly id: string };

const APP_ID = new Uint8Array(32).fill(0xa1);
const OTHER_APP_ID = new Uint8Array(32).fill(0xb2);
const TIMESTAMP_S = 1_786_000_000;
const BINDING = {
  holder: new Uint8Array(32).fill(0xc1),
  windowStart: BigInt(TIMESTAMP_S),
  windowEnd: BigInt(TIMESTAMP_S + 10),
};
const BALANCE_MATCH = '"balance":\\s*(?<balance>\\d+)';

const POLICY: ZkFetchPolicy = {
  allowedHosts: ['api.example.com'],
  slots: [{ slot: 0, name: 'balance', parse: 'int' }],
  bodyPolicy: 'ignored',
  responseMatches: [{ type: 'regex', value: BALANCE_MATCH }],
  responseRedactions: [{ regex: '"balance":\\s*\\d+' }],
};
const POLICY_HASH = zkFetchPolicyHashOf(POLICY);
const REQUEST: ZkFetchRequest = { url: 'https://api.example.com/v1/account' };
const IDS = ['attestor-0', 'attestor-1', 'attestor-2'] as const;

const definition: ZkFetchDefinition = {
  kind: ZK_FETCH_LAW,
  policy: zkFetchPolicySchema,
  evidence: zkFetchEvidenceSchema,
  claim: zkFetchClaimSchema,
  verify: async () => undefined,
  message: claimToMessage,
};

const trusted = buildTrustedSet({
  registrySize: IDS.length,
  attestors: IDS.map((id, registryIndex) => ({
    attestor: { id, definition, publicKey: { id } },
    registryIndex,
  })),
});

const verifier: AttestationVerifier<PublicKey, string> = {
  verify: (publicKey, message, signature) => signature === `${publicKey.id}:${message.join(',')}`,
};

/** A transport that signs whatever claim it is sent, after `onRequest` sees the input. */
const transportWith = (
  onRequest: (input: ZkFetchAttestationInput) => void = () => undefined,
): AttestorTransport<ZkFetchDefinition, PublicKey, string> => ({
  async request(attestor, input) {
    onRequest(input);
    const claim = input.claim as Claim<number, number>;
    const message = attestor.definition.message(claim);
    return {
      claim,
      message,
      publicKey: attestor.publicKey,
      signature: `${attestor.id}:${message.join(',')}`,
    };
  },
});

/** One test witness per attestor, each signing the rules the request carries. */
const proversWith = (seen: ZkFetchRequest[] = []): Record<string, ZkFetchProver> =>
  Object.fromEntries(
    IDS.map((id, i) => {
      const witness = testWitness(`0x${String(i + 1).repeat(64)}`);
      const prover: ZkFetchProver = {
        prove: (request) => {
          seen.push(request);
          return witness.sign({
            values: { balance: '42' },
            timestampS: TIMESTAMP_S,
            parameters: {
              url: request.url,
              method: request.method ?? 'GET',
              body: request.body ?? '',
              responseMatches: request.responseMatches,
              responseRedactions: request.responseRedactions,
            },
            context: request.context,
          });
        },
      };
      return [id, prover];
    }),
  );

const collectOptions = () => ({
  ...BINDING,
  threshold: 2,
  expiresAt: Date.now() + 60_000,
  attestorTimeoutMs: 5_000,
});

describe('zkFetchClient keeps the policy it parsed at init', () => {
  it('sends every attestor and witness the parsed policy when a transport changes the one it was sent', async () => {
    const forwarded: Uint8Array[] = [];
    const seen: ZkFetchRequest[] = [];
    const client = zkFetchClient.init({
      trusted,
      transport: transportWith((input) => {
        forwarded.push(zkFetchPolicyHashOf(structuredClone(input.policy) as ZkFetchPolicy));
        const policy = input.policy as {
          allowedHosts: string[];
          responseMatches: { value: string }[];
        };
        policy.allowedHosts.push('evil.example.com');
        const match = policy.responseMatches[0];
        if (match !== undefined) {
          match.value = '(?<balance>\\d+)';
        }
      }),
      verifier,
      policy: POLICY,
      appId: APP_ID,
      valueSlots: 1,
      provers: proversWith(seen),
    });

    const proved = await client.proveReq(REQUEST, BINDING);
    await proved.attest(...IDS);
    const collected = await client.collect(REQUEST, collectOptions());

    expect(forwarded).toHaveLength(IDS.length + 2);
    for (const hash of forwarded) {
      expect(hash).toEqual(POLICY_HASH);
    }
    for (const request of seen) {
      expect(request.responseMatches).toEqual(POLICY.responseMatches);
    }
    expect(collected.claim.policyHash).toEqual(POLICY_HASH);
  });
});

describe('zkFetchClient keeps the config it checked at init', () => {
  it('signs the appId init checked after the config object changes', async () => {
    const config: ZkFetchClientConfig<1, PublicKey, string> = {
      trusted,
      transport: transportWith(),
      verifier,
      policy: POLICY,
      appId: APP_ID,
      valueSlots: 1,
      provers: proversWith(),
    };
    const client = zkFetchClient.init(config);
    (config as { appId: Uint8Array }).appId = OTHER_APP_ID;

    const proved = await client.proveReq(REQUEST, BINDING);
    const collected = await client.collect(REQUEST, collectOptions());

    expect(proved.claim.appId).toEqual(APP_ID);
    expect(collected.claim.appId).toEqual(APP_ID);
    expect(collected.message).toEqual(proved.message);
  });
});

describe('bindRequestToClaimContext', () => {
  it('refuses a request that sets the claim context key before it parses the policy', () => {
    const invalid = { ...POLICY, responseMatches: [{ type: 'regex', value: '(?=x)' }] };
    const request = { ...REQUEST, context: { [ZK_FETCH_CLAIM_CONTEXT_KEY]: 'set by the caller' } };
    expect(() => bindRequestToClaimContext(request, invalid as ZkFetchPolicy, BINDING)).toThrow(
      `request context cannot set ${ZK_FETCH_CLAIM_CONTEXT_KEY}`,
    );
  });
});
