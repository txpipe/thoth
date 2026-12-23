// Cross-seam acceptance for tlsn@1: base flow against MockAttestationBytes and hidden-param
// flow against examples/tlsn_hidden_param_app.compact, with presentation crypto stubbed.
import { createHash, randomBytes } from 'node:crypto';
import {
  type ChargedState,
  type CircuitContext,
  createCircuitContext,
  createConstructorContext,
  dummyContractAddress,
  type StateValue,
} from '@midnight-ntwrk/compact-runtime';
import { descriptorOf } from '@txpipe/thoth-attestor';
import { buildTrustedSet, slotSignaturesOf } from '@txpipe/thoth-client';
import { jubjubVerifier } from '@txpipe/thoth-client/jubjub';
import { type Claim, nullifierOf, toContractClaim } from '@txpipe/thoth-core/claim';
import {
  hiddenParamCommitOf,
  TLSN_CLAIM_CONTEXT_EXTENSION,
  type TlsnPolicy,
  type TlsnPresentationVerifier,
  tlsnPolicyHashOf,
  tlsnPolicySchema,
  tlsnSubjectHashOf,
  tlsnSubjectOf,
} from '@txpipe/thoth-tlsn';
import { tlsnAttestor } from '@txpipe/thoth-tlsn/attestor';
import {
  TLSN_CLAIM_CONTEXT_KEY,
  type TlsnHiddenOpening,
  tlsnClient,
} from '@txpipe/thoth-tlsn/client';
import { requestReveals, responseReveals } from '@txpipe/thoth-tlsn/disclosure';
import type { TlsnProver } from '@txpipe/thoth-tlsn/prover';
import { HIDDEN_PARAM_MAX_BYTES, parseTlsnUrl } from '@txpipe/thoth-tlsn/url';
import {
  type ZkFetchPolicy,
  zkFetchPolicyHashOf,
  zkFetchPolicySchema,
  zkFetchSubjectHashOf,
} from '@txpipe/thoth-zk-tls';
import { beforeAll, describe, expect, it } from 'vitest';
import { type B_Claim, pureCircuits } from '../artifacts/mock_attestation_bytes/contract/index.js';
import {
  type A_Claim,
  Contract as HiddenParamContract,
  ledger as hiddenParamLedger,
  pureCircuits as hiddenPureCircuits,
} from '../artifacts/tlsn_hidden_param_app/contract/index.js';
import { jubjubKeyPair, type Submission, submit } from './helpers/acceptance.js';
import { APP_ID, flip, makeNotaryKey, nullifierOfByteClaim, padded32 } from './helpers/fixtures.js';
import {
  createPrivateState,
  type PrivateState,
  type SlotSignature,
} from './helpers/private-state.js';
import { RUNS, SEED, SeededRandom } from './helpers/random-claims.js';
import { MockAttestationBytesSim } from './helpers/sim.js';
import { makeWitnesses, type WitnessBase } from './helpers/witnesses.js';

const HOST = 'api.example.com';
const URL_ = `https://${HOST}/repos/x`;
const BODY = '{"stars":1234,"forks":56,"owner":{"login":"octocat","email":"private@example.com"}}';
const TIME = 1_700_000_000;

// Two numeric facts and one byte fact, sized for the V=3, W=1 mock. Typed as both
// kinds' policy: the same object is valid for zkFetch and for tlsn@1.
const policy: TlsnPolicy & ZkFetchPolicy = {
  allowedHosts: ['example.com'],
  slots: [
    { slot: 0, name: 'stars', parse: 'int' },
    { slot: 1, name: 'forks', parse: 'int' },
    { slot: 3, name: 'login', parse: 'bytes' },
  ],
  responseMatches: [
    { type: 'regex', value: '"stars":(?<stars>\\d+)' },
    { type: 'regex', value: '"forks":(?<forks>\\d+)' },
    { type: 'regex', value: '"login":"(?<login>[^"]+)"' },
  ],
  responseRedactions: [
    { jsonPath: '$.stars' },
    { jsonPath: '$.forks' },
    { jsonPath: '$.owner.login' },
  ],
  bodyPolicy: 'ignored',
};

const notaryKeys = [0, 1].map((index) => ({ alg: 'k256', key: `0${2 + index}${'ab'.repeat(32)}` }));

/**
 * Offline stub of `thoth-tlsn`: encodes the verifier JSON output as the presentation,
 * supporting both plain requests and hidden params with real redaction ranges.
 */
const stubProver = (notary: number, responseBody = BODY): TlsnProver => ({
  prove: async (request) => {
    const method = request.method ?? 'GET';
    const hidden = request.hidden ?? [];
    const parsed = parseTlsnUrl(
      request.url,
      hidden.map((entry) => entry.value),
    );
    const sent = `${method} ${parsed.filledTarget} HTTP/1.1\r\nHost: ${parsed.host}\r\nConnection: close\r\n\r\n`;
    const received = `HTTP/1.1 200 OK\r\nContent-Length: ${responseBody.length}\r\n\r\n${responseBody}`;
    const targetOffset = method.length + 1;
    const hiddenRanges = parsed.hiddenTargetRanges.map(
      ([start, end]) => [targetOffset + start, targetOffset + end] as const,
    );
    const view = (text: string, revealed: readonly (readonly [number, number])[]) => {
      const data = Buffer.from(text);
      const shown = Buffer.alloc(data.length);
      for (const [start, end] of revealed) data.copy(shown, start, start, end);
      return { length: data.length, data: shown.toString('hex'), revealed };
    };
    const claimContext = request.context?.[TLSN_CLAIM_CONTEXT_KEY] as string;
    const verifiedHidden = hidden.map((entry, index) => {
      const commit = Buffer.from(
        hiddenParamCommitOf(entry.value, entry.salt as Uint8Array),
      ).toString('hex');
      return { range: hiddenRanges[index], commit };
    });
    const verified = {
      notaryKey: notaryKeys[notary],
      serverName: parsed.host,
      time: TIME,
      sent: view(sent, requestReveals(Buffer.from(sent), new Set(), hiddenRanges)),
      received: view(
        received,
        responseReveals(Buffer.from(received), request.responseRedactions ?? []),
      ),
      extensions: [
        { id: Buffer.from(TLSN_CLAIM_CONTEXT_EXTENSION).toString('hex'), value: claimContext },
      ],
      hidden: verifiedHidden,
    };
    return {
      presentation: Buffer.from(JSON.stringify(verified)).toString('hex'),
      ...(verifiedHidden.length === 0
        ? {}
        : {
            hidden: verifiedHidden.map(({ commit }) => ({
              commit,
              proof: 'aa',
            })),
          }),
    };
  },
});

const stubVerifier: TlsnPresentationVerifier = {
  verify: async (evidence) =>
    JSON.parse(Buffer.from(evidence.presentation, 'hex').toString('utf-8')),
};

// Each operator pins its own notary.
const attestors = [0, 1].map((index) =>
  tlsnAttestor({
    id: `tlsn-attestor-${index}`,
    keyPair: jubjubKeyPair(),
    notaryKey: notaryKeys[index] as { alg: string; key: string },
    verifier: stubVerifier,
  }),
);
// Registry slot 2 is pinned to an operator the app does not query.
const registryKeys = [...attestors.map((attestor) => attestor.publicKey), makeNotaryKey().pk];

const holderSecret = randomBytes(32);
const window = { windowStart: BigInt(TIME - 30), windowEnd: BigInt(TIME + 30) };

/** The claim the honest threshold set signed. */
let honestClaim: Claim<number, number>;

const collectSubmission = async (secret = holderSecret): Promise<Submission> => {
  const client = tlsnClient.init({
    trusted: buildTrustedSet({
      registrySize: registryKeys.length,
      attestors: attestors.map((attestor, registryIndex) => ({
        attestor: descriptorOf(attestor),
        registryIndex,
      })),
    }),
    verifier: jubjubVerifier,
    transport: {
      request: (descriptor, input) => {
        const attestor = attestors.find((candidate) => candidate.id === descriptor.id);
        if (!attestor) {
          throw new Error(`transport: unknown attestor ${descriptor.id}`);
        }
        return attestor.attest(input);
      },
    },
    presentationVerifier: stubVerifier,
    policy,
    appId: APP_ID,
    valueSlots: 3,
    byteSlots: 1,
    provers: { 'tlsn-attestor-0': stubProver(0), 'tlsn-attestor-1': stubProver(1) },
  });
  const { claim, collected } = await client.collect(
    { url: URL_ },
    {
      holder: pureCircuits.holderCommitment(secret),
      ...window,
      threshold: 2,
      expiresAt: Date.now() + 60_000,
      attestorTimeoutMs: 30_000,
    },
  );
  honestClaim = claim;
  return { claim: toContractClaim(claim), signatures: slotSignaturesOf(collected) };
};

// A fresh ledger that seals the app id and the policy under both kinds, so the dApp
// accepts a claim from either, with its block time in the window.
const freshLedger = async (appId = APP_ID): Promise<MockAttestationBytesSim> => {
  const sim = await MockAttestationBytesSim.create(
    createPrivateState<B_Claim>(holderSecret),
    registryKeys,
    { appId, policyHashes: [tlsnPolicyHashOf(policy), zkFetchPolicyHashOf(policy)] },
  );
  sim.now = Number(honestClaim.windowStart);
  return sim;
};

describe('tlsn@1 cross-seam acceptance', () => {
  let honest: Submission;

  beforeAll(async () => {
    honest = await collectSubmission();
  });

  it('takes one policy object that both kinds accept, with the same subject', () => {
    expect(() => tlsnPolicySchema.parse(policy)).not.toThrow();
    expect(() => zkFetchPolicySchema.parse(policy)).not.toThrow();
    expect(tlsnSubjectHashOf({ method: 'GET', url: URL_ })).toEqual(
      zkFetchSubjectHashOf({ method: 'GET', url: URL_ }),
    );
    // The law tag differs, so each kind's signatures commit to its own policy hash.
    expect(tlsnPolicyHashOf(policy)).not.toEqual(zkFetchPolicyHashOf(policy));
  });

  it('collects a claim carrying every binding the contract checks', () => {
    expect(honest.claim).toMatchObject({
      appId: APP_ID,
      policyHash: tlsnPolicyHashOf(policy),
      subjectHash: tlsnSubjectHashOf({ method: 'GET', url: URL_ }),
      holder: pureCircuits.holderCommitment(holderSecret),
      ...window,
      present: [true, true, false],
      bytePresent: [true],
      values: [1234n, 56n, 0n],
      byteValues: [padded32('octocat')],
    });
    expect(honest.signatures.map((entry) => entry.registryIndex)).toEqual([0n, 1n]);
  });

  it('accepts the honest claim end to end', async () => {
    const sim = await freshLedger();
    await submit(sim, honest, holderSecret);
    expect(sim.ledgerView().B_claimsVault.member(nullifierOfByteClaim(honest.claim))).toBe(true);
  });

  it('lets the holder open the accepted claim by its off-chain nullifier', async () => {
    const sim = await freshLedger();
    await submit(sim, honest, holderSecret);
    await sim.call(
      'openAndReadBytes',
      { ...honest, holderSecret },
      nullifierOf(honestClaim),
      padded32('octocat'),
    );
  });

  it('refuses a resubmission of the accepted claim', async () => {
    const sim = await freshLedger();
    await submit(sim, honest, holderSecret);
    await expect(submit(sim, honest, holderSecret)).rejects.toThrow('Observation replay');
  });

  const otherSecret = randomBytes(32);

  it.each([
    { name: 'a value', mutate: (c: B_Claim) => ({ ...c, values: [1235n, 56n, 0n] }) },
    {
      name: 'the presence mask',
      mutate: (c: B_Claim) => ({ ...c, present: [true, false, false] }),
    },
    {
      name: 'the byte presence mask',
      mutate: (c: B_Claim) => ({ ...c, bytePresent: [false] }),
    },
    {
      name: 'the byte value',
      mutate: (c: B_Claim) => ({
        ...c,
        byteValues: [flip(c.byteValues[0] ?? new Uint8Array(32), 0)],
      }),
    },
    {
      // Sealed too, so only the signatures refuse it: tlsn@1 attestors never signed it.
      name: 'the policy, swapped for the zkFetch hash of the same policy',
      mutate: (c: B_Claim) => ({ ...c, policyHash: zkFetchPolicyHashOf(policy) }),
    },
    {
      name: 'the app id',
      mutate: (c: B_Claim) => ({ ...c, appId: flip(c.appId, 0) }),
      sealedAppId: flip(APP_ID, 0),
    },
    {
      name: 'the subject',
      mutate: (c: B_Claim) => ({ ...c, subjectHash: flip(c.subjectHash, 0) }),
    },
    {
      name: 'the window start',
      mutate: (c: B_Claim) => ({ ...c, windowStart: c.windowStart + 1n }),
    },
    { name: 'the window end', mutate: (c: B_Claim) => ({ ...c, windowEnd: c.windowEnd + 1n }) },
    { name: 'the salt', mutate: (c: B_Claim) => ({ ...c, salt: flip(c.salt, 0) }) },
    {
      name: 'the holder',
      mutate: (c: B_Claim) => ({ ...c, holder: pureCircuits.holderCommitment(otherSecret) }),
      secret: otherSecret,
    },
  ])(
    'rejects the signatures over a claim with $name mutated',
    async ({ mutate, secret, sealedAppId }) => {
      const sim = await freshLedger(sealedAppId);
      await expect(
        submit(sim, { ...honest, claim: mutate(honest.claim) }, secret ?? holderSecret),
      ).rejects.toThrow('Insufficient valid signatures');
    },
  );
});

// --- Hidden-param acceptance (`examples/tlsn_hidden_param_app.compact`) ---

const HIDDEN_PATH = '/path/{}/baba';
const HIDDEN_URL = `https://${HOST}${HIDDEN_PATH}`;
const SECRET_ID = '550e8400-e29b-41d4-a716-446655440000';
const HIDDEN_BODY = '{"balance":98765,"tier":"gold","email":"private@example.com"}';
const ADDR = dummyContractAddress();
const COIN_PK = '0'.repeat(64);
const CHARSET = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_-';

const hiddenPolicy: TlsnPolicy = {
  allowedHosts: ['example.com'],
  slots: [
    { slot: 0, name: 'balance', parse: 'int' },
    { slot: 1, name: 'tier', parse: 'bytes' },
  ],
  responseMatches: [
    { type: 'regex', value: '"balance":(?<balance>\\d+)' },
    { type: 'regex', value: '"tier":"(?<tier>[^"]+)"' },
  ],
  responseRedactions: [{ jsonPath: '$.balance' }, { jsonPath: '$.tier' }],
  bodyPolicy: 'ignored',
};

const padded64 = (text: string): Uint8Array => {
  const out = new Uint8Array(HIDDEN_PARAM_MAX_BYTES);
  out.set(Buffer.from(text, 'ascii'));
  return out;
};

type SimState = StateValue | ChargedState;

const deployHiddenApp = async (path = HIDDEN_PATH) => {
  const sha256 = (text: string): Uint8Array =>
    new Uint8Array(createHash('sha256').update(text).digest());
  const baseWitnesses = makeWitnesses<A_Claim>(registryKeys, {
    appId: APP_ID,
    policyHashes: [tlsnPolicyHashOf(hiddenPolicy)],
  });
  const contract = new HiddenParamContract<PrivateState<A_Claim>>({
    ...baseWitnesses,
    seedMethod: ({ privateState }: WitnessBase<A_Claim>) => [privateState, sha256('GET')],
    seedHost: ({ privateState }: WitnessBase<A_Claim>) => [privateState, sha256(HOST)],
    seedPath: ({ privateState }: WitnessBase<A_Claim>) => [privateState, sha256(path)],
    seedBody: ({ privateState }: WitnessBase<A_Claim>) => [privateState, sha256('')],
  });
  const deployed = await contract.initialState(
    createConstructorContext(createPrivateState<A_Claim>(holderSecret), COIN_PK),
  );
  let state: SimState = deployed.currentContractState.data;

  const call = async (
    name: keyof typeof contract.circuits,
    ps: PrivateState<A_Claim>,
    ...args: unknown[]
  ) => {
    const ctx = createCircuitContext({
      circuitId: name,
      contractAddress: ADDR,
      coinPublicKeyOrZswapState: COIN_PK,
      contractState: state,
      privateState: ps,
      time: Number(window.windowStart),
    });
    const circuit = contract.circuits[name] as (
      context: CircuitContext<PrivateState<A_Claim>>,
      ...params: unknown[]
    ) => Promise<{ context: { callContext: { currentQueryContext: { state: SimState } } } }>;
    const res = await circuit(ctx, ...args);
    state = res.context.callContext.currentQueryContext.state;
  };

  return {
    call,
    ledger: () => hiddenParamLedger(state),
  };
};

describe(`tlsn@1 hidden-param acceptance (examples/tlsn_hidden_param_app.compact, seed ${SEED})`, () => {
  let hiddenClaim: Claim<number, number>;
  let contractClaim: A_Claim;
  let signatures: SlotSignature[];
  let opening: TlsnHiddenOpening;

  beforeAll(async () => {
    const client = tlsnClient.init({
      trusted: buildTrustedSet({
        registrySize: registryKeys.length,
        attestors: attestors.map((attestor, registryIndex) => ({
          attestor: descriptorOf(attestor),
          registryIndex,
        })),
      }),
      verifier: jubjubVerifier,
      transport: {
        request: (descriptor, input) => {
          const attestor = attestors.find((candidate) => candidate.id === descriptor.id);
          if (!attestor) throw new Error(`unknown attestor ${descriptor.id}`);
          return attestor.attest(input);
        },
      },
      presentationVerifier: stubVerifier,
      policy: hiddenPolicy,
      appId: APP_ID,
      valueSlots: 1,
      byteSlots: 1,
      provers: {
        'tlsn-attestor-0': stubProver(0, HIDDEN_BODY),
        'tlsn-attestor-1': stubProver(1, HIDDEN_BODY),
      },
    });
    const attestment = await client.collect(
      { url: HIDDEN_URL, hidden: [{ value: SECRET_ID }] },
      {
        holder: hiddenPureCircuits.holderCommitment(holderSecret),
        ...window,
        threshold: 2,
        expiresAt: Date.now() + 60_000,
        attestorTimeoutMs: 30_000,
      },
    );
    hiddenClaim = attestment.claim;
    contractClaim = toContractClaim(attestment.claim);
    signatures = slotSignaturesOf(attestment.collected);
    const first = attestment.hiddenOpenings[0];
    if (first === undefined) throw new Error('expected one hidden opening');
    opening = first;
  });

  it('matches Compact persistentHash<HiddenParam> over seeded random values and salts', () => {
    const rng = new SeededRandom(SEED);
    const boundaryLengths = [1, 39, 40, 64];
    const samples: { value: string; salt: Uint8Array }[] = [
      ...boundaryLengths.map((len) => ({
        value: 'a'.repeat(len),
        salt: rng.bytes32(),
      })),
      ...Array.from({ length: RUNS }, () => {
        const len = Number(rng.uint(6)) + 1; // 1..=64
        const bytes = rng.bytes(len);
        const value = Array.from(bytes, (b) => CHARSET[b % CHARSET.length]).join('');
        return { value, salt: rng.bytes32() };
      }),
    ];
    samples.forEach(({ value, salt }, run) => {
      expect(hiddenParamCommitOf(value, salt), `run ${run}`).toEqual(
        hiddenPureCircuits.hiddenParamCommit(padded64(value), salt),
      );
    });
  });

  it('matches Compact persistentHash<HiddenParamSubject> for the collected claim', () => {
    const subject = tlsnSubjectOf({
      method: 'GET',
      url: HIDDEN_URL,
      hiddenCommits: [opening.commit],
    });
    const circuitHash = hiddenPureCircuits.subjectHash({
      method: subject.method,
      host: subject.host,
      path: subject.path,
      body: subject.body,
      hiddenCommit: opening.commit,
    });
    expect(circuitHash).toEqual(
      tlsnSubjectHashOf({ method: 'GET', url: HIDDEN_URL, hiddenCommits: [opening.commit] }),
    );
    expect(circuitHash).toEqual(hiddenClaim.subjectHash);
  });

  it('verifies the 2-of-3 claim and redeems qualification bound to /path/{}/baba', async () => {
    const app = await deployHiddenApp();
    const ps: PrivateState<A_Claim> = {
      ...createPrivateState<A_Claim>(holderSecret),
      claim: contractClaim,
      signatures,
    };
    const nullifier = nullifierOf(hiddenClaim);

    await app.call('verifyAttestation', ps);
    expect(app.ledger().A_claimsVault.member(nullifier)).toBe(true);
    expect(app.ledger().qualifiedCount).toBe(0n);

    await app.call('redeemQualification', ps, nullifier, opening.commit, 50_000n, padded32('gold'));
    expect(app.ledger().qualifiedCount).toBe(1n);
    expect(app.ledger().redeemedNullifiers.member(nullifier)).toBe(true);

    await expect(
      app.call('redeemQualification', ps, nullifier, opening.commit, 50_000n, padded32('gold')),
    ).rejects.toThrow('Claim already redeemed');
  });

  it('rejects wrong commit, unmet balance, wrong tier, or wrong sealed path template', async () => {
    const app = await deployHiddenApp();
    const ps: PrivateState<A_Claim> = {
      ...createPrivateState<A_Claim>(holderSecret),
      claim: contractClaim,
      signatures,
    };
    const nullifier = nullifierOf(hiddenClaim);
    await app.call('verifyAttestation', ps);

    await expect(
      app.call(
        'redeemQualification',
        ps,
        nullifier,
        flip(opening.commit, 0),
        50_000n,
        padded32('gold'),
      ),
    ).rejects.toThrow('Subject mismatch');

    await expect(
      app.call('redeemQualification', ps, nullifier, opening.commit, 100_000n, padded32('gold')),
    ).rejects.toThrow('balance below threshold');

    await expect(
      app.call('redeemQualification', ps, nullifier, opening.commit, 50_000n, padded32('silver')),
    ).rejects.toThrow('tier mismatch');

    const otherApp = await deployHiddenApp('/other/{}/baba');
    await otherApp.call('verifyAttestation', ps);
    await expect(
      otherApp.call(
        'redeemQualification',
        ps,
        nullifier,
        opening.commit,
        50_000n,
        padded32('gold'),
      ),
    ).rejects.toThrow('Subject mismatch');
  });

  it('proves knowledge of the hidden-param opening in-circuit and rejects wrong salt or value', async () => {
    const app = await deployHiddenApp();
    const ps: PrivateState<A_Claim> = {
      ...createPrivateState<A_Claim>(holderSecret),
      claim: contractClaim,
      signatures,
    };
    const nullifier = nullifierOf(hiddenClaim);
    await app.call('verifyAttestation', ps);

    await app.call('proveHiddenParamOpening', ps, nullifier, padded64(SECRET_ID), opening.salt);

    await expect(
      app.call(
        'proveHiddenParamOpening',
        ps,
        nullifier,
        padded64(SECRET_ID),
        flip(opening.salt, 0),
      ),
    ).rejects.toThrow('Subject mismatch');

    await expect(
      app.call(
        'proveHiddenParamOpening',
        ps,
        nullifier,
        padded64('550e8400-e29b-41d4-a716-446655440001'),
        opening.salt,
      ),
    ).rejects.toThrow('Subject mismatch');
  });
});
