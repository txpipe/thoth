// Cross-seam acceptance for the tlsn-private@1 prototype and its example Midnight
// contract (`examples/private_path_app.compact`): two attestors, each pinning its own
// notary, verify hidden-path-parameter presentations and sign with real Jubjub keys;
// the client collects a 2-of-3 claim; the compiled Compact contract verifies the
// claim, binds its source template via `PrivatePathSubject`, redeems the qualification
// without revealing `{id}` on-chain, and demonstrates optional in-circuit opening of
// `idCommit` via `paramCommit`.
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
import { TLSN_CLAIM_CONTEXT_EXTENSION, type TlsnPresentationVerifier } from '@txpipe/thoth-tlsn';
import { TLSN_CLAIM_CONTEXT_KEY } from '@txpipe/thoth-tlsn/client';
import { responseReveals } from '@txpipe/thoth-tlsn/disclosure';
import {
  computePathParamIdCommit,
  MAX_PATH_PARAM_LENGTH,
  parsePathTemplate,
  privateRequestReveals,
  renderPathTemplate,
  type TlsnParamProofVerifier,
  type TlsnPrivatePolicy,
  tlsnPrivatePolicyHashOf,
  tlsnPrivateSubjectHashOf,
  tlsnPrivateSubjectOf,
} from '@txpipe/thoth-tlsn/private-path';
import { tlsnPrivateAttestor } from '@txpipe/thoth-tlsn/private-path/attestor';
import { type PathParamOpening, tlsnPrivateClient } from '@txpipe/thoth-tlsn/private-path/client';
import type { TlsnPrivateProver } from '@txpipe/thoth-tlsn/private-path/prover';
import { beforeAll, describe, expect, it } from 'vitest';
import {
  type A_Claim,
  Contract as PrivatePathContract,
  ledger as privatePathLedger,
  pureCircuits,
} from '../artifacts/private_path_app/contract/index.js';
import { jubjubKeyPair } from './helpers/acceptance.js';
import { APP_ID, flip, makeNotaryKey, padded32 } from './helpers/fixtures.js';
import {
  createPrivateState,
  type PrivateState,
  type SlotSignature,
} from './helpers/private-state.js';
import { makeWitnesses, type WitnessBase } from './helpers/witnesses.js';

const HOST = 'api.example.com';
const PATH_TEMPLATE = '/path/{id}/baba';
const SECRET_ID = '550e8400-e29b-41d4-a716-446655440000';
const RESPONSE_BODY = '{"balance":98765,"tier":"gold","email":"private@example.com"}';
const TIME = 1_700_000_000;
const ADDR = dummyContractAddress();
const COIN_PK = '0'.repeat(64);

const policy: TlsnPrivatePolicy = {
  allowedHosts: ['example.com'],
  pathTemplate: PATH_TEMPLATE,
  pathParams: {
    id: { charset: 'uuid', maxLength: 36 },
  },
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

const notaryKeys = [0, 1].map((index) => ({ alg: 'k256', key: `0${2 + index}${'cd'.repeat(32)}` }));

const sha256Hex = (data: Uint8Array): string => createHash('sha256').update(data).digest('hex');

const padded64 = (text: string): Uint8Array => {
  const bytes = Buffer.from(text, 'utf-8');
  const out = new Uint8Array(MAX_PATH_PARAM_LENGTH);
  out.set(bytes);
  return out;
};

/**
 * Offline stub of `thoth-tlsn`: mirrors the real wire shapes (unrevealed `{id}` range,
 * distinct per-notary SHA-256 blinder, and `idCommit` from the shared client salt).
 * Real MPC-TLS + Spartan2 proving is covered in `packages/tlsn/test/live-private-path.test.ts`.
 */
const stubProver = (notary: number): TlsnPrivateProver => ({
  prove: async (request) => {
    const parsed = parsePathTemplate(request.pathTemplate);
    const rendered = renderPathTemplate(parsed, request.pathParams, request.pathParamRules);
    const sent = `GET ${rendered} HTTP/1.1\r\nHost: ${request.host}\r\nConnection: close\r\n\r\n`;
    const received = `HTTP/1.1 200 OK\r\nContent-Length: ${RESPONSE_BODY.length}\r\n\r\n${RESPONSE_BODY}`;
    const { revealedSent, paramRanges } = privateRequestReveals(
      Buffer.from(sent),
      parsed,
      request.pathParams,
      request.pathParamRules,
      new Set(),
    );
    const view = (text: string, revealed: readonly (readonly [number, number])[]) => {
      const data = Buffer.from(text);
      const shown = Buffer.alloc(data.length);
      for (const [start, end] of revealed) data.copy(shown, start, start, end);
      return { length: data.length, data: shown.toString('hex'), revealed };
    };
    const blinder = Buffer.alloc(16, 0x20 + notary);
    const idValue = request.pathParams.id as string;
    const idSalt = Buffer.from(request.paramSalts.id as string, 'hex');
    const idCommitHex = Buffer.from(computePathParamIdCommit(idValue, idSalt)).toString('hex');
    const tlsnCommitHex = sha256Hex(Buffer.concat([Buffer.from(idValue), blinder]));
    const range = paramRanges[0]?.range;
    if (range === undefined) throw new Error('expected param range');

    const claimContext = request.context[TLSN_CLAIM_CONTEXT_KEY] as string;
    const verified = {
      notaryKey: notaryKeys[notary],
      serverName: request.host,
      time: TIME,
      sent: view(sent, revealedSent),
      received: view(received, responseReveals(Buffer.from(received), request.responseRedactions)),
      extensions: [
        { id: Buffer.from(TLSN_CLAIM_CONTEXT_EXTENSION).toString('hex'), value: claimContext },
      ],
      commitments: [
        {
          direction: 'sent',
          ranges: [range],
          alg: 'sha256',
          hash: tlsnCommitHex,
        },
      ],
    };
    return {
      presentation: Buffer.from(JSON.stringify(verified)).toString('hex'),
      paramProofs: [
        {
          name: 'id',
          idCommit: idCommitHex,
          proof: Buffer.from(JSON.stringify({ tlsnCommitHex, idCommitHex })).toString('hex'),
        },
      ],
    };
  },
});

const stubPresentationVerifier: TlsnPresentationVerifier = {
  verify: async (presentation) => JSON.parse(Buffer.from(presentation, 'hex').toString('utf-8')),
};

const stubParamVerifier: TlsnParamProofVerifier = {
  verifyParams: async (checks) => {
    for (const check of checks) {
      const parsed = JSON.parse(Buffer.from(check.proof, 'hex').toString('utf-8')) as {
        tlsnCommitHex: string;
        idCommitHex: string;
      };
      if (parsed.tlsnCommitHex !== check.tlsnCommitment || parsed.idCommitHex !== check.idCommit) {
        throw new Error('stub param proof mismatch');
      }
    }
  },
};

const attestors = [0, 1].map((index) =>
  tlsnPrivateAttestor({
    id: `tlsn-priv-attestor-${index}`,
    keyPair: jubjubKeyPair(),
    notaryKey: notaryKeys[index] as { alg: string; key: string },
    verifier: stubPresentationVerifier,
    paramVerifier: stubParamVerifier,
  }),
);
const registryKeys = [...attestors.map((attestor) => attestor.publicKey), makeNotaryKey().pk];
const holderSecret = randomBytes(32);
const window = { windowStart: BigInt(TIME - 30), windowEnd: BigInt(TIME + 30) };

type SimState = StateValue | ChargedState;

/** Minimal simulator wrapper for `examples/private_path_app.compact`. */
const deployApp = async (overrides?: { host?: string; pathTemplate?: string }) => {
  const subjectSeeds = tlsnPrivateSubjectOf({
    method: 'GET',
    host: overrides?.host ?? HOST,
    pathTemplate: overrides?.pathTemplate ?? PATH_TEMPLATE,
    paramCommits: [new Uint8Array(32)],
  });
  const baseWitnesses = makeWitnesses<A_Claim>(registryKeys, {
    appId: APP_ID,
    policyHashes: [tlsnPrivatePolicyHashOf(policy)],
  });
  const contract = new PrivatePathContract<PrivateState<A_Claim>>({
    ...baseWitnesses,
    seedMethod: ({ privateState }: WitnessBase<A_Claim>) => [privateState, subjectSeeds.method],
    seedHost: ({ privateState }: WitnessBase<A_Claim>) => [privateState, subjectSeeds.host],
    seedPathTemplate: ({ privateState }: WitnessBase<A_Claim>) => [
      privateState,
      subjectSeeds.pathTemplate,
    ],
    seedBody: ({ privateState }: WitnessBase<A_Claim>) => [privateState, subjectSeeds.body],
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
    ledger: () => privatePathLedger(state),
  };
};

describe('tlsn-private@1 contract acceptance (examples/private_path_app.compact)', () => {
  let honestClaim: Claim<number, number>;
  let contractClaim: A_Claim;
  let signatures: SlotSignature[];
  let idOpening: PathParamOpening;

  beforeAll(async () => {
    const client = tlsnPrivateClient.init({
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
      presentationVerifier: stubPresentationVerifier,
      paramVerifier: stubParamVerifier,
      policy,
      appId: APP_ID,
      valueSlots: 1,
      byteSlots: 1,
      provers: {
        'tlsn-priv-attestor-0': stubProver(0),
        'tlsn-priv-attestor-1': stubProver(1),
      },
    });
    const attestment = await client.collect(
      { host: HOST, pathParams: { id: SECRET_ID } },
      {
        holder: pureCircuits.holderCommitment(holderSecret),
        ...window,
        threshold: 2,
        expiresAt: Date.now() + 60_000,
        attestorTimeoutMs: 30_000,
      },
    );
    honestClaim = attestment.claim;
    contractClaim = toContractClaim(attestment.claim);
    signatures = slotSignaturesOf(attestment.collected);
    const opening = attestment.paramOpenings.id;
    if (opening === undefined) throw new Error('expected id opening');
    idOpening = opening;
  });

  it('matches Compact persistentHash bit-for-bit for both paramCommit and PrivatePathSubject', () => {
    const circuitParamCommit = pureCircuits.paramCommit(
      padded64(SECRET_ID),
      Uint8Array.of(Buffer.byteLength(SECRET_ID)),
      idOpening.idSalt,
    );
    expect(circuitParamCommit).toEqual(idOpening.idCommit);

    const subject = tlsnPrivateSubjectOf({
      method: 'GET',
      host: HOST,
      pathTemplate: PATH_TEMPLATE,
      paramCommits: [idOpening.idCommit],
    });
    const circuitSubjectHash = pureCircuits.subjectHash({
      method: subject.method,
      host: subject.host,
      pathTemplate: subject.pathTemplate,
      body: subject.body,
      idCommit: idOpening.idCommit,
    });
    expect(circuitSubjectHash).toEqual(
      tlsnPrivateSubjectHashOf({
        method: 'GET',
        host: HOST,
        pathTemplate: PATH_TEMPLATE,
        paramCommits: [idOpening.idCommit],
      }),
    );
    expect(circuitSubjectHash).toEqual(honestClaim.subjectHash);
  });

  it('verifies the 2-of-3 claim and redeems qualification bound to the path template', async () => {
    const app = await deployApp();
    const ps: PrivateState<A_Claim> = {
      ...createPrivateState<A_Claim>(holderSecret),
      claim: contractClaim,
      signatures,
    };
    const nullifier = nullifierOf(honestClaim);

    await app.call('verifyAttestation', ps);
    expect(app.ledger().A_claimsVault.member(nullifier)).toBe(true);
    expect(app.ledger().qualifiedCount).toBe(0n);

    await app.call(
      'redeemQualification',
      ps,
      nullifier,
      idOpening.idCommit,
      50_000n,
      padded32('gold'),
    );
    expect(app.ledger().qualifiedCount).toBe(1n);
    expect(app.ledger().redeemedNullifiers.member(nullifier)).toBe(true);

    // Double-redemption is blocked.
    await expect(
      app.call('redeemQualification', ps, nullifier, idOpening.idCommit, 50_000n, padded32('gold')),
    ).rejects.toThrow('Claim already redeemed');
  });

  it('rejects wrong idCommit, unmet threshold, wrong tier, or wrong sealed template', async () => {
    const app = await deployApp();
    const ps: PrivateState<A_Claim> = {
      ...createPrivateState<A_Claim>(holderSecret),
      claim: contractClaim,
      signatures,
    };
    const nullifier = nullifierOf(honestClaim);
    await app.call('verifyAttestation', ps);

    await expect(
      app.call(
        'redeemQualification',
        ps,
        nullifier,
        flip(idOpening.idCommit, 0),
        50_000n,
        padded32('gold'),
      ),
    ).rejects.toThrow('Subject mismatch');

    await expect(
      app.call(
        'redeemQualification',
        ps,
        nullifier,
        idOpening.idCommit,
        100_000n,
        padded32('gold'),
      ),
    ).rejects.toThrow('balance below threshold');

    await expect(
      app.call(
        'redeemQualification',
        ps,
        nullifier,
        idOpening.idCommit,
        50_000n,
        padded32('silver'),
      ),
    ).rejects.toThrow('tier mismatch');

    // A contract sealed to another path template rejects the claim's subjectHash.
    const otherApp = await deployApp({ pathTemplate: '/other/{id}/baba' });
    await otherApp.call('verifyAttestation', ps);
    await expect(
      otherApp.call(
        'redeemQualification',
        ps,
        nullifier,
        idOpening.idCommit,
        50_000n,
        padded32('gold'),
      ),
    ).rejects.toThrow('Subject mismatch');
  });

  it('opens idCommit privately in-circuit when a predicate needs to check {id} itself', async () => {
    const app = await deployApp();
    const ps: PrivateState<A_Claim> = {
      ...createPrivateState<A_Claim>(holderSecret),
      claim: contractClaim,
      signatures,
    };
    const nullifier = nullifierOf(honestClaim);
    await app.call('verifyAttestation', ps);

    await app.call(
      'assertHiddenParam',
      ps,
      nullifier,
      padded64(SECRET_ID),
      Uint8Array.of(Buffer.byteLength(SECRET_ID)),
      idOpening.idSalt,
      padded64(SECRET_ID),
    );

    // Wrong salt fails the subject check.
    await expect(
      app.call(
        'assertHiddenParam',
        ps,
        nullifier,
        padded64(SECRET_ID),
        Uint8Array.of(Buffer.byteLength(SECRET_ID)),
        flip(idOpening.idSalt, 0),
        padded64(SECRET_ID),
      ),
    ).rejects.toThrow('Subject mismatch');

    // Wrong expected id fails the predicate.
    await expect(
      app.call(
        'assertHiddenParam',
        ps,
        nullifier,
        padded64(SECRET_ID),
        Uint8Array.of(Buffer.byteLength(SECRET_ID)),
        idOpening.idSalt,
        padded64('550e8400-e29b-41d4-a716-446655440001'),
      ),
    ).rejects.toThrow('Hidden parameter mismatch');
  });
});
