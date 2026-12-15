// Verifies that `zkFetchClient.init` treats `provers` entries as configured only
// when they are own properties, ignoring keys inherited from `Object.prototype`.
import type { Attestor, KeyPair } from '@txpipe/thoth-attestor';
import { descriptorOf } from '@txpipe/thoth-attestor';
import type { AttestorTransport } from '@txpipe/thoth-client';
import { buildTrustedSet } from '@txpipe/thoth-client';
import type { FlatMessage } from '@txpipe/thoth-core/claim';
import type { ZkFetchDefinition, ZkFetchPolicy } from '@txpipe/thoth-zk-tls';
import { zkFetchAttestor } from '@txpipe/thoth-zk-tls/attestor';
import {
  type ZkFetchClientConfig,
  type ZkFetchProver,
  type ZkFetchRequest,
  zkFetchClient,
} from '@txpipe/thoth-zk-tls/client';
import { describe, expect, it, vi } from 'vitest';
import { disclosureRules, disclosureRulesOf } from './helpers/helper.js';
import { type TestWitness, testWitness } from './helpers/witness.js';

const APP_ID = new Uint8Array(32).fill(0xa1);
const BASE_TIMESTAMP_S = 1_786_122_944;

const policy = (): ZkFetchPolicy => {
  const slots: ZkFetchPolicy['slots'] = [{ slot: 0, name: 'data', parse: 'float', optional: true }];
  return {
    allowedHosts: ['api.github.com'],
    slots,
    bodyPolicy: 'ignored',
    ...disclosureRulesOf(slots),
  };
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

const observe = (witness: TestWitness, request: ZkFetchRequest) =>
  witness.sign({
    values: { data: 'HTTP/1.1 200 OK' },
    timestampS: BASE_TIMESTAMP_S,
    parameters: {
      url: request.url,
      method: request.method ?? 'GET',
      body: request.body ?? '',
      responseMatches: request.responseMatches ?? disclosureRules('data').responseMatches,
      responseRedactions: request.responseRedactions ?? [],
    },
    context: request.context,
  });

const proverFor = (
  witness: TestWitness,
  onProve?: (request: ZkFetchRequest) => void,
): ZkFetchProver => ({
  prove: (request: ZkFetchRequest) => {
    onProve?.(request);
    return observe(witness, request);
  },
});

const fixtureFor = (entries: readonly { id: string; witness: TestWitness }[]) => {
  const attestors = entries.map(({ id, witness }) =>
    zkFetchAttestor({
      id,
      keyPair: fakeKey(id),
      witnessAddress: witness.address,
    }),
  );
  const byId = new Map(attestors.map((a) => [a.id, a]));
  const trusted = buildTrustedSet({
    registrySize: entries.length,
    attestors: attestors.map((attestor, registryIndex) => ({
      attestor: descriptorOf(attestor),
      registryIndex,
    })),
  });
  const transport: AttestorTransport<ZkFetchDefinition, FakePublicKey, FakeSignature> = {
    async request(attestor, input) {
      const instance = byId.get(attestor.id);
      if (!instance) {
        throw new Error(`transport: unknown attestor ${attestor.id}`);
      }
      return instance.attest(
        input as Parameters<Attestor<ZkFetchDefinition, FakePublicKey, FakeSignature>['attest']>[0],
      );
    },
  };
  return { trusted, transport };
};

const initClient = (
  entries: readonly { id: string; witness: TestWitness }[],
  provers: ZkFetchClientConfig<3, FakePublicKey, FakeSignature>['provers'],
) => {
  const { trusted, transport } = fixtureFor(entries);
  return zkFetchClient.init({
    trusted,
    verifier: fakeVerifier,
    transport,
    policy: policy(),
    appId: APP_ID,
    valueSlots: 3,
    byteSlots: 0,
    provers,
  });
};

const binding = () => ({
  holder: new Uint8Array(32).fill(0xc1),
  windowStart: BigInt(BASE_TIMESTAMP_S),
  windowEnd: BigInt(BASE_TIMESTAMP_S + 60),
});

const request: ZkFetchRequest = {
  url: 'https://api.github.com/repos/x',
  method: 'GET',
};

describe('zkFetchClient.init prover own-key lookup', () => {
  const witnessA = testWitness(`0x${'33'.repeat(32)}`);
  const witnessB = testWitness(`0x${'44'.repeat(32)}`);

  it('rejects an inherited constructor key when no own prover is configured', () => {
    const provers: Readonly<Record<string, ZkFetchProver>> = {};
    expect(() => initClient([{ id: 'constructor', witness: witnessA }], provers)).toThrow(
      /no prover configured for attestor constructor/,
    );
  });

  it('rejects an inherited toString key when no own prover is configured', () => {
    const provers: Readonly<Record<string, ZkFetchProver>> = {};
    expect(() => initClient([{ id: 'toString', witness: witnessA }], provers)).toThrow(
      /no prover configured for attestor toString/,
    );
  });

  it('rejects an inherited hasOwnProperty key when no own prover is configured', () => {
    const provers: Readonly<Record<string, ZkFetchProver>> = {};
    expect(() => initClient([{ id: 'hasOwnProperty', witness: witnessA }], provers)).toThrow(
      /no prover configured for attestor hasOwnProperty/,
    );
  });

  it('rejects a trusted set mixing a normal id with an unconfigured inherited key', () => {
    const provers: Readonly<Record<string, ZkFetchProver>> = {
      'attestor-0': proverFor(witnessA),
    };
    expect(() =>
      initClient(
        [
          { id: 'attestor-0', witness: witnessA },
          { id: 'constructor', witness: witnessB },
        ],
        provers,
      ),
    ).toThrow(/no prover configured for attestor constructor/);
  });

  it('proves normally when constructor is configured as an own prover', async () => {
    const onProve = vi.fn();
    const provers: Readonly<Record<string, ZkFetchProver>> = {
      constructor: proverFor(witnessA, onProve),
    };
    const client = initClient([{ id: 'constructor', witness: witnessA }], provers);

    const proof = await client.proveReq(request, binding());

    expect(onProve).toHaveBeenCalledTimes(1);
    expect(Object.hasOwn(proof.evidences, 'constructor')).toBe(true);
    const id: string = 'constructor';
    expect(proof.evidences[id]?.attestorAddress).toBe(witnessA.address);
  });

  it('proves normally when hasOwnProperty is configured as an own prover', async () => {
    const onProve = vi.fn();
    const provers: Readonly<Record<string, ZkFetchProver>> = {
      hasOwnProperty: proverFor(witnessA, onProve),
    };
    const client = initClient([{ id: 'hasOwnProperty', witness: witnessA }], provers);

    const proof = await client.proveReq(request, binding());

    expect(onProve).toHaveBeenCalledTimes(1);
    expect(Object.hasOwn(proof.evidences, 'hasOwnProperty')).toBe(true);
    const id: string = 'hasOwnProperty';
    expect(proof.evidences[id]?.attestorAddress).toBe(witnessA.address);
  });
});
