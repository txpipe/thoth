// The client reads the prover and evidence maps by own entries only, so an
// attestor id that is an `Object.prototype` key is neither found nor mangled.

import type { KeyPair } from '@txpipe/thoth-attestor';
import { descriptorOf } from '@txpipe/thoth-attestor';
import { buildTrustedSet } from '@txpipe/thoth-client';
import type { FlatMessage } from '@txpipe/thoth-core/claim';
import type { ZkFetchPolicy } from '@txpipe/thoth-zk-tls';
import { zkFetchAttestor } from '@txpipe/thoth-zk-tls/attestor';
import {
  type ZkFetchProver,
  type ZkFetchRequest,
  zkFetchClient,
} from '@txpipe/thoth-zk-tls/client';
import { describe, expect, it } from 'vitest';
import { disclosureRules, disclosureRulesOf } from './helpers/helper.js';
import { testWitness } from './helpers/witness.js';

const slots: ZkFetchPolicy['slots'] = [{ slot: 0, name: 'data', parse: 'float', optional: true }];
const policy: ZkFetchPolicy = {
  allowedHosts: ['api.github.com'],
  slots,
  bodyPolicy: 'ignored',
  ...disclosureRulesOf(slots),
};

const keyPair: KeyPair<string, string, FlatMessage> = {
  publicKey: 'pk',
  signer: { sign: () => 'sig' },
};

const witness = testWitness(`0x${'33'.repeat(32)}`);
const WINDOW_START_S = 1_786_122_944;

/** A prover that signs whatever it is asked through the test witness. */
const witnessProver: ZkFetchProver = {
  prove: (request: ZkFetchRequest) =>
    witness.sign({
      values: { data: 'HTTP/1.1 200 OK' },
      timestampS: WINDOW_START_S,
      parameters: {
        url: request.url,
        method: request.method ?? 'GET',
        body: request.body ?? '',
        responseMatches: request.responseMatches ?? disclosureRules('data').responseMatches,
        responseRedactions: request.responseRedactions ?? [],
      },
      context: request.context,
    }),
};

const clientFor = (id: string, provers: Readonly<Record<string, ZkFetchProver>>) => {
  const attestor = zkFetchAttestor({ id, keyPair, witnessAddress: witness.address });
  return zkFetchClient.init({
    trusted: buildTrustedSet({
      registrySize: 1,
      attestors: [{ attestor: descriptorOf(attestor), registryIndex: 0 }],
    }),
    transport: { request: () => Promise.reject(new Error('unreachable')) },
    verifier: { verify: () => true },
    policy,
    appId: new Uint8Array(32),
    valueSlots: 1,
    provers,
  });
};

const proveOnce = (client: ReturnType<typeof clientFor>) =>
  client.proveReq(
    { url: 'https://api.github.com/repos/x' },
    {
      holder: new Uint8Array(32),
      windowStart: BigInt(WINDOW_START_S),
      windowEnd: BigInt(WINDOW_START_S + 60),
    },
  );

describe('prover lookup', () => {
  it('rejects at init an own prover entry whose value is undefined', () => {
    // Reachable from JavaScript or through a cast.
    const provers = { 'attestor-0': undefined } as unknown as Record<string, ZkFetchProver>;
    expect(() => clientFor('attestor-0', provers)).toThrow(
      'no prover configured for attestor attestor-0',
    );
  });

  it('reports an inherited id as a missing prover once its own prover is gone', async () => {
    const provers: Record<string, ZkFetchProver> = { constructor: witnessProver };
    const client = clientFor('constructor', provers);
    // The map is the caller's; init does not copy it.
    Reflect.deleteProperty(provers, 'constructor');

    await expect(proveOnce(client)).rejects.toThrow(
      'no prover configured for attestor constructor',
    );
  });
});

describe('evidence map', () => {
  it('keeps the evidence of an attestor named __proto__ as its own entry', async () => {
    // An object literal would set the prototype instead of adding the key.
    const provers: Record<string, ZkFetchProver> = {};
    Object.defineProperty(provers, '__proto__', { value: witnessProver, enumerable: true });

    const proof = await proveOnce(clientFor('__proto__', provers));

    expect(Object.getPrototypeOf(proof.evidences)).toBe(Object.prototype);
    expect(Object.getOwnPropertyDescriptor(proof.evidences, '__proto__')?.value).toMatchObject({
      attestorAddress: witness.address,
    });
  });
});
