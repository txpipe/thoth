// The prover lookup at proving time reads only own entries of the prover map,
// so a prover removed after `init` is reported as missing, not as a failure.

import type { KeyPair } from '@txpipe/thoth-attestor';
import { descriptorOf } from '@txpipe/thoth-attestor';
import { buildTrustedSet } from '@txpipe/thoth-client';
import type { FlatMessage } from '@txpipe/thoth-core/claim';
import type { ZkFetchPolicy } from '@txpipe/thoth-zk-tls';
import { zkFetchAttestor } from '@txpipe/thoth-zk-tls/attestor';
import { type ZkFetchProver, zkFetchClient } from '@txpipe/thoth-zk-tls/client';
import { describe, expect, it } from 'vitest';
import { disclosureRulesOf } from './helpers/helper.js';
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

describe('proveReq prover lookup', () => {
  it('reports an inherited id as a missing prover once its own prover is gone', async () => {
    const witness = testWitness(`0x${'33'.repeat(32)}`);
    const attestor = zkFetchAttestor({
      id: 'constructor',
      keyPair,
      witnessAddress: witness.address,
    });
    const trusted = buildTrustedSet({
      registrySize: 1,
      attestors: [{ attestor: descriptorOf(attestor), registryIndex: 0 }],
    });
    const provers: Record<string, ZkFetchProver> = {
      constructor: { prove: () => Promise.reject(new Error('unreachable')) },
    };
    const client = zkFetchClient.init({
      trusted,
      transport: { request: () => Promise.reject(new Error('unreachable')) },
      verifier: { verify: () => true },
      policy,
      appId: new Uint8Array(32),
      valueSlots: 1,
      provers,
    });
    // The map is the caller's; init does not copy it.
    Reflect.deleteProperty(provers, 'constructor');

    await expect(
      client.proveReq(
        { url: 'https://api.github.com/repos/x' },
        { holder: new Uint8Array(32), windowStart: 0n, windowEnd: 60n },
      ),
    ).rejects.toThrow('no prover configured for attestor constructor');
  });
});
