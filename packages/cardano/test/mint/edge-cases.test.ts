// Adversarial and boundary checks added during review: exhaustive policy.kind
// switches, pre-read policy-pin enforcement, locator-before-options ordering,
// cross-variant error messages, and Dolos short-circuiting before extra RPCs.

import type { KeyPair } from '@txpipe/thoth-attestor';
import { descriptorOf } from '@txpipe/thoth-attestor';
import {
  type CardanoDefinition,
  deriveCardanoClaim,
  type MintLocator,
} from '@txpipe/thoth-cardano';
import { cardanoAttestor, createCardanoDefinition } from '@txpipe/thoth-cardano/attestor';
import { type CardanoAttestationInput, cardanoClient } from '@txpipe/thoth-cardano/client';
import {
  type DolosSource,
  readMintObservation,
  readOutputObservation,
} from '@txpipe/thoth-cardano/dolos';
import { buildTrustedSet } from '@txpipe/thoth-client';
import type { FlatMessage } from '@txpipe/thoth-core/claim';
import { cardano, query } from '@utxorpc/spec';
import { describe, expect, it } from 'vitest';
import {
  LOCATOR as OUTPUT_LOCATOR,
  OBSERVATION as OUTPUT_OBSERVATION,
  POLICY as OUTPUT_POLICY,
} from '../output/fixtures.js';
import {
  APP_ID,
  BLOCK_HASH,
  HOLDER,
  LOCATOR,
  MINT_OBSERVATION,
  MINT_POLICY,
  OTHER_ASSET_NAME,
  OTHER_POLICY_ID,
  POLICY_ID,
  TX_HASH,
} from './fixtures.js';

const definition = createCardanoDefinition();

const keyPair: KeyPair<string, string, FlatMessage> = {
  publicKey: 'test-key',
  signer: { sign: (message) => `sig:${message.length}` },
};

const mintClaim = deriveCardanoClaim({
  policy: MINT_POLICY,
  observation: MINT_OBSERVATION,
  appId: APP_ID,
  holder: HOLDER,
  valueSlots: 4,
  byteSlots: 2,
});

const outputClaim = deriveCardanoClaim({
  policy: OUTPUT_POLICY,
  observation: OUTPUT_OBSERVATION,
  appId: APP_ID,
  holder: HOLDER,
  valueSlots: 5,
  byteSlots: 1,
});

describe('exhaustive policy.kind dispatch', () => {
  it('throws in definition.verify on an unknown policy kind instead of returning silently', () => {
    expect(() =>
      definition.verify({
        policy: { ...MINT_POLICY, kind: 'banana' } as never,
        evidence: { ...LOCATOR, observation: MINT_OBSERVATION },
        claim: mintClaim,
      }),
    ).toThrow('unsupported cardano policy kind');
  });

  it('throws in deriveCardanoClaim on an unknown policy kind instead of returning undefined', () => {
    expect(() =>
      deriveCardanoClaim({
        policy: { ...MINT_POLICY, kind: 'banana' } as never,
        observation: MINT_OBSERVATION,
        appId: APP_ID,
        holder: HOLDER,
        valueSlots: 4,
        byteSlots: 2,
      }),
    ).toThrow('unsupported cardano policy kind');
  });
});

describe('cross-variant rejection messages', () => {
  it('reports the variant mismatch clearly for mismatched locator or observation', () => {
    expect(() =>
      definition.verify({
        policy: MINT_POLICY,
        evidence: { ...OUTPUT_LOCATOR, observation: OUTPUT_OBSERVATION },
        claim: mintClaim,
      }),
    ).toThrow('evidence does not match the mint policy');

    expect(() =>
      definition.verify({
        policy: OUTPUT_POLICY,
        evidence: { ...LOCATOR, observation: MINT_OBSERVATION },
        claim: outputClaim,
      }),
    ).toThrow('evidence does not match the output policy');

    expect(() =>
      definition.verify({
        policy: MINT_POLICY,
        evidence: { ...LOCATOR, observation: OUTPUT_OBSERVATION as never },
        claim: mintClaim,
      }),
    ).toThrow('observation does not match the mint policy');

    expect(() =>
      definition.verify({
        policy: OUTPUT_POLICY,
        evidence: { ...OUTPUT_LOCATOR, observation: MINT_OBSERVATION as never },
        claim: outputClaim,
      }),
    ).toThrow('observation does not match the output policy');
  });
});

describe('pre-read policy-pin rejection', () => {
  it('refuses a mint locator outside the policy pin before calling reader.mint', async () => {
    const reads: MintLocator[] = [];
    const attestor = cardanoAttestor({
      id: 'cardano-mint-pin',
      keyPair,
      reader: {
        mint: (locator) => {
          reads.push(locator);
          return MINT_OBSERVATION;
        },
      },
    });

    await expect(
      attestor.attest({
        policy: MINT_POLICY,
        evidence: { ...LOCATOR, policyId: OTHER_POLICY_ID },
        claim: mintClaim,
      }),
    ).rejects.toThrow('not the policy asset');

    await expect(
      attestor.attest({
        policy: MINT_POLICY,
        evidence: { ...LOCATOR, assetName: OTHER_ASSET_NAME },
        claim: mintClaim,
      }),
    ).rejects.toThrow('not the policy asset');

    expect(reads).toHaveLength(0);
  });

  it('refuses a mint locator outside the policy pin in client.collect before calling read', async () => {
    let reads = 0;
    const attestor = cardanoAttestor({
      id: 'attestor-0',
      keyPair,
      reader: { mint: () => MINT_OBSERVATION },
    });
    const client = cardanoClient.init({
      trusted: buildTrustedSet<CardanoDefinition, string>({
        registrySize: 1,
        attestors: [{ attestor: descriptorOf(attestor), registryIndex: 0 }],
      }),
      transport: {
        request: (_, input) => attestor.attest(input as CardanoAttestationInput),
      },
      verifier: { verify: () => true },
      policy: MINT_POLICY,
      appId: APP_ID,
      valueSlots: 4,
      byteSlots: 2,
      read: () => {
        reads += 1;
        return MINT_OBSERVATION;
      },
    });

    await expect(
      client.collect(
        { ...LOCATOR, assetName: OTHER_ASSET_NAME },
        { holder: HOLDER, expiresAt: Date.now() + 60_000, threshold: 1, attestorTimeoutMs: 5_000 },
      ),
    ).rejects.toThrow('not the policy asset');
    expect(reads).toBe(0);
  });
});

describe('client.collect locator validation order', () => {
  it('reports a bad locator schema error before checking unknown attestorIds', async () => {
    const attestor = cardanoAttestor({
      id: 'attestor-0',
      keyPair,
      reader: { output: () => OUTPUT_OBSERVATION },
    });
    const client = cardanoClient.init({
      trusted: buildTrustedSet<CardanoDefinition, string>({
        registrySize: 1,
        attestors: [{ attestor: descriptorOf(attestor), registryIndex: 0 }],
      }),
      transport: {
        request: (_, input) => attestor.attest(input as CardanoAttestationInput),
      },
      verifier: { verify: () => true },
      policy: OUTPUT_POLICY,
      appId: APP_ID,
      valueSlots: 5,
      byteSlots: 1,
      read: () => OUTPUT_OBSERVATION,
    });

    await expect(
      client.collect(
        { ...OUTPUT_LOCATOR, txHash: TX_HASH.toUpperCase() },
        {
          holder: HOLDER,
          expiresAt: Date.now() + 60_000,
          threshold: 1,
          attestorTimeoutMs: 5_000,
          attestorIds: ['unknown-attestor'],
        },
      ),
    ).rejects.toThrow('64 lowercase hex');
  });
});

describe('Dolos reader short-circuiting on missing entries', () => {
  const emptyTxSource = () => {
    let genesisCalls = 0;
    let tipCalls = 0;
    let fetchBlockCalls = 0;
    const source: DolosSource = {
      readTx: async () =>
        new query.ReadTxResponse({
          tx: new query.AnyChainTx({
            chain: {
              case: 'cardano',
              value: new cardano.Tx({
                outputs: [],
                mint: [],
                successful: true,
                hash: Uint8Array.from(Buffer.from(TX_HASH, 'hex')),
              }),
            },
            blockRef: new query.ChainPoint({
              slot: 123_456n,
              hash: Uint8Array.from(Buffer.from(BLOCK_HASH, 'hex')),
              height: 1000n,
              timestamp: 1_700_000_000_000n,
            }),
          }),
        }),
      readGenesis: async () => {
        genesisCalls += 1;
        return new cardano.Genesis({ networkMagic: 2 });
      },
      readTip: async () => {
        tipCalls += 1;
        return { slot: 123_456n, hash: Uint8Array.from(Buffer.from(BLOCK_HASH, 'hex')) };
      },
      fetchBlock: async () => {
        fetchBlockCalls += 1;
        return new cardano.Block({});
      },
    };
    return { source, counts: () => ({ genesisCalls, tipCalls, fetchBlockCalls }) };
  };

  it('skips genesis, tip and fetchBlock RPCs when the requested output is missing', async () => {
    const { source, counts } = emptyTxSource();
    await expect(
      readOutputObservation({ source, txHash: TX_HASH, outputIndex: 0 }),
    ).rejects.toThrow('has no output 0');
    expect(counts()).toEqual({ genesisCalls: 0, tipCalls: 0, fetchBlockCalls: 0 });
  });

  it('skips genesis, tip and fetchBlock RPCs when the requested mint entry is missing', async () => {
    const { source, counts } = emptyTxSource();
    await expect(
      readMintObservation({ source, txHash: TX_HASH, policyId: POLICY_ID, assetName: '' }),
    ).rejects.toThrow('has no mint');
    expect(counts()).toEqual({ genesisCalls: 0, tipCalls: 0, fetchBlockCalls: 0 });
  });
});
