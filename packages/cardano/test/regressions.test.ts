// Cross-variant dispatch, pre-read policy-pin checks, locator-first errors,
// unsigned bigNInt rejection, and Dolos RPC short-circuiting.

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
  lovelaceOf,
  readMintObservation,
  readOutputObservation,
} from '@txpipe/thoth-cardano/dolos';
import { buildTrustedSet } from '@txpipe/thoth-client';
import type { FlatMessage } from '@txpipe/thoth-core/claim';
import { cardano, query } from '@utxorpc/spec';
import { describe, expect, it } from 'vitest';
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
} from './mint/fixtures.js';
import {
  LOCATOR as OUTPUT_LOCATOR,
  OBSERVATION as OUTPUT_OBSERVATION,
  POLICY as OUTPUT_POLICY,
} from './output/fixtures.js';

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

describe('Dolos unsigned bigNInt rejection and RPC short-circuiting', () => {
  const bytesOf = (hex: string): Uint8Array<ArrayBuffer> =>
    Uint8Array.from(Buffer.from(hex, 'hex'));

  const coin = (value: bigint): cardano.BigInt =>
    new cardano.BigInt({ bigInt: { case: 'int', value } });

  const zeroBigNInt = (): cardano.BigInt =>
    new cardano.BigInt({ bigInt: { case: 'bigNInt', value: Uint8Array.from([0x00]) } });

  const txSource = (tx: cardano.Tx) => {
    let genesisCalls = 0;
    let tipCalls = 0;
    let fetchBlockCalls = 0;
    const source: DolosSource = {
      readTx: async () =>
        new query.ReadTxResponse({
          tx: new query.AnyChainTx({
            chain: { case: 'cardano', value: tx },
            blockRef: new query.ChainPoint({
              slot: 123_456n,
              hash: bytesOf(BLOCK_HASH),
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
        return { slot: 123_456n, hash: bytesOf(BLOCK_HASH) };
      },
      fetchBlock: async () => {
        fetchBlockCalls += 1;
        return new cardano.Block({
          header: new cardano.BlockHeader({
            height: 1003n,
            slot: 123_459n,
            hash: bytesOf(BLOCK_HASH),
          }),
        });
      },
    };
    return { source, counts: () => ({ genesisCalls, tipCalls, fetchBlockCalls }) };
  };

  it('rejects zero-magnitude bigNInt on lovelaceOf and output asset quantities', async () => {
    expect(() => lovelaceOf(zeroBigNInt())).toThrow('negative');

    const outputWithZeroBigNInt = new cardano.TxOutput({
      address: new Uint8Array(57),
      coin: coin(5_000_000n),
      assets: [
        new cardano.Multiasset({
          policyId: bytesOf(POLICY_ID),
          assets: [
            new cardano.Asset({
              name: bytesOf('cd'),
              quantity: { case: 'outputCoin', value: zeroBigNInt() },
            }),
          ],
        }),
      ],
    });
    const { source } = txSource(
      new cardano.Tx({
        outputs: [outputWithZeroBigNInt],
        successful: true,
        hash: bytesOf(TX_HASH),
      }),
    );
    await expect(
      readOutputObservation({ source, txHash: TX_HASH, outputIndex: 0 }),
    ).rejects.toThrow('negative');
  });

  it('skips genesis, tip and fetchBlock RPCs when the requested output is missing', async () => {
    const { source, counts } = txSource(
      new cardano.Tx({ outputs: [], mint: [], successful: true, hash: bytesOf(TX_HASH) }),
    );
    await expect(
      readOutputObservation({ source, txHash: TX_HASH, outputIndex: 0 }),
    ).rejects.toThrow('has no output 0');
    expect(counts()).toEqual({ genesisCalls: 0, tipCalls: 0, fetchBlockCalls: 0 });
  });

  it('skips genesis, tip and fetchBlock RPCs when a mint entry is missing, duplicated, or zero', async () => {
    const missing = txSource(
      new cardano.Tx({ outputs: [], mint: [], successful: true, hash: bytesOf(TX_HASH) }),
    );
    await expect(
      readMintObservation({
        source: missing.source,
        txHash: TX_HASH,
        policyId: POLICY_ID,
        assetName: '',
      }),
    ).rejects.toThrow('has no mint');
    expect(missing.counts()).toEqual({ genesisCalls: 0, tipCalls: 0, fetchBlockCalls: 0 });

    const duplicate = txSource(
      new cardano.Tx({
        outputs: [],
        mint: [
          new cardano.Multiasset({
            policyId: bytesOf(POLICY_ID),
            assets: [
              new cardano.Asset({
                name: new Uint8Array(0),
                quantity: { case: 'mintCoin', value: coin(1n) },
              }),
              new cardano.Asset({
                name: new Uint8Array(0),
                quantity: { case: 'mintCoin', value: coin(2n) },
              }),
            ],
          }),
        ],
        successful: true,
        hash: bytesOf(TX_HASH),
      }),
    );
    await expect(
      readMintObservation({
        source: duplicate.source,
        txHash: TX_HASH,
        policyId: POLICY_ID,
        assetName: '',
      }),
    ).rejects.toThrow('more than one mint');
    expect(duplicate.counts()).toEqual({ genesisCalls: 0, tipCalls: 0, fetchBlockCalls: 0 });

    const zero = txSource(
      new cardano.Tx({
        outputs: [],
        mint: [
          new cardano.Multiasset({
            policyId: bytesOf(POLICY_ID),
            assets: [
              new cardano.Asset({
                name: new Uint8Array(0),
                quantity: { case: 'mintCoin', value: coin(0n) },
              }),
            ],
          }),
        ],
        successful: true,
        hash: bytesOf(TX_HASH),
      }),
    );
    await expect(
      readMintObservation({
        source: zero.source,
        txHash: TX_HASH,
        policyId: POLICY_ID,
        assetName: '',
      }),
    ).rejects.toThrow('zero');
    expect(zero.counts()).toEqual({ genesisCalls: 0, tipCalls: 0, fetchBlockCalls: 0 });
  });
});
