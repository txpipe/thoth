// Live endpoint check: one real UTxO-RPC endpoint reads a Cardano output (and
// optionally a mint or burn) and a real attestor signs the claim through the
// client; opt-in via `DOLOS_URL`.

import { randomBytes } from 'node:crypto';
import {
  CompactTypeField,
  CompactTypeVector,
  type JubjubPoint,
  type JubjubSchnorrSignature,
  jubjubSchnorrSign,
  jubjubSchnorrVerifyingKey,
  sampleJubjubSchnorrSk,
} from '@midnight-ntwrk/compact-runtime';
import type { KeyPair } from '@txpipe/thoth-attestor';
import { descriptorOf } from '@txpipe/thoth-attestor';
import {
  type BurnPolicy,
  type CardanoNetwork,
  cardanoAssetNameHashOf,
  cardanoBurnSaltOf,
  cardanoMintSaltOf,
  cardanoMintSubjectHashOf,
  cardanoOutputSaltOf,
  cardanoOutputSubjectHashOf,
  cardanoPolicyHashOf,
  type MintObservation,
  type MintPolicy,
  type OutputObservation,
  type OutputPolicy,
} from '@txpipe/thoth-cardano';
import { cardanoAttestor } from '@txpipe/thoth-cardano/attestor';
import { type CardanoAttestationInput, cardanoClient } from '@txpipe/thoth-cardano/client';
import {
  createDolosReader,
  createDolosSource,
  type DolosSource,
  readMintObservation,
  readOutputObservation,
} from '@txpipe/thoth-cardano/dolos';
import { buildTrustedSet } from '@txpipe/thoth-client';
import { jubjubVerifier } from '@txpipe/thoth-client/jubjub';
import { claimToMessage } from '@txpipe/thoth-core/claim';
import { holderCommitmentOf } from '@txpipe/thoth-core/claim-context';
import { describe, expect, it } from 'vitest';

/** The recorded preview event the fixture suite reads; override for another one. */
const DEFAULT_TX_HASH = '65d12c1a8204919d850739e9edac795dd69afcf09fd6d77d85c1ffae76fdfe8f';

const ENDPOINT = process.env.DOLOS_URL?.trim() ?? '';
const TX_HASH = process.env.CARDANO_TX_HASH?.trim() || DEFAULT_TX_HASH;
const OUTPUT_INDEX = Number(process.env.CARDANO_OUTPUT_INDEX ?? 0);
const CONFIRMATION_DEPTH = Number(process.env.CARDANO_CONFIRMATION_DEPTH ?? 0);

const MINT_TX_HASH = process.env.CARDANO_MINT_TX_HASH?.trim() ?? '';
const MINT_POLICY_ID = process.env.CARDANO_MINT_POLICY_ID?.trim() ?? '';
const MINT_ASSET_NAME = process.env.CARDANO_MINT_ASSET_NAME?.trim() ?? '';

/** Authenticated endpoints (Demeter, for example) take their key in a header. */
const headersOf = (): Record<string, string> | undefined =>
  process.env.DOLOS_HEADERS
    ? (JSON.parse(process.env.DOLOS_HEADERS) as Record<string, string>)
    : undefined;

const NETWORK_BY_MAGIC = new Map<number, CardanoNetwork>([
  [764824073, 'mainnet'],
  [2, 'preview'],
  [1, 'preprod'],
]);

const APP_ID = new Uint8Array(32).fill(0xa1);

/** The policy derived from the output event itself: its address, chain and slot map. */
const policyOf = (observation: OutputObservation): OutputPolicy => ({
  kind: 'output',
  network: NETWORK_BY_MAGIC.get(observation.networkMagic) ?? 'devnet',
  networkMagic: observation.networkMagic,
  confirmationDepth: CONFIRMATION_DEPTH,
  address: observation.output.address,
  slots: [
    { slot: 0, name: 'lovelace' },
    { slot: 1, name: 'blockNumber' },
    { slot: 2, name: 'txHash' },
  ],
});

/** The mint or burn policy derived from a live mint observation's direction. */
const mintPolicyOf = (observation: MintObservation): MintPolicy | BurnPolicy => {
  const base = {
    network: NETWORK_BY_MAGIC.get(observation.networkMagic) ?? ('devnet' as const),
    networkMagic: observation.networkMagic,
    confirmationDepth: CONFIRMATION_DEPTH,
    asset: { policyId: observation.mint.policyId, assetName: observation.mint.assetName },
  };
  return observation.mint.quantity > 0n
    ? {
        ...base,
        kind: 'mint',
        slots: [
          { slot: 0, name: 'minted' },
          { slot: 1, name: 'blockNumber' },
          { slot: 2, name: 'assetNameHash' },
        ],
      }
    : {
        ...base,
        kind: 'burn',
        slots: [
          { slot: 0, name: 'burned' },
          { slot: 1, name: 'blockNumber' },
          { slot: 2, name: 'assetNameHash' },
        ],
      };
};

const keyPairOf = (): KeyPair<JubjubPoint, JubjubSchnorrSignature> => {
  const sk = sampleJubjubSchnorrSk();
  return {
    publicKey: jubjubSchnorrVerifyingKey(sk),
    signer: {
      sign: (message) =>
        jubjubSchnorrSign(
          new CompactTypeVector(message.length, CompactTypeField),
          [...message],
          sk,
        ),
    },
  };
};

/** Read the event, naming the setting to try when the endpoint cannot serve it. */
const readFrom = async (source: DolosSource): Promise<OutputObservation> => {
  try {
    return await readOutputObservation({ source, txHash: TX_HASH, outputIndex: OUTPUT_INDEX });
  } catch (error) {
    throw new Error(
      `endpoint could not read ${TX_HASH}:${OUTPUT_INDEX}; ` +
        'set CARDANO_TX_HASH to an event it retains',
      { cause: error },
    );
  }
};

describe.skipIf(ENDPOINT === '')('live UTxO-RPC endpoint', () => {
  it('signs one output claim from a live read', async () => {
    const source = createDolosSource({ uri: ENDPOINT, headers: headersOf() });
    const locator = { txHash: TX_HASH, outputIndex: OUTPUT_INDEX };

    const observed = await readFrom(source);
    const policy = policyOf(observed);
    const attestor = cardanoAttestor({
      id: 'live-endpoint',
      keyPair: keyPairOf(),
      reader: createDolosReader(source),
    });
    const holderSecret = randomBytes(32);
    const holder = holderCommitmentOf(holderSecret);
    const client = cardanoClient.init({
      trusted: buildTrustedSet({
        registrySize: 1,
        attestors: [{ attestor: descriptorOf(attestor), registryIndex: 0 }],
      }),
      transport: {
        request: (descriptor, input) => {
          if (descriptor.id !== attestor.id) {
            throw new Error(`unknown attestor ${descriptor.id}`);
          }
          return attestor.attest(input as CardanoAttestationInput);
        },
      },
      verifier: jubjubVerifier,
      policy,
      appId: APP_ID,
      valueSlots: 2,
      byteSlots: 1,
      read: () => observed,
    });

    const attestment = await client.collect(locator, {
      holder,
      expiresAt: Date.now() + 120_000,
      threshold: 1,
      attestorTimeoutMs: 60_000,
    });

    // The attestor derives the claim from its own live read; collection only
    // passes when that read agrees with the client's and the signature verifies.
    expect(attestment.failures).toEqual([]);
    expect(attestment.collected.map((entry) => entry.registryIndex)).toEqual([0]);

    const { claim } = attestment;
    expect(claim.appId).toEqual(APP_ID);
    expect(claim.holder).toEqual(holder);
    expect(claim.policyHash).toEqual(cardanoPolicyHashOf(policy));
    expect(claim.windowStart).toBe(BigInt(observed.block.time));
    expect(claim.windowEnd).toBe(BigInt(observed.block.time));
    expect(claim.subjectHash).toEqual(
      cardanoOutputSubjectHashOf({
        networkMagic: observed.networkMagic,
        txHash: TX_HASH,
        outputIndex: OUTPUT_INDEX,
        blockHash: observed.block.hash,
      }),
    );
    expect(claim.salt).toEqual(cardanoOutputSaltOf(observed.networkMagic, TX_HASH, OUTPUT_INDEX));
    expect(claim.present).toEqual([true, true, true]);
    expect(claim.values).toEqual([observed.output.lovelace, BigInt(observed.block.blockNumber)]);
    expect(claim.byteValues.map((value) => Buffer.from(value).toString('hex'))).toEqual([TX_HASH]);
    for (const entry of attestment.collected) {
      expect(entry.attestation.message).toEqual(claimToMessage(claim));
    }
  }, 180_000);

  it.skipIf(MINT_TX_HASH === '' || MINT_POLICY_ID === '')(
    'signs one mint or burn claim from a live read',
    async () => {
      const source = createDolosSource({ uri: ENDPOINT, headers: headersOf() });
      const locator = {
        txHash: MINT_TX_HASH,
        policyId: MINT_POLICY_ID,
        assetName: MINT_ASSET_NAME,
      };
      const observed = await readMintObservation({ source, ...locator });
      const policy = mintPolicyOf(observed);
      const attestor = cardanoAttestor({
        id: 'live-mint-endpoint',
        keyPair: keyPairOf(),
        reader: createDolosReader(source),
      });
      const holderSecret = randomBytes(32);
      const holder = holderCommitmentOf(holderSecret);
      const client = cardanoClient.init({
        trusted: buildTrustedSet({
          registrySize: 1,
          attestors: [{ attestor: descriptorOf(attestor), registryIndex: 0 }],
        }),
        transport: {
          request: (descriptor, input) => {
            if (descriptor.id !== attestor.id) {
              throw new Error(`unknown attestor ${descriptor.id}`);
            }
            return attestor.attest(input as CardanoAttestationInput);
          },
        },
        verifier: jubjubVerifier,
        policy,
        appId: APP_ID,
        valueSlots: 2,
        byteSlots: 1,
        read: () => observed,
      });

      const attestment = await client.collect(locator, {
        holder,
        expiresAt: Date.now() + 120_000,
        threshold: 1,
        attestorTimeoutMs: 60_000,
      });

      expect(attestment.failures).toEqual([]);
      expect(attestment.collected.map((entry) => entry.registryIndex)).toEqual([0]);

      const { claim } = attestment;
      const expectedAmount =
        observed.mint.quantity > 0n ? observed.mint.quantity : -observed.mint.quantity;
      const expectedSalt =
        policy.kind === 'mint'
          ? cardanoMintSaltOf(observed.networkMagic, MINT_TX_HASH, MINT_POLICY_ID, MINT_ASSET_NAME)
          : cardanoBurnSaltOf(observed.networkMagic, MINT_TX_HASH, MINT_POLICY_ID, MINT_ASSET_NAME);

      expect(claim.appId).toEqual(APP_ID);
      expect(claim.holder).toEqual(holder);
      expect(claim.policyHash).toEqual(cardanoPolicyHashOf(policy));
      expect(claim.windowStart).toBe(BigInt(observed.block.time));
      expect(claim.windowEnd).toBe(BigInt(observed.block.time));
      expect(claim.subjectHash).toEqual(
        cardanoMintSubjectHashOf({
          networkMagic: observed.networkMagic,
          txHash: MINT_TX_HASH,
          policyId: MINT_POLICY_ID,
          assetName: MINT_ASSET_NAME,
          blockHash: observed.block.hash,
        }),
      );
      expect(claim.salt).toEqual(expectedSalt);
      expect(claim.present).toEqual([true, true, true]);
      expect(claim.values).toEqual([expectedAmount, BigInt(observed.block.blockNumber)]);
      expect(claim.byteValues).toEqual([cardanoAssetNameHashOf(MINT_ASSET_NAME)]);
      for (const entry of attestment.collected) {
        expect(entry.attestation.message).toEqual(claimToMessage(claim));
      }
    },
    180_000,
  );
});
