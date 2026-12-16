// Cross-seam acceptance: two cardano attestors read the same output event and
// sign the derived claim with real Jubjub keys, the client collects the
// threshold set, and the contract simulator accepts it. Every signed binding
// is then mutated under the same signatures, each on a fresh ledger so the
// rejection can only come from the signature check. The same attestors then
// read a mint and a burn, and the simulator accepts each claim with the
// asset-name hash in its byte slot.
import { randomBytes } from 'node:crypto';
import type { JubjubPoint, JubjubSchnorrSignature } from '@midnight-ntwrk/compact-runtime';
import { descriptorOf } from '@txpipe/thoth-attestor';
import {
  type BurnPolicy,
  type CardanoDefinition,
  cardanoAssetNameHashOf,
  cardanoBurnSaltOf,
  cardanoMintSaltOf,
  cardanoMintSubjectHashOf,
  cardanoOutputSaltOf,
  cardanoOutputSubjectHashOf,
  cardanoPolicyHashOf,
  type MintLocator,
  type MintObservation,
  type MintPolicy,
  type OutputLocator,
  type OutputObservation,
  type OutputPolicy,
} from '@txpipe/thoth-cardano';
import { cardanoAttestor } from '@txpipe/thoth-cardano/attestor';
import { type CardanoAttestationInput, cardanoClient } from '@txpipe/thoth-cardano/client';
import { type AttestorTransport, buildTrustedSet, slotSignaturesOf } from '@txpipe/thoth-client';
import { jubjubVerifier } from '@txpipe/thoth-client/jubjub';
import type { Claim } from '@txpipe/thoth-core/claim';
import { nullifierOf, toContractClaim } from '@txpipe/thoth-core/claim';
import { beforeAll, describe, expect, it } from 'vitest';
import { type B_Claim, pureCircuits } from '../artifacts/mock_attestation_bytes/contract/index.js';
import { jubjubKeyPair, type Submission, submit } from './helpers/acceptance.js';
import { APP_ID, flip, makeNotaryKey, nullifierOfByteClaim } from './helpers/fixtures.js';
import { createPrivateState } from './helpers/private-state.js';
import { MockAttestationBytesSim } from './helpers/sim.js';

const TEST_ADDRESS = `addr_test1${'q'.repeat(53)}`;
const TX_HASH = 'cd'.repeat(32);
const BLOCK_HASH = 'ab'.repeat(32);

// Three numeric facts and one byte fact, sized for the V=3, W=1 mock.
const policy: OutputPolicy = {
  kind: 'output',
  network: 'preview',
  networkMagic: 2,
  confirmationDepth: 3,
  address: TEST_ADDRESS,
  slots: [
    { slot: 0, name: 'blockTime' },
    { slot: 1, name: 'blockNumber' },
    { slot: 2, name: 'lovelace' },
    { slot: 3, name: 'txHash' },
  ],
};

// A second sealed policy, so a mutated policy hash can only fail the
// signature check, like the zkFetch acceptance test's POLICY_B.
const otherPolicy: OutputPolicy = { ...policy, confirmationDepth: 1 };

const locator: OutputLocator = { txHash: TX_HASH, outputIndex: 0 };

/** The event both the client and every attestor read. */
const observation: OutputObservation = {
  networkMagic: 2,
  tipBlockNumber: 1003,
  block: { hash: BLOCK_HASH, slot: 123_456, blockNumber: 1000, time: 1_700_000_000 },
  output: {
    txHash: TX_HASH,
    outputIndex: 0,
    address: TEST_ADDRESS,
    lovelace: 5_000_000n,
    assets: [],
  },
};

const POLICY_ID = 'ab'.repeat(28);
const ASSET_NAME = 'cd'.repeat(4);
const MINT_TX_HASH = 'ce'.repeat(32);
const BURN_TX_HASH = 'cf'.repeat(32);

// Two numeric facts, the minted amount and the asset-name hash, sized for the
// V=3, W=1 mock. The policy pins no asset name, so the byte slot tells the app
// which token was minted.
const mintPolicy: MintPolicy = {
  kind: 'mint',
  network: 'preview',
  networkMagic: 2,
  confirmationDepth: 3,
  asset: { policyId: POLICY_ID },
  slots: [
    { slot: 0, name: 'blockTime' },
    { slot: 1, name: 'blockNumber' },
    { slot: 2, name: 'minted' },
    { slot: 3, name: 'assetNameHash' },
  ],
};

// The burn policy pins the asset name and measures the burned amount.
const burnPolicy: BurnPolicy = {
  kind: 'burn',
  network: 'preview',
  networkMagic: 2,
  confirmationDepth: 3,
  asset: { policyId: POLICY_ID, assetName: ASSET_NAME },
  slots: [
    { slot: 0, name: 'blockTime' },
    { slot: 1, name: 'blockNumber' },
    { slot: 2, name: 'burned' },
    { slot: 3, name: 'assetNameHash' },
  ],
};

const mintLocator: MintLocator = {
  txHash: MINT_TX_HASH,
  policyId: POLICY_ID,
  assetName: ASSET_NAME,
};

const burnLocator: MintLocator = { ...mintLocator, txHash: BURN_TX_HASH };

/** A net mint of 700, in the block every fixture shares. */
const mintObservation: MintObservation = {
  networkMagic: 2,
  tipBlockNumber: 1003,
  block: observation.block,
  mint: { txHash: MINT_TX_HASH, policyId: POLICY_ID, assetName: ASSET_NAME, quantity: 700n },
};

/** A net burn of 250 of the same asset, in another transaction. */
const burnObservation: MintObservation = {
  ...mintObservation,
  mint: { ...mintObservation.mint, txHash: BURN_TX_HASH, quantity: -250n },
};

// Each operator runs its own attestor over its own read of the same events,
// with a reader for each variant.
const attestors = [0, 1].map((index) =>
  cardanoAttestor({
    id: `cardano-attestor-${index}`,
    keyPair: jubjubKeyPair(),
    reader: {
      output: async () => observation,
      mint: async ({ txHash }) => (txHash === BURN_TX_HASH ? burnObservation : mintObservation),
    },
  }),
);
// Registry slot 2 is pinned to an operator the app does not query.
const registryKeys = [...attestors.map((attestor) => attestor.publicKey), makeNotaryKey().pk];

const holderSecret = randomBytes(32);

/** The claim the honest threshold set signed. */
let honestClaim: Claim<number, number>;

/** Hands each request to the attestor the descriptor names, in process. */
const transport: AttestorTransport<CardanoDefinition, JubjubPoint, JubjubSchnorrSignature> = {
  request: (descriptor, input) => {
    const attestor = attestors.find((candidate) => candidate.id === descriptor.id);
    if (!attestor) {
      throw new Error(`transport: unknown attestor ${descriptor.id}`);
    }
    return attestor.attest(input as CardanoAttestationInput);
  },
};

/** The client parts every variant shares: the trusted set, the transport and the V=3, W=1 size. */
const clientParts = () => ({
  trusted: buildTrustedSet({
    registrySize: registryKeys.length,
    attestors: attestors.map((attestor, registryIndex) => ({
      attestor: descriptorOf(attestor),
      registryIndex,
    })),
  }),
  verifier: jubjubVerifier,
  transport,
  appId: APP_ID,
  valueSlots: 3,
  byteSlots: 1,
});

const clientWith = () =>
  cardanoClient.init({ ...clientParts(), policy, read: async () => observation });

// Collect the honest threshold set through the cardano client and name its
// signatures by their registry slots.
const collectSubmission = async (secret = holderSecret): Promise<Submission> => {
  const client = clientWith();
  const { claim, collected } = await client.collect(locator, {
    holder: pureCircuits.holderCommitment(secret),
    expiresAt: Date.now() + 60_000,
    threshold: 2,
    attestorTimeoutMs: 5_000,
  });
  honestClaim = claim;
  return { claim: toContractClaim(claim), signatures: slotSignaturesOf(collected) };
};

// A fresh ledger that seals the app id and the policy the attestors enforced,
// with its block time inside the claim's window.
const freshLedger = async (appId = APP_ID): Promise<MockAttestationBytesSim> => {
  const sim = await MockAttestationBytesSim.create(
    createPrivateState<B_Claim>(holderSecret),
    registryKeys,
    { appId, policyHashes: [cardanoPolicyHashOf(policy), cardanoPolicyHashOf(otherPolicy)] },
  );
  sim.now = Number(honestClaim.windowStart);
  return sim;
};

/** A collected claim in both forms: the contract's submission and the client's claim. */
type Collected = { submission: Submission; claim: Claim<number, number> };

const collectOptions = (secret: Uint8Array) => ({
  holder: pureCircuits.holderCommitment(secret),
  expiresAt: Date.now() + 60_000,
  threshold: 2,
  attestorTimeoutMs: 5_000,
});

// Collect the mint's threshold set through a client bound to the mint policy.
const collectMint = async (secret = holderSecret): Promise<Collected> => {
  const client = cardanoClient.init({
    ...clientParts(),
    policy: mintPolicy,
    read: async () => mintObservation,
  });
  const { claim, collected } = await client.collect(mintLocator, collectOptions(secret));
  return {
    submission: { claim: toContractClaim(claim), signatures: slotSignaturesOf(collected) },
    claim,
  };
};

// Collect the burn's threshold set through a client bound to the burn policy.
const collectBurn = async (secret = holderSecret): Promise<Collected> => {
  const client = cardanoClient.init({
    ...clientParts(),
    policy: burnPolicy,
    read: async () => burnObservation,
  });
  const { claim, collected } = await client.collect(burnLocator, collectOptions(secret));
  return {
    submission: { claim: toContractClaim(claim), signatures: slotSignaturesOf(collected) },
    claim,
  };
};

// A fresh ledger that seals the mint and the burn policy, with its block time
// at the block every fixture shares.
const mintAndBurnLedger = async (): Promise<MockAttestationBytesSim> => {
  const sim = await MockAttestationBytesSim.create(
    createPrivateState<B_Claim>(holderSecret),
    registryKeys,
    {
      appId: APP_ID,
      policyHashes: [cardanoPolicyHashOf(mintPolicy), cardanoPolicyHashOf(burnPolicy)],
    },
  );
  sim.now = observation.block.time;
  return sim;
};

describe('cardano cross-seam acceptance', () => {
  let honest: Submission;

  beforeAll(async () => {
    honest = await collectSubmission();
  });

  it('collects a claim carrying every binding the contract checks', () => {
    expect(honest.claim).toMatchObject({
      appId: APP_ID,
      policyHash: cardanoPolicyHashOf(policy),
      subjectHash: cardanoOutputSubjectHashOf({
        networkMagic: 2,
        txHash: TX_HASH,
        outputIndex: 0,
        blockHash: BLOCK_HASH,
      }),
      holder: pureCircuits.holderCommitment(holderSecret),
      windowStart: 1_700_000_000n,
      windowEnd: 1_700_000_000n,
      present: [true, true, true],
      bytePresent: [true],
      values: [1_700_000_000n, 1000n, 5_000_000n],
      byteValues: [Uint8Array.from(Buffer.from(TX_HASH, 'hex'))],
    });
    // Exactly the threshold, in slot order; the unqueried slot 2 is not named.
    expect(honest.signatures.map((entry) => entry.registryIndex)).toEqual([0n, 1n]);
  });

  it('has every attestor derive the same event salt', () => {
    expect(Buffer.from(honest.claim.salt).toString('hex')).toBe(
      Buffer.from(cardanoOutputSaltOf(2, TX_HASH, 0)).toString('hex'),
    );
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
      Uint8Array.from(Buffer.from(TX_HASH, 'hex')),
    );
  });

  it('refuses a resubmission of the accepted claim', async () => {
    const sim = await freshLedger();
    await submit(sim, honest, holderSecret);
    await expect(submit(sim, honest, holderSecret)).rejects.toThrow('Observation replay');
  });

  // The salt follows the event, not the holder, so a second holder's claim for
  // the same event carries the same nullifier.
  it('refuses a claim by a second holder for an event already accepted', async () => {
    const secondSecret = randomBytes(32);
    const second = await collectSubmission(secondSecret);
    expect(second.claim.holder).not.toEqual(honest.claim.holder);
    const sim = await freshLedger();
    await submit(sim, honest, holderSecret);
    await expect(submit(sim, second, secondSecret)).rejects.toThrow('Observation replay');
  });

  const otherSecret = randomBytes(32);

  it.each([
    {
      name: 'a value',
      mutate: (c: B_Claim) => ({ ...c, values: [1_700_000_001n, 1000n, 5_000_000n] }),
    },
    {
      name: 'the presence mask',
      mutate: (c: B_Claim) => ({ ...c, present: [true, false, true] }),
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
    // The other policy is sealed too, so only the signatures can reject it.
    {
      name: 'the policy',
      mutate: (c: B_Claim) => ({ ...c, policyHash: cardanoPolicyHashOf(otherPolicy) }),
    },
    // The ledger seals the substituted app id, so only the signatures can reject it.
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
    // The new caller knows the secret behind the substituted holder.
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

describe('cardano mint and burn cross-seam acceptance', () => {
  let mint: Collected;
  let burn: Collected;

  const assetNameHash = cardanoAssetNameHashOf(ASSET_NAME);

  beforeAll(async () => {
    mint = await collectMint();
    burn = await collectBurn();
  });

  it('collects a mint claim carrying every binding the contract checks', () => {
    expect(mint.submission.claim).toMatchObject({
      appId: APP_ID,
      policyHash: cardanoPolicyHashOf(mintPolicy),
      subjectHash: cardanoMintSubjectHashOf({
        networkMagic: 2,
        txHash: MINT_TX_HASH,
        policyId: POLICY_ID,
        assetName: ASSET_NAME,
        blockHash: BLOCK_HASH,
      }),
      holder: pureCircuits.holderCommitment(holderSecret),
      windowStart: 1_700_000_000n,
      windowEnd: 1_700_000_000n,
      present: [true, true, true],
      bytePresent: [true],
      values: [1_700_000_000n, 1000n, 700n],
      byteValues: [assetNameHash],
    });
    expect(mint.submission.signatures.map((entry) => entry.registryIndex)).toEqual([0n, 1n]);
  });

  it('collects a burn claim carrying the burned amount as a positive magnitude', () => {
    expect(burn.submission.claim).toMatchObject({
      appId: APP_ID,
      policyHash: cardanoPolicyHashOf(burnPolicy),
      subjectHash: cardanoMintSubjectHashOf({
        networkMagic: 2,
        txHash: BURN_TX_HASH,
        policyId: POLICY_ID,
        assetName: ASSET_NAME,
        blockHash: BLOCK_HASH,
      }),
      holder: pureCircuits.holderCommitment(holderSecret),
      windowStart: 1_700_000_000n,
      windowEnd: 1_700_000_000n,
      present: [true, true, true],
      bytePresent: [true],
      values: [1_700_000_000n, 1000n, 250n],
      byteValues: [assetNameHash],
    });
    expect(burn.submission.signatures.map((entry) => entry.registryIndex)).toEqual([0n, 1n]);
  });

  it('has every attestor derive the salt of its variant', () => {
    expect(Buffer.from(mint.submission.claim.salt).toString('hex')).toBe(
      Buffer.from(cardanoMintSaltOf(2, MINT_TX_HASH, POLICY_ID, ASSET_NAME)).toString('hex'),
    );
    expect(Buffer.from(burn.submission.claim.salt).toString('hex')).toBe(
      Buffer.from(cardanoBurnSaltOf(2, BURN_TX_HASH, POLICY_ID, ASSET_NAME)).toString('hex'),
    );
  });

  it('accepts the mint claim end to end', async () => {
    const sim = await mintAndBurnLedger();
    await submit(sim, mint.submission, holderSecret);
    expect(sim.ledgerView().B_claimsVault.member(nullifierOfByteClaim(mint.submission.claim))).toBe(
      true,
    );
  });

  it('accepts the burn claim end to end', async () => {
    const sim = await mintAndBurnLedger();
    await submit(sim, burn.submission, holderSecret);
    expect(sim.ledgerView().B_claimsVault.member(nullifierOfByteClaim(burn.submission.claim))).toBe(
      true,
    );
  });

  it('accepts the mint and the burn on one ledger, under different nullifiers', async () => {
    const sim = await mintAndBurnLedger();
    await submit(sim, mint.submission, holderSecret);
    await submit(sim, burn.submission, holderSecret);
    const vault = sim.ledgerView().B_claimsVault;
    expect(vault.member(nullifierOfByteClaim(mint.submission.claim))).toBe(true);
    expect(vault.member(nullifierOfByteClaim(burn.submission.claim))).toBe(true);
    expect(nullifierOf(mint.claim)).not.toEqual(nullifierOf(burn.claim));
  });

  it('lets the holder open each claim and read the asset-name hash in its byte slot', async () => {
    const sim = await mintAndBurnLedger();
    await submit(sim, mint.submission, holderSecret);
    await submit(sim, burn.submission, holderSecret);
    await sim.call(
      'openAndReadBytes',
      { ...mint.submission, holderSecret },
      nullifierOf(mint.claim),
      assetNameHash,
    );
    await sim.call(
      'openAndReadBytes',
      { ...burn.submission, holderSecret },
      nullifierOf(burn.claim),
      assetNameHash,
    );
  });

  it('does not read the byte slot as another asset name or as the padded name', async () => {
    const sim = await mintAndBurnLedger();
    await submit(sim, mint.submission, holderSecret);
    const padded = new Uint8Array(32);
    padded.set(Buffer.from(ASSET_NAME, 'hex'));
    for (const expected of [cardanoAssetNameHashOf(`${ASSET_NAME}00`), padded]) {
      await expect(
        sim.call(
          'openAndReadBytes',
          { ...mint.submission, holderSecret },
          nullifierOf(mint.claim),
          expected,
        ),
      ).rejects.toThrow('byteValue[0] mismatch');
    }
  });

  it('refuses a resubmission of the accepted mint claim', async () => {
    const sim = await mintAndBurnLedger();
    await submit(sim, mint.submission, holderSecret);
    await expect(submit(sim, mint.submission, holderSecret)).rejects.toThrow('Observation replay');
  });

  // The salt follows the event, not the holder, so a second holder's claim for
  // the same mint carries the same nullifier.
  it('refuses a claim by a second holder for a mint already accepted', async () => {
    const secondSecret = randomBytes(32);
    const second = await collectMint(secondSecret);
    expect(second.submission.claim.holder).not.toEqual(mint.submission.claim.holder);
    const sim = await mintAndBurnLedger();
    await submit(sim, mint.submission, holderSecret);
    await expect(submit(sim, second.submission, secondSecret)).rejects.toThrow(
      'Observation replay',
    );
  });

  it('rejects the mint signatures over the burn claim, and the burn signatures over the mint claim', async () => {
    const sim = await mintAndBurnLedger();
    await expect(
      submit(sim, { ...mint.submission, claim: burn.submission.claim }, holderSecret),
    ).rejects.toThrow('Insufficient valid signatures');
    await expect(
      submit(sim, { ...burn.submission, claim: mint.submission.claim }, holderSecret),
    ).rejects.toThrow('Insufficient valid signatures');
  });

  it.each([
    {
      name: 'the minted amount',
      mutate: (c: B_Claim) => ({ ...c, values: [1_700_000_000n, 1000n, 701n] }),
    },
    {
      name: 'the asset-name hash',
      mutate: (c: B_Claim) => ({
        ...c,
        byteValues: [cardanoAssetNameHashOf(`${ASSET_NAME}00`)],
      }),
    },
    {
      name: 'the byte presence mask',
      mutate: (c: B_Claim) => ({ ...c, bytePresent: [false] }),
    },
    // The burn policy is sealed too, so only the signatures can reject it.
    {
      name: 'the policy, to the burn policy',
      mutate: (c: B_Claim) => ({ ...c, policyHash: cardanoPolicyHashOf(burnPolicy) }),
    },
    {
      name: 'the salt, to the burn salt of the same event',
      mutate: (c: B_Claim) => ({
        ...c,
        salt: cardanoBurnSaltOf(2, MINT_TX_HASH, POLICY_ID, ASSET_NAME),
      }),
    },
    {
      name: 'the subject, to another asset of the same transaction',
      mutate: (c: B_Claim) => ({
        ...c,
        subjectHash: cardanoMintSubjectHashOf({
          networkMagic: 2,
          txHash: MINT_TX_HASH,
          policyId: POLICY_ID,
          assetName: `${ASSET_NAME}00`,
          blockHash: BLOCK_HASH,
        }),
      }),
    },
  ])('rejects the signatures over a mint claim with $name mutated', async ({ mutate }) => {
    const sim = await mintAndBurnLedger();
    await expect(
      submit(sim, { ...mint.submission, claim: mutate(mint.submission.claim) }, holderSecret),
    ).rejects.toThrow('Insufficient valid signatures');
  });
});
