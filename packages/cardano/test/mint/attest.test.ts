// Unit tests for the cardano@1 attestor on the mint and burn variants
// (`@txpipe/thoth-cardano/attestor`): the reader of each variant is the source
// of the claim, a variant with no reader fails before any read, the proposal is
// checked, and the locator and observation schemas are strict.

import type { KeyPair } from '@txpipe/thoth-attestor';
import {
  type BurnPolicy,
  cardanoEvidenceSchema,
  cardanoMintEvidenceSchema,
  cardanoMintObservationSchema,
  cardanoObservationSchema,
  deriveCardanoClaim,
  type MintLocator,
  type MintObservation,
  type MintPolicy,
  type OutputLocator,
  type OutputObservation,
} from '@txpipe/thoth-cardano';
import { type CardanoReader, cardanoAttestor } from '@txpipe/thoth-cardano/attestor';
import type { Claim, FlatMessage } from '@txpipe/thoth-core/claim';
import { claimToMessage } from '@txpipe/thoth-core/claim';
import { describe, expect, it } from 'vitest';
import {
  LOCATOR as OUTPUT_LOCATOR,
  OBSERVATION as OUTPUT_OBSERVATION,
  POLICY as OUTPUT_POLICY,
} from '../output/fixtures.js';
import {
  ANY_NAME_BURN_POLICY,
  ANY_NAME_MINT_POLICY,
  APP_ID,
  ASSET_NAME,
  BLOCK_HASH,
  BURN_OBSERVATION,
  BURN_POLICY,
  HOLDER,
  LOCATOR,
  MINT_OBSERVATION,
  MINT_POLICY,
  OTHER_ASSET_NAME,
  OTHER_POLICY_ID,
  POLICY_ID,
  TX_HASH,
} from './fixtures.js';

const keyPair: KeyPair<string, string, FlatMessage> = {
  publicKey: 'test-public-key',
  signer: { sign: (message) => `signed:${message.join(',')}` },
};

/** The largest quantity a mint entry can carry in either direction. */
const MAX_QUANTITY = 2n ** 64n - 1n;

const claimFor = (
  policy: MintPolicy | BurnPolicy = MINT_POLICY,
  observation: MintObservation = MINT_OBSERVATION,
): Claim<number, number> =>
  deriveCardanoClaim({
    policy,
    observation,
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

/** The mint observation with another quantity. */
const withQuantity = (quantity: bigint): MintObservation => ({
  ...MINT_OBSERVATION,
  mint: { ...MINT_OBSERVATION.mint, quantity },
});

/** The mint observation for another asset. */
const withAsset = (asset: { policyId?: string; assetName?: string }): MintObservation => ({
  ...MINT_OBSERVATION,
  mint: { ...MINT_OBSERVATION.mint, ...asset },
});

/** An attestor that reads only mints and burns, and records each locator it was asked for. */
const mintAttestorFor = (observation: MintObservation = MINT_OBSERVATION) => {
  const reads: MintLocator[] = [];
  const attestor = cardanoAttestor({
    id: 'cardano-mint-1',
    keyPair,
    reader: {
      mint: (locator) => {
        reads.push(locator);
        return observation;
      },
    },
  });
  return { attestor, reads };
};

/** An attestor that reads only outputs. */
const outputAttestorFor = (observation: OutputObservation = OUTPUT_OBSERVATION) => {
  const reads: OutputLocator[] = [];
  const attestor = cardanoAttestor({
    id: 'cardano-output-1',
    keyPair,
    reader: {
      output: (locator) => {
        reads.push(locator);
        return observation;
      },
    },
  });
  return { attestor, reads };
};

/** An attestor with a reader for each variant. */
const fullAttestorFor = (
  observations: { output?: OutputObservation; mint?: MintObservation } = {},
) => {
  const outputReads: OutputLocator[] = [];
  const mintReads: MintLocator[] = [];
  const reader: CardanoReader = {
    output: (locator) => {
      outputReads.push(locator);
      return observations.output ?? OUTPUT_OBSERVATION;
    },
    mint: async (locator) => {
      mintReads.push(locator);
      return observations.mint ?? MINT_OBSERVATION;
    },
  };
  const attestor = cardanoAttestor({ id: 'cardano-full-1', keyPair, reader });
  return { attestor, outputReads, mintReads };
};

describe('cardanoAttestor, mint and burn', () => {
  it('signs the mint claim derived from its own read', async () => {
    const observed = withQuantity(900n);
    const { attestor, reads } = mintAttestorFor(observed);
    const expected = claimFor(MINT_POLICY, observed);

    const attestation = await attestor.attest({
      policy: MINT_POLICY,
      evidence: LOCATOR,
      claim: expected,
    });

    expect(reads).toEqual([LOCATOR]);
    expect(attestation.claim).toEqual(expected);
    expect(attestation.claim.values[3]).toBe(900n);
    expect(attestation.message).toEqual(claimToMessage(expected));
    expect(attestation.publicKey).toBe('test-public-key');
    expect(attestation.signature).toBe(`signed:${claimToMessage(expected).join(',')}`);
  });

  it('signs the burn claim derived from the same reader', async () => {
    const observed = withQuantity(-900n);
    const { attestor, reads } = mintAttestorFor(observed);
    const expected = claimFor(BURN_POLICY, observed);

    const attestation = await attestor.attest({
      policy: BURN_POLICY,
      evidence: LOCATOR,
      claim: expected,
    });

    expect(reads).toEqual([LOCATOR]);
    expect(attestation.claim).toEqual(expected);
    expect(attestation.claim.values[3]).toBe(900n);
    expect(attestation.signature).toBe(`signed:${claimToMessage(expected).join(',')}`);
  });

  it('refuses a proposal another read would derive', async () => {
    const { attestor } = mintAttestorFor(withQuantity(900n));
    await expect(
      attestor.attest({ policy: MINT_POLICY, evidence: LOCATOR, claim: claimFor() }),
    ).rejects.toThrow('values do not match');
  });

  it('keeps appId and holder from the proposal', async () => {
    const appId = new Uint8Array(32).fill(0x11);
    const holder = new Uint8Array(32).fill(0x22);
    const { attestor } = mintAttestorFor();

    const attestation = await attestor.attest({
      policy: MINT_POLICY,
      evidence: LOCATOR,
      claim: { ...claimFor(), appId, holder },
    });

    expect(attestation.claim.appId).toEqual(appId);
    expect(attestation.claim.holder).toEqual(holder);
    expect(attestation.claim.subjectHash).toEqual(claimFor().subjectHash);
    expect(attestation.claim.salt).toEqual(claimFor().salt);
  });

  it('attests the asset the locator names when the policy pins no asset name', async () => {
    for (const assetName of ['', OTHER_ASSET_NAME]) {
      const observed = withAsset({ assetName });
      const locator: MintLocator = { ...LOCATOR, assetName };
      const { attestor, reads } = mintAttestorFor(observed);
      const expected = claimFor(ANY_NAME_MINT_POLICY, observed);

      const attestation = await attestor.attest({
        policy: ANY_NAME_MINT_POLICY,
        evidence: locator,
        claim: expected,
      });

      expect(reads).toEqual([locator]);
      expect(attestation.claim).toEqual(expected);
    }
  });

  it('refuses a burn read under a mint policy, and a mint read under a burn policy', async () => {
    const burned = mintAttestorFor(BURN_OBSERVATION);
    await expect(
      burned.attestor.attest({ policy: MINT_POLICY, evidence: LOCATOR, claim: claimFor() }),
    ).rejects.toThrow('not a mint');

    const minted = mintAttestorFor(MINT_OBSERVATION);
    await expect(
      minted.attestor.attest({
        policy: BURN_POLICY,
        evidence: LOCATOR,
        claim: claimFor(BURN_POLICY, BURN_OBSERVATION),
      }),
    ).rejects.toThrow('not a burn');
  });

  it('refuses a read of another asset than the locator names', async () => {
    const observed = withAsset({ assetName: OTHER_ASSET_NAME });
    const { attestor } = mintAttestorFor(observed);
    await expect(
      attestor.attest({
        policy: ANY_NAME_MINT_POLICY,
        evidence: LOCATOR,
        claim: claimFor(ANY_NAME_MINT_POLICY, observed),
      }),
    ).rejects.toThrow('assetName does not match the locator');
  });

  it('refuses a read of another transaction than the locator names', async () => {
    const observed: MintObservation = {
      ...MINT_OBSERVATION,
      mint: { ...MINT_OBSERVATION.mint, txHash: BLOCK_HASH },
    };
    const { attestor } = mintAttestorFor(observed);
    await expect(
      attestor.attest({ policy: MINT_POLICY, evidence: LOCATOR, claim: claimFor() }),
    ).rejects.toThrow('txHash does not match the locator');
  });

  it('refuses a locator for an asset the policy does not cover', async () => {
    const otherPolicyId = mintAttestorFor(withAsset({ policyId: OTHER_POLICY_ID }));
    await expect(
      otherPolicyId.attestor.attest({
        policy: MINT_POLICY,
        evidence: { ...LOCATOR, policyId: OTHER_POLICY_ID },
        claim: claimFor(),
      }),
    ).rejects.toThrow('not the policy asset');

    const otherName = mintAttestorFor(withAsset({ assetName: OTHER_ASSET_NAME }));
    await expect(
      otherName.attestor.attest({
        policy: MINT_POLICY,
        evidence: { ...LOCATOR, assetName: OTHER_ASSET_NAME },
        claim: claimFor(),
      }),
    ).rejects.toThrow('not the policy asset');
  });

  it('refuses a read that is not deep enough', async () => {
    const { attestor } = mintAttestorFor({ ...MINT_OBSERVATION, tipBlockNumber: 1002 });
    await expect(
      attestor.attest({ policy: MINT_POLICY, evidence: LOCATOR, claim: claimFor() }),
    ).rejects.toThrow('need 3');
  });

  it('refuses a proposal whose window is not the block time', async () => {
    const { attestor } = mintAttestorFor();
    await expect(
      attestor.attest({
        policy: MINT_POLICY,
        evidence: LOCATOR,
        claim: { ...claimFor(), windowStart: 1n },
      }),
    ).rejects.toThrow('claim window');
  });

  it('refuses a proposal with another subject hash', async () => {
    const { attestor } = mintAttestorFor();
    await expect(
      attestor.attest({
        policy: MINT_POLICY,
        evidence: LOCATOR,
        claim: { ...claimFor(), subjectHash: new Uint8Array(32) },
      }),
    ).rejects.toThrow('subjectHash');
  });

  it('refuses a proposal with another salt', async () => {
    const { attestor } = mintAttestorFor();
    await expect(
      attestor.attest({
        policy: MINT_POLICY,
        evidence: LOCATOR,
        claim: { ...claimFor(), salt: new Uint8Array(32) },
      }),
    ).rejects.toThrow('salt');
    await expect(
      attestor.attest({
        policy: MINT_POLICY,
        evidence: LOCATOR,
        claim: { ...claimFor(), salt: claimFor(BURN_POLICY, BURN_OBSERVATION).salt },
      }),
    ).rejects.toThrow('salt');
  });

  it('refuses a proposal with another policy hash', async () => {
    const { attestor } = mintAttestorFor();
    await expect(
      attestor.attest({
        policy: MINT_POLICY,
        evidence: LOCATOR,
        claim: { ...claimFor(), policyHash: claimFor(ANY_NAME_MINT_POLICY).policyHash },
      }),
    ).rejects.toThrow('policyHash');
  });

  it('refuses a proposal with another value', async () => {
    const { attestor } = mintAttestorFor();
    const base = claimFor();
    const values = base.values.map((value, index) => (index === 3 ? value + 1n : value));
    await expect(
      attestor.attest({ policy: MINT_POLICY, evidence: LOCATOR, claim: { ...base, values } }),
    ).rejects.toThrow('values do not match');
  });

  it('refuses a proposal with another byte value', async () => {
    const { attestor } = mintAttestorFor();
    const base = claimFor();
    const byteValues = base.byteValues.map((value, slot) =>
      slot === 1 ? value.map((byte, index) => (index === 0 ? byte ^ 0xff : byte)) : value,
    );
    await expect(
      attestor.attest({ policy: MINT_POLICY, evidence: LOCATOR, claim: { ...base, byteValues } }),
    ).rejects.toThrow('byte values do not match');
  });

  it('refuses a proposal with another present flag', async () => {
    const { attestor } = mintAttestorFor();
    const base = claimFor();
    const present = base.present.map((flag, index) => (index === 3 ? false : flag));
    await expect(
      attestor.attest({ policy: MINT_POLICY, evidence: LOCATOR, claim: { ...base, present } }),
    ).rejects.toThrow('present flags do not match');
  });

  it('refuses a mint proposal sent with the burn policy', async () => {
    const { attestor } = mintAttestorFor(BURN_OBSERVATION);
    await expect(
      attestor.attest({ policy: BURN_POLICY, evidence: LOCATOR, claim: claimFor() }),
    ).rejects.toThrow(/policyHash|salt/);
  });

  it('refuses a read with no block height, which would pass any depth', async () => {
    const observed = { ...MINT_OBSERVATION, block: { ...MINT_OBSERVATION.block, blockNumber: 0 } };
    const { attestor } = mintAttestorFor(observed);
    await expect(
      attestor.attest({
        policy: MINT_POLICY,
        evidence: LOCATOR,
        claim: claimFor(MINT_POLICY, observed),
      }),
    ).rejects.toThrow();
  });

  it('refuses a read that carries a field the observation does not have', async () => {
    const observed = { ...MINT_OBSERVATION, output: OUTPUT_OBSERVATION.output };
    const { attestor } = mintAttestorFor(observed);
    await expect(
      attestor.attest({ policy: MINT_POLICY, evidence: LOCATOR, claim: claimFor() }),
    ).rejects.toThrow();
  });

  it('refuses a read that is an output observation', async () => {
    const { attestor } = mintAttestorFor(OUTPUT_OBSERVATION as never);
    await expect(
      attestor.attest({ policy: MINT_POLICY, evidence: LOCATOR, claim: claimFor() }),
    ).rejects.toThrow();
  });

  it('refuses a client-supplied observation in the evidence', async () => {
    const { attestor, reads } = mintAttestorFor();
    const evidence = { ...LOCATOR, observation: MINT_OBSERVATION } as unknown as MintLocator;

    await expect(
      attestor.attest({ policy: MINT_POLICY, evidence, claim: claimFor() }),
    ).rejects.toThrow();

    expect(reads).toHaveLength(0);
  });

  it.each([
    {
      name: 'an uppercase transaction hash',
      locator: { ...LOCATOR, txHash: TX_HASH.toUpperCase() },
    },
    { name: 'a short transaction hash', locator: { ...LOCATOR, txHash: TX_HASH.slice(2) } },
    { name: 'an uppercase policy id', locator: { ...LOCATOR, policyId: POLICY_ID.toUpperCase() } },
    { name: 'a 32-byte policy id', locator: { ...LOCATOR, policyId: 'ab'.repeat(32) } },
    { name: 'an odd-length asset name', locator: { ...LOCATOR, assetName: 'cdc' } },
    { name: 'a 33-byte asset name', locator: { ...LOCATOR, assetName: 'cd'.repeat(33) } },
    { name: 'an uppercase asset name', locator: { ...LOCATOR, assetName: 'CDCD' } },
    { name: 'no asset name', locator: { txHash: TX_HASH, policyId: POLICY_ID } },
    { name: 'no policy id', locator: { txHash: TX_HASH, assetName: ASSET_NAME } },
    { name: 'an output index', locator: { ...LOCATOR, outputIndex: 0 } },
  ])('refuses a locator with $name before reading', async ({ locator }) => {
    const { attestor, reads } = mintAttestorFor();

    await expect(
      attestor.attest({ policy: MINT_POLICY, evidence: locator as never, claim: claimFor() }),
    ).rejects.toThrow();

    expect(reads).toHaveLength(0);
  });
});

describe('cardanoAttestor, one reader per variant', () => {
  it('refuses to build an attestor with no reader', () => {
    expect(() => cardanoAttestor({ id: 'cardano-empty', keyPair, reader: {} })).toThrow(/reader/);
    expect(() =>
      cardanoAttestor({
        id: 'cardano-empty',
        keyPair,
        reader: { output: undefined, mint: undefined },
      }),
    ).toThrow(/reader/);
  });

  it('builds an attestor with either reader alone, or both', () => {
    expect(mintAttestorFor().attestor.id).toBe('cardano-mint-1');
    expect(outputAttestorFor().attestor.id).toBe('cardano-output-1');
    expect(fullAttestorFor().attestor.id).toBe('cardano-full-1');
  });

  it('sends an output policy to the output reader only', async () => {
    const { attestor, outputReads, mintReads } = fullAttestorFor();

    const attestation = await attestor.attest({
      policy: OUTPUT_POLICY,
      evidence: OUTPUT_LOCATOR,
      claim: outputClaim,
    });

    expect(attestation.claim).toEqual(outputClaim);
    expect(outputReads).toEqual([OUTPUT_LOCATOR]);
    expect(mintReads).toHaveLength(0);
  });

  it('sends a mint policy and a burn policy to the mint reader only', async () => {
    const minted = fullAttestorFor();
    const mint = await minted.attestor.attest({
      policy: MINT_POLICY,
      evidence: LOCATOR,
      claim: claimFor(),
    });
    expect(mint.claim).toEqual(claimFor());
    expect(minted.mintReads).toEqual([LOCATOR]);
    expect(minted.outputReads).toHaveLength(0);

    const burned = fullAttestorFor({ mint: BURN_OBSERVATION });
    const burn = await burned.attestor.attest({
      policy: ANY_NAME_BURN_POLICY,
      evidence: LOCATOR,
      claim: claimFor(ANY_NAME_BURN_POLICY, BURN_OBSERVATION),
    });
    expect(burn.claim).toEqual(claimFor(ANY_NAME_BURN_POLICY, BURN_OBSERVATION));
    expect(burned.mintReads).toEqual([LOCATOR]);
    expect(burned.outputReads).toHaveLength(0);
  });

  it('signs an output claim with the output reader alone', async () => {
    const { attestor, reads } = outputAttestorFor();
    const attestation = await attestor.attest({
      policy: OUTPUT_POLICY,
      evidence: OUTPUT_LOCATOR,
      claim: outputClaim,
    });
    expect(attestation.claim).toEqual(outputClaim);
    expect(reads).toEqual([OUTPUT_LOCATOR]);
  });

  it('refuses a mint or burn policy when it has no mint reader, without reading', async () => {
    const { attestor, reads } = outputAttestorFor();

    await expect(
      attestor.attest({ policy: MINT_POLICY, evidence: LOCATOR, claim: claimFor() }),
    ).rejects.toThrow(/reader/);
    await expect(
      attestor.attest({
        policy: BURN_POLICY,
        evidence: LOCATOR,
        claim: claimFor(BURN_POLICY, BURN_OBSERVATION),
      }),
    ).rejects.toThrow(/reader/);

    expect(reads).toHaveLength(0);
  });

  it('refuses an output policy when it has no output reader, without reading', async () => {
    const { attestor, reads } = mintAttestorFor();

    await expect(
      attestor.attest({ policy: OUTPUT_POLICY, evidence: OUTPUT_LOCATOR, claim: outputClaim }),
    ).rejects.toThrow(/reader/);

    expect(reads).toHaveLength(0);
  });

  it('refuses an output locator under a mint or burn policy, without reading', async () => {
    const { attestor, outputReads, mintReads } = fullAttestorFor();

    for (const policy of [MINT_POLICY, BURN_POLICY, ANY_NAME_MINT_POLICY]) {
      await expect(
        attestor.attest({ policy, evidence: OUTPUT_LOCATOR as never, claim: claimFor() }),
      ).rejects.toThrow();
      await expect(
        attestor.attest({ policy, evidence: OUTPUT_LOCATOR as never, claim: outputClaim }),
      ).rejects.toThrow();
    }

    expect(outputReads).toHaveLength(0);
    expect(mintReads).toHaveLength(0);
  });

  it('refuses a mint locator under an output policy, without reading', async () => {
    const { attestor, outputReads, mintReads } = fullAttestorFor();

    await expect(
      attestor.attest({ policy: OUTPUT_POLICY, evidence: LOCATOR as never, claim: outputClaim }),
    ).rejects.toThrow();
    await expect(
      attestor.attest({ policy: OUTPUT_POLICY, evidence: LOCATOR as never, claim: claimFor() }),
    ).rejects.toThrow();

    expect(outputReads).toHaveLength(0);
    expect(mintReads).toHaveLength(0);
  });

  it('refuses a locator that carries the fields of both variants, without reading', async () => {
    const { attestor, outputReads, mintReads } = fullAttestorFor();
    const evidence = { ...OUTPUT_LOCATOR, ...LOCATOR } as never;

    await expect(
      attestor.attest({ policy: MINT_POLICY, evidence, claim: claimFor() }),
    ).rejects.toThrow();
    await expect(
      attestor.attest({ policy: OUTPUT_POLICY, evidence, claim: outputClaim }),
    ).rejects.toThrow();

    expect(outputReads).toHaveLength(0);
    expect(mintReads).toHaveLength(0);
  });

  it("refuses a reader that returns the other variant's observation", async () => {
    const crossed = cardanoAttestor({
      id: 'cardano-crossed',
      keyPair,
      reader: {
        output: () => MINT_OBSERVATION as never,
        mint: () => OUTPUT_OBSERVATION as never,
      },
    });

    await expect(
      crossed.attest({ policy: MINT_POLICY, evidence: LOCATOR, claim: claimFor() }),
    ).rejects.toThrow();
    await expect(
      crossed.attest({ policy: OUTPUT_POLICY, evidence: OUTPUT_LOCATOR, claim: outputClaim }),
    ).rejects.toThrow();
  });
});

describe('cardanoMintEvidenceSchema', () => {
  it('parses the locator of a mint or a burn', () => {
    expect(cardanoMintEvidenceSchema.parse(LOCATOR)).toEqual(LOCATOR);
  });

  it('accepts the empty asset name and a name of the full 32 bytes', () => {
    for (const assetName of ['', 'cd'.repeat(32)]) {
      expect(cardanoMintEvidenceSchema.parse({ ...LOCATOR, assetName })).toEqual({
        ...LOCATOR,
        assetName,
      });
    }
  });

  it('rejects a malformed field', () => {
    const malformed = [
      { ...LOCATOR, txHash: TX_HASH.toUpperCase() },
      { ...LOCATOR, txHash: TX_HASH.slice(2) },
      { ...LOCATOR, policyId: POLICY_ID.toUpperCase() },
      { ...LOCATOR, policyId: POLICY_ID.slice(2) },
      { ...LOCATOR, policyId: 'ab'.repeat(32) },
      { ...LOCATOR, assetName: 'cdc' },
      { ...LOCATOR, assetName: 'cd'.repeat(33) },
      { ...LOCATOR, assetName: 'CDCD' },
      { ...LOCATOR, assetName: 'zz' },
    ];
    for (const locator of malformed) {
      expect(() => cardanoMintEvidenceSchema.parse(locator)).toThrow();
    }
  });

  it('requires every field, so the locator never leaves the asset name open', () => {
    expect(() => cardanoMintEvidenceSchema.parse({ txHash: TX_HASH })).toThrow();
    expect(() =>
      cardanoMintEvidenceSchema.parse({ txHash: TX_HASH, policyId: POLICY_ID }),
    ).toThrow();
    expect(() =>
      cardanoMintEvidenceSchema.parse({ policyId: POLICY_ID, assetName: ASSET_NAME }),
    ).toThrow();
  });

  it('rejects an extra key, so a client cannot shape the claim', () => {
    expect(() =>
      cardanoMintEvidenceSchema.parse({ ...LOCATOR, observation: MINT_OBSERVATION }),
    ).toThrow();
    expect(() => cardanoMintEvidenceSchema.parse({ ...LOCATOR, quantity: 700n })).toThrow();
    expect(() => cardanoMintEvidenceSchema.parse({ ...LOCATOR, outputIndex: 0 })).toThrow();
  });
});

describe('cardanoMintObservationSchema', () => {
  it('parses a mint and a burn', () => {
    expect(cardanoMintObservationSchema.parse(MINT_OBSERVATION)).toEqual(MINT_OBSERVATION);
    expect(cardanoMintObservationSchema.parse(BURN_OBSERVATION)).toEqual(BURN_OBSERVATION);
  });

  it('accepts a quantity up to 2^64-1 in either direction', () => {
    for (const quantity of [1n, -1n, MAX_QUANTITY, -MAX_QUANTITY]) {
      expect(cardanoMintObservationSchema.parse(withQuantity(quantity)).mint.quantity).toBe(
        quantity,
      );
    }
  });

  it('rejects a zero quantity', () => {
    expect(() => cardanoMintObservationSchema.parse(withQuantity(0n))).toThrow();
  });

  it('rejects a quantity beyond 2^64-1 in either direction', () => {
    expect(() => cardanoMintObservationSchema.parse(withQuantity(MAX_QUANTITY + 1n))).toThrow();
    expect(() => cardanoMintObservationSchema.parse(withQuantity(-MAX_QUANTITY - 1n))).toThrow();
  });

  it('rejects a quantity that is not a bigint', () => {
    for (const quantity of [700, '700', null, undefined]) {
      expect(() =>
        cardanoMintObservationSchema.parse({
          ...MINT_OBSERVATION,
          mint: { ...MINT_OBSERVATION.mint, quantity },
        }),
      ).toThrow();
    }
  });

  it('rejects a malformed asset or transaction hash', () => {
    const malformed = [
      { txHash: TX_HASH.toUpperCase() },
      { policyId: POLICY_ID.slice(2) },
      { policyId: 'ab'.repeat(32) },
      { assetName: 'cdc' },
      { assetName: 'cd'.repeat(33) },
      { assetName: 'CDCD' },
    ];
    for (const fields of malformed) {
      expect(() =>
        cardanoMintObservationSchema.parse({
          ...MINT_OBSERVATION,
          mint: { ...MINT_OBSERVATION.mint, ...fields },
        }),
      ).toThrow();
    }
  });

  it('rejects an unexpected field, so a reader cannot smuggle one in', () => {
    expect(() =>
      cardanoMintObservationSchema.parse({ ...MINT_OBSERVATION, extra: true }),
    ).toThrow();
    expect(() =>
      cardanoMintObservationSchema.parse({
        ...MINT_OBSERVATION,
        output: OUTPUT_OBSERVATION.output,
      }),
    ).toThrow();
    expect(() =>
      cardanoMintObservationSchema.parse({
        ...MINT_OBSERVATION,
        mint: { ...MINT_OBSERVATION.mint, outputIndex: 0 },
      }),
    ).toThrow();
  });

  it('rejects an output observation, and a read with no block height', () => {
    expect(() => cardanoMintObservationSchema.parse(OUTPUT_OBSERVATION)).toThrow();
    expect(() =>
      cardanoMintObservationSchema.parse({
        ...MINT_OBSERVATION,
        block: { ...MINT_OBSERVATION.block, blockNumber: 0 },
      }),
    ).toThrow();
  });
});

describe('the law-level schemas', () => {
  it('parse the locator of either variant', () => {
    expect(cardanoEvidenceSchema.parse(LOCATOR)).toEqual(LOCATOR);
    expect(cardanoEvidenceSchema.parse(OUTPUT_LOCATOR)).toEqual(OUTPUT_LOCATOR);
  });

  it('reject a locator that carries the fields of both variants', () => {
    expect(() => cardanoEvidenceSchema.parse({ ...OUTPUT_LOCATOR, ...LOCATOR })).toThrow();
    expect(() =>
      cardanoEvidenceSchema.parse({ ...LOCATOR, observation: MINT_OBSERVATION }),
    ).toThrow();
  });

  it('parse the observation of either variant', () => {
    expect(cardanoObservationSchema.parse(MINT_OBSERVATION)).toEqual(MINT_OBSERVATION);
    expect(cardanoObservationSchema.parse(BURN_OBSERVATION)).toEqual(BURN_OBSERVATION);
    expect(cardanoObservationSchema.parse(OUTPUT_OBSERVATION)).toEqual(OUTPUT_OBSERVATION);
  });

  it('reject an observation that carries the fields of both variants', () => {
    expect(() =>
      cardanoObservationSchema.parse({ ...OUTPUT_OBSERVATION, mint: MINT_OBSERVATION.mint }),
    ).toThrow();
  });
});
