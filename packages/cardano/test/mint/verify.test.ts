// Unit tests for the cardano@1 law's verify and claim derivation on the mint and
// burn variants (`@txpipe/thoth-cardano`, `@txpipe/thoth-cardano/attestor`): the
// honest observations, one rejection per check, the cross-variant rejections,
// and the derived-message pins.

import {
  type BurnPolicy,
  type CardanoPolicy,
  deriveCardanoClaim,
  type MintObservation,
  type MintObservedEvidence,
  type MintPolicy,
} from '@txpipe/thoth-cardano';
import { createCardanoDefinition } from '@txpipe/thoth-cardano/attestor';
import type { Claim } from '@txpipe/thoth-core/claim';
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
  BURN_SALT_TAG,
  bytesOfHex,
  expectedAssetNameHash,
  expectedPolicyHash,
  expectedPolicyIdField,
  expectedSalt,
  expectedSubjectHash,
  HOLDER,
  IDENTITY,
  LOCATOR,
  MINT_OBSERVATION,
  MINT_POLICY,
  MINT_SALT_TAG,
  OTHER_ASSET_NAME,
  OTHER_POLICY_ID,
  POLICY_ID,
  TX_HASH,
} from './fixtures.js';

const definition = createCardanoDefinition();

/** The largest quantity a mint entry can carry in either direction. */
const MAX_QUANTITY = 2n ** 64n - 1n;

type Sizes = { valueSlots: number; byteSlots: number };

/** The canonical policies' claim size: four numeric slots and two byte slots. */
const SIZES: Sizes = { valueSlots: 4, byteSlots: 2 };

const claimFor = (
  policy: MintPolicy | BurnPolicy = MINT_POLICY,
  observation: MintObservation = MINT_OBSERVATION,
  sizes: Sizes = SIZES,
): Claim<number, number> =>
  deriveCardanoClaim({ policy, observation, appId: APP_ID, holder: HOLDER, ...sizes });

/** The mint observation with another quantity. */
const withQuantity = (quantity: bigint): MintObservation => ({
  ...MINT_OBSERVATION,
  mint: { ...MINT_OBSERVATION.mint, quantity },
});

/** The same event for another asset: the locator and the observation agree on it. */
const eventOf = (
  asset: { policyId?: string; assetName?: string },
  quantity = 700n,
): { evidence: MintObservedEvidence; observation: MintObservation } => {
  const observation: MintObservation = {
    ...MINT_OBSERVATION,
    mint: { ...MINT_OBSERVATION.mint, ...asset, quantity },
  };
  return { evidence: { ...LOCATOR, ...asset, observation }, observation };
};

const verify = (options: {
  policy?: CardanoPolicy;
  evidence?: MintObservedEvidence;
  claim?: Claim<number, number>;
}): void =>
  definition.verify({
    policy: options.policy ?? MINT_POLICY,
    evidence: options.evidence ?? { ...LOCATOR, observation: MINT_OBSERVATION },
    claim: options.claim ?? claimFor(),
  });

const verifyBurn = (options: {
  policy?: CardanoPolicy;
  evidence?: MintObservedEvidence;
  claim?: Claim<number, number>;
}): void =>
  verify({
    policy: options.policy ?? BURN_POLICY,
    evidence: options.evidence ?? { ...LOCATOR, observation: BURN_OBSERVATION },
    claim: options.claim ?? claimFor(BURN_POLICY, BURN_OBSERVATION),
  });

/** The mint claim every field of which is written out from the fixed observation. */
const EXPECTED_MINT_CLAIM: Claim<number, number> = {
  version: 1n,
  appId: APP_ID,
  policyHash: expectedPolicyHash(MINT_POLICY),
  windowStart: 1_700_000_000n,
  windowEnd: 1_700_000_000n,
  subjectHash: expectedSubjectHash(IDENTITY),
  holder: HOLDER,
  salt: expectedSalt(MINT_SALT_TAG, IDENTITY),
  present: [true, true, true, true, true, true],
  values: [1_700_000_000n, 123_456n, 1000n, 700n],
  byteValues: [bytesOfHex(TX_HASH), expectedAssetNameHash(ASSET_NAME)],
};

/** The burn claim of the same event: another policy hash and salt, the same magnitude. */
const EXPECTED_BURN_CLAIM: Claim<number, number> = {
  ...EXPECTED_MINT_CLAIM,
  policyHash: expectedPolicyHash(BURN_POLICY),
  salt: expectedSalt(BURN_SALT_TAG, IDENTITY),
};

describe('deriveCardanoClaim, mint and burn', () => {
  it('derives the mint claim from the observation and the policy', () => {
    expect(claimFor()).toEqual(EXPECTED_MINT_CLAIM);
  });

  it('derives the burn claim, with the burned amount as a positive magnitude', () => {
    const claim = claimFor(BURN_POLICY, BURN_OBSERVATION);
    expect(claim).toEqual(EXPECTED_BURN_CLAIM);
    expect(claim.values[3]).toBe(700n);
  });

  it('gives the mint and the burn of one event the same subject and different salts', () => {
    const mint = claimFor();
    const burn = claimFor(BURN_POLICY, BURN_OBSERVATION);
    expect(burn.subjectHash).toEqual(mint.subjectHash);
    expect(burn.salt).not.toEqual(mint.salt);
    expect(burn.policyHash).not.toEqual(mint.policyHash);
    expect(claimToMessage(burn)).not.toEqual(claimToMessage(mint));
  });

  it('takes the window from the block time', () => {
    const observation = {
      ...MINT_OBSERVATION,
      block: { ...MINT_OBSERVATION.block, time: 1_800_000_000 },
    };
    const claim = claimFor(MINT_POLICY, observation);
    expect(claim.windowStart).toBe(1_800_000_000n);
    expect(claim.windowEnd).toBe(1_800_000_000n);
    expect(claim.values[0]).toBe(1_800_000_000n);
  });

  it('fills the policyId and blockHash byte slots', () => {
    const policy: MintPolicy = {
      ...MINT_POLICY,
      slots: [
        { slot: 0, name: 'blockTime' },
        { slot: 1, name: 'slot' },
        { slot: 2, name: 'blockNumber' },
        { slot: 3, name: 'minted' },
        { slot: 4, name: 'txHash' },
        { slot: 5, name: 'blockHash' },
        { slot: 6, name: 'policyId' },
        { slot: 7, name: 'assetNameHash' },
      ],
    };
    const sizes = { valueSlots: 4, byteSlots: 4 };
    const claim = claimFor(policy, MINT_OBSERVATION, sizes);
    expect(claim.values).toEqual([1_700_000_000n, 123_456n, 1000n, 700n]);
    expect(claim.byteValues).toEqual([
      bytesOfHex(TX_HASH),
      bytesOfHex(BLOCK_HASH),
      expectedPolicyIdField(POLICY_ID),
      expectedAssetNameHash(ASSET_NAME),
    ]);
    expect(claim.present).toEqual(Array.from({ length: 8 }, () => true));
    expect(() => verify({ policy, claim })).not.toThrow();
  });

  it('pads the policyId byte slot on the right, never on the left', () => {
    const policy: MintPolicy = { ...MINT_POLICY, slots: [{ slot: 1, name: 'policyId' }] };
    const claim = claimFor(policy, MINT_OBSERVATION, { valueSlots: 1, byteSlots: 1 });
    expect(Buffer.from(claim.byteValues[0] ?? []).toString('hex')).toBe(`${POLICY_ID}00000000`);
  });

  it('measures only the amount at V=1 and W=0', () => {
    const sizes = { valueSlots: 1, byteSlots: 0 };
    const mintPolicy: MintPolicy = { ...MINT_POLICY, slots: [{ slot: 0, name: 'minted' }] };
    const mint = claimFor(mintPolicy, MINT_OBSERVATION, sizes);
    expect(mint.values).toEqual([700n]);
    expect(mint.byteValues).toEqual([]);
    expect(mint.present).toEqual([true]);
    expect(() => verify({ policy: mintPolicy, claim: mint })).not.toThrow();

    const burnPolicy: BurnPolicy = { ...BURN_POLICY, slots: [{ slot: 0, name: 'burned' }] };
    const burn = claimFor(burnPolicy, BURN_OBSERVATION, sizes);
    expect(burn.values).toEqual([700n]);
    expect(burn.present).toEqual([true]);
    expect(() => verifyBurn({ policy: burnPolicy, claim: burn })).not.toThrow();
  });

  it('leaves an undeclared slot absent and zero', () => {
    const policy: MintPolicy = {
      ...MINT_POLICY,
      slots: [
        { slot: 1, name: 'minted' },
        { slot: 3, name: 'policyId' },
      ],
    };
    const claim = claimFor(policy, MINT_OBSERVATION, { valueSlots: 2, byteSlots: 2 });
    expect(claim.values).toEqual([0n, 700n]);
    expect(claim.byteValues).toEqual([new Uint8Array(32), expectedPolicyIdField(POLICY_ID)]);
    expect(claim.present).toEqual([false, true, false, true]);
  });

  it('carries the largest mint and the largest burn as a Uint<64>', () => {
    expect(claimFor(MINT_POLICY, withQuantity(MAX_QUANTITY)).values[3]).toBe(MAX_QUANTITY);
    expect(claimFor(BURN_POLICY, withQuantity(-MAX_QUANTITY)).values[3]).toBe(MAX_QUANTITY);
    expect(claimFor(MINT_POLICY, withQuantity(1n)).values[3]).toBe(1n);
    expect(claimFor(BURN_POLICY, withQuantity(-1n)).values[3]).toBe(1n);
  });

  it('refuses to derive a minted amount from a burn or from zero', () => {
    expect(() => claimFor(MINT_POLICY, BURN_OBSERVATION)).toThrow();
    expect(() => claimFor(MINT_POLICY, withQuantity(-1n))).toThrow();
    expect(() => claimFor(MINT_POLICY, withQuantity(0n))).toThrow();
  });

  it('refuses to derive a burned amount from a mint or from zero', () => {
    expect(() => claimFor(BURN_POLICY, MINT_OBSERVATION)).toThrow();
    expect(() => claimFor(BURN_POLICY, withQuantity(1n))).toThrow();
    expect(() => claimFor(BURN_POLICY, withQuantity(0n))).toThrow();
  });

  it('takes the asset name of a policy with no asset name from the observation', () => {
    for (const assetName of ['', '00', OTHER_ASSET_NAME]) {
      const { observation } = eventOf({ assetName });
      const claim = claimFor(ANY_NAME_MINT_POLICY, observation);
      expect(claim.byteValues[1]).toEqual(expectedAssetNameHash(assetName));
      expect(claim.subjectHash).toEqual(expectedSubjectHash({ ...IDENTITY, assetName }));
      expect(claim.salt).toEqual(expectedSalt(MINT_SALT_TAG, { ...IDENTITY, assetName }));
      expect(claim.policyHash).toEqual(expectedPolicyHash(ANY_NAME_MINT_POLICY));
    }
  });

  it('gives two assets minted in one transaction different subjects and salts', () => {
    const first = claimFor(ANY_NAME_MINT_POLICY, eventOf({ assetName: '' }).observation);
    const second = claimFor(ANY_NAME_MINT_POLICY, eventOf({ assetName: '00' }).observation);
    expect(second.subjectHash).not.toEqual(first.subjectHash);
    expect(second.salt).not.toEqual(first.salt);
  });

  it('refuses a policy slot outside its region or the claim', () => {
    const derive = (slots: MintPolicy['slots']) => () => claimFor({ ...MINT_POLICY, slots });
    expect(derive([{ slot: 4, name: 'minted' }])).toThrow(
      'policy fact minted at slot 4 targets a byte slot',
    );
    expect(derive([{ slot: 0, name: 'assetNameHash' }])).toThrow(
      'policy fact assetNameHash at slot 0 targets a numeric slot',
    );
    expect(derive([{ slot: 3, name: 'policyId' }])).toThrow(
      'policy fact policyId at slot 3 targets a numeric slot',
    );
    expect(derive([{ slot: 6, name: 'policyId' }])).toThrow("outside the claim's 6 slots");
    expect(derive([{ slot: -1, name: 'minted' }])).toThrow("outside the claim's 6 slots");
  });

  it('refuses an observation of another variant', () => {
    expect(() =>
      deriveCardanoClaim({
        policy: MINT_POLICY,
        observation: OUTPUT_OBSERVATION as never,
        appId: APP_ID,
        holder: HOLDER,
        ...SIZES,
      }),
    ).toThrow();
    expect(() =>
      deriveCardanoClaim({
        policy: OUTPUT_POLICY,
        observation: MINT_OBSERVATION as never,
        appId: APP_ID,
        holder: HOLDER,
        valueSlots: 5,
        byteSlots: 1,
      }),
    ).toThrow();
  });
});

describe('cardano verify, mint and burn', () => {
  it('accepts a mint that matches the locator, policy and proposal', () => {
    expect(() => verify({})).not.toThrow();
  });

  it('accepts a burn that matches the locator, policy and proposal', () => {
    expect(() => verifyBurn({})).not.toThrow();
  });

  it('rejects a missing observation', () => {
    expect(() => verify({ evidence: { ...LOCATOR } })).toThrow('observation missing');
    expect(() => verifyBurn({ evidence: { ...LOCATOR } })).toThrow('observation missing');
  });

  it('rejects an observation whose txHash differs from the locator', () => {
    expect(() =>
      verify({ evidence: { ...LOCATOR, txHash: BLOCK_HASH, observation: MINT_OBSERVATION } }),
    ).toThrow('txHash does not match the locator');
  });

  it('rejects an observation whose assetName differs from the locator', () => {
    // The policy takes any name, so only the locator can reject this read.
    const { observation } = eventOf({ assetName: OTHER_ASSET_NAME });
    expect(() =>
      verify({
        policy: ANY_NAME_MINT_POLICY,
        evidence: { ...LOCATOR, observation },
        claim: claimFor(ANY_NAME_MINT_POLICY, observation),
      }),
    ).toThrow('assetName does not match the locator');
  });

  it('rejects an observation whose assetName extends the locator with a zero byte', () => {
    const { observation } = eventOf({ assetName: `${ASSET_NAME}00` });
    expect(() =>
      verify({
        policy: ANY_NAME_MINT_POLICY,
        evidence: { ...LOCATOR, observation },
        claim: claimFor(ANY_NAME_MINT_POLICY, observation),
      }),
    ).toThrow('assetName does not match the locator');
  });

  it('rejects an observation whose policyId differs from the locator', () => {
    const { observation } = eventOf({ policyId: OTHER_POLICY_ID });
    expect(() => verify({ evidence: { ...LOCATOR, observation } })).toThrow(
      /policyId does not match the locator|not the policy asset/,
    );
    expect(() =>
      verify({
        evidence: { ...LOCATOR, policyId: OTHER_POLICY_ID, observation: MINT_OBSERVATION },
      }),
    ).toThrow(/policyId does not match the locator|not the policy asset/);
  });

  // In the rejections below the locator and the observation agree, so only the
  // policy can refuse the event. The proposal is the honest claim of the fixed
  // event: the check runs before any claim is derived.
  it('rejects a mint under another policy id, even when the locator names it', () => {
    const { evidence } = eventOf({ policyId: OTHER_POLICY_ID });
    expect(() => verify({ evidence })).toThrow('not the policy asset');
    expect(() => verify({ policy: ANY_NAME_MINT_POLICY, evidence })).toThrow(
      'not the policy asset',
    );
    const burned = eventOf({ policyId: OTHER_POLICY_ID }, -700n);
    expect(() => verifyBurn({ evidence: burned.evidence })).toThrow('not the policy asset');
  });

  it('rejects another asset name when the policy pins one', () => {
    for (const assetName of [OTHER_ASSET_NAME, '', `${ASSET_NAME}00`, ASSET_NAME.slice(2)]) {
      expect(() => verify({ evidence: eventOf({ assetName }).evidence })).toThrow(
        'not the policy asset',
      );
      expect(() => verifyBurn({ evidence: eventOf({ assetName }, -700n).evidence })).toThrow(
        'not the policy asset',
      );
    }
  });

  it('accepts any asset name when the policy pins none', () => {
    for (const assetName of [ASSET_NAME, OTHER_ASSET_NAME, '', '00', 'cd'.repeat(32)]) {
      const { evidence, observation } = eventOf({ assetName });
      expect(() =>
        verify({
          policy: ANY_NAME_MINT_POLICY,
          evidence,
          claim: claimFor(ANY_NAME_MINT_POLICY, observation),
        }),
      ).not.toThrow();
      const burned = eventOf({ assetName }, -700n);
      expect(() =>
        verifyBurn({
          policy: ANY_NAME_BURN_POLICY,
          evidence: burned.evidence,
          claim: claimFor(ANY_NAME_BURN_POLICY, burned.observation),
        }),
      ).not.toThrow();
    }
  });

  it('accepts only the empty asset name when the policy pins the empty name', () => {
    const policy: MintPolicy = { ...MINT_POLICY, asset: { policyId: POLICY_ID, assetName: '' } };
    const empty = eventOf({ assetName: '' });
    expect(() =>
      verify({ policy, evidence: empty.evidence, claim: claimFor(policy, empty.observation) }),
    ).not.toThrow();
    for (const assetName of ['00', ASSET_NAME]) {
      const { evidence } = eventOf({ assetName });
      expect(() =>
        verify({ policy, evidence, claim: claimFor(policy, empty.observation) }),
      ).toThrow('not the policy asset');
    }
  });

  it('rejects a burn under a mint policy', () => {
    for (const quantity of [-700n, -1n, -MAX_QUANTITY]) {
      expect(() =>
        verify({ evidence: { ...LOCATOR, observation: withQuantity(quantity) } }),
      ).toThrow('not a mint');
    }
  });

  it('rejects a mint under a burn policy', () => {
    for (const quantity of [700n, 1n, MAX_QUANTITY]) {
      expect(() =>
        verifyBurn({ evidence: { ...LOCATOR, observation: withQuantity(quantity) } }),
      ).toThrow('not a burn');
    }
  });

  it('rejects a zero quantity under either policy', () => {
    const evidence = { ...LOCATOR, observation: withQuantity(0n) };
    expect(() => verify({ evidence })).toThrow('not a mint');
    expect(() => verifyBurn({ evidence })).toThrow('not a burn');
  });

  it('rejects a burn proposed as a mint of the same magnitude', () => {
    // The proposal claims `minted = 700`; the read saw a burn of 700.
    expect(() =>
      verify({ evidence: { ...LOCATOR, observation: BURN_OBSERVATION }, claim: claimFor() }),
    ).toThrow('not a mint');
  });

  it('rejects another network magic', () => {
    const observation = { ...MINT_OBSERVATION, networkMagic: 1 };
    expect(() => verify({ evidence: { ...LOCATOR, observation } })).toThrow('network magic');
    const burned = { ...BURN_OBSERVATION, networkMagic: 1 };
    expect(() => verifyBurn({ evidence: { ...LOCATOR, observation: burned } })).toThrow(
      'network magic',
    );
  });

  it('rejects a block that is not deep enough', () => {
    const observation = { ...MINT_OBSERVATION, tipBlockNumber: 1002 };
    expect(() => verify({ evidence: { ...LOCATOR, observation } })).toThrow('need 3');
    const burned = { ...BURN_OBSERVATION, tipBlockNumber: 1002 };
    expect(() => verifyBurn({ evidence: { ...LOCATOR, observation: burned } })).toThrow('need 3');
  });

  it('rejects a block above the tip', () => {
    const observation = { ...MINT_OBSERVATION, tipBlockNumber: 999 };
    expect(() => verify({ evidence: { ...LOCATOR, observation } })).toThrow('need 3');
  });

  it('accepts a block at the tip when the confirmation depth is zero', () => {
    const policy: MintPolicy = { ...MINT_POLICY, confirmationDepth: 0 };
    const observation: MintObservation = {
      ...MINT_OBSERVATION,
      tipBlockNumber: MINT_OBSERVATION.block.blockNumber,
    };
    expect(() =>
      verify({
        policy,
        evidence: { ...LOCATOR, observation },
        claim: claimFor(policy, observation),
      }),
    ).not.toThrow();
  });

  it('rejects a window that is not the block time', () => {
    const base = claimFor();
    expect(() => verify({ claim: { ...base, windowStart: 1n } })).toThrow('claim window');
    expect(() => verify({ claim: { ...base, windowEnd: 1n } })).toThrow('claim window');
    const burn = claimFor(BURN_POLICY, BURN_OBSERVATION);
    expect(() => verifyBurn({ claim: { ...burn, windowEnd: burn.windowEnd + 1n } })).toThrow(
      'claim window',
    );
  });

  it('rejects a claim whose policyHash does not match the policy', () => {
    const base = claimFor();
    expect(() => verify({ claim: { ...base, policyHash: new Uint8Array(32) } })).toThrow(
      'policyHash',
    );
    expect(() =>
      verify({ claim: { ...base, policyHash: expectedPolicyHash(BURN_POLICY) } }),
    ).toThrow('policyHash');
    expect(() =>
      verify({ claim: { ...base, policyHash: expectedPolicyHash(ANY_NAME_MINT_POLICY) } }),
    ).toThrow('policyHash');
  });

  it('rejects a claim whose version is not 1', () => {
    expect(() => verify({ claim: { ...claimFor(), version: 2n } })).toThrow('version');
  });

  it('rejects another subject hash', () => {
    const base = claimFor();
    expect(() => verify({ claim: { ...base, subjectHash: new Uint8Array(32) } })).toThrow(
      'subjectHash',
    );
    const otherBlock = expectedSubjectHash({ ...IDENTITY, blockHash: 'ef'.repeat(32) });
    expect(() => verify({ claim: { ...base, subjectHash: otherBlock } })).toThrow('subjectHash');
  });

  it('rejects another salt', () => {
    const base = claimFor();
    expect(() => verify({ claim: { ...base, salt: new Uint8Array(32) } })).toThrow('salt');
  });

  it("rejects the other variant's salt for the same event", () => {
    const mint = claimFor();
    const burn = claimFor(BURN_POLICY, BURN_OBSERVATION);
    expect(() =>
      verify({ claim: { ...mint, salt: expectedSalt(BURN_SALT_TAG, IDENTITY) } }),
    ).toThrow('salt');
    expect(() =>
      verifyBurn({ claim: { ...burn, salt: expectedSalt(MINT_SALT_TAG, IDENTITY) } }),
    ).toThrow('salt');
  });

  it('rejects another value', () => {
    const base = claimFor();
    const values = base.values.map((value, index) => (index === 3 ? value + 1n : value));
    expect(() => verify({ claim: { ...base, values } })).toThrow('values do not match');
    const burn = claimFor(BURN_POLICY, BURN_OBSERVATION);
    const burned = burn.values.map((value, index) => (index === 3 ? value - 1n : value));
    expect(() => verifyBurn({ claim: { ...burn, values: burned } })).toThrow('values do not match');
  });

  it('rejects another byte value', () => {
    const base = claimFor();
    const flipFirstByteOf = (target: number) =>
      base.byteValues.map((value, slot) =>
        slot === target ? value.map((byte, index) => (index === 0 ? byte ^ 0xff : byte)) : value,
      );
    expect(() => verify({ claim: { ...base, byteValues: flipFirstByteOf(0) } })).toThrow(
      'byte values do not match',
    );
    expect(() => verify({ claim: { ...base, byteValues: flipFirstByteOf(1) } })).toThrow(
      'byte values do not match',
    );
  });

  it('rejects the hash of another asset name in the assetNameHash slot', () => {
    const base = claimFor();
    const byteValues = [bytesOfHex(TX_HASH), expectedAssetNameHash(OTHER_ASSET_NAME)];
    expect(() => verify({ claim: { ...base, byteValues } })).toThrow('byte values do not match');
  });

  it('rejects another present flag', () => {
    const base = claimFor();
    const present = base.present.map((flag, index) => (index === 3 ? false : flag));
    expect(() => verify({ claim: { ...base, present } })).toThrow('present flags do not match');
  });

  it('rejects a policy slot outside its region or the claim', () => {
    const mint = (slots: MintPolicy['slots']): MintPolicy => ({ ...MINT_POLICY, slots });
    expect(() => verify({ policy: mint([{ slot: 4, name: 'minted' }]) })).toThrow(
      'policy fact minted at slot 4 targets a byte slot',
    );
    expect(() => verify({ policy: mint([{ slot: 0, name: 'txHash' }]) })).toThrow(
      'policy fact txHash at slot 0 targets a numeric slot',
    );
    expect(() => verify({ policy: mint([{ slot: 6, name: 'txHash' }]) })).toThrow(
      "outside the claim's 6 slots",
    );
  });
});

describe('cardano verify, across variants', () => {
  const outputEvidence = { ...OUTPUT_LOCATOR, observation: OUTPUT_OBSERVATION };
  const outputClaim = deriveCardanoClaim({
    policy: OUTPUT_POLICY,
    observation: OUTPUT_OBSERVATION,
    appId: APP_ID,
    holder: HOLDER,
    valueSlots: 5,
    byteSlots: 1,
  });

  it('still accepts the output variant', () => {
    expect(() =>
      definition.verify({ policy: OUTPUT_POLICY, evidence: outputEvidence, claim: outputClaim }),
    ).not.toThrow();
  });

  it('rejects output evidence under a mint or burn policy', () => {
    for (const policy of [MINT_POLICY, BURN_POLICY, ANY_NAME_MINT_POLICY]) {
      expect(() =>
        definition.verify({ policy, evidence: outputEvidence as never, claim: claimFor() }),
      ).toThrow();
      expect(() =>
        definition.verify({ policy, evidence: outputEvidence as never, claim: outputClaim }),
      ).toThrow();
    }
  });

  it('rejects mint evidence under an output policy', () => {
    const evidence = { ...LOCATOR, observation: MINT_OBSERVATION } as never;
    expect(() =>
      definition.verify({ policy: OUTPUT_POLICY, evidence, claim: outputClaim }),
    ).toThrow();
    expect(() =>
      definition.verify({ policy: OUTPUT_POLICY, evidence, claim: claimFor() }),
    ).toThrow();
  });

  it('rejects a mint locator that carries an output observation', () => {
    const evidence = { ...LOCATOR, observation: OUTPUT_OBSERVATION } as never;
    expect(() => verify({ evidence })).toThrow();
    expect(() => verifyBurn({ evidence })).toThrow();
  });

  it('rejects an output locator that carries a mint observation', () => {
    const evidence = { ...OUTPUT_LOCATOR, observation: MINT_OBSERVATION } as never;
    expect(() =>
      definition.verify({ policy: OUTPUT_POLICY, evidence, claim: outputClaim }),
    ).toThrow();
    expect(() => verify({ evidence })).toThrow();
  });

  it('rejects a mint claim under the burn policy for the same event', () => {
    expect(() => verifyBurn({ claim: claimFor(MINT_POLICY, MINT_OBSERVATION) })).toThrow(
      /policyHash|salt/,
    );
  });

  it('rejects a burn claim under the mint policy for the same event', () => {
    expect(() => verify({ claim: claimFor(BURN_POLICY, BURN_OBSERVATION) })).toThrow(
      /policyHash|salt/,
    );
  });
});

describe('the derived messages', () => {
  it('pins the mint message derived from the fixed observation', () => {
    expect(claimToMessage(claimFor()).join(',')).toBe(
      '1,4,2,405955282143757858949991291428533665860882521503750158203143680426525766925,203,331696088961062018140437717472803902704679643573449532404696204189334485947,187',
    );
  });

  it('pins the burn message derived from the fixed observation', () => {
    expect(claimToMessage(claimFor(BURN_POLICY, BURN_OBSERVATION)).join(',')).toBe(
      '1,4,2,349228949094982287112343509194369899087799507697756060030930209269423117258,41,331696088961062018140437717472803902704679643573449532404696204189334485947,187',
    );
  });

  it('derives the pinned messages from the claims written out field by field', () => {
    expect(claimToMessage(claimFor())).toEqual(claimToMessage(EXPECTED_MINT_CLAIM));
    expect(claimToMessage(claimFor(BURN_POLICY, BURN_OBSERVATION))).toEqual(
      claimToMessage(EXPECTED_BURN_CLAIM),
    );
  });
});
