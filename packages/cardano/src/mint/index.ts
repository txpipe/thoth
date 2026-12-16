// The mint and burn variants of cardano@1: one native-asset mint or burn from
// a transaction's mint field, parameterized by direction. Checks live in ./verify.ts.

import type { Claim } from '@txpipe/thoth-core/claim';
import { CLAIM_VERSION } from '@txpipe/thoth-core/claim';
import type { CanonicalValue } from '@txpipe/thoth-core/claim-context';
import { subjectHashOf } from '@txpipe/thoth-core/claim-context';
import { z } from 'zod';
import {
  bytes32OfHex,
  bytes32OfPolicyId,
  bytes32OfText,
  bytes32OfUint32,
  cardanoAssetNameHashOf,
  HEX_56,
  HEX_64,
  HEX_ASSET_NAME,
} from '../bytes.js';
import {
  assertPolicySlotsInRange,
  CARDANO_NETWORKS,
  type CardanoPolicyBase,
  checkNetworkMagic,
  checkSlotIndicesDistinct,
  checkSlotNamesDistinct,
  hashParsedCardanoPolicy,
  isCardanoByteFact,
  MAX_NETWORK_MAGIC,
  slotIndexSchema,
} from '../policy.js';

/** The largest uint64, the bound of a minted or burned asset magnitude. */
const MAX_UINT64 = 2n ** 64n - 1n;

/** The numeric facts the mint variant measures. */
const MINT_NUMERIC_FACTS = ['blockTime', 'slot', 'blockNumber', 'minted'] as const;

/** The numeric facts the burn variant measures. */
const BURN_NUMERIC_FACTS = ['blockTime', 'slot', 'blockNumber', 'burned'] as const;

/** The byte facts both mint and burn variants measure. */
const MINT_BYTE_FACTS = ['txHash', 'blockHash', 'policyId', 'assetNameHash'] as const;

/** The facts a mint policy can measure. */
const MINT_FACTS = [...MINT_NUMERIC_FACTS, ...MINT_BYTE_FACTS] as const;

/** The facts a burn policy can measure. */
const BURN_FACTS = [...BURN_NUMERIC_FACTS, ...MINT_BYTE_FACTS] as const;

/** One measurable fact of a mint event. */
export type MintFact = (typeof MINT_FACTS)[number];

/** One measurable fact of a burn event. */
export type BurnFact = (typeof BURN_FACTS)[number];

/** One byte fact of a mint or burn event. */
type MintByteFact = (typeof MINT_BYTE_FACTS)[number];

/** One claim-slot binding for a mint policy. */
export type MintSlot = {
  /** Index into the claim's value slots: numeric `0..V-1`, byte `V..V+W-1`. */
  slot: number;
  /** The mint fact to measure into `slot`. */
  name: MintFact;
};

/** One claim-slot binding for a burn policy. */
export type BurnSlot = {
  /** Index into the claim's value slots: numeric `0..V-1`, byte `V..V+W-1`. */
  slot: number;
  /** The burn fact to measure into `slot`. */
  name: BurnFact;
};

/** The native-asset pin of a mint or burn policy. */
export type MintAssetPin = {
  /** The minting policy id, 56 lowercase hex characters (28 bytes). */
  policyId: string;
  /**
   * Optional asset name, 0 to 64 even-length lowercase hex characters (0 to 32
   * bytes). Omit to qualify any token under `policyId`; set to `""` to pin
   * Cardano's empty asset name.
   */
  assetName?: string;
};

/** Runtime validator for {@link MintAssetPin}. */
const mintAssetPinSchema = z.strictObject({
  policyId: z.string().regex(HEX_56, 'expected 56 lowercase hex characters'),
  assetName: z
    .string()
    .regex(HEX_ASSET_NAME, 'expected 0 to 64 even-length lowercase hex characters')
    .optional(),
});

/**
 * A net positive native-asset mint under a watched minting policy. The `slots`
 * list says which claim slot each measured fact fills; the policy hash commits
 * to it, so every attestor fills the same slots.
 */
export type MintPolicy = CardanoPolicyBase & {
  kind: 'mint';
  /** The minting policy id (and optional asset name) this policy watches. */
  asset: MintAssetPin;
  slots: readonly MintSlot[];
};

/**
 * A net negative native-asset burn under a watched minting policy. The `slots`
 * list says which claim slot each measured fact fills; the policy hash commits
 * to it, so every attestor fills the same slots.
 */
export type BurnPolicy = CardanoPolicyBase & {
  kind: 'burn';
  /** The minting policy id (and optional asset name) this policy watches. */
  asset: MintAssetPin;
  slots: readonly BurnSlot[];
};

/** Build the strict policy schema for either direction (`mint` or `burn`). */
const makeMintPolicySchema = <
  Kind extends 'mint' | 'burn',
  const Facts extends readonly [string, ...string[]],
>(
  kind: Kind,
  facts: Facts,
) =>
  z
    .strictObject({
      network: z.enum(CARDANO_NETWORKS),
      networkMagic: z.number().int().min(1).max(MAX_NETWORK_MAGIC),
      confirmationDepth: z.number().int().nonnegative(),
      kind: z.literal(kind),
      asset: mintAssetPinSchema,
      slots: z
        .array(
          z.strictObject({
            slot: slotIndexSchema,
            name: z.enum(facts),
          }),
        )
        .min(1)
        .max(facts.length)
        .superRefine((slots, context) => {
          checkSlotIndicesDistinct(slots, context);
          checkSlotNamesDistinct(slots, context);
        }),
    })
    .superRefine((policy, context) => {
      checkNetworkMagic(policy, context);
    })
    .transform((policy) => ({
      ...policy,
      // Omit an undefined assetName key so canonical JSON hashing stays stable
      // whether a caller leaves the key out or passes `assetName: undefined`.
      asset:
        policy.asset.assetName === undefined
          ? { policyId: policy.asset.policyId }
          : { policyId: policy.asset.policyId, assetName: policy.asset.assetName },
      // Sorted by index, so the policy hash is the same whatever order the
      // author wrote the entries in.
      slots: [...policy.slots].sort((a, b) => a.slot - b.slot),
    }));

/** Runtime validator for {@link MintPolicy}. */
export const cardanoMintPolicySchema = makeMintPolicySchema('mint', MINT_FACTS);

/** Runtime validator for {@link BurnPolicy}. */
export const cardanoBurnPolicySchema = makeMintPolicySchema('burn', BURN_FACTS);

/**
 * Hash a mint or burn policy under the `cardano@1` law and the claim wire
 * version. Policies that parse the same hash the same.
 *
 * @throws `ZodError` if the policy fails its variant schema.
 */
export const cardanoMintPolicyHashOf = (policy: MintPolicy | BurnPolicy): Uint8Array => {
  const parsed =
    policy.kind === 'mint'
      ? cardanoMintPolicySchema.parse(policy)
      : cardanoBurnPolicySchema.parse(policy);
  return hashParsedCardanoPolicy(parsed as CanonicalValue);
};

/** Points at one native-asset entry in a Cardano transaction's `mint` field. */
export interface MintLocator {
  /** Transaction hash, 64 lowercase hex characters. */
  txHash: string;
  /** Minting policy id, 56 lowercase hex characters (28 bytes). */
  policyId: string;
  /** Asset name, 0–64 even lowercase hex characters (0–32 bytes). */
  assetName: string;
}

/**
 * Runtime validator for {@link MintLocator}. Strict, so a client cannot add an
 * `observation` key and try to shape the claim.
 */
export const cardanoMintEvidenceSchema: z.ZodType<MintLocator> = z.strictObject({
  txHash: z.string().regex(HEX_64, 'expected 64 lowercase hex characters'),
  policyId: z.string().regex(HEX_56, 'expected 56 lowercase hex characters'),
  assetName: z
    .string()
    .regex(HEX_ASSET_NAME, 'expected 0 to 64 even-length lowercase hex characters'),
});

/** One native-asset mint or burn and the block it landed in, as the attestor read them. */
export interface MintObservation {
  /** The network magic of the node the attestor read. */
  networkMagic: number;
  /** The node's tip height at read time. */
  tipBlockNumber: number;
  block: {
    /** The block hash, 64 lowercase hex characters. */
    hash: string;
    /** The block's absolute slot. */
    slot: number;
    /** The block's height. */
    blockNumber: number;
    /** The block's Unix time in seconds. */
    time: number;
  };
  mint: {
    /** The transaction hash, 64 lowercase hex characters. */
    txHash: string;
    /** The minting policy id, 56 lowercase hex characters (28 bytes). */
    policyId: string;
    /** The asset name, 0–64 even lowercase hex characters (0–32 bytes). */
    assetName: string;
    /** Non-zero signed net quantity, bounded by `-(2^64 - 1)` to `2^64 - 1`. */
    quantity: bigint;
  };
}

/**
 * Runtime validator for {@link MintObservation}. Strict, so a reader that
 * returns an unexpected field fails instead of silently dropping it.
 */
export const cardanoMintObservationSchema: z.ZodType<MintObservation> = z.strictObject({
  networkMagic: z.number().int().min(0).max(MAX_NETWORK_MAGIC),
  tipBlockNumber: z.number().int().nonnegative(),
  block: z.strictObject({
    hash: z.string().regex(HEX_64, 'expected 64 lowercase hex characters'),
    // No transaction lives in the genesis block, so a zero slot or height is a
    // field the reader left unset; as a height it would pass any depth check.
    slot: z.number().int().positive(),
    blockNumber: z.number().int().positive(),
    time: z.number().int().nonnegative(),
  }),
  mint: z.strictObject({
    txHash: z.string().regex(HEX_64, 'expected 64 lowercase hex characters'),
    policyId: z.string().regex(HEX_56, 'expected 56 lowercase hex characters'),
    assetName: z
      .string()
      .regex(HEX_ASSET_NAME, 'expected 0 to 64 even-length lowercase hex characters'),
    quantity: z
      .bigint()
      .min(-MAX_UINT64)
      .max(MAX_UINT64)
      .refine((value) => value !== 0n, { message: 'mint quantity must be non-zero' }),
  }),
});

/**
 * The locator plus the observation the attestor read, what `verify` judges.
 * `observation` is optional so a direct `verify` call cannot skip the
 * missing-observation check.
 */
export type MintObservedEvidence = MintLocator & {
  observation?: MintObservation;
};

/** The raw fields of one mint or burn event the subject commits to. */
export interface MintSubjectInput {
  /** The network magic of the chain the event belongs to. */
  networkMagic: number;
  /** The transaction hash, 64 lowercase hex characters. */
  txHash: string;
  /** The minting policy id, 56 lowercase hex characters (28 bytes). */
  policyId: string;
  /** The asset name, 0–64 even lowercase hex characters (0–32 bytes). */
  assetName: string;
  /** The block hash, 64 lowercase hex characters. */
  blockHash: string;
}

/**
 * The subject of one observed mint or burn as 32-byte fields, in the order the
 * circuit struct declares them. An app passes these fields as private input
 * and recomputes the hash in-circuit.
 */
export interface MintSubject {
  /** The network magic as a 32-byte big-endian uint32, right-aligned. */
  networkMagic: Uint8Array;
  /** The 32 bytes of the transaction hash. */
  txHash: Uint8Array;
  /** The 28-byte minting policy id, left-aligned and zero-padded to 32 bytes. */
  policyId: Uint8Array;
  /** The 32-byte circuit hash of the asset name's exact raw bytes. */
  assetNameHash: Uint8Array;
  /** The 32 bytes of the block hash. */
  blockHash: Uint8Array;
}

/**
 * Build the subject fields of one observed mint or burn, in the order the
 * circuit's subject struct declares them.
 *
 * @throws if the network magic is not a uint32, a hash is not 64 lowercase hex
 *   characters, the policy id is not 56 lowercase hex characters, or the asset
 *   name is not 0 to 64 even-length lowercase hex characters.
 */
export const cardanoMintSubjectOf = (input: MintSubjectInput): MintSubject => ({
  networkMagic: bytes32OfUint32(input.networkMagic),
  txHash: bytes32OfHex(input.txHash),
  policyId: bytes32OfPolicyId(input.policyId),
  assetNameHash: cardanoAssetNameHashOf(input.assetName),
  blockHash: bytes32OfHex(input.blockHash),
});

/**
 * Hash the event's identity: the network magic, the transaction hash, the
 * policy id, the asset-name hash and the block hash.
 *
 * The result equals the circuit's `persistentHash` of the subject struct with
 * these fields in declaration order, so an app can recompute it in-circuit.
 *
 * @throws if any identity field is malformed.
 */
export const cardanoMintSubjectHashOf = (input: MintSubjectInput): Uint8Array => {
  const subject = cardanoMintSubjectOf(input);
  return subjectHashOf([
    subject.networkMagic,
    subject.txHash,
    subject.policyId,
    subject.assetNameHash,
    subject.blockHash,
  ]);
};

/** Domain tags keeping mint and burn salts apart from each other and other hashes. */
const MINT_SALT_TAG = 'thoth:cardano-mint-salt:v1';
const BURN_SALT_TAG = 'thoth:cardano-burn-salt:v1';

const mintVariantSaltOf = (
  tag: string,
  networkMagic: number,
  txHash: string,
  policyId: string,
  assetName: string,
): Uint8Array =>
  subjectHashOf([
    bytes32OfText(tag),
    bytes32OfUint32(networkMagic),
    bytes32OfHex(txHash),
    bytes32OfPolicyId(policyId),
    cardanoAssetNameHashOf(assetName),
  ]);

/**
 * Derive the salt of one observed mint: a tagged hash of the network magic,
 * the transaction hash, the policy id and the asset-name hash.
 *
 * @throws if any identity field is malformed.
 */
export const cardanoMintSaltOf = (
  networkMagic: number,
  txHash: string,
  policyId: string,
  assetName: string,
): Uint8Array => mintVariantSaltOf(MINT_SALT_TAG, networkMagic, txHash, policyId, assetName);

/**
 * Derive the salt of one observed burn: a tagged hash of the network magic,
 * the transaction hash, the policy id and the asset-name hash.
 *
 * @throws if any identity field is malformed.
 */
export const cardanoBurnSaltOf = (
  networkMagic: number,
  txHash: string,
  policyId: string,
  assetName: string,
): Uint8Array => mintVariantSaltOf(BURN_SALT_TAG, networkMagic, txHash, policyId, assetName);

/**
 * Extract the positive `Uint<64>` magnitude matching the policy's direction.
 *
 * @throws if the quantity does not match the policy's sign or exceeds `2^64 - 1`.
 */
export const mintAmountOf = (kind: 'mint' | 'burn', quantity: bigint): bigint => {
  if (kind === 'mint') {
    if (quantity <= 0n) {
      throw new Error('observation quantity is not a mint');
    }
    if (quantity > MAX_UINT64) {
      throw new Error(`mint quantity ${quantity} exceeds Uint<64>`);
    }
    return quantity;
  }
  if (quantity >= 0n) {
    throw new Error('observation quantity is not a burn');
  }
  const magnitude = -quantity;
  if (magnitude > MAX_UINT64) {
    throw new Error(`burn quantity ${magnitude} exceeds Uint<64>`);
  }
  return magnitude;
};

/**
 * Derive the claim of one observed mint or burn. `appId`, `holder` and the
 * slot counts come from the proposal; every other field comes from the
 * observation and the policy, never from the proposal.
 *
 * @throws if a policy slot is out of range or in the wrong region for its
 *   fact's type, or if the observation's quantity does not match the policy's
 *   direction.
 */
export const deriveMintClaim = (options: {
  policy: MintPolicy | BurnPolicy;
  observation: MintObservation;
  /** 32 bytes, from the proposal. */
  appId: Uint8Array;
  /** 32 bytes, from the proposal. */
  holder: Uint8Array;
  /** The contract's numeric value count, from the proposal's `values.length`. */
  valueSlots: number;
  /** The contract's byte value count, from the proposal's `byteValues.length`. */
  byteSlots: number;
}): Claim<number, number> => {
  const { policy, observation, appId, holder, valueSlots, byteSlots } = options;
  const { block, mint } = observation;
  assertPolicySlotsInRange(policy.slots, valueSlots, byteSlots);
  const amount = mintAmountOf(policy.kind, mint.quantity);

  const present = Array.from({ length: valueSlots + byteSlots }, () => false);
  const values = Array.from({ length: valueSlots }, () => 0n);
  const byteValues: Uint8Array[] = Array.from({ length: byteSlots }, () => new Uint8Array(32));

  const policyIdBytes = bytes32OfPolicyId(mint.policyId);
  const assetNameHash = cardanoAssetNameHashOf(mint.assetName);

  const numericFactValues: Record<
    'blockTime' | 'slot' | 'blockNumber' | 'minted' | 'burned',
    number | bigint
  > = {
    blockTime: block.time,
    slot: block.slot,
    blockNumber: block.blockNumber,
    minted: amount,
    burned: amount,
  };
  const byteFactValues: Record<MintByteFact, Uint8Array> = {
    txHash: bytes32OfHex(mint.txHash),
    blockHash: bytes32OfHex(block.hash),
    policyId: policyIdBytes,
    assetNameHash,
  };

  for (const { slot, name } of policy.slots) {
    if (isCardanoByteFact(name)) {
      byteValues[slot - valueSlots] = byteFactValues[name as MintByteFact];
    } else {
      values[slot] = BigInt(numericFactValues[name]);
    }
    present[slot] = true;
  }

  return {
    version: CLAIM_VERSION,
    appId,
    policyHash: cardanoMintPolicyHashOf(policy),
    windowStart: BigInt(block.time),
    windowEnd: BigInt(block.time),
    subjectHash: cardanoMintSubjectHashOf({
      networkMagic: observation.networkMagic,
      txHash: mint.txHash,
      policyId: mint.policyId,
      assetName: mint.assetName,
      blockHash: block.hash,
    }),
    holder,
    salt:
      policy.kind === 'mint'
        ? cardanoMintSaltOf(observation.networkMagic, mint.txHash, mint.policyId, mint.assetName)
        : cardanoBurnSaltOf(observation.networkMagic, mint.txHash, mint.policyId, mint.assetName),
    present,
    values,
    byteValues,
  };
};
