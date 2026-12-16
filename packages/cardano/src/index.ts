// The cardano@1 chain-event kind: the policy union, policy hash and claim
// schema shared by every variant. Variants live under ./output/ and ./mint/.

import type { AttestationInput } from '@txpipe/thoth-core';
import type { Claim, ClaimInput, FlatMessage } from '@txpipe/thoth-core/claim';
import { claimSchema } from '@txpipe/thoth-core/claim';
import { z } from 'zod';
import { cardanoAddressHashOf, cardanoAssetNameHashOf } from './bytes.js';
import { CARDANO_LIMITS } from './limits.js';
import {
  type BurnFact,
  type BurnPolicy,
  type BurnSlot,
  cardanoBurnPolicySchema,
  cardanoBurnSaltOf,
  cardanoMintEvidenceSchema,
  cardanoMintObservationSchema,
  cardanoMintPolicyHashOf,
  cardanoMintPolicySchema,
  cardanoMintSaltOf,
  cardanoMintSubjectHashOf,
  cardanoMintSubjectOf,
  deriveMintClaim,
  type MintAssetPin,
  type MintFact,
  type MintLocator,
  type MintObservation,
  type MintObservedEvidence,
  type MintPolicy,
  type MintSlot,
  type MintSubject,
  type MintSubjectInput,
} from './mint/index.js';
import {
  type AssetClass,
  cardanoOutputEvidenceSchema,
  cardanoOutputObservationSchema,
  cardanoOutputPolicyHashOf,
  cardanoOutputPolicySchema,
  cardanoOutputSaltOf,
  cardanoOutputSubjectHashOf,
  cardanoOutputSubjectOf,
  deriveOutputClaim,
  type NativeAsset,
  OUTPUT_FACTS,
  type OutputFact,
  type OutputLocator,
  type OutputObservation,
  type OutputObservedEvidence,
  type OutputPolicy,
  type OutputSlot,
  type OutputSubject,
  type OutputSubjectInput,
} from './output/index.js';
import {
  CARDANO_BYTE_FACTS,
  CARDANO_FACTS,
  CARDANO_LAW,
  CARDANO_NETWORKS,
  type CardanoByteFact,
  type CardanoFact,
  type CardanoNetwork,
  type CardanoPolicyBase,
  type CardanoSlot,
} from './policy.js';

export type {
  AssetClass,
  BurnFact,
  BurnPolicy,
  BurnSlot,
  CardanoByteFact,
  CardanoFact,
  CardanoNetwork,
  CardanoPolicyBase,
  CardanoSlot,
  MintAssetPin,
  MintFact,
  MintLocator,
  MintObservation,
  MintObservedEvidence,
  MintPolicy,
  MintSlot,
  MintSubject,
  MintSubjectInput,
  NativeAsset,
  OutputFact,
  OutputLocator,
  OutputObservation,
  OutputObservedEvidence,
  OutputPolicy,
  OutputSlot,
  OutputSubject,
  OutputSubjectInput,
};
export {
  CARDANO_BYTE_FACTS,
  CARDANO_FACTS,
  CARDANO_LAW,
  CARDANO_LIMITS,
  CARDANO_NETWORKS,
  cardanoAddressHashOf,
  cardanoAssetNameHashOf,
  cardanoBurnPolicySchema,
  cardanoBurnSaltOf,
  cardanoMintEvidenceSchema,
  cardanoMintObservationSchema,
  cardanoMintPolicySchema,
  cardanoMintSaltOf,
  cardanoMintSubjectHashOf,
  cardanoMintSubjectOf,
  cardanoOutputEvidenceSchema,
  cardanoOutputObservationSchema,
  cardanoOutputPolicySchema,
  cardanoOutputSaltOf,
  cardanoOutputSubjectHashOf,
  cardanoOutputSubjectOf,
  OUTPUT_FACTS,
};

/** The law-level locator union across all cardano@1 variants. */
export type CardanoLocator = OutputLocator | MintLocator;

/** The law-level observation union across all cardano@1 variants. */
export type CardanoObservation = OutputObservation | MintObservation;

/** The locator plus the observation the law's `verify` judges, across all variants. */
export type CardanoObservedEvidence = OutputObservedEvidence | MintObservedEvidence;

/** Runtime validator for the law-level locator union. */
export const cardanoEvidenceSchema: z.ZodType<CardanoLocator> = z.union([
  cardanoOutputEvidenceSchema,
  cardanoMintEvidenceSchema,
]);

/** Runtime validator for the law-level observation union. */
export const cardanoObservationSchema: z.ZodType<CardanoObservation> = z.union([
  cardanoOutputObservationSchema,
  cardanoMintObservationSchema,
]);

/**
 * The policy a cardano@1 attestor enforces. The variant tag rides in the
 * policy hash, so adding a variant is additive.
 */
export type CardanoPolicy = OutputPolicy | MintPolicy | BurnPolicy;

/**
 * Runtime validator for {@link CardanoPolicy}. Dispatches on `kind`, so an
 * unknown kind fails with the valid kinds named.
 */
export const cardanoPolicySchema: z.ZodType<CardanoPolicy> = z.discriminatedUnion('kind', [
  cardanoOutputPolicySchema,
  cardanoMintPolicySchema,
  cardanoBurnPolicySchema,
]);

/**
 * Parse a policy into the form every hash and check reads. Every field is
 * canonical as written, so the parsed policy is the normalized one.
 *
 * @throws `ZodError` if the policy fails {@link cardanoPolicySchema}.
 */
export const normalizeCardanoPolicy = (policy: CardanoPolicy): CardanoPolicy =>
  cardanoPolicySchema.parse(policy);

/**
 * Hash a policy under the `cardano@1` law and the claim wire version.
 * Policies that parse the same hash the same.
 *
 * @throws `ZodError` if the policy fails its variant's schema.
 */
export const cardanoPolicyHashOf = (policy: CardanoPolicy): Uint8Array => {
  switch (policy.kind) {
    case 'output':
      return cardanoOutputPolicyHashOf(policy);
    case 'mint':
    case 'burn':
      return cardanoMintPolicyHashOf(policy);
    default:
      // Delegate unknown or unvalidated runtime inputs to the discriminated
      // union so callers get the standard ZodError naming the valid kinds.
      cardanoPolicySchema.parse(policy);
      throw new Error('unsupported cardano policy kind');
  }
};

/**
 * Runtime validator for a cardano@1 claim: the standard claim, sized by the
 * client's proposal and capped by {@link CARDANO_LIMITS}. `verify` checks the
 * proposal covers every policy slot.
 *
 * The caps run before the slot arrays' elements are parsed, so a remote
 * proposal cannot size the work its own schema does.
 */
export const cardanoClaimSchema = z.preprocess<
  unknown,
  ReturnType<typeof claimSchema<number, number>>,
  ClaimInput<number, number>
>((input, context) => {
  if (typeof input !== 'object' || input === null) {
    return input;
  }
  const bounded: Record<string, unknown> = { ...input };
  const caps = [
    ['values', CARDANO_LIMITS.valueSlots],
    ['byteValues', CARDANO_LIMITS.byteSlots],
    ['present', CARDANO_LIMITS.valueSlots + CARDANO_LIMITS.byteSlots],
  ] as const;
  for (const [key, maximum] of caps) {
    const entries = bounded[key];
    if (!Array.isArray(entries)) {
      continue;
    }
    // One past the cap is enough to fail, so a huge array is not copied.
    const copy = entries.slice(0, maximum + 1);
    bounded[key] = copy;
    if (copy.length > maximum) {
      context.addIssue({
        code: 'too_big',
        origin: 'array',
        maximum,
        inclusive: true,
        input: copy,
        path: [key],
      });
    }
  }
  return bounded;
}, claimSchema<number, number>());

/** The cardano@1 definition, the value `createCardanoDefinition` returns. */
export interface CardanoDefinition {
  /** The kind identifier, `cardano@1`. */
  readonly kind: typeof CARDANO_LAW;
  readonly policy: typeof cardanoPolicySchema;
  readonly evidence: typeof cardanoEvidenceSchema;
  readonly claim: typeof cardanoClaimSchema;
  /** Check a parsed proposal against the observation the attestor read. Throws to reject. */
  verify(
    input: AttestationInput<CardanoPolicy, CardanoObservedEvidence, Claim<number, number>>,
  ): void;
  /** Encode the parsed claim into the flat signed message. */
  message(claim: Claim<number, number>): FlatMessage;
}

/** Input to {@link deriveCardanoClaim}, pairing each policy variant with its observation. */
export type DeriveCardanoClaimOptions = (
  | { policy: OutputPolicy; observation: OutputObservation }
  | { policy: MintPolicy | BurnPolicy; observation: MintObservation }
) & {
  /** 32 bytes, from the proposal. */
  appId: Uint8Array;
  /** 32 bytes, from the proposal. */
  holder: Uint8Array;
  /** The contract's numeric value count, from the proposal's `values.length`. */
  valueSlots: number;
  /** The contract's byte value count, from the proposal's `byteValues.length`. */
  byteSlots: number;
};

const isOutputObservation = (observation: CardanoObservation): observation is OutputObservation =>
  typeof observation === 'object' &&
  observation !== null &&
  'output' in observation &&
  !('mint' in observation);

const isMintObservation = (observation: CardanoObservation): observation is MintObservation =>
  typeof observation === 'object' &&
  observation !== null &&
  'mint' in observation &&
  !('output' in observation);

/**
 * Derive the claim of one observed event, dispatching on `policy.kind`.
 *
 * @throws if a policy slot is out of range or in the wrong region for its
 *   fact's type, or if the observation does not match the policy variant.
 */
export const deriveCardanoClaim = (options: DeriveCardanoClaimOptions): Claim<number, number> => {
  switch (options.policy.kind) {
    case 'output':
      if (!isOutputObservation(options.observation)) {
        throw new Error('observation does not match the output policy');
      }
      return deriveOutputClaim({
        ...options,
        policy: options.policy,
        observation: options.observation,
      });
    case 'mint':
    case 'burn':
      if (!isMintObservation(options.observation)) {
        throw new Error(`observation does not match the ${options.policy.kind} policy`);
      }
      return deriveMintClaim({
        ...options,
        policy: options.policy,
        observation: options.observation,
      });
  }
};
