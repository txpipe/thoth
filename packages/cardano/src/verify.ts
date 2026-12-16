// Shared cardano@1 verification checks and runtime variant guards used by
// every event variant, the law's verify dispatch and deriveCardanoClaim.

import type { Claim } from '@txpipe/thoth-core/claim';
import { CLAIM_VERSION } from '@txpipe/thoth-core/claim';
import type {
  CardanoObservedEvidence,
  MintObservation,
  MintObservedEvidence,
  OutputObservation,
  OutputObservedEvidence,
} from './index.js';
import {
  assertPolicySlotsInRange,
  type CardanoBlock,
  type CardanoPolicyBase,
  type CardanoSlot,
} from './policy.js';

/**
 * Throw when a runtime policy reaches a `switch` arm that no variant handles.
 *
 * @throws `Error` always, naming the unsupported `policy.kind`.
 */
export const unsupportedPolicyKind = (policy: never): never => {
  throw new Error(
    `unsupported cardano policy kind: ${String((policy as { kind?: unknown })?.kind)}`,
  );
};

/** Whether `evidence` carries the output locator fields and no mint locator fields. */
export const isOutputEvidence = (
  evidence: CardanoObservedEvidence,
): evidence is OutputObservedEvidence =>
  'outputIndex' in evidence && !('policyId' in evidence) && !('assetName' in evidence);

/** Whether `evidence` carries the mint locator fields and no output locator fields. */
export const isMintEvidence = (
  evidence: CardanoObservedEvidence,
): evidence is MintObservedEvidence =>
  'policyId' in evidence && 'assetName' in evidence && !('outputIndex' in evidence);

/** Whether `observation` carries the output observation shape and no mint field. */
export const isOutputObservation = (observation: unknown): observation is OutputObservation =>
  typeof observation === 'object' &&
  observation !== null &&
  'output' in observation &&
  !('mint' in observation);

/** Whether `observation` carries the mint observation shape and no output field. */
export const isMintObservation = (observation: unknown): observation is MintObservation =>
  typeof observation === 'object' &&
  observation !== null &&
  'mint' in observation &&
  !('output' in observation);

/**
 * Require the event's block to sit at least the policy's depth below the read
 * tip. Depth 0 accepts the tip block; a block above the tip gives a negative
 * depth, which also fails.
 *
 * @throws if the block is not deep enough.
 */
export const checkBlockDepth = (
  policy: CardanoPolicyBase,
  observation: { tipBlockNumber: number; block: CardanoBlock },
): void => {
  const depth = observation.tipBlockNumber - observation.block.blockNumber;
  if (depth < policy.confirmationDepth) {
    throw new Error(
      `block ${observation.block.blockNumber} is ${depth} blocks below tip ${observation.tipBlockNumber}, need ${policy.confirmationDepth}`,
    );
  }
};

/**
 * Require the proposal to be exactly the claim the observation derives: the
 * window is the block time, the policy hash and version match the policy, and
 * the derived claim equals the proposal field for field.
 *
 * @throws on the first failed check.
 */
export const checkClaimMatchesObservation = (options: {
  slots: readonly CardanoSlot[];
  block: CardanoBlock;
  expectedPolicyHash: () => Uint8Array;
  claim: Claim<number, number>;
  derive: () => Claim<number, number>;
}): void => {
  const { slots, block, expectedPolicyHash, claim, derive } = options;
  // Structural policy sanity first, so a policy that cannot fit the claim
  // fails before the claim-dependent checks.
  assertPolicySlotsInRange(slots, claim.values.length, claim.byteValues.length);

  const blockTime = BigInt(block.time);
  if (claim.windowStart !== blockTime || claim.windowEnd !== blockTime) {
    throw new Error(`claim window is not the block time ${block.time}`);
  }
  if (claim.version !== CLAIM_VERSION) {
    throw new Error(`claim version is not ${CLAIM_VERSION}`);
  }
  if (!Buffer.from(claim.policyHash).equals(expectedPolicyHash())) {
    throw new Error('claim policyHash does not match the policy');
  }

  const derived = derive();
  if (!Buffer.from(claim.subjectHash).equals(derived.subjectHash)) {
    throw new Error('claim subjectHash does not match the observation');
  }
  if (!Buffer.from(claim.salt).equals(derived.salt)) {
    throw new Error('claim salt does not match the observation');
  }
  if (
    claim.values.length !== derived.values.length ||
    claim.values.some((value, index) => value !== derived.values[index])
  ) {
    throw new Error('claim values do not match the observation');
  }
  if (
    claim.byteValues.length !== derived.byteValues.length ||
    claim.byteValues.some((value, index) => {
      const derivedValue = derived.byteValues[index];
      return derivedValue === undefined || !Buffer.from(value).equals(derivedValue);
    })
  ) {
    throw new Error('claim byte values do not match the observation');
  }
  if (
    claim.present.length !== derived.present.length ||
    claim.present.some((present, index) => present !== derived.present[index])
  ) {
    throw new Error('claim present flags do not match the observation');
  }
};
