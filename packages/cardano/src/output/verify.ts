// The output variant's checks: the proposal must say exactly what the observation
// shows. The attestor runs them all; the client runs the first two on its own read.

import type { AttestationInput } from '@txpipe/thoth-core';
import type { Claim } from '@txpipe/thoth-core/claim';
import { checkBlockDepth, checkClaimMatchesObservation } from '../verify.js';
import {
  assetQuantityOf,
  cardanoOutputPolicyHashOf,
  deriveOutputClaim,
  type OutputLocator,
  type OutputObservation,
  type OutputPolicy,
} from './index.js';

/**
 * Require the observation to be of the transaction and output the locator
 * names.
 *
 * @throws on the first failed check.
 */
export const checkLocatorMatchesObservation = (
  locator: OutputLocator,
  observation: OutputObservation,
): void => {
  if (observation.output.txHash !== locator.txHash) {
    throw new Error('observation txHash does not match the locator');
  }
  if (observation.output.outputIndex !== locator.outputIndex) {
    throw new Error('observation outputIndex does not match the locator');
  }
};

/**
 * Require the observation to come from the policy's chain and address, and to
 * carry the pinned asset when one is set. Everything but the depth, which is
 * the attestor's alone: the client's tip can differ from an attestor's without
 * a fork.
 *
 * @throws on the first failed check.
 */
export const checkObservationMatchesPolicy = (
  policy: OutputPolicy,
  observation: OutputObservation,
): void => {
  if (observation.output.address !== policy.address) {
    throw new Error(`observation address ${observation.output.address} is not the policy address`);
  }
  if (observation.networkMagic !== policy.networkMagic) {
    throw new Error(
      `observation network magic ${observation.networkMagic} is not the policy's ${policy.networkMagic}`,
    );
  }
  if (policy.asset !== undefined) {
    assetQuantityOf(policy.asset, observation.output.assets);
  }
};

/**
 * Require the proposal to say exactly what the observation shows. The order is
 * the order a client can fix: the observation's identity first, then the
 * policy, then the depth, then the derived claim.
 *
 * @throws on the first failed check.
 */
export const verifyOutputObservation = (
  input: AttestationInput<
    OutputPolicy,
    OutputLocator & { observation: OutputObservation },
    Claim<number, number>
  >,
): void => {
  const { observation } = input.evidence;
  checkLocatorMatchesObservation(input.evidence, observation);
  checkObservationMatchesPolicy(input.policy, observation);
  checkBlockDepth(input.policy, observation);
  checkClaimMatchesObservation({
    slots: input.policy.slots,
    block: observation.block,
    expectedPolicyHash: () => cardanoOutputPolicyHashOf(input.policy),
    claim: input.claim,
    derive: () =>
      deriveOutputClaim({
        policy: input.policy,
        observation,
        appId: input.claim.appId,
        holder: input.claim.holder,
        valueSlots: input.claim.values.length,
        byteSlots: input.claim.byteValues.length,
      }),
  });
};
