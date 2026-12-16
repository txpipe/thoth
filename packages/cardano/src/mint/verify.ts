// The mint and burn variants' checks: the proposal must say exactly what the
// observation shows. The attestor runs them all; the client runs the first two.

import type { AttestationInput } from '@txpipe/thoth-core';
import type { Claim } from '@txpipe/thoth-core/claim';
import { checkBlockDepth, checkClaimMatchesObservation } from '../verify.js';
import {
  type BurnPolicy,
  deriveMintClaim,
  hashMintOrBurnPolicy,
  type MintLocator,
  type MintObservation,
  type MintPolicy,
  mintOrBurnAmountOf,
} from './index.js';

/**
 * Require the locator's asset to satisfy the policy's asset pin before reading
 * from an upstream Cardano source.
 *
 * @throws if the locator names an asset outside the policy pin.
 */
export const checkMintLocatorMatchesPolicy = (
  policy: MintPolicy | BurnPolicy,
  locator: MintLocator,
): void => {
  if (locator.policyId !== policy.asset.policyId) {
    throw new Error('locator asset is not the policy asset');
  }
  if (policy.asset.assetName !== undefined && locator.assetName !== policy.asset.assetName) {
    throw new Error('locator asset is not the policy asset');
  }
};

/**
 * Require the observation to be of the transaction, policy id and asset name
 * the locator names.
 *
 * @throws on the first failed check.
 */
export const checkMintLocatorMatchesObservation = (
  locator: MintLocator,
  observation: MintObservation,
): void => {
  if (observation.mint.txHash !== locator.txHash) {
    throw new Error('observation txHash does not match the locator');
  }
  if (observation.mint.policyId !== locator.policyId) {
    throw new Error('observation policyId does not match the locator');
  }
  if (observation.mint.assetName !== locator.assetName) {
    throw new Error('observation assetName does not match the locator');
  }
};

/**
 * Require the observation to come from the policy's chain and asset pin, with
 * a quantity matching the policy's direction (`mint` positive, `burn`
 * negative). Everything but the depth, which is the attestor's alone: the
 * client's tip can differ from an attestor's without a fork.
 *
 * @throws on the first failed check.
 */
export const checkMintObservationMatchesPolicy = (
  policy: MintPolicy | BurnPolicy,
  observation: MintObservation,
): void => {
  if (observation.mint.policyId !== policy.asset.policyId) {
    throw new Error('observation asset is not the policy asset');
  }
  if (
    policy.asset.assetName !== undefined &&
    observation.mint.assetName !== policy.asset.assetName
  ) {
    throw new Error('observation asset is not the policy asset');
  }
  mintOrBurnAmountOf(policy.kind, observation.mint.quantity);
  if (observation.networkMagic !== policy.networkMagic) {
    throw new Error(
      `observation network magic ${observation.networkMagic} is not the policy's ${policy.networkMagic}`,
    );
  }
};

/**
 * Require the proposal to say exactly what the observation shows. The order is
 * the order a client can fix: the observation's identity first, then the
 * policy, then the depth, then the derived claim.
 *
 * @throws on the first failed check.
 */
export const verifyMintObservation = (
  input: AttestationInput<
    MintPolicy | BurnPolicy,
    MintLocator & { observation: MintObservation },
    Claim<number, number>
  >,
): void => {
  const { observation } = input.evidence;
  checkMintLocatorMatchesObservation(input.evidence, observation);
  checkMintObservationMatchesPolicy(input.policy, observation);
  checkBlockDepth(input.policy, observation);
  checkClaimMatchesObservation({
    slots: input.policy.slots,
    block: observation.block,
    expectedPolicyHash: () => hashMintOrBurnPolicy(input.policy),
    claim: input.claim,
    derive: () =>
      deriveMintClaim({
        policy: input.policy,
        observation,
        appId: input.claim.appId,
        holder: input.claim.holder,
        valueSlots: input.claim.values.length,
        byteSlots: input.claim.byteValues.length,
      }),
  });
};
