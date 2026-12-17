// The tlsn-private@1 attestor: verify the presentation against the pinned notary,
// verify every hidden-path-parameter ZK proof against the notary-signed SHA-256
// transcript commitments, check the redacted response, and sign the derived claim.

import { isDeepStrictEqual } from 'node:util';
import type { Attestor, KeyPair } from '@txpipe/thoth-attestor';
import { buildAttestor, defineAttestor } from '@txpipe/thoth-attestor';
import type { AttestationInput } from '@txpipe/thoth-core';
import type { Claim, FlatMessage } from '@txpipe/thoth-core/claim';
import { claimToMessage } from '@txpipe/thoth-core/claim';
import {
  assertPolicySlotsInRange,
  type TlsnNotaryKey,
  type TlsnPresentationVerifier,
  tlsnClaimSchema,
} from '../index.js';
import {
  deriveTlsnPrivateClaim,
  observePrivatePresentation,
  TLSN_PRIVATE_LAW,
  type TlsnParamProofVerifier,
  type TlsnPrivateDefinition,
  type TlsnPrivateEvidence,
  type TlsnPrivateObservation,
  type TlsnPrivatePolicy,
  tlsnPrivateClaimContextDigestOf,
  tlsnPrivateEvidenceSchema,
  tlsnPrivatePolicySchema,
  verifiedPrivatePresentationSchema,
} from './index.js';

/** What a tlsn-private@1 operator pins: its notary key, presentation verifier, and ZK verifier. */
export interface TlsnPrivateTrustAnchors {
  /** The public key of the operator's own notary, as `thoth-tlsn notary-key` prints it. */
  readonly notaryKey: TlsnNotaryKey;
  /** The presentation verifier, such as `nativePresentationVerifier`. */
  readonly verifier: TlsnPresentationVerifier;
  /** The hidden-path-parameter ZK verifier, such as `nativeParamProofVerifier`. */
  readonly paramVerifier: TlsnParamProofVerifier;
}

const sameBytes = (a: Uint8Array, b: Uint8Array): boolean =>
  a.length === b.length && a.every((byte, index) => byte === b[index]);

/**
 * Run every tlsn-private@1 check on parsed input and return the verified observation.
 *
 * @throws on the first failed check.
 */
export const checkTlsnPrivateInput = async (
  input: AttestationInput<TlsnPrivatePolicy, TlsnPrivateEvidence, Claim<number, number>>,
  anchors: TlsnPrivateTrustAnchors,
): Promise<TlsnPrivateObservation> => {
  const { policy, evidence, claim } = input;
  assertPolicySlotsInRange(policy, claim.values.length, claim.byteValues.length);

  const verified = verifiedPrivatePresentationSchema.parse(
    await anchors.verifier.verify(evidence.presentation),
  );
  if (
    verified.notaryKey.alg !== anchors.notaryKey.alg ||
    verified.notaryKey.key.toLowerCase() !== anchors.notaryKey.key.toLowerCase()
  ) {
    throw new Error("the presentation is signed by another notary than this attestor's");
  }

  const observation = await observePrivatePresentation(
    verified,
    evidence,
    policy,
    anchors.paramVerifier,
  );
  if (observation.time < claim.windowStart || observation.time > claim.windowEnd) {
    throw new Error(
      `notary observation ${observation.time} is outside the claim window [${claim.windowStart}, ${claim.windowEnd}]`,
    );
  }

  const expectedContext = tlsnPrivateClaimContextDigestOf({
    policy,
    request: observation.request,
    holder: claim.holder,
    windowStart: claim.windowStart,
    windowEnd: claim.windowEnd,
  });
  if (!sameBytes(observation.claimContext, expectedContext)) {
    throw new Error(
      "the notary-signed claim context digest is not this claim's (holder, window, policy or subject differ)",
    );
  }
  if (!sameBytes(claim.salt, observation.claimContext)) {
    throw new Error('claim salt is not the claim context digest the notary signed');
  }

  const derived = deriveTlsnPrivateClaim({
    observation,
    policy,
    appId: claim.appId,
    holder: claim.holder,
    valueSlots: claim.values.length,
    byteSlots: claim.byteValues.length,
    windowStart: claim.windowStart,
    windowEnd: claim.windowEnd,
  });
  if (!isDeepStrictEqual(derived, { ...claim })) {
    throw new Error('the proposed claim does not say what the presentation shows');
  }
  return observation;
};

/** Create the tlsn-private@1 attestor definition for one operator. */
export function createTlsnPrivateDefinition(
  anchors: TlsnPrivateTrustAnchors,
): TlsnPrivateDefinition {
  return defineAttestor({
    kind: TLSN_PRIVATE_LAW,
    policy: tlsnPrivatePolicySchema,
    evidence: tlsnPrivateEvidenceSchema,
    claim: tlsnClaimSchema,
    verify: async (
      input: AttestationInput<TlsnPrivatePolicy, TlsnPrivateEvidence, Claim<number, number>>,
    ) => {
      await checkTlsnPrivateInput(input, anchors);
    },
    message: (claim: Claim<number, number>): FlatMessage => claimToMessage(claim),
  });
}

/**
 * Build a deployable tlsn-private@1 attestor.
 *
 * @example
 * ```ts
 * const attestor = tlsnPrivateAttestor({
 *   id: 'tlsn-priv-1',
 *   keyPair,
 *   notaryKey,
 *   verifier: nativePresentationVerifier({ binary }),
 *   paramVerifier: nativeParamProofVerifier({ binary }),
 * });
 * ```
 */
export function tlsnPrivateAttestor<PK, S>(
  parts: TlsnPrivateTrustAnchors & {
    id: string;
    keyPair: KeyPair<PK, S, FlatMessage>;
  },
): Attestor<TlsnPrivateDefinition, PK, S> {
  const { id, keyPair, notaryKey, verifier, paramVerifier } = parts;
  const anchors: TlsnPrivateTrustAnchors = { notaryKey, verifier, paramVerifier };
  const publicKey = keyPair.publicKey;
  return buildAttestor({
    id,
    definition: createTlsnPrivateDefinition(anchors),
    keyPair,
    attest: async (definition, signer, input) => {
      const policy = definition.policy.parse(input.policy);
      const evidence = definition.evidence.parse(input.evidence);
      const proposed = definition.claim.parse(input.claim);
      const observation = await checkTlsnPrivateInput(
        { policy, evidence, claim: proposed },
        anchors,
      );
      const claim = deriveTlsnPrivateClaim({
        observation,
        policy,
        appId: proposed.appId,
        holder: proposed.holder,
        valueSlots: proposed.values.length,
        byteSlots: proposed.byteValues.length,
        windowStart: proposed.windowStart,
        windowEnd: proposed.windowEnd,
      });
      const message = claimToMessage(claim);
      const signature = await signer.sign(message);
      return { claim, message, publicKey, signature };
    },
  });
}
