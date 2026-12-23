// The tlsn@1 client: proves a request per attestor notary, verifies each presentation
// locally before any evidence leaves the machine, and collects an N-of-M attestment.

import type {
  AttestationVerifier,
  AttestorTransport,
  CollectedAttestation,
  TrustedSet,
} from '@txpipe/thoth-client';
import type { Claim, FlatMessage } from '@txpipe/thoth-core/claim';
import { bytes32Schema } from '@txpipe/thoth-core/claim';
import { z } from 'zod';
import {
  assertPolicySlotsInRange,
  TLSN_LIMITS,
  type TlsnDefinition,
  type TlsnPolicy,
  type TlsnPresentationVerifier,
  tlsnPolicySchema,
} from '../index.js';
import {
  TLSN_CLAIM_CONTEXT_KEY,
  type TlsnHiddenParam,
  type TlsnProver,
  type TlsnProverConfig,
  TlsnProverError,
  type TlsnRequest,
  tlsnProver,
} from '../prover/index.js';
import {
  collectThreshold,
  SecretHeaderError,
  type TlsnAttestorFailure,
  type TlsnHiddenOpening,
  type TlsnThresholdAttestment,
  TlsnThresholdError,
  type TlsnThresholdOptions,
} from './collect.js';

export type {
  TlsnAttestorFailure,
  TlsnHiddenOpening,
  TlsnHiddenParam,
  TlsnProver,
  TlsnProverConfig,
  TlsnRequest,
  TlsnThresholdAttestment,
  TlsnThresholdOptions,
};
export {
  SecretHeaderError,
  TLSN_CLAIM_CONTEXT_KEY,
  TlsnProverError,
  TlsnThresholdError,
  tlsnProver,
};

/** A claim this kind signs: the standard claim, with numeric and byte slots. */
export type TlsnClaim = Claim<number, number>;

/** One vetted attestation over a tlsn@1 claim. */
export type TlsnCollectedAttestation<PK, S> = CollectedAttestation<TlsnClaim, PK, S, FlatMessage>;

/** The collected attestation set for one claim. Every member signed `message`. */
export interface Attestment<PK, S> {
  readonly claim: TlsnClaim;
  /** `claimToMessage(claim)`, the message the signatures commit to. */
  readonly message: FlatMessage;
  /** One per attestor that answered. */
  readonly collected: readonly TlsnCollectedAttestation<PK, S>[];
}

/** The configuration a dApp fixes once, at `tlsnClient.init`. */
export interface TlsnClientConfig<PK, S> {
  /** The dApp's pinned attestors, from `@txpipe/thoth-client`'s `buildTrustedSet`. */
  readonly trusted: TrustedSet<TlsnDefinition, PK>;
  readonly transport: AttestorTransport<TlsnDefinition, PK, S>;
  /** Verifies attestor signatures before a response counts. */
  readonly verifier: AttestationVerifier<PK, S>;
  /** Verifies each presentation locally, so the client proposes the claim it supports. */
  readonly presentationVerifier: TlsnPresentationVerifier;
  /** The policy every attestor in the set enforces. The contract seals its hash. */
  readonly policy: TlsnPolicy;
  /** 32 bytes, signed into every claim. */
  readonly appId: Uint8Array;
  /** The contract's `#V`. */
  readonly valueSlots: number;
  /** The contract's `#W`. Defaults to `0`. */
  readonly byteSlots?: number;
  /** One evidence source per attestor id, each pointing at that attestor's own notary. */
  readonly provers: Readonly<Record<string, TlsnProver>>;
}

/** The client, ready to collect a threshold attestation set. */
export interface TlsnClient<PK, S> {
  /**
   * Prove with each attestor's own notary and collect a threshold over one
   * message, under a window and holder fixed up front.
   *
   * @returns the first message to reach the threshold, attestations sorted by
   *   registry slot, and the hidden-param openings kept local to this client.
   * @throws {@link TlsnThresholdError} if the options or request are invalid,
   *   the deadline expires, or no message reaches the threshold.
   */
  collect(
    request: TlsnRequest,
    options: TlsnThresholdOptions,
  ): Promise<TlsnThresholdAttestment<PK, S>>;
}

/**
 * The tlsn@1 client: prove a request once per attestor notary, verify each
 * presentation locally before any evidence leaves the machine, and collect the
 * N-of-M attestation set from the dApp's trusted attestors.
 *
 * @example
 * ```ts
 * import { tlsnClient, tlsnProver } from '@txpipe/thoth-tlsn/client';
 * import { nativePresentationVerifier } from '@txpipe/thoth-tlsn/verifier';
 *
 * const client = tlsnClient.init({
 *   trusted, transport, verifier, policy, appId, valueSlots: 1,
 *   presentationVerifier: nativePresentationVerifier({ binary: 'thoth-tlsn' }),
 *   provers: { 'tlsn-1': tlsnProver({ binary: 'thoth-tlsn', notary: 'notary-1.example:7047' }) },
 * });
 * const { claim, collected, hiddenOpenings } = await client.collect(request, options);
 * ```
 *
 * @throws `ZodError` if the policy, app id or slot counts fail their schemas.
 * @throws if a policy slot does not fit the claim size.
 */
export const tlsnClient = {
  init<PK, S>(supplied: TlsnClientConfig<PK, S>): TlsnClient<PK, S> {
    tlsnPolicySchema.parse(supplied.policy);
    bytes32Schema.parse(supplied.appId);
    z.number().int().positive().max(TLSN_LIMITS.valueSlots).parse(supplied.valueSlots);
    z.number()
      .int()
      .nonnegative()
      .max(TLSN_LIMITS.byteSlots)
      .parse(supplied.byteSlots ?? 0);
    assertPolicySlotsInRange(supplied.policy, supplied.valueSlots, supplied.byteSlots ?? 0);
    const config = { ...supplied, provers: { ...supplied.provers } };

    return {
      collect: (request, options) => collectThreshold(config, request, options),
    };
  },
};
