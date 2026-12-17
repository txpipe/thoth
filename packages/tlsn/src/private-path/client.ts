// The tlsn-private@1 client: generate shared client-only param salts once per collect(),
// prove with each attestor's notary, check locally that neither secret headers nor hidden
// path parameters leak, and collect a threshold of convergent signatures.

import { randomBytes } from 'node:crypto';
import type {
  AttestationVerifier,
  AttestorTransport,
  CollectedAttestation,
  TrustedAttestor,
  TrustedSet,
} from '@txpipe/thoth-client';
import { attestorIdsOf, memberOf, resolveAttestation } from '@txpipe/thoth-client';
import type { AttestationInput } from '@txpipe/thoth-core';
import type { Claim, FlatMessage } from '@txpipe/thoth-core/claim';
import { bytes32Schema } from '@txpipe/thoth-core/claim';
import { z } from 'zod';
import {
  type TlsnAttestorFailure,
  TlsnThresholdError,
  type TlsnThresholdOptions,
} from '../client/collect.js';
import { proveOptionsShape, SecretHeaderError, windowInOrder } from '../client/proposal.js';
import { maskOf, type RevealedBytes } from '../http.js';
import { assertPolicySlotsInRange, type TlsnPresentationVerifier } from '../index.js';
import { TLSN_CLAIM_CONTEXT_KEY } from '../prover/index.js';
import { TlsnProverError } from '../prover-error.js';
import {
  computePathParamIdCommit,
  deriveTlsnPrivateClaim,
  normalizeTlsnPrivatePolicy,
  observePrivatePresentation,
  parsePathTemplate,
  renderPathTemplate,
  type TlsnParamProofVerifier,
  type TlsnPrivateDefinition,
  type TlsnPrivateEvidence,
  type TlsnPrivatePolicy,
  tlsnPrivateClaimContextDigestOf,
  tlsnPrivateEvidenceSchema,
  tlsnPrivatePolicySchema,
  verifiedPrivatePresentationSchema,
} from './index.js';
import type { TlsnPrivateProver, TlsnPrivateProverRequest, TlsnPrivateRequest } from './prover.js';

/** The client-held opening for one hidden path parameter (`idCommit` + client-only `idSalt`). */
export interface PathParamOpening {
  readonly idCommit: Uint8Array;
  readonly idSalt: Uint8Array;
}

/** Configuration of a tlsn-private@1 client. */
export interface TlsnPrivateClientConfig<PK, S> {
  readonly trusted: TrustedSet<TlsnPrivateDefinition, PK>;
  readonly transport: AttestorTransport<TlsnPrivateDefinition, PK, S>;
  readonly verifier: AttestationVerifier<PK, S>;
  readonly presentationVerifier: TlsnPresentationVerifier;
  readonly paramVerifier: TlsnParamProofVerifier;
  readonly policy: TlsnPrivatePolicy;
  /** 32 bytes. */
  readonly appId: Uint8Array;
  /** The contract's `#V`. */
  readonly valueSlots: number;
  /** The contract's `#W`. Defaults to 0. */
  readonly byteSlots?: number;
  /** One prover per attestor id, pointed at that attestor's notary. */
  readonly provers: Readonly<Record<string, TlsnPrivateProver>>;
}

/** Options for `tlsnPrivateClient.collect`. */
export interface TlsnPrivateThresholdOptions extends TlsnThresholdOptions {
  /**
   * Optional 32-byte client-only salts keyed by parameter name. Any omitted
   * parameter gets a fresh cryptographically random 32-byte salt.
   */
  readonly paramSalts?: Readonly<Record<string, Uint8Array>>;
}

/** Threshold attestment plus the client-held openings for each hidden path parameter. */
export interface TlsnPrivateThresholdAttestment<PK, S> {
  readonly claim: Claim<number, number>;
  readonly message: FlatMessage;
  readonly collected: readonly CollectedAttestation<Claim<number, number>, PK, S>[];
  readonly failures: readonly TlsnAttestorFailure[];
  /** Client-only openings (`idCommit` and `idSalt`) by parameter name. */
  readonly paramOpenings: Readonly<Record<string, PathParamOpening>>;
}

/** A initialized tlsn-private@1 client. */
export interface TlsnPrivateClient<PK, S> {
  collect(
    request: TlsnPrivateRequest,
    options: TlsnPrivateThresholdOptions,
  ): Promise<TlsnPrivateThresholdAttestment<PK, S>>;
}

const PROVER_REASONS: ReadonlySet<string> = new Set<TlsnProverError['reason']>([
  'transport',
  'no-match',
]);

const optionsSchema = z
  .object({
    ...proveOptionsShape,
    expiresAt: z.number().int(),
    threshold: z.number().int().positive(),
    attestorTimeoutMs: z
      .number()
      .int()
      .positive()
      .max(2 ** 31 - 1),
    attestorIds: z.array(z.string()).optional(),
    paramSalts: z.record(z.string(), bytes32Schema).optional(),
  })
  .refine(windowInOrder);

type FailureReason = TlsnAttestorFailure['reason'];

class AttemptError extends Error {
  readonly reason: FailureReason;

  constructor(reason: FailureReason) {
    super(`attestor attempt failed: ${reason}`);
    this.reason = reason;
  }
}

const revealsText = (bytes: RevealedBytes, needle: Uint8Array): boolean => {
  if (needle.length === 0) return false;
  const mask = maskOf(bytes);
  const visible = Buffer.from(bytes.data.map((byte, index) => (mask[index] === 1 ? byte : 0)));
  return visible.indexOf(Buffer.from(needle)) >= 0;
};

/**
 * Verify a presentation + param proofs locally before sending to any attestor,
 * ensuring secret headers stay hidden and the request line hides every param.
 */
const buildPrivateClaimProposal = async (options: {
  evidence: TlsnPrivateEvidence;
  presentationVerifier: TlsnPresentationVerifier;
  paramVerifier: TlsnParamProofVerifier;
  request: TlsnPrivateProverRequest;
  policy: TlsnPrivatePolicy;
  appId: Uint8Array;
  holder: Uint8Array;
  valueSlots: number;
  byteSlots: number;
  windowStart: bigint;
  windowEnd: bigint;
}): Promise<Claim<number, number>> => {
  const { evidence, request, policy, holder, windowStart, windowEnd } = options;
  const verified = verifiedPrivatePresentationSchema.parse(
    await options.presentationVerifier.verify(evidence.presentation),
  );
  for (const value of Object.values(request.secretHeaders ?? {})) {
    const needle = new TextEncoder().encode(value);
    if (revealsText(verified.sent, needle) || revealsText(verified.received, needle)) {
      throw new SecretHeaderError();
    }
  }
  const observation = await observePrivatePresentation(
    verified,
    evidence,
    policy,
    options.paramVerifier,
  );
  const expected = request.context[TLSN_CLAIM_CONTEXT_KEY];
  if (Buffer.from(observation.claimContext).toString('hex') !== expected) {
    throw new Error('the notary signed another claim context');
  }
  if (observation.time < windowStart || observation.time > windowEnd) {
    throw new Error('the notary observed outside the window');
  }
  return deriveTlsnPrivateClaim({
    observation,
    policy,
    appId: options.appId,
    holder,
    valueSlots: options.valueSlots,
    byteSlots: options.byteSlots,
    windowStart,
    windowEnd,
  });
};

/**
 * Entry point for the tlsn-private@1 client.
 *
 * @example
 * ```ts
 * const client = tlsnPrivateClient.init({
 *   trusted,
 *   transport,
 *   verifier,
 *   presentationVerifier,
 *   paramVerifier,
 *   policy,
 *   appId,
 *   valueSlots: 1,
 *   provers,
 * });
 * ```
 */
export const tlsnPrivateClient = {
  init: <PK, S>(config: TlsnPrivateClientConfig<PK, S>): TlsnPrivateClient<PK, S> => {
    const byteSlots = config.byteSlots ?? 0;
    const policy = tlsnPrivatePolicySchema.parse(config.policy);
    assertPolicySlotsInRange(policy, config.valueSlots, byteSlots);
    const normalizedPolicy = normalizeTlsnPrivatePolicy(policy);
    const parsedTemplate = parsePathTemplate(normalizedPolicy.pathTemplate);
    bytes32Schema.parse(config.appId);

    const frozenConfig: TlsnPrivateClientConfig<PK, S> = {
      ...config,
      policy: structuredClone(policy),
      appId: new Uint8Array(config.appId),
      byteSlots,
    };

    return {
      collect: async (request, supplied) => {
        let options: z.output<typeof optionsSchema>;
        let candidates: TrustedAttestor<TlsnPrivateDefinition, PK>[];
        try {
          options = optionsSchema.parse(supplied);
          const ids = options.attestorIds ?? attestorIdsOf(frozenConfig.trusted);
          candidates = [...new Set(ids)].map((id) => memberOf(frozenConfig.trusted, id));
          if (candidates.length < options.threshold) {
            throw new Error('fewer candidate slots than the threshold');
          }
        } catch {
          throw new TlsnThresholdError('invalid-options');
        }

        let boundRequest: TlsnPrivateProverRequest;
        let paramOpenings: Record<string, PathParamOpening>;
        try {
          // Validate all param values against the policy template and rules upfront.
          renderPathTemplate(parsedTemplate, request.pathParams, normalizedPolicy.pathParams);

          paramOpenings = {};
          const paramSaltsHex: Record<string, string> = {};
          const paramCommits: Uint8Array[] = [];
          for (const name of parsedTemplate.paramNames) {
            const salt =
              options.paramSalts?.[name] !== undefined
                ? new Uint8Array(options.paramSalts[name] as Uint8Array)
                : new Uint8Array(randomBytes(32));
            const value = request.pathParams[name] as string;
            const idCommit = computePathParamIdCommit(value, salt);
            paramOpenings[name] = { idCommit, idSalt: salt };
            paramSaltsHex[name] = Buffer.from(salt).toString('hex');
            paramCommits.push(idCommit);
          }

          const claimContext = tlsnPrivateClaimContextDigestOf({
            policy: frozenConfig.policy,
            request: {
              method: request.method ?? 'GET',
              host: request.host,
              pathTemplate: normalizedPolicy.pathTemplate,
              ...(request.body === undefined ? {} : { body: request.body }),
              paramCommits,
            },
            holder: options.holder,
            windowStart: options.windowStart,
            windowEnd: options.windowEnd,
          });

          boundRequest = {
            ...structuredClone(request),
            pathTemplate: normalizedPolicy.pathTemplate,
            pathParamRules: structuredClone(normalizedPolicy.pathParams),
            paramSalts: paramSaltsHex,
            responseMatches: structuredClone(frozenConfig.policy.responseMatches),
            responseRedactions: structuredClone(frozenConfig.policy.responseRedactions),
            context: { [TLSN_CLAIM_CONTEXT_KEY]: Buffer.from(claimContext).toString('hex') },
          };
        } catch (error) {
          throw new TlsnThresholdError('invalid-options', [], { cause: error });
        }

        const failures: TlsnAttestorFailure[] = [];
        const assertUnexpired = () => {
          if (Date.now() >= options.expiresAt) {
            throw new TlsnThresholdError('expired', failures);
          }
        };

        type Outcome =
          | {
              readonly registryIndex: number;
              readonly collected: CollectedAttestation<Claim<number, number>, PK, S>;
              readonly claim: Claim<number, number>;
              readonly message: FlatMessage;
            }
          | { readonly registryIndex: number; readonly reason: FailureReason };

        const runAttempt = async (
          member: TrustedAttestor<TlsnPrivateDefinition, PK>,
        ): Promise<Outcome> => {
          const { attestor, registryIndex } = member;
          const deadline = Math.min(Date.now() + options.attestorTimeoutMs, options.expiresAt);
          let timer: ReturnType<typeof setTimeout> | undefined;
          const timeout = new Promise<never>((_, reject) => {
            timer = setTimeout(() => reject(new AttemptError('timeout')), deadline - Date.now());
          });

          const step = async <T>(
            fallback: FailureReason,
            run: () => Promise<T>,
            proving = false,
          ) => {
            let result: T;
            try {
              result = await run();
            } catch (error) {
              if (error instanceof SecretHeaderError) throw new AttemptError('secret');
              if (proving && error instanceof TlsnProverError && PROVER_REASONS.has(error.reason)) {
                throw new AttemptError(error.reason);
              }
              throw new AttemptError(fallback);
            }
            if (Date.now() >= deadline) throw new AttemptError('timeout');
            return result;
          };

          const attempt = async () => {
            const prover = Object.hasOwn(frozenConfig.provers, attestor.id)
              ? frozenConfig.provers[attestor.id]
              : undefined;
            if (prover === undefined) {
              throw new AttemptError('evidence');
            }
            const evidence = await step(
              'evidence',
              async () =>
                tlsnPrivateEvidenceSchema.parse(await prover.prove(structuredClone(boundRequest))),
              true,
            );
            const claim = await step('evidence', () =>
              buildPrivateClaimProposal({
                evidence,
                presentationVerifier: frozenConfig.presentationVerifier,
                paramVerifier: frozenConfig.paramVerifier,
                request: boundRequest,
                policy: frozenConfig.policy,
                appId: frozenConfig.appId,
                holder: options.holder,
                valueSlots: frozenConfig.valueSlots,
                byteSlots,
                windowStart: options.windowStart,
                windowEnd: options.windowEnd,
              }),
            );
            const collected = await step('attestation', async () => {
              const input = {
                policy: frozenConfig.policy,
                evidence,
                claim,
              } as unknown as AttestationInput<
                z.input<TlsnPrivateDefinition['policy']>,
                z.input<TlsnPrivateDefinition['evidence']>,
                z.input<TlsnPrivateDefinition['claim']>
              >;
              const attestation = await frozenConfig.transport.request(member.attestor, input);
              return resolveAttestation({
                trusted: frozenConfig.trusted,
                member,
                attestation,
                verifier: frozenConfig.verifier,
                expectedClaim: claim,
              });
            });
            return { collected, claim, message: collected.attestation.message };
          };

          try {
            const settled = await Promise.race([attempt(), timeout]);
            return { registryIndex, ...settled };
          } catch (error) {
            return {
              registryIndex,
              reason: error instanceof AttemptError ? error.reason : 'evidence',
            };
          } finally {
            clearTimeout(timer);
          }
        };

        const groups = new Map<string, CollectedAttestation<Claim<number, number>, PK, S>[]>();
        const pending = new Map<number, Promise<Outcome>>();
        let largestGroupSize = 0;

        const startNeeded = () => {
          while (largestGroupSize + pending.size < options.threshold) {
            const member = candidates.shift();
            if (member === undefined) return;
            pending.set(member.registryIndex, runAttempt(member));
          }
        };

        assertUnexpired();
        startNeeded();
        while (pending.size > 0) {
          const outcome = await Promise.race(pending.values());
          pending.delete(outcome.registryIndex);
          if ('reason' in outcome) {
            failures.push({ registryIndex: outcome.registryIndex, reason: outcome.reason });
          } else {
            const { claim, message } = outcome;
            const key = message.join(',');
            const group = [...(groups.get(key) ?? []), outcome.collected];
            groups.set(key, group);
            if (group.length === options.threshold) {
              group.sort((a, b) => a.registryIndex - b.registryIndex);
              return { claim, message, collected: group, failures, paramOpenings };
            }
            largestGroupSize = Math.max(largestGroupSize, group.length);
          }
          assertUnexpired();
          startNeeded();
        }
        throw new TlsnThresholdError('threshold', failures);
      },
    };
  },
};
