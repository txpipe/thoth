// Threshold collection for tlsn@1: fills hidden-param salts, checks every presentation
// locally before any evidence leaves the machine, and returns openings with the attestment.

import { randomBytes } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import type { CollectedAttestation, TrustedAttestor, TrustedSet } from '@txpipe/thoth-client';
import { attestorIdsOf, memberOf, resolveAttestation } from '@txpipe/thoth-client';
import type { AttestationInput, AttestorDescriptor } from '@txpipe/thoth-core';
import type { Claim, FlatMessage } from '@txpipe/thoth-core/claim';
import { bytes32Schema } from '@txpipe/thoth-core/claim';
import { z } from 'zod';
import { maskOf, type RevealedBytes } from '../http.js';
import {
  deriveTlsnClaim,
  hiddenParamCommitOf,
  observePresentation,
  type TlsnDefinition,
  type TlsnEvidence,
  type TlsnPolicy,
  type TlsnPresentationVerifier,
  tlsnClaimContextDigestOf,
  tlsnEvidenceSchema,
  verifiedPresentationSchema,
} from '../index.js';
import {
  TLSN_CLAIM_CONTEXT_KEY,
  type TlsnProver,
  TlsnProverError,
  type TlsnRequest,
} from '../prover/index.js';
import { HIDDEN_PARAM_SALT_BYTES } from '../url.js';
import type { Attestment, TlsnClientConfig, TlsnCollectedAttestation } from './index.js';

/** A revealed presentation byte carries a secret header value. */
export class SecretHeaderError extends Error {
  /** Build the error; it names no header and carries no value. */
  constructor() {
    super('the presentation reveals a secret header value');
    this.name = 'SecretHeaderError';
  }
}

/** One hidden param's opening, kept on the client for the contract witness. */
export interface TlsnHiddenOpening {
  /** The hidden param value. */
  readonly value: string;
  /** The 32-byte salt used for this collection. */
  readonly salt: Uint8Array;
  /** The 32-byte commitment included in the claim's subject. */
  readonly commit: Uint8Array;
}

/** Why one attestor's attempt was dropped. Carries no remote error text. */
export interface TlsnAttestorFailure {
  /** The attestor's registry slot. */
  readonly registryIndex: number;
  /**
   * What failed: the prover's own reason (`transport` or `no-match`), a
   * revealed secret header value (`secret`), the presentation (`evidence`),
   * the attestor's answer (`attestation`), or the time limit (`timeout`).
   */
  readonly reason: TlsnProverError['reason'] | 'evidence' | 'secret' | 'attestation' | 'timeout';
}

/** An attestment that reached the threshold, plus the attestors that failed and hidden openings. */
export interface TlsnThresholdAttestment<PK, S> extends Attestment<PK, S> {
  /** Attestors that failed. Valid signatures over another message are not failures. */
  readonly failures: readonly TlsnAttestorFailure[];
  /** One opening per hidden param in order of appearance, for contract witnesses. */
  readonly hiddenOpenings: readonly TlsnHiddenOpening[];
}

/** No threshold was reached. Carries no request, evidence, or remote error text. */
export class TlsnThresholdError extends Error {
  /** Why no threshold was reached. */
  readonly reason: 'invalid-options' | 'expired' | 'threshold';
  /** Attestors that failed before `collect` stopped. */
  readonly failures: readonly TlsnAttestorFailure[];

  /**
   * Build the error from its reason and the failures so far.
   *
   * @param options — `cause` is a local error only, never remote error text.
   */
  constructor(
    reason: TlsnThresholdError['reason'],
    failures: readonly TlsnAttestorFailure[] = [],
    options?: ErrorOptions,
  ) {
    super(`tlsn threshold not reached: ${reason}`, options);
    this.name = 'TlsnThresholdError';
    this.reason = reason;
    this.failures = [...failures];
  }
}

/** The claim inputs and limits shared by every attestor in one `collect` call. */
export interface TlsnThresholdOptions {
  /**
   * Per-claim commitment from `holderCommitmentOf(secret)`, 32 bytes. Keep the
   * secret for the contract witness; use a fresh one per claim.
   */
  readonly holder: Uint8Array;
  /** Inclusive start of the signed observation window, Unix seconds, at most 2^32 - 1. */
  readonly windowStart: bigint;
  /** Inclusive end of the signed observation window, Unix seconds, at most 2^32 - 1. */
  readonly windowEnd: bigint;
  /** Local deadline for the whole call, Unix milliseconds. Not signed. */
  readonly expiresAt: number;
  /** Distinct registry slots that must sign the same message. */
  readonly threshold: number;
  /** Time limit per attestor, covering proving, transport, and verification. */
  readonly attestorTimeoutMs: number;
  /** Candidate ids in contact order; defaults to the trusted set's order. */
  readonly attestorIds?: readonly string[];
}

const PROVER_REASONS: ReadonlySet<string> = new Set<TlsnProverError['reason']>([
  'transport',
  'no-match',
]);

const optionsSchema = z
  .object({
    holder: bytes32Schema,
    windowStart: z
      .bigint()
      .min(0n)
      .max(2n ** 32n - 1n),
    windowEnd: z
      .bigint()
      .min(0n)
      .max(2n ** 32n - 1n),
    expiresAt: z.number().int(),
    threshold: z.number().int().positive(),
    // `setTimeout` fires immediately past 2^31 - 1 ms.
    attestorTimeoutMs: z
      .number()
      .int()
      .positive()
      .max(2 ** 31 - 1),
    attestorIds: z.array(z.string()).optional(),
  })
  .refine((window) => window.windowStart <= window.windowEnd, {
    message: 'windowStart must not be after windowEnd',
  });

type Options = z.output<typeof optionsSchema>;
type FailureReason = TlsnAttestorFailure['reason'];
type Outcome<PK, S> =
  | {
      readonly registryIndex: number;
      readonly collected: TlsnCollectedAttestation<PK, S>;
      readonly claim: Claim<number, number>;
      readonly message: FlatMessage;
    }
  | { readonly registryIndex: number; readonly reason: FailureReason };

/** Rejects one attestor's attempt with a safe reason. */
class AttemptError extends Error {
  readonly reason: FailureReason;

  constructor(reason: FailureReason) {
    super(`attestor attempt failed: ${reason}`);
    this.reason = reason;
  }
}

/**
 * Snapshot, validate, and bind `request` to the policy, hidden openings, and
 * claim context digest before any prover or notary runs.
 */
const prepareRequest = (
  request: TlsnRequest,
  policy: TlsnPolicy,
  options: { holder: Uint8Array; windowStart: bigint; windowEnd: bigint },
): { snapshot: TlsnRequest; hiddenOpenings: TlsnHiddenOpening[] } => {
  const copy = structuredClone(request);
  for (const field of ['responseMatches', 'responseRedactions'] as const) {
    if (copy[field] !== undefined && !isDeepStrictEqual(copy[field], policy[field])) {
      throw new Error(`the request's ${field} are not the policy's`);
    }
  }
  if (copy.context !== undefined && Object.hasOwn(copy.context, TLSN_CLAIM_CONTEXT_KEY)) {
    throw new Error(`the request cannot set ${TLSN_CLAIM_CONTEXT_KEY}`);
  }

  const rawHidden = copy.hidden ?? [];
  const hiddenOpenings: TlsnHiddenOpening[] = rawHidden.map((entry) => {
    const salt = entry.salt ?? new Uint8Array(randomBytes(HIDDEN_PARAM_SALT_BYTES));
    const commit = hiddenParamCommitOf(entry.value, salt);
    return { value: entry.value, salt, commit };
  });

  const hiddenCommits = hiddenOpenings.map((opening) => opening.commit);
  const digest = tlsnClaimContextDigestOf({
    policy,
    request: {
      method: copy.method ?? 'GET',
      url: copy.url,
      ...(copy.body === undefined ? {} : { body: copy.body }),
      ...(hiddenCommits.length === 0 ? {} : { hiddenCommits }),
    },
    holder: options.holder,
    windowStart: options.windowStart,
    windowEnd: options.windowEnd,
  });

  const snapshot: TlsnRequest = {
    ...copy,
    ...(hiddenOpenings.length === 0
      ? {}
      : {
          hidden: hiddenOpenings.map(({ value, salt }) => ({ value, salt: new Uint8Array(salt) })),
        }),
    responseMatches: structuredClone(policy.responseMatches),
    responseRedactions: structuredClone(policy.responseRedactions),
    context: { ...copy.context, [TLSN_CLAIM_CONTEXT_KEY]: Buffer.from(digest).toString('hex') },
  };
  return { snapshot, hiddenOpenings };
};

const proveWith = async <PK>(
  provers: Readonly<Record<string, TlsnProver>>,
  attestor: AttestorDescriptor<TlsnDefinition, PK>,
  request: TlsnRequest,
): Promise<TlsnEvidence> => {
  const prover = Object.hasOwn(provers, attestor.id) ? provers[attestor.id] : undefined;
  if (prover === undefined) {
    throw new Error(`no prover for attestor ${attestor.id}`);
  }
  let proved: TlsnEvidence;
  try {
    proved = await prover.prove(structuredClone(request));
  } catch (error) {
    if (error instanceof TlsnProverError && PROVER_REASONS.has(error.reason)) {
      throw new TlsnProverError(error.reason);
    }
    throw new Error(`tlsn prover for attestor ${attestor.id} failed`);
  }
  return tlsnEvidenceSchema.parse(proved);
};

/** Whether any revealed run of bytes contains `needle`. */
const revealsText = (bytes: RevealedBytes, needle: Uint8Array): boolean => {
  if (needle.length === 0) return false;
  const mask = maskOf(bytes);
  // Hidden bytes become a byte no header value holds, so a match is all revealed.
  const visible = Buffer.from(bytes.data.map((byte, index) => (mask[index] === 1 ? byte : 0)));
  return visible.indexOf(Buffer.from(needle)) >= 0;
};

/**
 * Verify a presentation locally and build the claim it supports, before any
 * evidence leaves the machine.
 *
 * Recomputes the claim context digest from `observation.request` and requires
 * it to match the requested digest, so a prover that revealed a hidden param
 * byte yields another template and fails here.
 */
const buildClaimProposal = async (options: {
  evidence: TlsnEvidence;
  presentationVerifier: TlsnPresentationVerifier;
  request: TlsnRequest;
  policy: TlsnPolicy;
  appId: Uint8Array;
  holder: Uint8Array;
  valueSlots: number;
  byteSlots: number;
  windowStart: bigint;
  windowEnd: bigint;
}): Promise<Claim<number, number>> => {
  const { evidence, request, policy, holder, windowStart, windowEnd } = options;
  const verified = verifiedPresentationSchema.parse(
    await options.presentationVerifier.verify(evidence),
  );
  for (const value of Object.values(request.secretHeaders ?? {})) {
    const needle = new TextEncoder().encode(value);
    if (revealsText(verified.sent, needle) || revealsText(verified.received, needle)) {
      throw new SecretHeaderError();
    }
  }
  const observation = observePresentation(verified, policy);
  const expected = request.context?.[TLSN_CLAIM_CONTEXT_KEY];
  if (typeof expected !== 'string') {
    throw new Error('the request carries no claim context digest');
  }
  const observedDigest = tlsnClaimContextDigestOf({
    policy,
    request: observation.request,
    holder,
    windowStart,
    windowEnd,
  });
  if (
    Buffer.from(observation.claimContext).toString('hex') !== expected ||
    Buffer.from(observedDigest).toString('hex') !== expected
  ) {
    throw new Error('the presentation does not match the requested claim context');
  }
  if (observation.time < windowStart || observation.time > windowEnd) {
    throw new Error('the notary observed outside the window');
  }
  return deriveTlsnClaim({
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

const attestWith = async <PK, S>(
  config: TlsnClientConfig<PK, S>,
  member: TrustedAttestor<TlsnDefinition, PK>,
  evidence: TlsnEvidence,
  claim: Claim<number, number>,
): Promise<CollectedAttestation<Claim<number, number>, PK, S>> => {
  const input = { policy: config.policy, evidence, claim } as unknown as AttestationInput<
    z.input<TlsnDefinition['policy']>,
    z.input<TlsnDefinition['evidence']>,
    z.input<TlsnDefinition['claim']>
  >;
  const attestation = await config.transport.request(member.attestor, input);
  return resolveAttestation({
    trusted: config.trusted,
    member,
    attestation,
    verifier: config.verifier,
    expectedClaim: claim,
  });
};

const reasonOf = (error: unknown, fallback: FailureReason, proving: boolean): FailureReason => {
  if (error instanceof SecretHeaderError) {
    return 'secret';
  }
  if (proving && error instanceof TlsnProverError) {
    return error.reason;
  }
  return fallback;
};

const parseOptions = <PK>(
  trusted: TrustedSet<TlsnDefinition, PK>,
  supplied: TlsnThresholdOptions,
): { options: Options; candidates: TrustedAttestor<TlsnDefinition, PK>[] } => {
  try {
    const options = optionsSchema.parse(supplied);
    const ids = options.attestorIds ?? attestorIdsOf(trusted);
    // A trusted set maps ids one-to-one onto slots, so distinct ids are distinct slots.
    const candidates = [...new Set(ids)].map((id) => memberOf(trusted, id));
    if (candidates.length < options.threshold) {
      throw new Error('fewer candidate slots than the threshold');
    }
    return { options, candidates };
  } catch {
    throw new TlsnThresholdError('invalid-options');
  }
};

const runAttempt = async <PK, S>(
  config: TlsnClientConfig<PK, S>,
  request: TlsnRequest,
  options: Options,
  member: TrustedAttestor<TlsnDefinition, PK>,
): Promise<Outcome<PK, S>> => {
  const { attestor, registryIndex } = member;
  const deadline = Math.min(Date.now() + options.attestorTimeoutMs, options.expiresAt);
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new AttemptError('timeout')), deadline - Date.now());
  });

  // Run one step, keeping only a safe reason for its failure, never the error's text.
  const step = async <T>(reason: FailureReason, run: () => Promise<T>, proving = false) => {
    let result: T;
    try {
      result = await run();
    } catch (error) {
      throw new AttemptError(reasonOf(error, reason, proving));
    }
    if (Date.now() >= deadline) {
      throw new AttemptError('timeout');
    }
    return result;
  };

  const attempt = async () => {
    const evidence = await step(
      'evidence',
      () => proveWith(config.provers, attestor, request),
      true,
    );
    const claim = await step('evidence', () =>
      buildClaimProposal({
        evidence,
        presentationVerifier: config.presentationVerifier,
        request,
        policy: config.policy,
        appId: config.appId,
        holder: options.holder,
        valueSlots: config.valueSlots,
        byteSlots: config.byteSlots ?? 0,
        windowStart: options.windowStart,
        windowEnd: options.windowEnd,
      }),
    );
    const collected = await step('attestation', () => attestWith(config, member, evidence, claim));
    return { collected, claim, message: collected.attestation.message };
  };

  try {
    const settled = await Promise.race([attempt(), timeout]);
    return { registryIndex, ...settled };
  } catch (error) {
    return { registryIndex, reason: error instanceof AttemptError ? error.reason : 'evidence' };
  } finally {
    clearTimeout(timer);
  }
};

/**
 * Collect a threshold of attestations over one exact message.
 *
 * Starts `threshold` attempts at once, and a spare only when the attempts in
 * flight cannot bring any message to the threshold any more.
 *
 * @returns the first message to reach the threshold, attestations sorted by
 *   registry slot, and the hidden-param openings kept local to this client.
 * @throws {@link TlsnThresholdError} if the options or request are invalid, the
 *   deadline expires, or the candidates run out.
 */
export const collectThreshold = async <PK, S>(
  config: TlsnClientConfig<PK, S>,
  request: TlsnRequest,
  supplied: TlsnThresholdOptions,
): Promise<TlsnThresholdAttestment<PK, S>> => {
  const { options, candidates } = parseOptions(config.trusted, supplied);
  let snapshot: TlsnRequest;
  let hiddenOpenings: TlsnHiddenOpening[];
  try {
    ({ snapshot, hiddenOpenings } = prepareRequest(request, config.policy, options));
  } catch (error) {
    throw new TlsnThresholdError('invalid-options', [], { cause: error });
  }
  const failures: TlsnAttestorFailure[] = [];
  const assertUnexpired = () => {
    if (Date.now() >= options.expiresAt) {
      throw new TlsnThresholdError('expired', failures);
    }
  };

  const groups = new Map<string, TlsnCollectedAttestation<PK, S>[]>();
  const pending = new Map<number, Promise<Outcome<PK, S>>>();
  let largestGroupSize = 0;
  // `largestGroupSize + pending.size` never exceeds the threshold, so when a group
  // reaches it, no other attempt is still pending.
  const startNeeded = () => {
    while (largestGroupSize + pending.size < options.threshold) {
      const member = candidates.shift();
      if (member === undefined) return;
      pending.set(member.registryIndex, runAttempt(config, snapshot, options, member));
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
        return { claim, message, collected: group, failures, hiddenOpenings };
      }
      largestGroupSize = Math.max(largestGroupSize, group.length);
    }
    // Checked after recording the outcome, so a reached threshold is returned and
    // the expired error lists every failure.
    assertUnexpired();
    startNeeded();
  }
  throw new TlsnThresholdError('threshold', failures);
};
