// The tlsn-private@1 law: TLSNotary attestation with hidden URL path parameters
// (`host/path/{id}/baba`). Each placeholder stays hidden from both the notary
// (MPC-TLS) and the attestors (unrevealed SHA-256 transcript commitment + Spartan2
// ZK proof of safe path-segment charset and cross-attestor `idCommit`).

import { createHash } from 'node:crypto';
import type { AttestationInput } from '@txpipe/thoth-core';
import type { Claim, FlatMessage } from '@txpipe/thoth-core/claim';
import { CLAIM_VERSION } from '@txpipe/thoth-core/claim';
import {
  type CanonicalValue,
  claimContextDigestOf,
  policyHashOf,
  subjectHashOf,
} from '@txpipe/thoth-core/claim-context';
import { z } from 'zod';
import { redactedResponseText } from '../http.js';
import {
  assertPolicySlotsInRange,
  normalizeTlsnPolicy,
  TLSN_CLAIM_CONTEXT_EXTENSION,
  TLSN_LIMITS,
  type TlsnPolicy,
  type TlsnSlot,
  type tlsnClaimSchema,
  tlsnEvidenceSchema,
  tlsnPolicySchema,
  verifiedPresentationSchema,
} from '../index.js';
import { disclosedValuesOf } from '../match.js';
import { BYTE_VALUE_BYTES, parseFieldValue } from '../values.js';
import {
  computePathParamIdCommit,
  MAX_PATH_PARAM_LENGTH,
  MAX_PATH_PARAMS,
  PATH_PARAM_CHARSETS,
  type PathParamCharset,
  type PathParamRule,
  parsePathTemplate,
  privateRequestReveals,
  readPrivatePathRequest,
  renderPathTemplate,
  validatePathParamValue,
} from './template.js';

export type { PathParamCharset, PathParamRule };
export {
  computePathParamIdCommit,
  MAX_PATH_PARAM_LENGTH,
  MAX_PATH_PARAMS,
  PATH_PARAM_CHARSETS,
  parsePathTemplate,
  privateRequestReveals,
  readPrivatePathRequest,
  renderPathTemplate,
  validatePathParamValue,
};

/** The law's versioned tag, hashed into every tlsn-private@1 policy hash. */
export const TLSN_PRIVATE_LAW = 'tlsn-private@1';

/** Input caps applied to tlsn-private@1 policies and evidence. */
export const TLSN_PRIVATE_LIMITS = Object.freeze({
  ...TLSN_LIMITS,
  pathTemplateLength: 1024,
  /** Hex characters of one Spartan2 param ZK proof (~156 KB hex). */
  paramProofLength: 1024 * 1024,
});

const sha256 = (data: string | Uint8Array): Uint8Array =>
  new Uint8Array(createHash('sha256').update(data).digest());

const sameBytes = (a: Uint8Array, b: Uint8Array): boolean =>
  a.length === b.length && a.every((byte, index) => byte === b[index]);

const stripTrailingDot = (host: string): string => (host.endsWith('.') ? host.slice(0, -1) : host);

const canonicalHost = (host: string): string => stripTrailingDot(host.toLowerCase());

const hostAllowed = (host: string, allowedHosts: readonly string[]): boolean =>
  allowedHosts.some((entry) => {
    const allowed = canonicalHost(entry);
    return host === allowed || host.endsWith(`.${allowed}`);
  });

/** The policy a tlsn-private@1 attestor enforces. */
export interface TlsnPrivatePolicy extends TlsnPolicy {
  /**
   * Canonical path template with one or more `{param}` placeholders, such as
   * `/path/{id}/baba`. Every placeholder stays hidden from the attestors.
   */
  pathTemplate: string;
  /** Charset and maximum length rule for each `{param}` in `pathTemplate`. */
  pathParams: Readonly<Record<string, PathParamRule>>;
}

/** One hidden parameter's hiding commitment and Spartan2 ZK proof. */
export interface TlsnParamProof {
  /** Placeholder name from `pathTemplate`. */
  readonly name: string;
  /** 32-byte `SHA256("thoth:tlsn-param:v1\0" || padded[64] || len_u8 || idSalt[32])`, hex. */
  readonly idCommit: string;
  /** Serialized SpartanZkSNARK proof, lowercase hex. */
  readonly proof: string;
}

/** What the client sends a tlsn-private@1 attestor: presentation plus hidden-param ZK proofs. */
export interface TlsnPrivateEvidence {
  readonly presentation: string;
  readonly paramProofs: readonly TlsnParamProof[];
}

/** One notary-signed plaintext hash commitment returned by `thoth-tlsn verify`. */
export interface TranscriptCommitmentView {
  readonly direction: 'sent' | 'received';
  readonly ranges: readonly (readonly [number, number])[];
  readonly alg: string;
  readonly hash: string;
}

/** One ZK verification check for a hidden path parameter. */
export interface TlsnParamProofCheck {
  /** 32-byte SHA-256 plaintext hash commitment from the notary-signed attestation, hex. */
  readonly tlsnCommitment: string;
  /** 32-byte cross-attestor `idCommit` submitted by the client, hex. */
  readonly idCommit: string;
  /** Exact hidden byte length (`end - start`), 1..=64. */
  readonly paramLen: number;
  /** Allowed path-segment charset enforced by the policy. */
  readonly charset: PathParamCharset;
  /** Serialized SpartanZkSNARK proof, lowercase hex. */
  readonly proof: string;
}

/** Verifies the Spartan2 ZK proofs for hidden path parameters. */
export interface TlsnParamProofVerifier {
  /**
   * Verify every check in `checks`.
   *
   * @throws if any ZK proof is malformed or does not verify for its public statement.
   */
  verifyParams(checks: readonly TlsnParamProofCheck[]): Promise<void>;
}

const pathParamRuleSchema = z.strictObject({
  charset: z.enum(PATH_PARAM_CHARSETS),
  maxLength: z.number().int().min(1).max(MAX_PATH_PARAM_LENGTH).optional(),
});

/** Runtime validator for {@link TlsnPrivatePolicy}. */
export const tlsnPrivatePolicySchema = tlsnPolicySchema
  .extend({
    pathTemplate: z.string().min(3).max(TLSN_PRIVATE_LIMITS.pathTemplateLength),
    pathParams: z.record(z.string(), pathParamRuleSchema),
  })
  .superRefine((policy, context) => {
    let parsed: ReturnType<typeof parsePathTemplate>;
    try {
      parsed = parsePathTemplate(policy.pathTemplate);
    } catch (error) {
      context.addIssue({
        code: 'custom',
        message: error instanceof Error ? error.message : 'invalid pathTemplate',
        path: ['pathTemplate'],
      });
      return;
    }
    const declared = new Set(parsed.paramNames);
    for (const name of parsed.paramNames) {
      if (!Object.hasOwn(policy.pathParams, name)) {
        context.addIssue({
          code: 'custom',
          message: `pathParams is missing a rule for placeholder '${name}'`,
          path: ['pathParams', name],
        });
      }
    }
    for (const name of Object.keys(policy.pathParams)) {
      if (!declared.has(name)) {
        context.addIssue({
          code: 'custom',
          message: `pathParams declares unused parameter '${name}'`,
          path: ['pathParams', name],
        });
      }
    }
  });

/** Runtime validator for {@link TlsnPrivateEvidence}. */
export const tlsnPrivateEvidenceSchema = z.strictObject({
  presentation: tlsnEvidenceSchema.shape.presentation,
  paramProofs: z
    .array(
      z.strictObject({
        name: z.string().min(1).max(32),
        idCommit: z
          .string()
          .regex(/^[0-9a-f]{64}$/, { message: 'idCommit must be 32 bytes as lowercase hex' }),
        proof: z
          .string()
          .max(TLSN_PRIVATE_LIMITS.paramProofLength)
          .regex(/^(?:[0-9a-f]{2})+$/, { message: 'param proof must be lowercase hex' }),
      }),
    )
    .min(1)
    .max(MAX_PATH_PARAMS)
    .refine((proofs) => new Set(proofs.map(({ name }) => name)).size === proofs.length, {
      message: 'duplicate parameter proof name',
    }),
});

const commitmentSchema = z.object({
  direction: z.enum(['sent', 'received']),
  ranges: z.array(z.tuple([z.number().int().nonnegative(), z.number().int().nonnegative()])),
  alg: z.string(),
  hash: z.string().regex(/^(?:[0-9a-f]{2})+$/),
});

/** Validator for `thoth-tlsn verify` output, including notary-signed `commitments`. */
export const verifiedPrivatePresentationSchema = verifiedPresentationSchema.extend({
  commitments: z.array(commitmentSchema),
});

/** Verified presentation including notary-signed transcript commitments. */
export type VerifiedPrivatePresentation = z.output<typeof verifiedPrivatePresentationSchema>;

/** The tlsn-private@1 kind definition. */
export interface TlsnPrivateDefinition {
  readonly kind: typeof TLSN_PRIVATE_LAW;
  readonly policy: typeof tlsnPrivatePolicySchema;
  readonly evidence: typeof tlsnPrivateEvidenceSchema;
  readonly claim: typeof tlsnClaimSchema;
  verify(
    input: AttestationInput<TlsnPrivatePolicy, TlsnPrivateEvidence, Claim<number, number>>,
  ): Promise<void>;
  message(claim: Claim<number, number>): FlatMessage;
}

/**
 * Normalize a {@link TlsnPrivatePolicy} into its canonical hashed form: base
 * `tlsn@1` fields normalized, `pathTemplate` verbatim, and `pathParams` with
 * explicit `maxLength` ordered by key.
 *
 * @throws if the policy fails {@link tlsnPrivatePolicySchema}.
 */
export const normalizeTlsnPrivatePolicy = (policy: TlsnPrivatePolicy) => {
  const parsed = tlsnPrivatePolicySchema.parse(policy);
  const { pathTemplate, pathParams, ...base } = parsed;
  const normalizedBase = normalizeTlsnPolicy(base);
  const normalizedParams: Record<string, { charset: PathParamCharset; maxLength: number }> = {};
  for (const name of Object.keys(pathParams).sort()) {
    const rule = pathParams[name] as PathParamRule;
    normalizedParams[name] = {
      charset: rule.charset,
      maxLength: rule.maxLength ?? MAX_PATH_PARAM_LENGTH,
    };
  }
  return {
    ...normalizedBase,
    pathTemplate,
    pathParams: normalizedParams,
  };
};

type NormalizedPrivatePolicy = ReturnType<typeof normalizeTlsnPrivatePolicy>;

const hashNormalized = (normalized: NormalizedPrivatePolicy): Uint8Array =>
  policyHashOf(TLSN_PRIVATE_LAW, normalized as unknown as CanonicalValue, normalized.claimVersion);

/**
 * Hash a policy under `tlsn-private@1`.
 *
 * @throws if the policy fails {@link tlsnPrivatePolicySchema}.
 */
export const tlsnPrivatePolicyHashOf = (policy: TlsnPrivatePolicy): Uint8Array =>
  hashNormalized(normalizeTlsnPrivatePolicy(policy));

/** The subject inputs for one tlsn-private@1 request (without revealing concrete param values). */
export interface TlsnPrivateSubjectRequest {
  readonly method: string;
  readonly host: string;
  readonly pathTemplate: string;
  readonly body?: string | Uint8Array;
  /** 32-byte `idCommit` per placeholder, in `pathTemplate` order. */
  readonly paramCommits: readonly Uint8Array[];
}

/**
 * The tlsn-private@1 subject fields: `[method, host, pathTemplate, body, ...paramCommits]`,
 * each 32 bytes, matching a Compact struct with fixed `Bytes<32>` fields (ADR 0001).
 */
export interface TlsnPrivateSubject {
  readonly method: Uint8Array;
  readonly host: Uint8Array;
  readonly pathTemplate: Uint8Array;
  readonly body: Uint8Array;
  readonly paramCommits: readonly Uint8Array[];
}

/** Build the 32-byte subject fields for a tlsn-private@1 request. */
export const tlsnPrivateSubjectOf = (request: TlsnPrivateSubjectRequest): TlsnPrivateSubject => ({
  method: sha256(request.method.toUpperCase()),
  host: sha256(canonicalHost(request.host)),
  pathTemplate: sha256(request.pathTemplate),
  body: sha256(request.body ?? ''),
  paramCommits: request.paramCommits.map((commit) => new Uint8Array(commit)),
});

/**
 * Hash the subject of a tlsn-private@1 request:
 * `subjectHashOf([method, host, pathTemplate, body, ...paramCommits])`.
 *
 * @throws if any `paramCommit` is not 32 bytes.
 */
export const tlsnPrivateSubjectHashOf = (request: TlsnPrivateSubjectRequest): Uint8Array => {
  const { method, host, pathTemplate, body, paramCommits } = tlsnPrivateSubjectOf(request);
  return subjectHashOf([method, host, pathTemplate, body, ...paramCommits]);
};

/**
 * Compute the claim context digest the notary signs for a tlsn-private@1 claim.
 *
 * @throws if the policy fails validation, a byte field is not 32 bytes, or a window bound is negative.
 */
export const tlsnPrivateClaimContextDigestOf = (options: {
  policy: TlsnPrivatePolicy;
  request: TlsnPrivateSubjectRequest;
  /** Per-claim holder commitment, 32 bytes. */
  holder: Uint8Array;
  /** Unix seconds. */
  windowStart: bigint;
  /** Unix seconds. */
  windowEnd: bigint;
}): Uint8Array =>
  claimContextDigestOf({
    policyHash: tlsnPrivatePolicyHashOf(options.policy),
    subjectHash: tlsnPrivateSubjectHashOf(options.request),
    holder: options.holder,
    windowStart: options.windowStart,
    windowEnd: options.windowEnd,
  });

/** What one verified private-path presentation and its ZK proofs authenticate. */
export interface TlsnPrivateObservation {
  readonly serverName: string;
  readonly time: bigint;
  readonly request: TlsnPrivateSubjectRequest;
  readonly claimContext: Uint8Array;
  readonly disclosedValues: Readonly<Record<string, string>>;
}

const EXTENSION_ID = new TextEncoder().encode(TLSN_CLAIM_CONTEXT_EXTENSION);

const slotValueOf = (
  slot: TlsnSlot,
  disclosed: Readonly<Record<string, string>>,
): bigint | Uint8Array | null => {
  const raw = Object.hasOwn(disclosed, slot.name) ? disclosed[slot.name] : undefined;
  return typeof raw === 'string' ? parseFieldValue(raw, slot.parse, slot.length) : null;
};

/**
 * Observe a verified presentation and verify every hidden path-parameter ZK proof
 * against the notary-signed SHA-256 transcript commitments.
 *
 * @throws on the first failed host, template, commitment, ZK proof, body, response, or extension check.
 */
export const observePrivatePresentation = async (
  verified: VerifiedPrivatePresentation,
  evidence: TlsnPrivateEvidence,
  policy: TlsnPrivatePolicy,
  paramVerifier: TlsnParamProofVerifier,
): Promise<TlsnPrivateObservation> => {
  const normalized = normalizeTlsnPrivatePolicy(policy);
  const parsedTemplate = parsePathTemplate(normalized.pathTemplate);
  const serverName = canonicalHost(verified.serverName);
  if (!hostAllowed(serverName, normalized.allowedHosts)) {
    throw new Error(`server ${serverName} is not in the allowlist`);
  }

  const request = readPrivatePathRequest(verified.sent, parsedTemplate, normalized.pathParams);
  if (canonicalHost(request.host) !== serverName) {
    throw new Error(`the request Host ${request.host} is not the attested server ${serverName}`);
  }

  // Match every template placeholder to both an exact notary-signed SHA-256 commitment
  // and its client-supplied ZK proof.
  if (evidence.paramProofs.length !== parsedTemplate.paramNames.length) {
    throw new Error(
      `expected ${parsedTemplate.paramNames.length} paramProofs, got ${evidence.paramProofs.length}`,
    );
  }
  const proofByName = new Map(evidence.paramProofs.map((p) => [p.name, p]));
  const checks: TlsnParamProofCheck[] = [];
  const paramCommits: Uint8Array[] = [];

  for (const located of request.paramRanges) {
    const [start, end] = located.range;
    const paramProof = proofByName.get(located.name);
    if (paramProof === undefined) {
      throw new Error(`missing ZK paramProof for placeholder '${located.name}'`);
    }
    const commitment = verified.commitments.find(
      (c) =>
        c.direction === 'sent' &&
        c.alg === 'sha256' &&
        c.ranges.length === 1 &&
        c.ranges[0]?.[0] === start &&
        c.ranges[0]?.[1] === end,
    );
    if (commitment === undefined) {
      throw new Error(
        `missing notary-signed SHA-256 commitment for hidden parameter '${located.name}' at [${start}, ${end})`,
      );
    }
    const rule = normalized.pathParams[located.name] as {
      charset: PathParamCharset;
      maxLength: number;
    };
    checks.push({
      tlsnCommitment: commitment.hash,
      idCommit: paramProof.idCommit,
      paramLen: end - start,
      charset: rule.charset,
      proof: paramProof.proof,
    });
    paramCommits.push(new Uint8Array(Buffer.from(paramProof.idCommit, 'hex')));
  }

  // Cryptographically verify every hidden parameter's transcript binding, charset, and idCommit.
  await paramVerifier.verifyParams(checks);

  const { bodyPolicy } = normalized;
  if (bodyPolicy === 'ignored' && request.body.length !== 0) {
    throw new Error("the request body must be empty under bodyPolicy: 'ignored'");
  }
  if (bodyPolicy === 'non-empty' && request.body.length === 0) {
    throw new Error('the request body is empty but the policy requires a non-empty body');
  }
  if (typeof bodyPolicy === 'object' && !sameBytes(sha256(request.body), bodyPolicy.sha256)) {
    throw new Error('the request body does not match the policy');
  }

  const disclosedValues = disclosedValuesOf(
    redactedResponseText(verified.received),
    normalized.responseMatches,
  );
  for (const slot of normalized.slots) {
    if (!slot.optional && slotValueOf(slot, disclosedValues) === null) {
      throw new Error(`policy requires a certifiable value for "${slot.name}"`);
    }
  }

  const contexts = verified.extensions.filter((extension) => sameBytes(extension.id, EXTENSION_ID));
  if (verified.extensions.length !== 1 || contexts.length !== 1) {
    throw new Error('the attestation must carry exactly one extension, the claim context digest');
  }
  const claimContext = (contexts[0] as { value: Uint8Array }).value;
  if (claimContext.length !== 32) {
    throw new Error('the claim context digest is not 32 bytes');
  }

  return {
    serverName,
    time: BigInt(verified.time),
    request: {
      method: request.method,
      host: serverName,
      pathTemplate: normalized.pathTemplate,
      body: request.body,
      paramCommits,
    },
    claimContext,
    disclosedValues,
  };
};

/**
 * Derive the claim a tlsn-private@1 attestor signs from an observation.
 *
 * @throws if a policy slot is out of range or in the wrong region.
 */
export const deriveTlsnPrivateClaim = (options: {
  observation: TlsnPrivateObservation;
  policy: TlsnPrivatePolicy;
  /** 32 bytes. */
  appId: Uint8Array;
  /** Per-claim holder commitment, 32 bytes. */
  holder: Uint8Array;
  /** The contract's `#V`. */
  valueSlots: number;
  /** The contract's `#W`. */
  byteSlots: number;
  /** Unix seconds. */
  windowStart: bigint;
  /** Unix seconds. */
  windowEnd: bigint;
}): Claim<number, number> => {
  const { observation, policy, appId, holder, valueSlots, byteSlots, windowStart, windowEnd } =
    options;
  assertPolicySlotsInRange(policy, valueSlots, byteSlots);
  const normalized = normalizeTlsnPrivatePolicy(policy);
  const present = Array.from({ length: valueSlots + byteSlots }, () => false);
  const values = Array.from({ length: valueSlots }, () => 0n);
  const byteValues = Array.from({ length: byteSlots }, () => new Uint8Array(BYTE_VALUE_BYTES));
  for (const slot of normalized.slots) {
    const value = slotValueOf(slot, observation.disclosedValues);
    if (value === null) continue;
    present[slot.slot] = true;
    if (typeof value === 'bigint') {
      values[slot.slot] = value;
    } else {
      byteValues[slot.slot - valueSlots] = new Uint8Array(value);
    }
  }
  return {
    version: normalized.claimVersion ?? CLAIM_VERSION,
    appId,
    holder,
    salt: observation.claimContext,
    policyHash: hashNormalized(normalized),
    windowStart,
    windowEnd,
    subjectHash: tlsnPrivateSubjectHashOf(observation.request),
    present,
    values,
    byteValues,
  };
};
