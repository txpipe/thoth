// The tlsn@1 law: zkFetch's policy and claim over TLSNotary presentations, with hidden
// params proved in zero knowledge and committed in the subject.

import { createHash } from 'node:crypto';
import type { AttestationInput } from '@txpipe/thoth-core';
import type { Claim, ClaimInput, FlatMessage } from '@txpipe/thoth-core/claim';
import { CLAIM_VERSION, claimSchema } from '@txpipe/thoth-core/claim';
import {
  type CanonicalValue,
  claimContextDigestOf,
  policyHashOf,
  subjectHashOf,
} from '@txpipe/thoth-core/claim-context';
import { z } from 'zod';
import { maskOf, readRequest, redactedResponseText } from './http.js';
import { disclosedValuesOf, type TlsnResponseMatch } from './match.js';
import type { TlsnResponseRedaction } from './redact.js';
import { ruleCompileError, ruleGroupNames } from './regex.js';
import {
  assertHiddenParamSalt,
  assertValidHiddenParamValue,
  canonicalHost,
  HIDDEN_PARAM_MAX_BYTES,
  HIDDEN_PARAM_SALT_BYTES,
  hostAllowed,
  hostEntryIssue,
  MAX_HIDDEN_PARAMS,
  parseTlsnUrl,
  sameBytes,
} from './url.js';
import {
  BYTE_VALUE_BYTES,
  isByteRule,
  parseFieldValue,
  type TlsnByteRule,
  type TlsnParseRule,
} from './values.js';

export type { TlsnByteRule, TlsnParseRule, TlsnResponseMatch, TlsnResponseRedaction };
export { isByteRule, parseFieldValue };

/** The law's versioned tag, hashed into every policy hash. */
export const TLSN_LAW = 'tlsn@1';

/** The attestation extension id under which the notary signs the claim context digest. */
export const TLSN_CLAIM_CONTEXT_EXTENSION = 'thoth.claim-context';

/** Domain tag for hidden-param commitments, 21 bytes with no trailing NUL. */
export const HIDDEN_PARAM_TAG = 'thoth:hidden-param:v1';

/** Input caps an attestor applies before any costlier check. */
export const TLSN_LIMITS = Object.freeze({
  allowedHosts: 32,
  hostLength: 253,
  slots: 64,
  slotNameLength: 64,
  responseMatches: 32,
  responseRedactions: 32,
  ruleLength: 4096,
  valueSlots: 256,
  byteSlots: 64,
  /** Maximum hidden params in one request. */
  hiddenParams: MAX_HIDDEN_PARAMS,
  /** Maximum bytes of one hidden param. */
  hiddenParamLength: HIDDEN_PARAM_MAX_BYTES,
  /** Hex characters of one presentation (4 MiB binary). */
  presentationLength: 8 * 1024 * 1024,
  /** Hex characters of one hidden-param proof (512 KiB binary). */
  proofLength: 1024 * 1024,
});

const sha256 = (data: string | Uint8Array): Uint8Array =>
  new Uint8Array(createHash('sha256').update(data).digest());

const bytesToHex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');

const EMPTY_BODY_SHA256 = bytesToHex(sha256(''));
const HIDDEN_PARAM_TAG_BYTES = new TextEncoder().encode(HIDDEN_PARAM_TAG);

/**
 * Compute the session-independent commitment for one hidden param:
 * `SHA256("thoth:hidden-param:v1" || value zero-padded to 64 || salt[32])`.
 *
 * Matches Compact `persistentHash` of `struct HiddenParam { tag: Bytes<21>;
 * value: Bytes<64>; salt: Bytes<32>; }`.
 *
 * @param value — 1–64 bytes from `[0-9A-Za-z_-]`.
 * @param salt — 32 uniformly random bytes, fresh per hidden param per collect.
 * @throws if `value` violates the charset/length rule or `salt` is not 32 bytes.
 */
export const hiddenParamCommitOf = (value: string, salt: Uint8Array): Uint8Array => {
  assertValidHiddenParamValue(value);
  assertHiddenParamSalt(salt);
  const preimage = new Uint8Array(
    HIDDEN_PARAM_TAG_BYTES.length + HIDDEN_PARAM_MAX_BYTES + HIDDEN_PARAM_SALT_BYTES,
  );
  preimage.set(HIDDEN_PARAM_TAG_BYTES, 0);
  const valueBytes = Buffer.from(value, 'ascii');
  preimage.set(valueBytes, HIDDEN_PARAM_TAG_BYTES.length);
  preimage.set(salt, HIDDEN_PARAM_TAG_BYTES.length + HIDDEN_PARAM_MAX_BYTES);
  return sha256(preimage);
};

/** One claim-slot binding: which disclosed value feeds which slot, and how it is parsed. */
export interface TlsnSlot {
  /** Index into the claim's value slots: numeric `0..V-1`, byte `V..V+W-1`. */
  slot: number;
  /** The named regex group to read from the disclosed values. */
  name: string;
  parse: TlsnParseRule;
  /** Exact byte length, 1–32, byte rules only. */
  length?: number;
  /** When true, an absent or unparseable disclosure is signed unpresent instead of rejected. */
  optional?: boolean;
}

/**
 * How the policy constrains the request body, which the attestor reads from
 * the presentation: `ignored` requires an empty body, `non-empty` a non-empty
 * one, and `{ sha256 }` one exact non-empty body.
 */
export type TlsnBodyPolicy = 'ignored' | 'non-empty' | { readonly sha256: Uint8Array };

/**
 * The policy a tlsn@1 attestor enforces. It has the zkFetch policy's shape and
 * meaning, so one policy object serves either kind.
 */
export interface TlsnPolicy {
  /**
   * Hosts the request may target: exact, or any subdomain of one. An entry is a
   * canonical WHATWG `URL` host without a port; ASCII case and one trailing dot
   * are normalized, and any other spelling `URL` would rewrite is refused.
   */
  allowedHosts: readonly string[];
  slots: readonly TlsnSlot[];
  /** The response patterns the attestor applies to the redacted response. */
  responseMatches: readonly TlsnResponseMatch[];
  /** The slices of the response the prover reveals. Everything else stays hidden. */
  responseRedactions: readonly TlsnResponseRedaction[];
  bodyPolicy: TlsnBodyPolicy;
  /** The claim version the attestor signs, 0–255. Defaults to 1. */
  claimVersion?: bigint;
}

/** One hidden param's commitment and ZK proof carried in {@link TlsnEvidence}. */
export interface TlsnHiddenEvidence {
  /** 32-byte hidden-param commitment, as lowercase hex. */
  commit: string;
  /** Serialized ZK proof, as lowercase hex. */
  proof: string;
}

/** What the client sends an attestor: one TLSNotary presentation, plus any hidden-param proofs. */
export interface TlsnEvidence {
  presentation: string;
  hidden?: TlsnHiddenEvidence[];
}

/** A notary's public key, as `thoth-tlsn notary-key` prints it. */
export interface TlsnNotaryKey {
  /** The key algorithm, such as `k256`. */
  alg: string;
  /** The key, as lowercase hex. */
  key: string;
}

// A `{{name}}` template is filled from caller-chosen values in Reclaim, so it would let
// one policy run different rules; neither kind accepts one.
const noTemplate = (rule: string): boolean => !/\{\{[^{}]+\}\}/.test(rule);
const TEMPLATE_ERROR = 'disclosure rules cannot use {{param}} templates';

const ruleText = z.string().max(TLSN_LIMITS.ruleLength);

const refineRule = (source: string, context: z.RefinementCtx, path: string[]): void => {
  const reason = ruleCompileError(source);
  if (reason !== undefined) {
    context.addIssue({
      code: 'custom',
      message: `regex does not compile under RE2: ${reason}`,
      path,
    });
  }
};

/**
 * Runtime validator for {@link TlsnPolicy}.
 *
 * It accepts the zkFetch policies tlsn@1 can enforce: rule entries are strict
 * and template-free, every regex compiles under RE2, and every slot names a
 * group a regex match declares. It refuses `xPath` redactions and `host:port`
 * entries, which tlsn@1 cannot honour.
 */
export const tlsnPolicySchema = z
  .strictObject({
    allowedHosts: z
      .array(
        z
          .string()
          .max(TLSN_LIMITS.hostLength)
          .superRefine((entry, context) => {
            if (entry.length > TLSN_LIMITS.hostLength) {
              return;
            }
            const message = hostEntryIssue(entry, TLSN_LIMITS.hostLength);
            if (message !== undefined) {
              context.addIssue({ code: 'custom', message });
            }
          }),
      )
      .min(1)
      .max(TLSN_LIMITS.allowedHosts),
    slots: z
      .array(
        z
          .strictObject({
            slot: z.number().int().nonnegative(),
            name: z.string().min(1).max(TLSN_LIMITS.slotNameLength),
            parse: z.enum(['int', 'float', 'bytes', 'hex', 'base64']),
            length: z.number().int().min(1).max(BYTE_VALUE_BYTES).optional(),
            optional: z.boolean().optional(),
          })
          .refine((slot) => slot.length === undefined || isByteRule(slot.parse), {
            message: "'length' is only valid for byte rules",
            path: ['length'],
          }),
      )
      .min(1)
      .max(TLSN_LIMITS.slots)
      .refine((slots) => new Set(slots.map(({ slot }) => slot)).size === slots.length, {
        message: 'a claim slot is declared more than once',
      }),
    responseMatches: z
      .array(
        z
          .strictObject({
            type: z.enum(['regex', 'contains']),
            value: ruleText.min(1).refine(noTemplate, TEMPLATE_ERROR),
          })
          .superRefine((match, context) => {
            if (match.type === 'regex') refineRule(match.value, context, ['value']);
          }),
      )
      .min(1)
      .max(TLSN_LIMITS.responseMatches),
    responseRedactions: z
      .array(
        z
          .strictObject({
            regex: ruleText.refine(noTemplate, TEMPLATE_ERROR).optional(),
            jsonPath: ruleText.refine(noTemplate, TEMPLATE_ERROR).optional(),
            xPath: ruleText.optional(),
          })
          .superRefine((redaction, context) => {
            if (redaction.xPath !== undefined) {
              context.addIssue({
                code: 'custom',
                message: 'tlsn@1 does not support xPath redactions',
                path: ['xPath'],
              });
            }
            if (!redaction.regex && !redaction.jsonPath) {
              context.addIssue({
                code: 'custom',
                message: 'a redaction needs a non-empty jsonPath or regex',
              });
            }
            if (redaction.regex) {
              refineRule(redaction.regex, context, ['regex']);
            }
          }),
      )
      .max(TLSN_LIMITS.responseRedactions),
    bodyPolicy: z.union([
      z.literal('ignored'),
      z.literal('non-empty'),
      z
        .strictObject({
          sha256: z.instanceof(Uint8Array).refine((hash) => hash.length === 32, {
            message: 'expected 32 bytes',
          }),
        })
        .refine((pin) => bytesToHex(pin.sha256) !== EMPTY_BODY_SHA256, {
          message: "a body pin cannot be the empty body; use bodyPolicy: 'ignored'",
        }),
    ]),
    claimVersion: z.bigint().min(0n).max(255n).optional(),
  })
  .superRefine((policy, context) => {
    // A slot reads the disclosed value its name keys, so a slot no regex group names
    // is never certifiable.
    const groups = new Set<string>();
    for (const match of policy.responseMatches) {
      if (match.type !== 'regex') continue;
      const names = ruleGroupNames(match.value);
      if (names === undefined) return;
      for (const name of names) groups.add(name);
    }
    for (const [index, slot] of policy.slots.entries()) {
      if (!groups.has(slot.name)) {
        context.addIssue({
          code: 'custom',
          message: `slot '${slot.name}' is not a named group of any regex response match`,
          path: ['slots', index, 'name'],
        });
      }
    }
  });

const hiddenEvidenceSchema = z.strictObject({
  commit: z
    .string()
    .regex(/^[0-9a-f]{64}$/, { message: 'hidden param commit must be 32 bytes of lowercase hex' }),
  proof: z
    .string()
    .max(TLSN_LIMITS.proofLength)
    .regex(/^(?:[0-9a-f]{2})+$/, { message: 'hidden param proof must be lowercase hex' }),
});

/** Runtime validator for {@link TlsnEvidence}. */
export const tlsnEvidenceSchema = z.strictObject({
  presentation: z
    .string()
    .max(TLSN_LIMITS.presentationLength)
    .regex(/^(?:[0-9a-f]{2})+$/, { message: 'the presentation must be lowercase hex' }),
  hidden: z.array(hiddenEvidenceSchema).max(TLSN_LIMITS.hiddenParams).optional(),
});

/**
 * The tlsn@1 claim schema: `claimSchema()` with the slot counts taken from the
 * proposal and capped by {@link TLSN_LIMITS} before any element is parsed.
 */
export const tlsnClaimSchema = z.preprocess<
  unknown,
  ReturnType<typeof claimSchema<number, number>>,
  ClaimInput<number, number>
>((input: unknown, context) => {
  if (typeof input !== 'object' || input === null) return input;
  const bounded: Record<string, unknown> = { ...input };
  const caps = [
    ['values', TLSN_LIMITS.valueSlots],
    ['byteValues', TLSN_LIMITS.byteSlots],
    ['present', TLSN_LIMITS.valueSlots + TLSN_LIMITS.byteSlots],
  ] as const;
  for (const [key, max] of caps) {
    const entries = bounded[key];
    if (!Array.isArray(entries)) continue;
    // Copy before counting, so a getter cannot pass the cap with one array and parse another.
    const copy = entries.slice(0, max + 1);
    bounded[key] = copy;
    if (copy.length > max) {
      context.addIssue({
        code: 'too_big',
        origin: 'array',
        maximum: max,
        inclusive: true,
        input: copy,
        path: [key],
      });
    }
  }
  return bounded;
}, claimSchema<number, number>());

const hexBytes = z
  .string()
  .regex(/^(?:[0-9a-f]{2})*$/)
  .transform((hex) => new Uint8Array(Buffer.from(hex, 'hex')));

const directionSchema = z
  .object({
    length: z.number().int().nonnegative(),
    data: hexBytes,
    revealed: z.array(z.tuple([z.number().int().nonnegative(), z.number().int().nonnegative()])),
  })
  .superRefine((direction, context) => {
    if (direction.data.length !== direction.length) {
      context.addIssue({ code: 'custom', message: 'transcript data does not match its length' });
    }
    let previousEnd = 0;
    for (const [start, end] of direction.revealed) {
      if (start < previousEnd || end <= start || end > direction.length) {
        context.addIssue({
          code: 'custom',
          message: 'revealed ranges are not sorted and disjoint',
        });
        return;
      }
      previousEnd = end;
    }
  });

const verifiedHiddenSchema = z.object({
  range: z.tuple([z.number().int().nonnegative(), z.number().int().nonnegative()]),
  commit: hexBytes.refine((bytes) => bytes.length === 32, {
    message: 'hidden param commit must be 32 bytes',
  }),
});

/** Validator for the JSON `thoth-tlsn verify` prints. */
export const verifiedPresentationSchema = z
  .object({
    notaryKey: z.object({ alg: z.string(), key: z.string() }),
    serverName: z.string(),
    time: z.number().int().nonnegative(),
    sent: directionSchema,
    received: directionSchema,
    extensions: z.array(z.object({ id: hexBytes, value: hexBytes })),
    hidden: z.array(verifiedHiddenSchema).max(TLSN_LIMITS.hiddenParams).default([]),
  })
  .superRefine((verified, context) => {
    if (verified.hidden.length === 0) return;
    const sentMask = maskOf(verified.sent);
    let previousEnd = -1;
    for (const [index, entry] of verified.hidden.entries()) {
      const [start, end] = entry.range;
      const len = end - start;
      if (len < 1 || len > TLSN_LIMITS.hiddenParamLength || end > verified.sent.length) {
        context.addIssue({
          code: 'custom',
          message: `hidden range ${index} has invalid bounds`,
          path: ['hidden', index, 'range'],
        });
        return;
      }
      if (previousEnd >= 0 && start <= previousEnd) {
        context.addIssue({
          code: 'custom',
          message: 'hidden ranges must be sorted and non-touching',
          path: ['hidden', index, 'range'],
        });
        return;
      }
      for (let pos = start; pos < end; pos += 1) {
        if (sentMask[pos] === 1) {
          context.addIssue({
            code: 'custom',
            message: `hidden range ${index} overlaps revealed sent bytes`,
            path: ['hidden', index, 'range'],
          });
          return;
        }
      }
      previousEnd = end;
    }
  });

/** What a verified presentation authenticates: the notary's key, server, time, transcript and hidden params. */
export type VerifiedPresentation = z.output<typeof verifiedPresentationSchema>;

/**
 * Verifies a presentation's cryptography and any hidden-param proofs: the
 * notary's signature, the server's certificate chain, the transcript proof,
 * and every hidden-param ZK proof.
 */
export interface TlsnPresentationVerifier {
  /**
   * Verify one presentation and any hidden-param proofs it carries.
   *
   * @param notaryKey — when supplied, the verifier rejects any other notary key before reading the transcript.
   * @returns what it authenticates, in the shape {@link verifiedPresentationSchema} parses.
   * @throws if the presentation or any hidden-param proof does not verify.
   */
  verify(evidence: TlsnEvidence, notaryKey?: TlsnNotaryKey): Promise<unknown>;
}

/**
 * The tlsn@1 kind's definition, the value `createTlsnDefinition` returns.
 *
 * Declared here so the client can import the type without the attestor's
 * dependencies.
 */
export interface TlsnDefinition {
  /** The kind identifier, `tlsn@1`. */
  readonly kind: typeof TLSN_LAW;
  readonly policy: typeof tlsnPolicySchema;
  readonly evidence: typeof tlsnEvidenceSchema;
  readonly claim: typeof tlsnClaimSchema;
  /** The kind's check. Throws to reject. */
  verify(input: AttestationInput<TlsnPolicy, TlsnEvidence, Claim<number, number>>): Promise<void>;
  /** Encode the parsed claim into the flat signed message. */
  message(claim: Claim<number, number>): FlatMessage;
}

/** Deterministic JSON for sorting rule entries. */
const sortKey = (value: object): string =>
  JSON.stringify(value, Object.keys(value as Record<string, unknown>).sort());

// Code-unit order, not `localeCompare`: the client and the attestor must sort the same
// policy the same way whatever locale each runs under, or their policy hashes differ.
const bySortKey = (a: object, b: object): number => {
  const [left, right] = [sortKey(a), sortKey(b)];
  return left < right ? -1 : left > right ? 1 : 0;
};

/**
 * Parse a policy into the form every hash and check reads: hosts canonical,
 * deduplicated and sorted; slots sorted by index with `optional` filled; rule
 * entries sorted; the claim version filled.
 *
 * @throws if the policy fails {@link tlsnPolicySchema}.
 */
export const normalizeTlsnPolicy = (policy: TlsnPolicy) => {
  const parsed = tlsnPolicySchema.parse(policy);
  return {
    allowedHosts: [...new Set(parsed.allowedHosts.map(canonicalHost))].sort(),
    slots: parsed.slots
      .map((slot) => ({ ...slot, optional: slot.optional ?? false }))
      .sort((a, b) => a.slot - b.slot),
    responseMatches: [...parsed.responseMatches].sort(bySortKey),
    responseRedactions: [...parsed.responseRedactions].sort(bySortKey),
    bodyPolicy: parsed.bodyPolicy,
    claimVersion: parsed.claimVersion ?? CLAIM_VERSION,
  };
};

type NormalizedPolicy = ReturnType<typeof normalizeTlsnPolicy>;

const hashNormalized = (normalized: NormalizedPolicy): Uint8Array =>
  policyHashOf(TLSN_LAW, normalized as unknown as CanonicalValue, normalized.claimVersion);

/**
 * Hash a policy under the `tlsn@1` law. Policies that normalize the same hash
 * the same (see {@link normalizeTlsnPolicy}). The same policy hashes
 * differently under zkFetch, so a contract seals each kind it accepts.
 *
 * @throws if the policy fails {@link tlsnPolicySchema}.
 */
export const tlsnPolicyHashOf = (policy: TlsnPolicy): Uint8Array =>
  hashNormalized(normalizeTlsnPolicy(policy));

/** The request a tlsn@1 claim is about, including any hidden-param commitments. */
export interface TlsnSubjectRequest {
  method: string;
  /** Canonical HTTPS URL; each hidden param is written `{}`. */
  url: string;
  body?: string | Uint8Array;
  /** 32-byte commitments for each `{}` hidden param, in order of appearance. */
  hiddenCommits?: readonly Uint8Array[];
}

/**
 * The tlsn@1 subject: one SHA-256 per request part plus one 32-byte commitment
 * per hidden param, mirroring a Compact struct of `Bytes<32>` fields. With no
 * hidden params it equals the zkFetch subject for the same request.
 */
export interface TlsnSubject {
  method: Uint8Array;
  host: Uint8Array;
  path: Uint8Array;
  body: Uint8Array;
  hiddenCommits: readonly Uint8Array[];
}

/**
 * Build the subject of a request.
 *
 * @throws if the URL is invalid, or the number of `{}` path segments does not
 *   equal the number of 32-byte `hiddenCommits`.
 */
export const tlsnSubjectOf = (request: TlsnSubjectRequest): TlsnSubject => {
  const parsed = parseTlsnUrl(request.url);
  const commits = request.hiddenCommits ?? [];
  if (commits.length !== parsed.hiddenCount) {
    throw new Error(
      `subject URL has ${parsed.hiddenCount} hidden slot(s) but received ${commits.length} commit(s)`,
    );
  }
  for (const [index, commit] of commits.entries()) {
    if (commit.length !== 32) {
      throw new Error(`hidden commit ${index} must be 32 bytes`);
    }
  }
  return {
    method: sha256(request.method.toUpperCase()),
    host: sha256(parsed.host),
    path: sha256(parsed.templateTarget),
    body: sha256(request.body ?? ''),
    hiddenCommits: commits.map((commit) => new Uint8Array(commit)),
  };
};

/**
 * Hash the subject of a request: `subjectHashOf([method, host, path, body, ...hiddenCommits])`.
 *
 * @throws if the URL is invalid or `hiddenCommits` disagrees with the URL's `{}` slots.
 */
export const tlsnSubjectHashOf = (request: TlsnSubjectRequest): Uint8Array => {
  const { method, host, path, body, hiddenCommits } = tlsnSubjectOf(request);
  return subjectHashOf([method, host, path, body, ...hiddenCommits]);
};

/**
 * The claim context digest the notary signs: `claimContextDigestOf` over the
 * policy hash, the request's subject hash, the holder and the window.
 *
 * @throws if the policy fails {@link tlsnPolicySchema}, the URL is invalid,
 *   the holder is not 32 bytes, or a window bound is negative.
 */
export const tlsnClaimContextDigestOf = (options: {
  policy: TlsnPolicy;
  request: TlsnSubjectRequest;
  /** Per-claim holder commitment, 32 bytes. */
  holder: Uint8Array;
  /** Unix seconds. */
  windowStart: bigint;
  /** Unix seconds. */
  windowEnd: bigint;
}): Uint8Array =>
  claimContextDigestOf({
    policyHash: tlsnPolicyHashOf(options.policy),
    subjectHash: tlsnSubjectHashOf(options.request),
    holder: options.holder,
    windowStart: options.windowStart,
    windowEnd: options.windowEnd,
  });

/** What one verified presentation shows, read under a policy. */
export interface TlsnObservation {
  /** The server's DNS name, canonical. */
  readonly serverName: string;
  /** When the notary saw the server's hello, Unix seconds, by the notary's clock. */
  readonly time: bigint;
  /** The request the presentation reveals, with `{}` template and proven hidden commits. */
  readonly request: TlsnSubjectRequest;
  /** The claim context digest the notary signed. */
  readonly claimContext: Uint8Array;
  /** The values the response matches disclosed, by group name. */
  readonly disclosedValues: Readonly<Record<string, string>>;
}

/** The claim context extension id, as the bytes the attestation carries. */
const EXTENSION_ID = new TextEncoder().encode(TLSN_CLAIM_CONTEXT_EXTENSION);

/** A slot's value from the disclosed values, or `null` when absent or not certifiable. */
const slotValueOf = (
  slot: TlsnSlot,
  disclosed: Readonly<Record<string, string>>,
): bigint | Uint8Array | null => {
  const raw = Object.hasOwn(disclosed, slot.name) ? disclosed[slot.name] : undefined;
  return typeof raw === 'string' ? parseFieldValue(raw, slot.parse, slot.length) : null;
};

/**
 * Read a verified presentation under a policy, as the zkFetch witness and
 * attestor together would.
 *
 * The server is an allowed host, or a subdomain of one. The request opens with
 * the fixed `Host` and `Connection: close` prefix, names the server without a
 * port, matches the verifier's proven hidden param ranges exactly, and has a
 * body the body policy accepts. The response is a 2xx, and the policy's
 * response matches hold on its redacted text; their named groups are the
 * disclosed values, and every required slot's is certifiable. The notary signed
 * exactly one extension, a 32-byte claim context digest.
 *
 * It does not check the notary's key or the claim; the attestor does.
 *
 * @throws on the first failed check.
 */
export const observePresentation = (
  verified: VerifiedPresentation,
  policy: TlsnPolicy,
): TlsnObservation => {
  const normalized = normalizeTlsnPolicy(policy);
  const serverName = canonicalHost(verified.serverName);
  if (!hostAllowed(serverName, normalized.allowedHosts)) {
    throw new Error(`server ${serverName} is not in the allowlist`);
  }
  const request = readRequest(verified.sent);
  // TLSNotary authenticates the server name, not the TCP port, so the request
  // must name the server without one.
  if (canonicalHost(request.host) !== serverName) {
    throw new Error(`the request Host ${request.host} is not the attested server ${serverName}`);
  }
  const probeUrl = `https://${serverName}${request.probe}`;
  const parsedUrl = URL.parse(probeUrl);
  if (parsedUrl === null || `${parsedUrl.pathname}${parsedUrl.search}` !== request.probe) {
    throw new Error('the request target is not in canonical URL form');
  }
  if (
    request.hiddenRanges.length !== verified.hidden.length ||
    request.hiddenRanges.some(([start, end], index) => {
      const proven = verified.hidden[index]?.range;
      return proven === undefined || proven[0] !== start || proven[1] !== end;
    })
  ) {
    throw new Error('hidden param ranges do not match the verified hidden proofs');
  }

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

  const hiddenCommits = verified.hidden.map((entry) => entry.commit);
  return {
    serverName,
    time: BigInt(verified.time),
    request: {
      method: request.method,
      url: `https://${serverName}${request.target}`,
      body: request.body,
      ...(hiddenCommits.length === 0 ? {} : { hiddenCommits }),
    },
    claimContext,
    disclosedValues,
  };
};

/**
 * Require every policy slot to fit the requested claim size and its rule's
 * region: numeric rules in `0..valueSlots-1`, byte rules after.
 *
 * @throws if a slot is out of range or in the wrong region for its rule.
 */
export const assertPolicySlotsInRange = (
  policy: TlsnPolicy,
  valueSlots: number,
  byteSlots: number,
): void => {
  for (const slot of policy.slots) {
    if (slot.slot >= valueSlots + byteSlots) {
      throw new Error(
        `policy slot ${slot.slot} is out of the claim's ${valueSlots + byteSlots} slots`,
      );
    }
    if (isByteRule(slot.parse) !== slot.slot >= valueSlots) {
      throw new Error(
        `policy slot ${slot.slot} targets the wrong region for its '${slot.parse}' rule`,
      );
    }
  }
};

/**
 * Derive the claim the attestor signs from an observation.
 *
 * Values and `present` come from the disclosed values, `subjectHash` from the
 * revealed request (and any hidden-param commits), `salt` from the claim
 * context digest the notary signed, `policyHash` and `version` from the
 * policy; `appId`, `holder` and the window are the caller's. A slot whose
 * disclosure is absent or unparseable stays unpresent.
 *
 * @throws if a policy slot is out of range or in the wrong region.
 */
export const deriveTlsnClaim = (options: {
  observation: TlsnObservation;
  policy: TlsnPolicy;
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
  const normalized = normalizeTlsnPolicy(policy);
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
    version: normalized.claimVersion,
    appId,
    holder,
    salt: observation.claimContext,
    policyHash: hashNormalized(normalized),
    windowStart,
    windowEnd,
    subjectHash: tlsnSubjectHashOf(observation.request),
    present,
    values,
    byteValues,
  };
};
