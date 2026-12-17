// The tlsn-private@1 prover: fetch one HTTPS request through MPC-TLS with a notary,
// keep every `{param}` in `pathTemplate` hidden (committed with SHA-256 and proved in ZK),
// and return `{ presentation, paramProofs }`.

import type { TlsnResponseMatch, TlsnResponseRedaction } from '../index.js';
import { startNativeSession, TlsnNativeError } from '../native.js';
import { TLSN_CLAIM_CONTEXT_KEY, type TlsnProverConfig } from '../prover/index.js';
import { TlsnProverError } from '../prover-error.js';
import { RedactionError, responseReveals } from '../redact.js';
import {
  type PathParamRule,
  parsePathTemplate,
  renderPathTemplate,
  type TlsnPrivateEvidence,
  tlsnPrivateEvidenceSchema,
} from './index.js';
import { privateRequestReveals } from './template.js';

export { TlsnNativeError, TlsnProverError };

/**
 * What the caller asks the tlsn-private@1 client to prove.
 *
 * Unlike `TlsnRequest`, the concrete `{param}` values sit in `pathParams` instead of
 * a concrete URL string, so the client validates them against the policy template and
 * keeps them hidden from every notary and attestor.
 */
export interface TlsnPrivateRequest {
  /** HTTPS host on port 443, e.g. `api.example.com`. */
  host: string;
  /** Concrete value for each `{param}` placeholder in the policy's `pathTemplate`. */
  pathParams: Readonly<Record<string, string>>;
  /** Defaults to `GET`. */
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH';
  /** Revealed to the attestors. */
  body?: string;
  /** Headers revealed to the attestors. */
  publicHeaders?: Readonly<Record<string, string>>;
  /** Headers whose values are hidden from the attestors, such as authorization. */
  secretHeaders?: Readonly<Record<string, string>>;
}

/** Internal bound request passed from the client to each attestor's prover. */
export interface TlsnPrivateProverRequest extends TlsnPrivateRequest {
  readonly pathTemplate: string;
  readonly pathParamRules: Readonly<Record<string, PathParamRule>>;
  /** Client-only 32-byte random salt per param, lowercase hex, shared across N attestors. */
  readonly paramSalts: Readonly<Record<string, string>>;
  readonly responseMatches: readonly TlsnResponseMatch[];
  readonly responseRedactions: readonly TlsnResponseRedaction[];
  readonly context: Readonly<Record<string, unknown>>;
}

/** Evidence source for tlsn-private@1. */
export interface TlsnPrivateProver {
  /**
   * Fetch the templated HTTPS request through MPC-TLS and produce both the presentation
   * (with `{param}` unrevealed) and the Spartan2 ZK proofs for each hidden parameter.
   *
   * @throws {@link TlsnProverError} on transport or response-redaction failures.
   */
  prove(request: TlsnPrivateProverRequest): Promise<TlsnPrivateEvidence>;
}

const checkHeaders = (headers: Readonly<Record<string, string>> = {}): [string, string][] =>
  Object.entries(headers).map(([name, value]) => {
    if (/[\r\n]/.test(name) || /[\r\n]/.test(value)) {
      throw new Error(`header ${name} contains a line break`);
    }
    if (['host', 'connection'].includes(name.toLowerCase())) {
      throw new Error(`the prover sets the ${name} header itself`);
    }
    return [name, value];
  });

const claimContextOf = (request: TlsnPrivateProverRequest): string => {
  const keys = Object.keys(request.context);
  if (keys.some((key) => key !== TLSN_CLAIM_CONTEXT_KEY)) {
    throw new Error('tlsn-private@1 signs no context besides the claim context digest');
  }
  const digest = request.context[TLSN_CLAIM_CONTEXT_KEY];
  if (typeof digest !== 'string' || !/^[0-9a-f]{64}$/.test(digest)) {
    throw new Error('the request carries no claim context digest');
  }
  return digest;
};

const transcriptOf = (line: unknown): { sent: Uint8Array; received: Uint8Array } => {
  const transcript = (line as { transcript?: { sent?: unknown; received?: unknown } }).transcript;
  if (typeof transcript?.sent !== 'string' || typeof transcript.received !== 'string') {
    throw new Error('thoth-tlsn prove printed no transcript');
  }
  return {
    sent: new Uint8Array(Buffer.from(transcript.sent, 'hex')),
    received: new Uint8Array(Buffer.from(transcript.received, 'hex')),
  };
};

/**
 * A {@link TlsnPrivateProver} backed by `thoth-tlsn prove`.
 *
 * Fetches the concrete URL over MPC-TLS, keeps every `{param}` hidden in the presentation,
 * commits each `{param}` range with SHA-256, and proves its charset and `idCommit` in ZK.
 *
 * @example
 * ```ts
 * const prover = tlsnPrivateProver({ binary: 'thoth-tlsn', notary: 'notary-1.example:7047' });
 * ```
 */
export const tlsnPrivateProver = (config: TlsnProverConfig): TlsnPrivateProver => ({
  prove: async (request) => {
    const parsedTemplate = parsePathTemplate(request.pathTemplate);
    const renderedPath = renderPathTemplate(
      parsedTemplate,
      request.pathParams,
      request.pathParamRules,
    );
    const url = new URL(`https://${request.host}${renderedPath}`);
    if (url.protocol !== 'https:' || url.port !== '') {
      throw new Error('tlsn-private@1 requests are HTTPS on port 443');
    }
    const claimContext = claimContextOf(request);
    const publicHeaders = checkHeaders(request.publicHeaders);
    const secretHeaders = checkHeaders(request.secretHeaders);
    const secretNames = new Set(secretHeaders.map(([name]) => name.toLowerCase()));

    const session = startNativeSession({
      binary: config.binary,
      args: [
        'prove',
        '--notary',
        config.notary,
        '--url',
        url.href,
        '--method',
        request.method ?? 'GET',
        '--claim-context',
        claimContext,
        ...publicHeaders.flatMap(([name, value]) => ['--header', `${name}: ${value}`]),
        ...(request.body === undefined ? [] : ['--body', request.body]),
        ...(config.connect === undefined ? [] : ['--connect', config.connect]),
        ...(config.rootCert === undefined ? [] : ['--root-cert', config.rootCert]),
        ...(config.maxSent === undefined ? [] : ['--max-sent', String(config.maxSent)]),
        ...(config.maxRecv === undefined ? [] : ['--max-recv', String(config.maxRecv)]),
      ],
      timeoutMs: config.timeoutMs ?? 300_000,
    });
    try {
      session.send({ secretHeaders: Object.fromEntries(secretHeaders) });
      let transcript: { sent: Uint8Array; received: Uint8Array };
      try {
        transcript = transcriptOf(await session.next());
      } catch (error) {
        throw new TlsnProverError('transport', { cause: error });
      }
      let sentPlan: ReturnType<typeof privateRequestReveals>;
      let receivedReveals: [number, number][];
      try {
        sentPlan = privateRequestReveals(
          transcript.sent,
          parsedTemplate,
          request.pathParams,
          request.pathParamRules,
          secretNames,
        );
        receivedReveals = responseReveals(transcript.received, request.responseRedactions) as [
          number,
          number,
        ][];
      } catch (error) {
        throw error instanceof RedactionError
          ? new TlsnProverError('no-match', { cause: error })
          : error;
      }

      const commitParams = sentPlan.paramRanges.map(({ name, range }) => {
        const rule = request.pathParamRules[name];
        const idSalt = request.paramSalts[name];
        if (rule === undefined || idSalt === undefined) {
          throw new Error(`missing rule or salt for path parameter '${name}'`);
        }
        return {
          name,
          range,
          charset: rule.charset,
          idSalt,
        };
      });

      session.send({
        reveal: {
          sent: sentPlan.revealedSent,
          received: receivedReveals,
        },
        commitParams,
      });
      const output = await session.next();
      await session.finish();
      return tlsnPrivateEvidenceSchema.parse(output);
    } finally {
      session.kill();
    }
  },
});
