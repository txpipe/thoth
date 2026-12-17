// Unit and security tests for the tlsn-private@1 hidden-path-parameter kind.

import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  checkTlsnPrivateInput,
  createTlsnPrivateDefinition,
} from '../src/private-path/attestor.js';
import {
  computePathParamIdCommit,
  deriveTlsnPrivateClaim,
  normalizeTlsnPrivatePolicy,
  observePrivatePresentation,
  parsePathTemplate,
  renderPathTemplate,
  TLSN_PRIVATE_LAW,
  type TlsnParamProofCheck,
  type TlsnParamProofVerifier,
  type TlsnPrivateEvidence,
  type TlsnPrivatePolicy,
  tlsnPrivateClaimContextDigestOf,
  tlsnPrivateEvidenceSchema,
  tlsnPrivatePolicyHashOf,
  tlsnPrivatePolicySchema,
  tlsnPrivateSubjectHashOf,
  type VerifiedPrivatePresentation,
} from '../src/private-path/index.js';
import { privateRequestReveals, readPrivatePathRequest } from '../src/private-path/template.js';
import { APP_ID, HOLDER } from './helpers.js';

const NOTARY_KEY = { alg: 'k256', key: `02${'ab'.repeat(32)}` };
const EXTENSION_ID = new TextEncoder().encode('thoth.claim-context');

const POLICY: TlsnPrivatePolicy = {
  allowedHosts: ['example.com'],
  pathTemplate: '/path/{id}/baba',
  pathParams: { id: { charset: 'uuid', maxLength: 36 } },
  slots: [{ slot: 0, name: 'score', parse: 'int' }],
  responseMatches: [{ type: 'regex', value: '"score":(?<score>\\d+)' }],
  responseRedactions: [{ jsonPath: '$.score' }],
  bodyPolicy: 'ignored',
};

const sha256Hex = (data: Uint8Array): string => createHash('sha256').update(data).digest('hex');

const buildStubVerified = (options: {
  id: string;
  idSalt: Uint8Array;
  blinder?: Uint8Array;
  commitmentAlg?: string;
  commitmentRangeOverride?: [number, number];
  policy?: TlsnPrivatePolicy;
  responseBody?: string;
  windowStart?: bigint;
  windowEnd?: bigint;
  time?: number;
}) => {
  const policy = options.policy ?? POLICY;
  const parsed = parsePathTemplate(policy.pathTemplate);
  const rawSent = Buffer.from(
    `GET /path/${options.id}/baba HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\nAuthorization: Bearer secret\r\n\r\n`,
    'latin1',
  );
  const { revealedSent, paramRanges } = privateRequestReveals(
    rawSent,
    parsed,
    { id: options.id },
    policy.pathParams,
    new Set(['authorization']),
  );

  // Zero out unrevealed bytes as `thoth-tlsn verify` does.
  const sentData = new Uint8Array(rawSent.length);
  for (const [start, end] of revealedSent) {
    sentData.set(rawSent.subarray(start, end), start);
  }

  const body = options.responseBody ?? '{"score":42,"email":"hidden@example.com"}';
  const rawRecv = Buffer.from(
    `HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n${body}`,
    'latin1',
  );
  const idCommit = computePathParamIdCommit(options.id, options.idSalt);
  const blinder = options.blinder ?? new Uint8Array(16).fill(0x55);
  const tlsnCommit = sha256Hex(Buffer.concat([Buffer.from(options.id), blinder]));

  const windowStart = options.windowStart ?? 1_700_000_000n;
  const windowEnd = options.windowEnd ?? 1_700_000_600n;
  const claimContext = tlsnPrivateClaimContextDigestOf({
    policy,
    request: {
      method: 'GET',
      host: 'api.example.com',
      pathTemplate: policy.pathTemplate,
      paramCommits: [idCommit],
    },
    holder: HOLDER,
    windowStart,
    windowEnd,
  });

  const firstParam = paramRanges[0];
  if (firstParam === undefined) throw new Error('expected param range');
  const [start, end] = firstParam.range;
  const commitRange = options.commitmentRangeOverride ?? [start, end];

  const verifiedJson = {
    notaryKey: NOTARY_KEY,
    serverName: 'api.example.com',
    time: options.time ?? 1_700_000_100,
    sent: {
      length: sentData.length,
      data: Buffer.from(sentData).toString('hex'),
      revealed: revealedSent.map(([s, e]) => [s, e] as [number, number]),
    },
    received: {
      length: rawRecv.length,
      data: Buffer.from(rawRecv).toString('hex'),
      revealed: [[0, rawRecv.length]] as [number, number][],
    },
    extensions: [
      {
        id: Buffer.from(EXTENSION_ID).toString('hex'),
        value: Buffer.from(claimContext).toString('hex'),
      },
    ],
    commitments: [
      {
        direction: 'sent' as const,
        ranges: [commitRange],
        alg: options.commitmentAlg ?? 'sha256',
        hash: tlsnCommit,
      },
    ],
  };

  const verified: VerifiedPrivatePresentation = {
    notaryKey: NOTARY_KEY,
    serverName: 'api.example.com',
    time: options.time ?? 1_700_000_100,
    sent: {
      length: sentData.length,
      data: sentData,
      revealed: revealedSent.map(([s, e]) => [s, e] as [number, number]),
    },
    received: {
      length: rawRecv.length,
      data: new Uint8Array(rawRecv),
      revealed: [[0, rawRecv.length]],
    },
    extensions: [{ id: new Uint8Array(EXTENSION_ID), value: new Uint8Array(claimContext) }],
    commitments: [
      {
        direction: 'sent',
        ranges: [commitRange],
        alg: options.commitmentAlg ?? 'sha256',
        hash: tlsnCommit,
      },
    ],
  };

  const evidence: TlsnPrivateEvidence = {
    presentation: 'aa'.repeat(16),
    paramProofs: [
      {
        name: 'id',
        idCommit: Buffer.from(idCommit).toString('hex'),
        proof: 'bb'.repeat(32),
      },
    ],
  };

  return {
    verified,
    verifiedJson,
    evidence,
    idCommit,
    tlsnCommit,
    claimContext,
    windowStart,
    windowEnd,
  };
};

describe('tlsn-private@1 path template parsing and request framing', () => {
  it('parses single and multi-param templates and renders validated paths', () => {
    const single = parsePathTemplate('/path/{id}/baba');
    expect(single.literals).toEqual(['/path/', '/baba']);
    expect(single.paramNames).toEqual(['id']);
    expect(renderPathTemplate(single, { id: '42' }, { id: { charset: 'digits' } })).toBe(
      '/path/42/baba',
    );

    const multi = parsePathTemplate('/orgs/{org}/repos/{repo}/stats?v=1');
    expect(multi.literals).toEqual(['/orgs/', '/repos/', '/stats?v=1']);
    expect(multi.paramNames).toEqual(['org', 'repo']);
    expect(
      renderPathTemplate(
        multi,
        { org: 'txpipe', repo: 'thoth-zk' },
        { org: { charset: 'slug' }, repo: { charset: 'slug' } },
      ),
    ).toBe('/orgs/txpipe/repos/thoth-zk/stats?v=1');
  });

  it('rejects malformed, adjacent, duplicate, query-param, or non-canonical templates', () => {
    for (const bad of [
      'path/{id}/baba', // missing leading slash
      '/path/static/baba', // no placeholder
      '/path/{a}{b}/baba', // adjacent placeholders
      '/path/{id}/{id}', // duplicate name
      '/path/{id/baba', // unmatched {
      '/path/id}/baba', // unmatched }
      '/path/{id}/baba#frag', // fragment
      '/path/../{id}/baba', // non-canonical ..
      '/path/baba?id={id}', // placeholder in query
      '/path/{123}/baba', // invalid identifier
    ]) {
      expect(() => parsePathTemplate(bad), bad).toThrow();
    }
  });

  it('rejects parameter values violating charset or maxLength (including smuggling attempts)', () => {
    const parsed = parsePathTemplate('/path/{id}/baba');
    const rules = { id: { charset: 'slug' as const, maxLength: 10 } };
    for (const bad of [
      '',
      '42 HTTP/1.1',
      '../admin',
      'a/b',
      'a?b=1',
      'a#b',
      'a%2fb',
      'a.b',
      '12345678901',
    ]) {
      expect(() => renderPathTemplate(parsed, { id: bad }, rules), bad).toThrow();
    }
  });

  it('hides {id} and secret headers in privateRequestReveals and validates framing in readPrivatePathRequest', () => {
    const parsed = parsePathTemplate('/path/{id}/baba');
    const rules = { id: { charset: 'uuid' as const, maxLength: 36 } };
    const id = '550e8400-e29b-41d4-a716-446655440000';
    const raw = Buffer.from(
      `GET /path/${id}/baba HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\nAuthorization: Bearer top-secret\r\n\r\n`,
      'latin1',
    );
    const { revealedSent, paramRanges } = privateRequestReveals(
      raw,
      parsed,
      { id },
      rules,
      new Set(['authorization']),
    );
    expect(paramRanges).toEqual([{ name: 'id', range: [10, 46] }]);

    const masked = new Uint8Array(raw.length);
    for (const [start, end] of revealedSent) {
      masked.set(raw.subarray(start, end), start);
    }
    const visibleText = Buffer.from(masked).toString('latin1');
    expect(visibleText).not.toContain(id);
    expect(visibleText).not.toContain('top-secret');

    const req = readPrivatePathRequest({ data: masked, revealed: revealedSent }, parsed, rules);
    expect(req.method).toBe('GET');
    expect(req.host).toBe('api.example.com');
    expect(req.paramRanges).toEqual([{ name: 'id', range: [10, 46] }]);

    // If the prover reveals even 1 byte of {id}, readPrivatePathRequest refuses it.
    const leaked = readPrivatePathRequest.bind(
      null,
      { data: raw, revealed: [[0, raw.length]] },
      parsed,
      rules,
    );
    expect(leaked).toThrow(/length 0/);
  });
});

describe('tlsn-private@1 policy, subject, observation, and attestor checks', () => {
  it('validates policy schema and normalizes pathParams deterministically', () => {
    expect(() =>
      tlsnPrivatePolicySchema.parse({
        ...POLICY,
        pathParams: { other: { charset: 'digits' } },
      }),
    ).toThrow(/missing a rule for placeholder 'id'/);

    const a: TlsnPrivatePolicy = {
      ...POLICY,
      pathTemplate: '/a/{x}/b/{y}',
      pathParams: { x: { charset: 'digits' }, y: { charset: 'slug', maxLength: 64 } },
    };
    const b: TlsnPrivatePolicy = {
      ...POLICY,
      pathTemplate: '/a/{x}/b/{y}',
      pathParams: { y: { charset: 'slug' }, x: { charset: 'digits', maxLength: 64 } },
    };
    expect(normalizeTlsnPrivatePolicy(a)).toEqual(normalizeTlsnPrivatePolicy(b));
    expect(tlsnPrivatePolicyHashOf(a)).toEqual(tlsnPrivatePolicyHashOf(b));
  });

  it('produces identical subjectHash across independent blinders when idSalt is shared', () => {
    const salt = new Uint8Array(32).fill(0x77);
    const commit1 = computePathParamIdCommit('550e8400-e29b-41d4-a716-446655440000', salt);
    const commit2 = computePathParamIdCommit('550e8400-e29b-41d4-a716-446655440000', salt);
    const otherCommit = computePathParamIdCommit('550e8400-e29b-41d4-a716-446655440001', salt);

    const h1 = tlsnPrivateSubjectHashOf({
      method: 'GET',
      host: 'api.example.com',
      pathTemplate: '/path/{id}/baba',
      paramCommits: [commit1],
    });
    const h2 = tlsnPrivateSubjectHashOf({
      method: 'GET',
      host: 'api.example.com',
      pathTemplate: '/path/{id}/baba',
      paramCommits: [commit2],
    });
    const hOther = tlsnPrivateSubjectHashOf({
      method: 'GET',
      host: 'api.example.com',
      pathTemplate: '/path/{id}/baba',
      paramCommits: [otherCommit],
    });
    expect(h1).toEqual(h2);
    expect(h1).not.toEqual(hOther);
  });

  it('accepts valid observation and passes exact commitment + charset + length to paramVerifier', async () => {
    const id = '550e8400-e29b-41d4-a716-446655440000';
    const salt = new Uint8Array(32).fill(0x99);
    const { verified, verifiedJson, evidence, tlsnCommit, idCommit, windowStart, windowEnd } =
      buildStubVerified({
        id,
        idSalt: salt,
      });

    const receivedChecks: TlsnParamProofCheck[] = [];
    const paramVerifier: TlsnParamProofVerifier = {
      verifyParams: async (checks) => {
        receivedChecks.push(...checks);
      },
    };

    const obs = await observePrivatePresentation(verified, evidence, POLICY, paramVerifier);
    expect(obs.disclosedValues).toEqual({ score: '42' });
    expect(receivedChecks).toEqual([
      {
        tlsnCommitment: tlsnCommit,
        idCommit: Buffer.from(idCommit).toString('hex'),
        paramLen: 36,
        charset: 'uuid',
        proof: evidence.paramProofs[0]?.proof,
      },
    ]);

    const claim = deriveTlsnPrivateClaim({
      observation: obs,
      policy: POLICY,
      appId: APP_ID,
      holder: HOLDER,
      valueSlots: 1,
      byteSlots: 0,
      windowStart,
      windowEnd,
    });
    expect(claim.values).toEqual([42n]);

    const def = createTlsnPrivateDefinition({
      notaryKey: NOTARY_KEY,
      verifier: { verify: async () => verifiedJson },
      paramVerifier,
    });
    expect(def.kind).toBe(TLSN_PRIVATE_LAW);
    await expect(
      checkTlsnPrivateInput(
        { policy: POLICY, evidence: tlsnPrivateEvidenceSchema.parse(evidence), claim },
        {
          notaryKey: NOTARY_KEY,
          verifier: { verify: async () => verifiedJson },
          paramVerifier,
        },
      ),
    ).resolves.toBeDefined();
  });

  it('rejects non-sha256 commitment, shifted commitment range, or failing ZK proof', async () => {
    const id = '550e8400-e29b-41d4-a716-446655440000';
    const salt = new Uint8Array(32).fill(0x99);
    const okVerifier: TlsnParamProofVerifier = { verifyParams: async () => {} };

    const badAlg = buildStubVerified({ id, idSalt: salt, commitmentAlg: 'blake3' });
    await expect(
      observePrivatePresentation(badAlg.verified, badAlg.evidence, POLICY, okVerifier),
    ).rejects.toThrow(/missing notary-signed SHA-256 commitment/);

    const badRange = buildStubVerified({
      id,
      idSalt: salt,
      commitmentRangeOverride: [10, 45],
    });
    await expect(
      observePrivatePresentation(badRange.verified, badRange.evidence, POLICY, okVerifier),
    ).rejects.toThrow(/missing notary-signed SHA-256 commitment/);

    const good = buildStubVerified({ id, idSalt: salt });
    const failingVerifier: TlsnParamProofVerifier = {
      verifyParams: async () => {
        throw new Error('bad spartan proof');
      },
    };
    await expect(
      observePrivatePresentation(good.verified, good.evidence, POLICY, failingVerifier),
    ).rejects.toThrow(/bad spartan proof/);
  });
});
