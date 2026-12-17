// Offline tests for the tlsn@1 law, URL helper, schemas, hidden params and client checks:
// every security check is exercised by a case that fails if that check is removed.

import { createHash } from 'node:crypto';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { descriptorOf } from '@txpipe/thoth-attestor';
import { type AttestorTransport, buildTrustedSet } from '@txpipe/thoth-client';
import { claimToMessage } from '@txpipe/thoth-core/claim';
import { subjectHashOf } from '@txpipe/thoth-core/claim-context';
import { describe, expect, it } from 'vitest';
import { tlsnAttestor } from '../src/attestor/index.js';
import { TLSN_CLAIM_CONTEXT_KEY, type TlsnProver, tlsnClient } from '../src/client/index.js';
import { readRequest, redactedResponseText } from '../src/http.js';
import {
  deriveTlsnClaim,
  hiddenParamCommitOf,
  normalizeTlsnPolicy,
  observePresentation,
  TLSN_CLAIM_CONTEXT_EXTENSION,
  TLSN_LIMITS,
  type TlsnDefinition,
  type TlsnNotaryKey,
  type TlsnPolicy,
  type TlsnPresentationVerifier,
  tlsnClaimContextDigestOf,
  tlsnEvidenceSchema,
  tlsnPolicyHashOf,
  tlsnPolicySchema,
  tlsnSubjectHashOf,
  tlsnSubjectOf,
  verifiedPresentationSchema,
} from '../src/index.js';
import { TlsnProverError, tlsnProver } from '../src/prover/index.js';
import { requestReveals, responseReveals } from '../src/redact.js';
import { HIDDEN_PARAM_MAX_BYTES, parseTlsnUrl, sameBytes } from '../src/url.js';
import { nativePresentationVerifier } from '../src/verifier/index.js';
import {
  APP_ID,
  evidenceOf,
  type FakePublicKey,
  type FakeSignature,
  fakeKey,
  fakeSignatureVerifier,
  fakeVerifier,
  HOLDER,
  HOST,
  NOTARY_KEY,
  POLICY,
  PRIVATE_EMAIL,
  RESPONSE_BODY,
  rangeOf,
  request,
  response,
  SECRET,
  URL_,
  verifiedJson,
  WINDOW,
} from './helpers.js';

const sha256 = (text: string): Uint8Array =>
  new Uint8Array(createHash('sha256').update(text).digest());

const contextFor = (
  options: {
    policy?: TlsnPolicy;
    holder?: Uint8Array;
    url?: string;
    body?: string;
    hiddenCommits?: readonly Uint8Array[];
  } = {},
) =>
  tlsnClaimContextDigestOf({
    policy: options.policy ?? POLICY,
    request: {
      method: 'GET',
      url: options.url ?? URL_,
      body: options.body ?? '',
      ...(options.hiddenCommits === undefined ? {} : { hiddenCommits: options.hiddenCommits }),
    },
    holder: options.holder ?? HOLDER,
    ...WINDOW,
  });

const attestor = tlsnAttestor({
  id: 'tlsn-1',
  keyPair: fakeKey('tlsn-1'),
  notaryKey: NOTARY_KEY,
  verifier: fakeVerifier,
});

type AttestInput = Parameters<typeof attestor.attest>[0];

/** The honest input for a verifier output: the claim the client would derive and propose. */
const inputFor = (
  verified: ReturnType<typeof verifiedJson>,
  policy: TlsnPolicy = POLICY,
): AttestInput => {
  const observation = observePresentation(verifiedPresentationSchema.parse(verified), policy);
  const claim = deriveTlsnClaim({
    observation,
    policy,
    appId: APP_ID,
    holder: HOLDER,
    valueSlots: 2,
    byteSlots: 1,
    ...WINDOW,
  });
  return { policy, evidence: evidenceOf(verified), claim } as unknown as AttestInput;
};

const honest = () => inputFor(verifiedJson({ claimContext: contextFor() }));

/** Replace the evidence of the honest input; the proposal stays the honest one. */
const withEvidence = (options: Parameters<typeof verifiedJson>[0]) => ({
  ...honest(),
  evidence: evidenceOf(verifiedJson(options)),
});

/** Build a `RevealedBytes` for a raw request line + minimal headers with chosen hidden ranges. */
const rawSent = (text: string, hiddenRanges: readonly (readonly [number, number])[]) => ({
  data: new Uint8Array(Buffer.from(text)),
  revealed: requestReveals(Buffer.from(text), new Set(), hiddenRanges),
});

/** Whether any revealed range overlaps `[start, end)`. */
const overlapsAny = (
  revealed: readonly (readonly [number, number])[],
  [start, end]: readonly [number, number],
): boolean => revealed.some(([rStart, rEnd]) => rStart < end && start < rEnd);

describe('tlsn@1 attestor', () => {
  it('signs the claim it reads from the redacted response', async () => {
    const attestation = await attestor.attest(honest());
    expect(attestation.claim.values).toEqual([1234n, 18446744073709551615n]);
    expect(attestation.claim.present).toEqual([true, true, true]);
    expect(
      Buffer.from(attestation.claim.byteValues[0] as Uint8Array)
        .subarray(0, 7)
        .toString(),
    ).toBe('octocat');
    expect(attestation.claim.salt).toEqual(contextFor());
    expect(attestation.claim.subjectHash).toEqual(tlsnSubjectHashOf({ method: 'GET', url: URL_ }));
    expect(attestation.message).toEqual(claimToMessage(attestation.claim));
    expect(attestation.signature).toBe(`sig:${attestation.message.length}`);
  });

  it('passes its pinned notaryKey to the presentation verifier', async () => {
    let receivedKey: TlsnNotaryKey | undefined;
    const spyingVerifier: TlsnPresentationVerifier = {
      verify: async (evidence, notaryKey) => {
        receivedKey = notaryKey;
        return fakeVerifier.verify(evidence, notaryKey);
      },
    };
    const instance = tlsnAttestor({
      id: 'tlsn-spy',
      keyPair: fakeKey('tlsn-spy'),
      notaryKey: NOTARY_KEY,
      verifier: spyingVerifier,
    });
    await instance.attest(honest());
    expect(receivedKey).toEqual(NOTARY_KEY);
  });

  it('never reveals response bytes outside redactions or secret header values', () => {
    const sent = request();
    const verified = verifiedPresentationSchema.parse(
      verifiedJson({ claimContext: contextFor(), sent }),
    );
    const text = redactedResponseText(verified.received);
    expect(text).toContain('"stars":1234');
    expect(text).toContain('"login":"octocat"');
    expect(text).not.toContain(PRIVATE_EMAIL);
    expect(text).not.toContain('session=abc');
    expect(overlapsAny(verified.sent.revealed, rangeOf(sent, SECRET))).toBe(false);
  });

  it('refuses a presentation from another notary key or another notary algorithm', async () => {
    const wrongKey = inputFor(
      verifiedJson({
        claimContext: contextFor(),
        notaryKey: { alg: 'k256', key: `02${'aa'.repeat(32)}` },
      }),
    );
    await expect(attestor.attest(wrongKey)).rejects.toThrow(/another notary/);

    const wrongAlg = inputFor(
      verifiedJson({
        claimContext: contextFor(),
        notaryKey: { alg: 'p256', key: NOTARY_KEY.key },
      }),
    );
    await expect(attestor.attest(wrongAlg)).rejects.toThrow(/another notary/);
  });

  it('accepts its pinned notary key in either hex case', async () => {
    const upper = inputFor(
      verifiedJson({
        claimContext: contextFor(),
        notaryKey: { alg: NOTARY_KEY.alg, key: NOTARY_KEY.key.toUpperCase() },
      }),
    );
    await expect(attestor.attest(upper)).resolves.toBeDefined();
  });

  it('allows a subdomain of an allowed host, and refuses any other server', async () => {
    await expect(
      attestor.attest(withEvidence({ claimContext: contextFor(), serverName: 'evil.com' })),
    ).rejects.toThrow(/allowlist/);
    await expect(
      attestor.attest(withEvidence({ claimContext: contextFor(), serverName: 'example.com.evil' })),
    ).rejects.toThrow(/allowlist/);
  });

  it('refuses a Host header that is not the attested server', async () => {
    const sent = request({ host: 'other.example.com' });
    await expect(
      attestor.attest(withEvidence({ claimContext: contextFor(), sent })),
    ).rejects.toThrow(/Host/);
  });

  it('refuses a non-canonical request target', async () => {
    const withFragment = request({ target: '/repos/x#frag' });
    await expect(
      attestor.attest(withEvidence({ claimContext: contextFor(), sent: withFragment })),
    ).rejects.toThrow(/canonical URL form/);
    const withDotDot = request({ target: '/repos/../x' });
    await expect(
      attestor.attest(withEvidence({ claimContext: contextFor(), sent: withDotDot })),
    ).rejects.toThrow(/canonical URL form/);
  });

  it('refuses a request that does not open with Host then Connection: close', async () => {
    const sent = request({
      head: `GET /repos/x?y=1 HTTP/1.1\r\nConnection: close\r\nHost: ${HOST}`,
    });
    await expect(
      attestor.attest(withEvidence({ claimContext: contextFor(), sent })),
    ).rejects.toThrow(/first request header/);
    const keepAlive = request({
      head: 'GET /repos/x?y=1 HTTP/1.1\r\nHost: api.example.com\r\nConnection: keep-alive',
    });
    await expect(
      attestor.attest(withEvidence({ claimContext: contextFor(), sent: keepAlive })),
    ).rejects.toThrow(/Connection: close/);
  });

  it('refuses a hidden Host value or hidden slash in the target', async () => {
    const sent = request();
    const hideSlashAndSegment = [
      [0, rangeOf(sent, '/repos')[0]],
      [rangeOf(sent, '/repos')[1], sent.length],
    ] as const;
    await expect(
      attestor.attest(
        withEvidence({ claimContext: contextFor(), revealSent: hideSlashAndSegment }),
      ),
    ).rejects.toThrow(/request line/);
    const host = rangeOf(sent, 'api.example.com');
    await expect(
      attestor.attest(
        withEvidence({
          claimContext: contextFor(),
          revealSent: [
            [0, host[0]],
            [host[1], sent.length],
          ],
        }),
      ),
    ).rejects.toThrow(/hides its host/);
  });

  it('refuses a response whose status is hidden or not 2xx', async () => {
    const received = response();
    const all = responseReveals(Buffer.from(received), POLICY.responseRedactions);
    await expect(
      attestor.attest(
        withEvidence({
          claimContext: contextFor(),
          revealReceived: all.filter(([start]) => start > 0),
        }),
      ),
    ).rejects.toThrow(/status line/);
    const notFound = response(RESPONSE_BODY, '404 Not Found');
    await expect(
      attestor.attest(
        withEvidence({
          claimContext: contextFor(),
          received: notFound,
          revealReceived: [[0, notFound.length]],
        }),
      ),
    ).rejects.toThrow(/not 2xx/);
  });

  it('refuses a response whose matched field is not revealed', async () => {
    const received = response();
    const reveals = responseReveals(Buffer.from(received), [{ jsonPath: '$.stars' }]);
    await expect(
      attestor.attest(withEvidence({ claimContext: contextFor(), revealReceived: reveals })),
    ).rejects.toThrow(/does not match/);
  });

  it('refuses an observation outside the window', async () => {
    await expect(
      attestor.attest(
        withEvidence({ claimContext: contextFor(), time: Number(WINDOW.windowStart) - 1 }),
      ),
    ).rejects.toThrow(/outside the claim window/);
    await expect(
      attestor.attest(
        withEvidence({ claimContext: contextFor(), time: Number(WINDOW.windowEnd) + 1 }),
      ),
    ).rejects.toThrow(/outside the claim window/);
  });

  it('refuses a presentation signed for another holder even when proposed salt matches it', async () => {
    const other = contextFor({ holder: new Uint8Array(32).fill(1) });
    const input = withEvidence({ claimContext: other });
    // Match `claim.salt` to the foreign digest so only the claim-context comparison can reject.
    await expect(
      attestor.attest({ ...input, claim: { ...input.claim, salt: other } }),
    ).rejects.toThrow(/not this claim's/);
  });

  it('refuses an attestation without exactly one claim context extension', async () => {
    await expect(
      attestor.attest(withEvidence({ claimContext: contextFor(), extensions: [] })),
    ).rejects.toThrow(/exactly one extension/);
    const ctxHex = Buffer.from(contextFor()).toString('hex');
    const idHex = Buffer.from(TLSN_CLAIM_CONTEXT_EXTENSION).toString('hex');
    await expect(
      attestor.attest(
        withEvidence({
          claimContext: contextFor(),
          extensions: [
            { id: idHex, value: ctxHex },
            { id: Buffer.from('extra.extension').toString('hex'), value: '00' },
          ],
        }),
      ),
    ).rejects.toThrow(/exactly one extension/);
    // The right digest under another extension id is not the claim context.
    await expect(
      attestor.attest(
        withEvidence({
          claimContext: contextFor(),
          extensions: [{ id: Buffer.from('extra.extension').toString('hex'), value: ctxHex }],
        }),
      ),
    ).rejects.toThrow(/exactly one extension/);
    await expect(
      attestor.attest(
        withEvidence({
          claimContext: contextFor(),
          extensions: [{ id: idHex, value: ctxHex.slice(0, 62) }],
        }),
      ),
    ).rejects.toThrow(/not 32 bytes/);
  });

  it('refuses a proposal whose value or salt differs from what it reads', async () => {
    const input = honest();
    const claim = { ...input.claim, values: [1235n, 18446744073709551615n] };
    await expect(attestor.attest({ ...input, claim })).rejects.toThrow(/does not say/);
    await expect(
      attestor.attest({ ...input, claim: { ...input.claim, salt: new Uint8Array(32) } }),
    ).rejects.toThrow(/salt/);
  });

  it('refuses a missing required value, and signs an optional one unpresent', async () => {
    const received = response('{"stars":1234,"big":1,"owner":{"name":"x"}}');
    const policy: TlsnPolicy = {
      ...POLICY,
      responseMatches: POLICY.responseMatches.slice(0, 2),
      responseRedactions: [{ jsonPath: '$.stars' }, { jsonPath: '$.big' }],
      slots: [...POLICY.slots.slice(0, 2), { slot: 2, name: 'stars', parse: 'bytes' }],
    };
    const required: TlsnPolicy = {
      ...policy,
      slots: [...POLICY.slots.slice(0, 2), { slot: 2, name: 'stars', parse: 'bytes', length: 3 }],
    };
    await expect(
      attestor.attest({
        ...honest(),
        policy: required as unknown as AttestInput['policy'],
        evidence: evidenceOf(
          verifiedJson({ claimContext: contextFor({ policy: required }), received, policy }),
        ),
      }),
    ).rejects.toThrow(/certifiable value/);
    const optional: TlsnPolicy = {
      ...policy,
      slots: [
        ...POLICY.slots.slice(0, 2),
        { slot: 2, name: 'stars', parse: 'bytes', length: 3, optional: true },
      ],
    };
    const attestation = await attestor.attest(
      inputFor(
        verifiedJson({ claimContext: contextFor({ policy: optional }), received, policy }),
        optional,
      ),
    );
    expect(attestation.claim.present).toEqual([true, true, false]);
  });

  it('enforces the body policy on the revealed body', async () => {
    const body = '{"q":1}';
    const sent = `POST /repos/x?y=1 HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\nContent-Length: ${body.length}\r\n\r\n${body}`;
    await expect(
      attestor.attest(
        withEvidence({ claimContext: contextFor(), sent, revealSent: [[0, sent.length]] }),
      ),
    ).rejects.toThrow(/must be empty/);
  });

  it('reads a chunked response through its framing', async () => {
    const body = RESPONSE_BODY;
    const received = `HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n${(20).toString(16)}\r\n${body.slice(0, 20)}\r\n${(body.length - 20).toString(16)}\r\n${body.slice(20)}\r\n0\r\n\r\n`;
    const attestation = await attestor.attest(
      inputFor(verifiedJson({ claimContext: contextFor(), received })),
    );
    expect(attestation.claim.values[0]).toBe(1234n);
  });
});

describe('tlsn@1 hidden params law', () => {
  const salt = new Uint8Array(32).fill(0x55);
  const id = 'user_42-abc';
  const commit = hiddenParamCommitOf(id, salt);

  it('matches the fixed Rust/TypeScript commitment parity vector', () => {
    expect(Buffer.from(commit).toString('hex')).toBe(
      '308d005d94340820fa086a26b5ed4ff4ab5b6191b8e804e9814a74f623e43344',
    );
  });

  it('hashes the {} template path (not the probe path) and commits into the subject', () => {
    const subject = tlsnSubjectOf({
      method: 'GET',
      url: `https://${HOST}/path/{}/baba`,
      hiddenCommits: [commit],
    });
    expect(subject.path).toEqual(sha256('/path/{}/baba'));
    expect(subject.path).not.toEqual(sha256('/path/0/baba'));

    const withCommit = tlsnSubjectHashOf({
      method: 'GET',
      url: `https://${HOST}/path/{}/baba`,
      hiddenCommits: [commit],
    });
    const withoutCommit = subjectHashOf([subject.method, subject.host, subject.path, subject.body]);
    expect(withCommit).toEqual(
      subjectHashOf([subject.method, subject.host, subject.path, subject.body, commit]),
    );
    expect(withCommit).not.toEqual(withoutCommit);
    const otherCommit = hiddenParamCommitOf('other-id', salt);
    expect(withCommit).not.toEqual(
      tlsnSubjectHashOf({
        method: 'GET',
        url: `https://${HOST}/path/{}/baba`,
        hiddenCommits: [otherCommit],
      }),
    );
  });

  it('accepts a valid hidden param and binds the template and commit in the subject', async () => {
    const sent = request({ target: `/path/${id}/baba?y=1` });
    const hiddenRange = rangeOf(sent, id);
    const templateUrl = `https://${HOST}/path/{}/baba?y=1`;
    const verified = verifiedJson({
      claimContext: contextFor({ url: templateUrl, hiddenCommits: [commit] }),
      sent,
      hidden: [{ range: hiddenRange, commit }],
    });
    const attestation = await attestor.attest(inputFor(verified));
    expect(attestation.claim.subjectHash).toEqual(
      tlsnSubjectHashOf({ method: 'GET', url: templateUrl, hiddenCommits: [commit] }),
    );
    expect(overlapsAny(verified.sent.revealed, hiddenRange)).toBe(false);
  });

  it('refuses a hidden run after ? (in the query string)', () => {
    const sent = request({ target: '/path/ok?secret=val' });
    const range = rangeOf(sent, 'val');
    expect(() => readRequest(rawSent(sent, [range]))).toThrow(/query string/);
  });

  it.each([
    ['prefix attached', '/path/pre_secret/baba', 'secret'],
    ['suffix attached', '/path/secret_suf/baba', 'secret'],
    ['embedded in segment', '/path/a_secret_b/baba', 'secret'],
  ])('refuses a hidden run that is not a whole segment (%s)', (_label, target, hidden) => {
    const sent = request({ target });
    const range = rangeOf(sent, hidden);
    expect(() => readRequest(rawSent(sent, [range]))).toThrow(/whole path segment/);
  });

  it('refuses hidden bytes in method, version, line-0 space, header name, or body, and bad HTTP versions', () => {
    const sent = request({ target: '/path/ok/baba' });
    expect(() => readRequest(rawSent(sent, [[0, 1]]))).toThrow(/outside the target/);
    const httpIdx = sent.indexOf('HTTP/1.1');
    expect(() => readRequest(rawSent(sent, [[httpIdx + 2, httpIdx + 4]]))).toThrow(
      /outside the target/,
    );
    expect(() => readRequest(rawSent(sent, [[3, 4]]))).toThrow(/two revealed spaces/);
    const authIdx = sent.indexOf('Authorization');
    expect(() => readRequest(rawSent(sent, [[authIdx, authIdx + 4]]))).toThrow(/header name/);

    const postBody = 'hello';
    const withBody = `POST /path/ok HTTP/1.1\r\nHost: ${HOST}\r\nConnection: close\r\nContent-Length: ${postBody.length}\r\n\r\n${postBody}`;
    const bodyStart = withBody.indexOf(postBody);
    expect(() => readRequest(rawSent(withBody, [[bodyStart, bodyStart + 2]]))).toThrow(
      /body has hidden bytes/,
    );

    const http10 = `GET /path/ok HTTP/1.0\r\nHost: ${HOST}\r\nConnection: close\r\n\r\n`;
    expect(() => readRequest(rawSent(http10, []))).toThrow(/HTTP\/1\.1/);
  });

  it('refuses control, DEL, and non-ASCII bytes in a revealed target via canonical URL form', () => {
    for (const byte of [0x01, 0x7f, 0x80]) {
      const target = `/path/${String.fromCharCode(byte)}/baba`;
      const sent = `GET ${target} HTTP/1.1\r\nHost: ${HOST}\r\nConnection: close\r\n\r\n`;
      const bytes = Uint8Array.from(sent, (ch) => ch.charCodeAt(0));
      const base = verifiedJson({ claimContext: contextFor() });
      const verified = verifiedPresentationSchema.parse({
        ...base,
        sent: {
          length: bytes.length,
          data: Buffer.from(bytes).toString('hex'),
          revealed: [[0, bytes.length]],
        },
      });
      expect(() => observePresentation(verified, POLICY)).toThrow(/canonical URL form/);
    }
  });

  it('refuses a revealed literal {} in the path with 0 and with 1 hidden param', () => {
    const noHidden = request({ target: '/path/{}/baba' });
    const v0 = verifiedPresentationSchema.parse(
      verifiedJson({ claimContext: contextFor(), sent: noHidden }),
    );
    expect(() => observePresentation(v0, POLICY)).toThrow(/canonical URL form/);

    const withOne = request({ target: `/path/{}/${id}/baba` });
    const range = rangeOf(withOne, id);
    const v1 = verifiedPresentationSchema.parse(
      verifiedJson({
        claimContext: contextFor(),
        sent: withOne,
        hidden: [{ range, commit }],
      }),
    );
    expect(() => observePresentation(v1, POLICY)).toThrow(/canonical URL form/);
  });

  it('treats a literal {} in the query string as a literal with 0 hidden params', () => {
    const url = `https://${HOST}/path/ok?tpl={}`;
    const sent = request({ target: '/path/ok?tpl={}' });
    const parsed = parseTlsnUrl(url);
    expect(parsed.hiddenCount).toBe(0);
    expect(parsed.templateTarget).toBe('/path/ok?tpl={}');

    const v = verifiedPresentationSchema.parse(
      verifiedJson({ claimContext: contextFor({ url }), sent }),
    );
    const obs = observePresentation(v, POLICY);
    expect(obs.request.url).toBe(url);
    expect(obs.request.hiddenCommits).toBeUndefined();
    expect(tlsnSubjectHashOf(obs.request)).toEqual(tlsnSubjectHashOf({ method: 'GET', url }));
  });

  it('refuses a hidden run longer than 64 bytes', () => {
    const tooLong = 'a'.repeat(HIDDEN_PARAM_MAX_BYTES + 1);
    const sent = request({ target: `/path/${tooLong}/baba` });
    const range = rangeOf(sent, tooLong);
    expect(() => readRequest(rawSent(sent, [range]))).toThrow(/exceeds 64 bytes/);
  });

  it('refuses more than 8 hidden runs in readRequest, parseTlsnUrl, and schemas', () => {
    const nineSegments = Array.from({ length: 9 }, (_, i) => `v${i}`);
    const sent = request({ target: `/${nineSegments.join('/')}` });
    const ranges = nineSegments.map((seg) => rangeOf(sent, seg));
    expect(() => readRequest(rawSent(sent, ranges))).toThrow(/more than 8/);

    const nineUrl = `https://${HOST}/${Array.from({ length: 9 }, () => '{}').join('/')}`;
    expect(() => parseTlsnUrl(nineUrl)).toThrow(/at most 8/);

    expect(() =>
      tlsnEvidenceSchema.parse({
        presentation: 'aa',
        hidden: Array.from({ length: 9 }, () => ({ commit: '00'.repeat(32), proof: 'aa' })),
      }),
    ).toThrow();
  });

  it('refuses slot/commit count mismatch and non-32-byte commits in tlsnSubjectOf', () => {
    expect(() => tlsnSubjectOf({ method: 'GET', url: `https://${HOST}/path/{}/baba` })).toThrow(
      /1 hidden slot.*0 commit/,
    );
    expect(() =>
      tlsnSubjectOf({
        method: 'GET',
        url: `https://${HOST}/path/plain/baba`,
        hiddenCommits: [commit],
      }),
    ).toThrow(/0 hidden slot.*1 commit/);
    expect(() =>
      tlsnSubjectOf({
        method: 'GET',
        url: `https://${HOST}/path/{}/baba`,
        hiddenCommits: [new Uint8Array(31)],
      }),
    ).toThrow(/32 bytes/);
    expect(() => parseTlsnUrl(`https://${HOST}/path/{}/baba`, [])).toThrow(/expected 1 hidden/);
    expect(() => parseTlsnUrl(`https://${HOST}/path/plain/baba`, ['abc'])).toThrow(
      /expected 0 hidden/,
    );
  });

  it('refuses proven hidden ranges that differ from read ranges even when counts match', () => {
    const sent = request({ target: `/path/${id}/baba` });
    const pathRange = rangeOf(sent, id);
    const secretRange = rangeOf(sent, SECRET);
    const templateUrl = `https://${HOST}/path/{}/baba`;

    // 1 read range, 0 proven ranges.
    const missingProof = verifiedPresentationSchema.parse(
      verifiedJson({
        claimContext: contextFor({ url: templateUrl, hiddenCommits: [commit] }),
        sent,
        revealSent: requestReveals(Buffer.from(sent), new Set(['authorization']), [pathRange]),
        hidden: [],
      }),
    );
    expect(() => observePresentation(missingProof, POLICY)).toThrow(/do not match/);

    // 1 read range (path) and 1 proven range (secret header value): equal count, different bytes.
    const headerInsteadOfPath = verifiedPresentationSchema.parse(
      verifiedJson({
        claimContext: contextFor({ url: templateUrl, hiddenCommits: [commit] }),
        sent,
        revealSent: requestReveals(Buffer.from(sent), new Set(['authorization']), [pathRange]),
        hidden: [{ range: secretRange, commit }],
      }),
    );
    expect(() => observePresentation(headerInsteadOfPath, POLICY)).toThrow(/do not match/);

    // 1 read range `[start, end)` and 1 proven sub-range `[start, end - 2)`: prefix span.
    const provenPrefix = verifiedPresentationSchema.parse(
      verifiedJson({
        claimContext: contextFor({ url: templateUrl, hiddenCommits: [commit] }),
        sent,
        revealSent: requestReveals(Buffer.from(sent), new Set(['authorization']), [pathRange]),
        hidden: [{ range: [pathRange[0], pathRange[1] - 2], commit }],
      }),
    );
    expect(() => observePresentation(provenPrefix, POLICY)).toThrow(/do not match/);

    // 1 read range `[start, end)` and 1 proven sub-range `[start + 2, end)`: suffix span.
    const provenSuffix = verifiedPresentationSchema.parse(
      verifiedJson({
        claimContext: contextFor({ url: templateUrl, hiddenCommits: [commit] }),
        sent,
        revealSent: requestReveals(Buffer.from(sent), new Set(['authorization']), [pathRange]),
        hidden: [{ range: [pathRange[0] + 2, pathRange[1]], commit }],
      }),
    );
    expect(() => observePresentation(provenSuffix, POLICY)).toThrow(/do not match/);

    // 0 read ranges and 1 proven range (secret header): catches omitted count comparison.
    const extraProof = verifiedPresentationSchema.parse(
      verifiedJson({
        claimContext: contextFor({ url: `https://${HOST}/path/${id}/baba` }),
        sent,
        revealSent: requestReveals(Buffer.from(sent), new Set(['authorization']), []),
        hidden: [{ range: secretRange, commit }],
      }),
    );
    expect(() => observePresentation(extraProof, POLICY)).toThrow(/do not match/);
  });

  it('validates hidden ranges directly in verifiedPresentationSchema', () => {
    const sent = request({ target: `/path/${id}/baba` });
    const range = rangeOf(sent, id);
    const commitHex = Buffer.from(commit).toString('hex');
    const base = verifiedJson({
      claimContext: contextFor(),
      sent,
      hidden: [{ range, commit }],
    });

    // Overlapping revealed bytes.
    expect(() =>
      verifiedPresentationSchema.parse({
        ...base,
        hidden: [{ range: [0, 3], commit: commitHex }],
      }),
    ).toThrow(/overlaps revealed/);

    // Touching hidden ranges.
    expect(() =>
      verifiedPresentationSchema.parse({
        ...base,
        hidden: [
          { range: [range[0], range[0] + 2], commit: commitHex },
          { range: [range[0] + 2, range[1]], commit: commitHex },
        ],
      }),
    ).toThrow(/sorted and non-touching/);

    // Invalid bounds: empty range, > 64 bytes, and past end of `sent`.
    expect(() =>
      verifiedPresentationSchema.parse({
        ...base,
        hidden: [{ range: [range[0], range[0]], commit: commitHex }],
      }),
    ).toThrow(/invalid bounds/);
    expect(() =>
      verifiedPresentationSchema.parse({
        ...base,
        sent: { length: 100, data: '00'.repeat(100), revealed: [] },
        hidden: [{ range: [0, HIDDEN_PARAM_MAX_BYTES + 1], commit: commitHex }],
      }),
    ).toThrow(/invalid bounds/);
    expect(() =>
      verifiedPresentationSchema.parse({
        ...base,
        hidden: [{ range: [base.sent.length - 1, base.sent.length + 1], commit: commitHex }],
      }),
    ).toThrow(/invalid bounds/);

    // More than 8 hidden entries in verified presentation.
    expect(() =>
      verifiedPresentationSchema.parse({
        ...base,
        sent: { length: 100, data: '00'.repeat(100), revealed: [] },
        hidden: Array.from({ length: 9 }, (_, i) => ({
          range: [i * 3, i * 3 + 1],
          commit: commitHex,
        })),
      }),
    ).toThrow();

    // Commit not 32 bytes.
    expect(() =>
      verifiedPresentationSchema.parse({
        ...base,
        hidden: [{ range, commit: 'aa'.repeat(31) }],
      }),
    ).toThrow(/32 bytes/);
  });

  it('enforces evidence schemas, strictness, hex regexes, and size caps', () => {
    const validCommit = '00'.repeat(32);

    // Proof length cap.
    expect(() =>
      tlsnEvidenceSchema.parse({
        presentation: 'aa',
        hidden: [{ commit: validCommit, proof: 'aa'.repeat(TLSN_LIMITS.proofLength / 2 + 1) }],
      }),
    ).toThrow();

    // Presentation length cap.
    expect(() =>
      tlsnEvidenceSchema.parse({
        presentation: 'aa'.repeat(TLSN_LIMITS.presentationLength / 2 + 1),
      }),
    ).toThrow();

    // Commit regex (uppercase, wrong length, non-hex).
    expect(() =>
      tlsnEvidenceSchema.parse({
        presentation: 'aa',
        hidden: [{ commit: 'AA'.repeat(32), proof: 'aa' }],
      }),
    ).toThrow(/lowercase hex/);
    expect(() =>
      tlsnEvidenceSchema.parse({
        presentation: 'aa',
        hidden: [{ commit: '00'.repeat(31), proof: 'aa' }],
      }),
    ).toThrow(/lowercase hex/);

    // Proof regex (odd length, non-hex, uppercase).
    expect(() =>
      tlsnEvidenceSchema.parse({
        presentation: 'aa',
        hidden: [{ commit: validCommit, proof: 'abc' }],
      }),
    ).toThrow(/lowercase hex/);
    expect(() =>
      tlsnEvidenceSchema.parse({
        presentation: 'aa',
        hidden: [{ commit: validCommit, proof: 'AA' }],
      }),
    ).toThrow(/lowercase hex/);

    // Strict hidden entries and strict top-level evidence refuse unknown fields.
    expect(() =>
      tlsnEvidenceSchema.parse({
        presentation: 'aa',
        hidden: [{ commit: validCommit, proof: 'aa', extra: 1 }],
      }),
    ).toThrow(/unrecognized/i);
    expect(() => tlsnEvidenceSchema.parse({ presentation: 'aa', extra: 1 })).toThrow(
      /unrecognized/i,
    );

    // Presentation regex (uppercase, odd length, non-hex).
    expect(() => tlsnEvidenceSchema.parse({ presentation: 'AA' })).toThrow(/lowercase hex/);
    expect(() => tlsnEvidenceSchema.parse({ presentation: 'abc' })).toThrow(/lowercase hex/);
    expect(() => tlsnEvidenceSchema.parse({ presentation: 'zz' })).toThrow(/lowercase hex/);
  });

  it('validates hiddenParamCommitOf inputs and charset boundaries without leaking the secret value', () => {
    const secretBad = 'mySecret!BadValue';
    let caught: Error | undefined;
    try {
      hiddenParamCommitOf(secretBad, salt);
    } catch (error) {
      caught = error as Error;
    }
    expect(caught).toBeDefined();
    expect(caught?.message).not.toContain(secretBad);
    expect(() => hiddenParamCommitOf('', salt)).toThrow(/1–64/);
    expect(() => hiddenParamCommitOf('a.b', salt)).toThrow(/\[0-9A-Za-z_-\]/);
    expect(() => hiddenParamCommitOf('a'.repeat(HIDDEN_PARAM_MAX_BYTES + 1), salt)).toThrow(/1–64/);
    expect(hiddenParamCommitOf('a', salt)).toHaveLength(32);
    expect(hiddenParamCommitOf('a'.repeat(HIDDEN_PARAM_MAX_BYTES), salt)).toHaveLength(32);
    expect(() => hiddenParamCommitOf('ok', new Uint8Array(31))).toThrow(/32 bytes/);
    // Zero-padding is injective because NUL is outside the charset.
    expect(hiddenParamCommitOf('a', salt)).not.toEqual(hiddenParamCommitOf('aa', salt));
  });

  it('checks exact byte equality including length in sameBytes', () => {
    expect(sameBytes(new Uint8Array([1, 2]), new Uint8Array([1, 2]))).toBe(true);
    expect(sameBytes(new Uint8Array([1, 2]), new Uint8Array([1, 2, 3]))).toBe(false);
    expect(sameBytes(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2]))).toBe(false);
    expect(sameBytes(new Uint8Array([1, 2]), new Uint8Array([1, 3]))).toBe(false);
  });
});

describe('tlsn@1 URL helper agreement with attestor', () => {
  it.each([
    ['bare trailing ?', `https://${HOST}/path?`, /canonical URL form/],
    ['?-only root', `https://${HOST}/?`, /canonical URL form/],
    ['fragment #', `https://${HOST}/path#frag`, /without a fragment/],
    ['fragment with hidden slot', `https://${HOST}/path/{}#frag`, /without a fragment/],
    ['userinfo', `https://user:pass@${HOST}/path`, /userinfo/],
    ['empty userinfo', `https://@${HOST}/path`, /userinfo/],
    ['IPv6 literal', 'https://[::1]/path', /IPv6/],
    ['explicit port', `https://${HOST}:8443/path`, /ports/],
    ['explicit default port 443', `https://${HOST}:443/path`, /ports/],
    ['empty port colon', `https://${HOST}:/path`, /ports/],
    ['tab in host authority', 'https://api\t.example.com/path', /host is invalid/],
    ['non-https http', `http://${HOST}/path`, /https URL/],
    ['double trailing dot host', `https://${HOST}../path`, /host is invalid/],
    ['partial segment {}', `https://${HOST}/path/a{}b/baba`, /canonical URL form/],
    ['dot-dot traversal', `https://${HOST}/path/../other`, /canonical URL form/],
    ['missing slash before ?', `https://${HOST}?a=1`, /https URL/],
  ])('refuses %s (%s)', (_label, badUrl, pattern) => {
    expect(() => parseTlsnUrl(badUrl)).toThrow(pattern);
  });

  it('agrees with the attestor subject on trailing-dot hosts and empty targets', () => {
    const salt = new Uint8Array(32).fill(3);
    const id = 'item_9';
    const commit = hiddenParamCommitOf(id, salt);

    const trailingUrl = `https://${HOST}./path/{}/baba`;
    const parsedTrailing = parseTlsnUrl(trailingUrl, [id]);
    expect(parsedTrailing.host).toBe(HOST);
    expect(parsedTrailing.filledTarget).toBe(`/path/${id}/baba`);
    expect(parsedTrailing.hiddenTargetRanges).toEqual([[6, 6 + id.length]]);
    expect(parsedTrailing.filledTarget.slice(6, 6 + id.length)).toBe(id);
    const sent = request({ host: `${HOST}.`, target: `/path/${id}/baba` });
    const range = rangeOf(sent, id);
    const verified = verifiedPresentationSchema.parse(
      verifiedJson({
        claimContext: contextFor({ url: trailingUrl, hiddenCommits: [commit] }),
        sent,
        serverName: `${HOST}.`,
        hidden: [{ range, commit }],
      }),
    );
    const obs = observePresentation(verified, POLICY);
    expect(tlsnSubjectHashOf(obs.request)).toEqual(
      tlsnSubjectHashOf({ method: 'GET', url: trailingUrl, hiddenCommits: [commit] }),
    );

    const rootUrl = `https://${HOST}`;
    expect(parseTlsnUrl(rootUrl).templateTarget).toBe('/');
    const rootSent = request({ target: '/' });
    const rootVerified = verifiedPresentationSchema.parse(
      verifiedJson({ claimContext: contextFor({ url: rootUrl }), sent: rootSent }),
    );
    const rootObs = observePresentation(rootVerified, POLICY);
    expect(tlsnSubjectHashOf(rootObs.request)).toEqual(
      tlsnSubjectHashOf({ method: 'GET', url: rootUrl }),
    );
  });
});

describe('tlsn@1 client local checks', () => {
  const makeClient = (prover: TlsnProver, onTransport?: () => void) => {
    const transport: AttestorTransport<TlsnDefinition, FakePublicKey, FakeSignature> = {
      request: (_desc, input) => {
        onTransport?.();
        return attestor.attest(input);
      },
    };
    return tlsnClient.init({
      trusted: buildTrustedSet({
        registrySize: 1,
        attestors: [{ attestor: descriptorOf(attestor), registryIndex: 0 }],
      }),
      transport,
      verifier: fakeSignatureVerifier,
      presentationVerifier: fakeVerifier,
      policy: POLICY,
      appId: APP_ID,
      valueSlots: 2,
      byteSlots: 1,
      provers: { 'tlsn-1': prover },
    });
  };

  const collectOpts = () => ({
    holder: HOLDER,
    ...WINDOW,
    threshold: 1,
    expiresAt: Date.now() + 30_000,
    attestorTimeoutMs: 10_000,
  });

  it('refuses a presentation that reveals a hidden value before any evidence reaches the attestor', async () => {
    const secretId = '42';
    const templateUrl = `https://${HOST}/path/{}/baba`;
    let transportCalled = false;

    // A buggy prover that reveals the hidden param in clear while the notary echoes our digest.
    const leakyProver: TlsnProver = {
      prove: async (req) => {
        const sent = request({ target: `/path/${secretId}/baba` });
        const claimContextHex = req.context?.[TLSN_CLAIM_CONTEXT_KEY] as string;
        return evidenceOf(
          verifiedJson({
            claimContext: new Uint8Array(Buffer.from(claimContextHex, 'hex')),
            sent,
            revealSent: requestReveals(Buffer.from(sent), new Set(['authorization']), []),
            hidden: [],
          }),
        );
      },
    };

    await expect(
      makeClient(leakyProver, () => {
        transportCalled = true;
      }).collect({ url: templateUrl, hidden: [{ value: secretId }] }, collectOpts()),
    ).rejects.toMatchObject({
      reason: 'threshold',
      failures: [{ registryIndex: 0, reason: 'evidence' }],
    });
    expect(transportCalled).toBe(false);
  });

  it('refuses a presentation that reveals a secret header value with reason secret and calls no transport', async () => {
    let transportCalled = false;
    const leakyHeaderProver: TlsnProver = {
      prove: async (req) => {
        const sent = request();
        const claimContextHex = req.context?.[TLSN_CLAIM_CONTEXT_KEY] as string;
        return evidenceOf(
          verifiedJson({
            claimContext: new Uint8Array(Buffer.from(claimContextHex, 'hex')),
            sent,
            // Reveal every sent byte, leaking Authorization: Bearer s3cret.
            revealSent: [[0, sent.length]],
          }),
        );
      },
    };

    await expect(
      makeClient(leakyHeaderProver, () => {
        transportCalled = true;
      }).collect({ url: URL_, secretHeaders: { Authorization: SECRET } }, collectOpts()),
    ).rejects.toMatchObject({
      reason: 'threshold',
      failures: [{ registryIndex: 0, reason: 'secret' }],
    });
    expect(transportCalled).toBe(false);

    // Also catches a secret header value echoed in revealed received bytes.
    const echoedInResponseProver: TlsnProver = {
      prove: async (req) => {
        const received = response(
          `{"stars":1234,"big":18446744073709551615,"owner":{"login":"octocat ${SECRET}"}}`,
        );
        const claimContextHex = req.context?.[TLSN_CLAIM_CONTEXT_KEY] as string;
        return evidenceOf(
          verifiedJson({
            claimContext: new Uint8Array(Buffer.from(claimContextHex, 'hex')),
            received,
            revealReceived: [[0, received.length]],
          }),
        );
      },
    };
    await expect(
      makeClient(echoedInResponseProver, () => {
        transportCalled = true;
      }).collect({ url: URL_, secretHeaders: { Authorization: SECRET } }, collectOpts()),
    ).rejects.toMatchObject({
      reason: 'threshold',
      failures: [{ registryIndex: 0, reason: 'secret' }],
    });
    expect(transportCalled).toBe(false);
  });

  it('refuses a presentation whose notary-echoed claim context differs before calling transport', async () => {
    let transportCalled = false;
    const wrongEchoProver: TlsnProver = {
      prove: async () =>
        evidenceOf(
          verifiedJson({
            // Observation request matches URL_, so observedDigest === expected, but notary echoed another digest.
            claimContext: new Uint8Array(32).fill(0xee),
          }),
        ),
    };

    await expect(
      makeClient(wrongEchoProver, () => {
        transportCalled = true;
      }).collect({ url: URL_ }, collectOpts()),
    ).rejects.toMatchObject({
      reason: 'threshold',
      failures: [{ registryIndex: 0, reason: 'evidence' }],
    });
    expect(transportCalled).toBe(false);
  });

  it('refuses a presentation observed outside the claim window before calling transport', async () => {
    let transportCalled = false;
    for (const time of [Number(WINDOW.windowStart) - 1, Number(WINDOW.windowEnd) + 1]) {
      const staleProver: TlsnProver = {
        prove: async (req) => {
          const claimContextHex = req.context?.[TLSN_CLAIM_CONTEXT_KEY] as string;
          return evidenceOf(
            verifiedJson({
              claimContext: new Uint8Array(Buffer.from(claimContextHex, 'hex')),
              time,
            }),
          );
        },
      };

      await expect(
        makeClient(staleProver, () => {
          transportCalled = true;
        }).collect({ url: URL_ }, collectOpts()),
      ).rejects.toMatchObject({
        reason: 'threshold',
        failures: [{ registryIndex: 0, reason: 'evidence' }],
      });
    }
    expect(transportCalled).toBe(false);
  });

  it('fills fresh random salts, returns openings, rejects bad inputs before proving, and never leaks disallowed values', async () => {
    const secretBad = 'bad$value/secret';
    let proverCalls = 0;
    const client = makeClient({
      prove: async (req) => {
        proverCalls += 1;
        const hidden = req.hidden ?? [];
        const parsed = parseTlsnUrl(
          req.url,
          hidden.map((entry) => entry.value),
        );
        const sent = request({ target: parsed.filledTarget });
        const targetOffset = 'GET '.length;
        const hiddenEntries = hidden.map((entry, idx) => {
          expect(entry.salt).toHaveLength(32);
          const [start, end] = parsed.hiddenTargetRanges[idx] as [number, number];
          return {
            range: [targetOffset + start, targetOffset + end] as const,
            commit: hiddenParamCommitOf(entry.value, entry.salt as Uint8Array),
          };
        });
        const claimContextHex = req.context?.[TLSN_CLAIM_CONTEXT_KEY] as string;
        return evidenceOf(
          verifiedJson({
            claimContext: new Uint8Array(Buffer.from(claimContextHex, 'hex')),
            sent,
            hidden: hiddenEntries,
          }),
        );
      },
    });

    let caughtBad: unknown;
    try {
      await client.collect(
        { url: `https://${HOST}/path/{}/baba`, hidden: [{ value: secretBad }] },
        collectOpts(),
      );
    } catch (err) {
      caughtBad = err;
    }
    expect(caughtBad).toMatchObject({ reason: 'invalid-options' });
    const badError = caughtBad as Error & { cause?: Error };
    expect(badError.message).not.toContain(secretBad);
    expect(badError.cause?.message).not.toContain(secretBad);

    // Caller-supplied salt with wrong length, bad URL, and caller-set context key are rejected up front.
    await expect(
      client.collect(
        {
          url: `https://${HOST}/path/{}/baba`,
          hidden: [{ value: 'ok_1', salt: new Uint8Array(31) }],
        },
        collectOpts(),
      ),
    ).rejects.toMatchObject({ reason: 'invalid-options' });
    // An untyped caller's salt or value is refused, never coerced into a weak commitment.
    for (const entry of [
      { value: 'ok_1', salt: 32 },
      // A 32-character string has the right length but would be copied in as zero bytes.
      { value: 'ok_1', salt: 'a'.repeat(32) },
      { value: ['ok_1'] },
    ]) {
      await expect(
        client.collect(
          { url: `https://${HOST}/path/{}/baba`, hidden: [entry as never] },
          collectOpts(),
        ),
      ).rejects.toMatchObject({ reason: 'invalid-options' });
    }
    await expect(
      client.collect({ url: `http://${HOST}/path/ok` }, collectOpts()),
    ).rejects.toMatchObject({ reason: 'invalid-options' });
    await expect(
      client.collect(
        { url: URL_, context: { [TLSN_CLAIM_CONTEXT_KEY]: '00'.repeat(32) } },
        collectOpts(),
      ),
    ).rejects.toMatchObject({ reason: 'invalid-options' });
    expect(proverCalls).toBe(0);

    const run1 = await client.collect(
      { url: `https://${HOST}/path/{}/baba`, hidden: [{ value: 'ok_1' }] },
      collectOpts(),
    );
    const run2 = await client.collect(
      { url: `https://${HOST}/path/{}/baba`, hidden: [{ value: 'ok_1' }] },
      collectOpts(),
    );
    const salt1 = run1.hiddenOpenings[0]?.salt as Uint8Array;
    const salt2 = run2.hiddenOpenings[0]?.salt as Uint8Array;
    expect(salt1).toHaveLength(32);
    expect(salt2).toHaveLength(32);
    expect(salt1).not.toEqual(new Uint8Array(32));
    expect(salt1).not.toEqual(salt2);
    expect(run1.hiddenOpenings[0]?.commit).toEqual(hiddenParamCommitOf('ok_1', salt1));

    const multi = await client.collect(
      { url: `https://${HOST}/a/{}/b/{}`, hidden: [{ value: 'first' }, { value: 'second' }] },
      collectOpts(),
    );
    expect(multi.hiddenOpenings).toHaveLength(2);
    expect(multi.hiddenOpenings[0]?.salt).not.toEqual(multi.hiddenOpenings[1]?.salt);
  });
});

describe('tlsn@1 redaction', () => {
  it('reveals the request except the secret header value and hidden param ranges', () => {
    const sent = request({ target: '/path/secret-id/baba' });
    const [secStart, secEnd] = rangeOf(sent, SECRET);
    const [idStart, idEnd] = rangeOf(sent, 'secret-id');
    expect(
      requestReveals(Buffer.from(sent), new Set(['authorization']), [[idStart, idEnd]]),
    ).toEqual([
      [0, idStart],
      [idEnd, secStart],
      [secEnd, sent.length],
    ]);
    expect(() => requestReveals(Buffer.from(sent), new Set(['host']))).toThrow(/cannot be secret/);
    expect(() => requestReveals(Buffer.from(sent), new Set(), [[-1, 2]])).toThrow(/out of bounds/);
    expect(() => requestReveals(Buffer.from(sent), new Set(), [[5, 5]])).toThrow(/out of bounds/);
    expect(() => requestReveals(Buffer.from(sent), new Set(), [[6, 5]])).toThrow(/out of bounds/);
    expect(() => requestReveals(Buffer.from(sent), new Set(), [[0, sent.length + 1]])).toThrow(
      /out of bounds/,
    );
  });

  it('reveals the status line, framing, Date and Content-Type, and each jsonPath key and value', () => {
    const received = response();
    const text = (ranges: readonly (readonly [number, number])[]) =>
      ranges.map(([start, end]) => received.slice(start, end));
    expect(text(responseReveals(Buffer.from(received), [{ jsonPath: '$.owner.login' }]))).toEqual([
      'HTTP/1.1 200 OK',
      'Date: Tue, 24 Nov 2026 10:00:00 GMT',
      'Content-Type: application/json',
      '\r\n\r\n',
      '"login":"octocat"',
    ]);
  });

  it('reveals a regex redaction, or the regex match inside a jsonPath selection', () => {
    const received = response();
    const last = (redaction: { jsonPath?: string; regex?: string }) =>
      responseReveals(Buffer.from(received), [redaction])
        .map(([start, end]) => received.slice(start, end))
        .at(-1);
    expect(last({ regex: '"stars":\\d+' })).toBe('"stars":1234');
    expect(last({ jsonPath: '$.owner', regex: '"login":"[^"]+"' })).toBe('"login":"octocat"');
  });

  it('refuses a redaction that selects nothing', () => {
    expect(() => responseReveals(Buffer.from(response()), [{ jsonPath: '$.nope' }])).toThrow(
      /selects nothing/,
    );
  });

  it('refuses a jsonPath selection it cannot locate exactly instead of revealing its container', () => {
    const revealed = (body: string, jsonPath: string) => {
      const received = `HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n${body}`;
      return responseReveals(Buffer.from(received), [{ jsonPath }])
        .map(([start, end]) => received.slice(start, end))
        .slice(2);
    };
    expect(revealed('{"a":{"x":1,"y":[2,3]},"secret":4}', '$.a.*')).toEqual(['"x":1', '"y":[2,3]']);
    expect(revealed('{"a":{"x":1,"y":[2,3]},"secret":4}', '$.a.y[*]')).toEqual(['2', '3']);
    // jsonpath-plus prints the pointer `/a` for each of these keys, which is the whole object.
    for (const key of ['^', '~', '@x()']) {
      expect(() => revealed(`{"a":{"${key}":1,"secret":2}}`, '$.a.*')).toThrow(
        /cannot be located exactly/,
      );
    }
    // Here the printed pointer is `/a/b`, a different property with the same key.
    expect(() => revealed('{"a":{"^":{"b":1},"b":2}}', '$.a.*.b')).toThrow(
      /cannot be located exactly/,
    );
    // The document root has no parent and is still located.
    const whole = 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"a":1}';
    expect(responseReveals(Buffer.from(whole), [{ jsonPath: '$' }]).at(-1)?.[1]).toBe(whole.length);
  });

  it('reads a chunked response whatever follows the header colon, and keeps trailer fields hidden', () => {
    const chunked = (header: string, tail: string) =>
      `HTTP/1.1 200 OK\r\n${header}\r\n\r\n9\r\n{"n":123}\r\n0\r\n${tail}`;
    for (const header of [
      'Transfer-Encoding:chunked',
      'Transfer-Encoding: chunked',
      'Transfer-Encoding:\tchunked',
    ]) {
      const received = chunked(header, '\r\n');
      expect(
        responseReveals(Buffer.from(received), [{ jsonPath: '$.n' }]).map(([start, end]) =>
          received.slice(start, end),
        ),
      ).toEqual(['HTTP/1.1 200 OK', `${header}\r\n\r\n9\r\n`, '"n":123', '\r\n0\r\n\r\n']);
    }
    const withTrailer = chunked('Transfer-Encoding: chunked', 'X-Session: s3cret\r\n\r\n');
    const reveals = responseReveals(Buffer.from(withTrailer), [{ jsonPath: '$.n' }]);
    expect(overlapsAny(reveals, rangeOf(withTrailer, 'X-Session: s3cret'))).toBe(false);
    expect(reveals.at(-1)).toEqual([
      rangeOf(withTrailer, '\r\n0\r\n')[0],
      rangeOf(withTrailer, '\r\n0\r\n')[1],
    ]);
    // With no redactions the whole response is revealed, trailer fields included.
    expect(responseReveals(Buffer.from(withTrailer), [])).toEqual([[0, withTrailer.length]]);
  });
});

describe('tlsn@1 policy', () => {
  it('accepts a zkFetch policy it can honour', () => {
    expect(() => tlsnPolicySchema.parse(POLICY)).not.toThrow();
  });

  it.each([
    ['an xPath redaction', { responseRedactions: [{ xPath: '//div' }] }, /xPath/],
    ['an empty redaction', { responseRedactions: [{ regex: '' }] }, /non-empty jsonPath or regex/],
    ['a host with a port', { allowedHosts: ['example.com:8443'] }, /without a port/],
    ['a host with double trailing dot', { allowedHosts: ['example.com..'] }, /canonical WHATWG/],
    ['a non-punycode IDN host', { allowedHosts: ['münchen.de'] }, /xn--mnchen-3ya\.de/],
    ['a slot no group names', { slots: [{ slot: 0, name: 'nope', parse: 'int' }] }, /named group/],
    ['a template', { responseMatches: [{ type: 'regex', value: '{{x}}' }] }, /templates/],
    ['an unknown field', { hiddenHeaders: ['authorization'] }, /unrecognized/i],
    ['a regex RE2 refuses', { responseMatches: [{ type: 'regex', value: '(?=x)' }] }, /RE2/],
  ])('refuses %s', (_name, change, message) => {
    expect(() => tlsnPolicySchema.parse({ ...POLICY, ...change })).toThrow(message);
  });

  it('hashes the same policy the same regardless of order and defaults', () => {
    const reordered: TlsnPolicy = {
      ...POLICY,
      allowedHosts: ['EXAMPLE.com'],
      slots: [...POLICY.slots].reverse(),
      responseMatches: [...POLICY.responseMatches].reverse(),
      claimVersion: 1n,
    };
    expect(tlsnPolicyHashOf(reordered)).toEqual(tlsnPolicyHashOf(POLICY));
    expect(tlsnPolicyHashOf({ ...POLICY, bodyPolicy: 'non-empty' })).not.toEqual(
      tlsnPolicyHashOf(POLICY),
    );
    expect(Buffer.from(tlsnPolicyHashOf(POLICY)).toString('hex')).toBe(
      '9ceda01340a2f243a57c844ce7f2ff5c35ad1fba8d75df23844d7f9128fd9a9b',
    );
  });

  it('sorts rule entries by code unit, so the hash does not depend on the locale', () => {
    // A locale-aware comparison puts `a` before `B`; code units put `B` first.
    const rules = (...values: string[]) => values.map((value) => ({ regex: value }));
    expect(
      normalizeTlsnPolicy({ ...POLICY, responseRedactions: rules('a', 'B', 'ä', 'z') })
        .responseRedactions,
    ).toEqual(rules('B', 'a', 'z', 'ä'));
  });
});

describe('tlsn@1 prover and verifier subprocess boundaries', () => {
  const withTempDir = async (run: (dir: string) => Promise<void>) => {
    const dir = mkdtempSync(join(tmpdir(), 'thoth-tlsn-stub-'));
    try {
      await run(dir);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };

  const writeExecutable = (path: string, script: string): string => {
    writeFileSync(path, script, 'utf8');
    chmodSync(path, 0o755);
    return path;
  };

  it('sends secrets over stdin only, checks the expected request line, and rejects bad inputs before spawning', async () => {
    await withTempDir(async (dir) => {
      const logPath = join(dir, 'record.json');
      const markerPath = join(dir, 'spawned');
      const modePath = join(dir, 'mode.txt');
      const commitHex = '11'.repeat(32);
      const stub = writeExecutable(
        join(dir, 'stub-prover.mjs'),
        `#!/usr/bin/env node
import { readFileSync, writeFileSync } from 'node:fs';
import { createInterface } from 'node:readline';

writeFileSync(${JSON.stringify(markerPath)}, '1');
const mode = readFileSync(${JSON.stringify(modePath)}, 'utf8').trim();
const rl = createInterface({ input: process.stdin });
const lines = [];
rl.on('line', (line) => {
  lines.push(JSON.parse(line));
  if (lines.length === 1) {
    if (mode === 'abort') process.exit(1);
    const setup = lines[0];
    const reqLine = mode === 'wrong-line'
      ? 'GET /tampered HTTP/1.1\\r\\n'
      : \`\${setup.method} \${setup.target} HTTP/1.1\\r\\n\`;
    const sent = \`\${reqLine}Host: \${setup.host}\\r\\nConnection: close\\r\\nAuthorization: \${setup.secretHeaders?.Authorization ?? ''}\\r\\n\\r\\n\`;
    const resp = mode === 'not-2xx'
      ? 'HTTP/1.1 404 Not Found\\r\\nContent-Length: 2\\r\\n\\r\\n{}'
      : 'HTTP/1.1 200 OK\\r\\nContent-Type: application/json\\r\\n\\r\\n{"stars":1234}';
    process.stdout.write(JSON.stringify({
      transcript: {
        sent: Buffer.from(sent, 'latin1').toString('hex'),
        received: Buffer.from(resp, 'latin1').toString('hex'),
      },
    }) + '\\n');
  } else if (lines.length === 2) {
    writeFileSync(${JSON.stringify(logPath)}, JSON.stringify({ argv: process.argv.slice(2), lines }));
    process.stdout.write(JSON.stringify({
      presentation: 'aa',
      ...(lines[1].hidden ? { hidden: [{ commit: ${JSON.stringify(commitHex)}, proof: 'bb' }] } : {}),
    }) + '\\n');
    rl.close();
  }
});
`,
      );

      const salt = new Uint8Array(32).fill(0x55);
      const saltHex = Buffer.from(salt).toString('hex');
      const digestHex = 'aa'.repeat(32);
      const prover = tlsnProver({ binary: stub, notary: '127.0.0.1:7047' });

      // Invalid inputs must fail before spawning the binary.
      writeFileSync(modePath, 'ok');
      await expect(
        prover.prove({
          url: `https://${HOST}/path/{}/baba`,
          hidden: [{ value: 'bad/value', salt }],
          context: { [TLSN_CLAIM_CONTEXT_KEY]: digestHex },
        }),
      ).rejects.toThrow(/\[0-9A-Za-z_-\]/);
      await expect(
        prover.prove({
          url: `https://${HOST}/path/{}/baba`,
          hidden: [{ value: 'ok_1', salt: new Uint8Array(31) }],
          context: { [TLSN_CLAIM_CONTEXT_KEY]: digestHex },
        }),
      ).rejects.toThrow(/32 bytes/);
      await expect(
        prover.prove({
          url: `https://${HOST}/path/ok`,
          publicHeaders: { Host: HOST },
          context: { [TLSN_CLAIM_CONTEXT_KEY]: digestHex },
        }),
      ).rejects.toThrow(/Host/);
      await expect(
        prover.prove({
          url: `https://${HOST}/path/ok`,
          secretHeaders: { 'X-Bad': 'a\r\nb' },
          context: { [TLSN_CLAIM_CONTEXT_KEY]: digestHex },
        }),
      ).rejects.toThrow(/line break/);
      for (const headers of [
        { publicHeaders: { 'Transfer-Encoding': 'chunked' } },
        { secretHeaders: { 'transfer-encoding': 'chunked' } },
      ]) {
        await expect(
          prover.prove({
            url: `https://${HOST}/path/ok`,
            method: 'POST',
            body: 'x',
            ...headers,
            context: { [TLSN_CLAIM_CONTEXT_KEY]: digestHex },
          }),
        ).rejects.toThrow(/cannot use Transfer-Encoding/);
      }
      await expect(
        prover.prove({
          url: `https://${HOST}/path/ok`,
          context: { [TLSN_CLAIM_CONTEXT_KEY]: digestHex, extra: 1 },
        }),
      ).rejects.toThrow(/no context besides/);
      await expect(
        prover.prove({
          url: `https://${HOST}/path/ok`,
          context: { [TLSN_CLAIM_CONTEXT_KEY]: 'not-hex' },
        }),
      ).rejects.toThrow(/no claim context digest/);
      expect(existsSync(markerPath)).toBe(false);

      // Happy path: positional hidden range, secrets on stdin only, never in argv.
      const evidence = await prover.prove({
        url: `https://${HOST}/path/{}/baba`,
        hidden: [{ value: 'user-42', salt }],
        secretHeaders: { Authorization: SECRET },
        responseRedactions: [{ jsonPath: '$.stars' }],
        context: { [TLSN_CLAIM_CONTEXT_KEY]: digestHex },
      });
      expect(evidence).toEqual({
        presentation: 'aa',
        hidden: [{ commit: commitHex, proof: 'bb' }],
      });
      const recorded = JSON.parse(readFileSync(logPath, 'utf8')) as {
        argv: string[];
        lines: [
          { host: string; target: string; secretHeaders: Record<string, string> },
          {
            reveal: { sent: [number, number][] };
            hidden: { range: [number, number]; salt: string }[];
          },
        ];
      };
      expect(recorded.argv.join(' ')).not.toContain('user-42');
      expect(recorded.argv.join(' ')).not.toContain(SECRET);
      expect(recorded.argv.join(' ')).not.toContain(saltHex);
      expect(recorded.lines[0]).toMatchObject({
        host: HOST,
        target: '/path/user-42/baba',
        secretHeaders: { Authorization: SECRET },
      });
      // `GET /path/user-42/baba HTTP/1.1` -> `user-42` sits at [10, 17).
      expect(recorded.lines[1].hidden).toEqual([{ range: [10, 17], salt: saltHex }]);
      // The reveal covers the whole request except the hidden param and the secret header value.
      const sentText = `GET /path/user-42/baba HTTP/1.1\r\nHost: ${HOST}\r\nConnection: close\r\nAuthorization: ${SECRET}\r\n\r\n`;
      const [secretStart, secretEnd] = rangeOf(sentText, SECRET);
      const unrevealed = Array.from({ length: sentText.length }, (_, index) => index).filter(
        (index) => !overlapsAny(recorded.lines[1].reveal.sent, [index, index + 1]),
      );
      expect(unrevealed).toEqual([
        ...Array.from({ length: 7 }, (_, index) => 10 + index),
        ...Array.from({ length: secretEnd - secretStart }, (_, index) => secretStart + index),
      ]);

      // Mismatched request line returned by the binary is refused before sending reveals.
      writeFileSync(modePath, 'wrong-line');
      await expect(
        prover.prove({
          url: `https://${HOST}/path/{}/baba`,
          hidden: [{ value: 'user-42', salt }],
          context: { [TLSN_CLAIM_CONTEXT_KEY]: digestHex },
        }),
      ).rejects.toThrow(/does not start with the expected request line/);

      // Aborted fetch maps to TlsnProverError('transport').
      writeFileSync(modePath, 'abort');
      const transportErr = await prover
        .prove({
          url: `https://${HOST}/path/ok`,
          context: { [TLSN_CLAIM_CONTEXT_KEY]: digestHex },
        })
        .catch((err: unknown) => err);
      expect(transportErr).toBeInstanceOf(TlsnProverError);
      expect((transportErr as TlsnProverError).reason).toBe('transport');

      // Non-2xx response maps to TlsnProverError('no-match').
      writeFileSync(modePath, 'not-2xx');
      const noMatchErr = await prover
        .prove({
          url: `https://${HOST}/path/ok`,
          responseRedactions: [{ jsonPath: '$.stars' }],
          context: { [TLSN_CLAIM_CONTEXT_KEY]: digestHex },
        })
        .catch((err: unknown) => err);
      expect(noMatchErr).toBeInstanceOf(TlsnProverError);
      expect((noMatchErr as TlsnProverError).reason).toBe('no-match');
    });
  });

  it('forwards only { alg, key } for notaryKey in nativePresentationVerifier', async () => {
    await withTempDir(async (dir) => {
      const stdinPath = join(dir, 'verify-stdin.json');
      const stub = writeExecutable(
        join(dir, 'stub-verify.mjs'),
        `#!/usr/bin/env node
import { readFileSync, writeFileSync } from 'node:fs';
const input = readFileSync(0, 'utf8');
writeFileSync(${JSON.stringify(stdinPath)}, input);
process.stdout.write(JSON.stringify({ ok: true }) + '\\n');
`,
      );
      const verifier = nativePresentationVerifier({ binary: stub });
      const keyWithExtra = {
        alg: 'k256',
        key: '02aa',
        extra: 'should-be-stripped',
      } as unknown as TlsnNotaryKey;
      await verifier.verify({ presentation: 'aa' }, keyWithExtra);
      const sent = JSON.parse(readFileSync(stdinPath, 'utf8')) as {
        notaryKey: Record<string, unknown>;
      };
      expect(Object.keys(sent.notaryKey).sort()).toEqual(['alg', 'key']);
      expect(sent.notaryKey).toEqual({ alg: 'k256', key: '02aa' });
    });
  });
});
