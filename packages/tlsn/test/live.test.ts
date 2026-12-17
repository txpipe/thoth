// Live MPC-TLS tests against two real notaries and a local HTTPS server; skips unless
// THOTH_TLSN_BIN names a built `thoth-tlsn` binary.

import { type ChildProcess, spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createServer, type Server } from 'node:https';
import type { AddressInfo } from 'node:net';
import { dirname, join } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { descriptorOf } from '@txpipe/thoth-attestor';
import { type AttestorTransport, buildTrustedSet } from '@txpipe/thoth-client';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { tlsnAttestor } from '../src/attestor/index.js';
import { type TlsnRequest, tlsnClient, tlsnProver } from '../src/client/index.js';
import {
  hiddenParamCommitOf,
  type TlsnDefinition,
  type TlsnEvidence,
  type TlsnNotaryKey,
  type TlsnPolicy,
  tlsnSubjectHashOf,
  verifiedPresentationSchema,
} from '../src/index.js';
import { nativePresentationVerifier, TlsnNativeError } from '../src/verifier/index.js';
import {
  APP_ID,
  type FakePublicKey,
  type FakeSignature,
  fakeKey,
  fakeSignatureVerifier,
  HOLDER,
} from './helpers.js';

const binary = process.env.THOTH_TLSN_BIN;
const fixtures = join(dirname(fileURLToPath(import.meta.url)), 'fixtures');
const rootCert = join(fixtures, 'root_ca.der');
const SERVER_NAME = 'test-server.thoth';
const PRIVATE_EMAIL = 'private@example.com';
const BODY = JSON.stringify({
  login: 'octocat',
  email: PRIVATE_EMAIL,
  stars: 1234,
  plan: { name: 'pro', seats: 7 },
});
const SECRET = 'Bearer s3cret-token';

// The policy a zkFetch dApp would write: reveal two fields, read them with regexes.
const POLICY: TlsnPolicy = {
  allowedHosts: ['thoth'],
  slots: [
    { slot: 0, name: 'stars', parse: 'int' },
    { slot: 1, name: 'login', parse: 'bytes' },
  ],
  responseMatches: [
    { type: 'regex', value: '"stars":(?<stars>\\d+)' },
    { type: 'regex', value: '"login":"(?<login>[^"]+)"' },
  ],
  responseRedactions: [{ jsonPath: '$.stars' }, { jsonPath: '$.login' }],
  bodyPolicy: 'ignored',
};

/** Start a notary on a free port and wait for the address and key it prints. */
const startNotary = (signingKey: string) =>
  new Promise<{ child: ChildProcess; address: string; key: TlsnNotaryKey }>((resolve, reject) => {
    const child = spawn(
      binary as string,
      ['notary', '--listen', '127.0.0.1:0', '--root-cert', rootCert],
      {
        env: { ...process.env, THOTH_TLSN_NOTARY_KEY: signingKey },
        stdio: ['ignore', 'pipe', 'inherit'],
      },
    );
    child.on('error', reject);
    createInterface({ input: child.stdout as NodeJS.ReadableStream }).once('line', (line) => {
      const ready = JSON.parse(line) as { listening: string; notaryKey: TlsnNotaryKey };
      resolve({ child, address: ready.listening, key: ready.notaryKey });
    });
  });

describe.skipIf(binary === undefined)('tlsn@1 live, over real notaries', () => {
  let server: Server;
  let serverPort: number;
  let seenAuthorization: string | undefined;
  let seenUrl: string | undefined;
  const notaries: Awaited<ReturnType<typeof startNotary>>[] = [];
  const verifier = () => nativePresentationVerifier({ binary: binary as string, rootCert });

  beforeAll(async () => {
    server = createServer(
      {
        key: readFileSync(join(fixtures, 'server.key')),
        cert: readFileSync(join(fixtures, 'server.crt')),
        // TLSNotary speaks TLS 1.2 with ECDHE over P-256 only.
        maxVersion: 'TLSv1.2',
        ecdhCurve: 'prime256v1',
      },
      (request, response) => {
        seenAuthorization = request.headers.authorization;
        seenUrl = request.url;
        if (request.url === '/chunked') {
          // No Content-Length, so Node frames the body as chunks.
          response.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
          response.write(BODY.slice(0, 20));
          response.end(BODY.slice(20));
          return;
        }
        response.writeHead(200, {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(BODY),
        });
        response.end(BODY);
      },
    );
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    serverPort = (server.address() as AddressInfo).port;
    notaries.push(await startNotary('11'.repeat(32)), await startNotary('22'.repeat(32)));
  });

  afterAll(() => {
    for (const notary of notaries) notary.child.kill();
    server?.close();
  });

  const provers = (proverNotaries: readonly number[], evidences?: TlsnEvidence[]) =>
    Object.fromEntries(
      proverNotaries.map((notary, index) => {
        const prover = tlsnProver({
          binary: binary as string,
          notary: (notaries[notary] as (typeof notaries)[number]).address,
          connect: `127.0.0.1:${serverPort}`,
          rootCert,
        });
        return [
          `tlsn-${index}`,
          {
            prove: async (request: TlsnRequest) => {
              const evidence = await prover.prove(request);
              evidences?.push(evidence);
              return evidence;
            },
          },
        ];
      }),
    );

  const setup = (proverNotaries: readonly number[], evidences?: TlsnEvidence[]) => {
    const attestors = notaries.map((notary, index) =>
      tlsnAttestor({
        id: `tlsn-${index}`,
        keyPair: fakeKey(`tlsn-${index}`),
        notaryKey: notary.key,
        verifier: verifier(),
      }),
    );
    const transport: AttestorTransport<TlsnDefinition, FakePublicKey, FakeSignature> = {
      request: (descriptor, input) => {
        const attestor = attestors.find(({ id }) => id === descriptor.id);
        if (attestor === undefined) throw new Error('unknown attestor');
        return attestor.attest(input);
      },
    };
    return tlsnClient.init({
      trusted: buildTrustedSet({
        registrySize: 2,
        attestors: attestors.map((attestor, registryIndex) => ({
          attestor: descriptorOf(attestor),
          registryIndex,
        })),
      }),
      transport,
      verifier: fakeSignatureVerifier,
      presentationVerifier: verifier(),
      policy: POLICY,
      appId: APP_ID,
      valueSlots: 1,
      byteSlots: 1,
      provers: provers(proverNotaries, evidences),
    });
  };

  const now = () => BigInt(Math.floor(Date.now() / 1000));
  const options = () => ({
    holder: HOLDER,
    windowStart: now() - 60n,
    windowEnd: now() + 300n,
    threshold: 2,
    expiresAt: Date.now() + 120_000,
    attestorTimeoutMs: 60_000,
  });

  it('collects one claim from the redacted response, and the attestors see only the revealed slices', async () => {
    const evidences: TlsnEvidence[] = [];
    const attestment = await setup([0, 1], evidences).collect(
      {
        url: `https://${SERVER_NAME}/repos/x?y=1`,
        secretHeaders: { Authorization: SECRET },
      },
      options(),
    );
    expect(attestment.collected.map(({ registryIndex }) => registryIndex)).toEqual([0, 1]);
    expect(attestment.failures).toEqual([]);
    expect(attestment.hiddenOpenings).toEqual([]);
    expect(attestment.claim.values).toEqual([1234n]);
    expect(
      Buffer.from(attestment.claim.byteValues[0] as Uint8Array)
        .subarray(0, 7)
        .toString(),
    ).toBe('octocat');
    expect(seenAuthorization).toBe(SECRET);

    // What an attestor receives: the email, the plan and the secret never appear.
    expect(evidences).toHaveLength(2);
    for (const evidence of evidences) {
      const view = verifiedPresentationSchema.parse(await verifier().verify(evidence));
      const visible = (direction: typeof view.received) =>
        Buffer.from(
          direction.data.map((byte, index) =>
            direction.revealed.some(([start, end]) => index >= start && index < end) ? byte : 0x2a,
          ),
        ).toString('latin1');
      const received = visible(view.received);
      expect(received).toContain('"stars":1234');
      expect(received).toContain('"login":"octocat"');
      expect(received).not.toContain(PRIVATE_EMAIL);
      expect(received).not.toContain('pro');
      expect(visible(view.sent)).not.toContain('s3cret');
      expect(visible(view.sent)).toContain('Authorization: ');
    }
  }, 120_000);

  it('collects a hidden param 2-of-2, hides the id from every presentation, and rejects swapped proofs', async () => {
    const hiddenId = '550e8400-e29b-41d4-a716-446655440000';
    const templateUrl = `https://${SERVER_NAME}/path/{}/baba`;
    const evidences: TlsnEvidence[] = [];
    const attestment = await setup([0, 1], evidences).collect(
      {
        url: templateUrl,
        hidden: [{ value: hiddenId }],
        secretHeaders: { Authorization: SECRET },
      },
      options(),
    );
    expect(seenUrl).toBe(`/path/${hiddenId}/baba`);
    expect(attestment.collected.map(({ registryIndex }) => registryIndex)).toEqual([0, 1]);
    expect(attestment.failures).toEqual([]);
    expect(attestment.hiddenOpenings).toHaveLength(1);
    const opening = attestment.hiddenOpenings[0];
    expect(opening?.value).toBe(hiddenId);
    expect(opening?.commit).toEqual(hiddenParamCommitOf(hiddenId, opening?.salt as Uint8Array));
    expect(attestment.claim.subjectHash).toEqual(
      tlsnSubjectHashOf({
        method: 'GET',
        url: templateUrl,
        hiddenCommits: [opening?.commit as Uint8Array],
      }),
    );

    // The hidden id never appears anywhere in either presentation or verified view.
    expect(evidences).toHaveLength(2);
    const idHex = Buffer.from(hiddenId, 'ascii').toString('hex');
    for (const evidence of evidences) {
      expect(evidence.presentation).not.toContain(idHex);
      expect(Buffer.from(evidence.presentation, 'hex').toString('latin1')).not.toContain(hiddenId);
      const view = verifiedPresentationSchema.parse(await verifier().verify(evidence));
      expect(Buffer.from(view.sent.data).toString('latin1')).not.toContain(hiddenId);
      expect(view.hidden).toHaveLength(1);
      expect(view.hidden[0]?.commit).toEqual(opening?.commit);
    }

    // Swapping hidden proofs across the two sessions fails because each session has its own blinder.
    const [e0, e1] = evidences as [TlsnEvidence, TlsnEvidence];
    await expect(
      verifier().verify({ presentation: e0.presentation, hidden: e1.hidden }),
    ).rejects.toThrow();

    // Native notaryKey pin: uppercase hex matches, wrong key and wrong alg are rejected natively.
    const n0Key = notaries[0]?.key as TlsnNotaryKey;
    const n1Key = notaries[1]?.key as TlsnNotaryKey;
    const e0NotaryKey = verifiedPresentationSchema.parse(await verifier().verify(e0)).notaryKey;
    const pinnedKey = e0NotaryKey.key === n0Key.key ? n0Key : n1Key;
    const otherKey = e0NotaryKey.key === n0Key.key ? n1Key : n0Key;

    await expect(
      verifier().verify(e0, {
        alg: pinnedKey.alg,
        key: pinnedKey.key.toUpperCase(),
        extra: 'ignored',
      } as unknown as TlsnNotaryKey),
    ).resolves.toBeDefined();

    const wrongKeyErr = await verifier()
      .verify(e0, otherKey)
      .catch((err: unknown) => err);
    expect(wrongKeyErr).toBeInstanceOf(TlsnNativeError);
    expect((wrongKeyErr as TlsnNativeError).stderr).toContain('another notary key');

    const wrongAlgErr = await verifier()
      .verify(e0, { alg: 'p256', key: pinnedKey.key })
      .catch((err: unknown) => err);
    expect(wrongAlgErr).toBeInstanceOf(TlsnNativeError);
    expect((wrongAlgErr as TlsnNativeError).stderr).toContain('another notary key');
  }, 120_000);

  it('collects a short hidden value such as "1" positionally without colliding with HTTP/1.1', async () => {
    const templateUrl = `https://${SERVER_NAME}/path/{}/baba`;
    const attestment = await setup([0, 1]).collect(
      {
        url: templateUrl,
        hidden: [{ value: '1' }],
      },
      options(),
    );
    expect(seenUrl).toBe('/path/1/baba');
    expect(attestment.collected.map(({ registryIndex }) => registryIndex)).toEqual([0, 1]);
    expect(attestment.hiddenOpenings).toHaveLength(1);
    expect(attestment.hiddenOpenings[0]?.value).toBe('1');
  }, 120_000);

  it('collects two hidden params of different lengths and keeps each proof with its commit', async () => {
    const values = ['alice', 'item_0042-x'] as const;
    const templateUrl = `https://${SERVER_NAME}/users/{}/items/{}`;
    const evidences: TlsnEvidence[] = [];
    const attestment = await setup([0, 1], evidences).collect(
      { url: templateUrl, hidden: values.map((value) => ({ value })) },
      options(),
    );
    expect(seenUrl).toBe(`/users/${values[0]}/items/${values[1]}`);
    expect(attestment.collected.map(({ registryIndex }) => registryIndex)).toEqual([0, 1]);
    expect(attestment.failures).toEqual([]);
    expect(attestment.hiddenOpenings.map(({ value }) => value)).toEqual([...values]);
    const commits = attestment.hiddenOpenings.map(({ value, salt }) =>
      hiddenParamCommitOf(value, salt),
    );
    expect(attestment.hiddenOpenings.map(({ commit }) => commit)).toEqual(commits);
    expect(attestment.claim.subjectHash).toEqual(
      tlsnSubjectHashOf({ method: 'GET', url: templateUrl, hiddenCommits: commits }),
    );
    for (const evidence of evidences) {
      const view = verifiedPresentationSchema.parse(await verifier().verify(evidence));
      expect(view.hidden.map(({ commit }) => commit)).toEqual(commits);
    }
  }, 120_000);

  it('reads a chunked response through its revealed framing', async () => {
    const attestment = await setup([0, 1]).collect(
      { url: `https://${SERVER_NAME}/chunked` },
      options(),
    );
    expect(attestment.claim.values).toEqual([1234n]);
  }, 120_000);

  it('reports no-match when a redaction selects nothing', async () => {
    const policy: TlsnPolicy = {
      ...POLICY,
      responseRedactions: [{ jsonPath: '$.missing' }],
    };
    const attestors = notaries.map((notary, index) =>
      tlsnAttestor({
        id: `tlsn-${index}`,
        keyPair: fakeKey(`tlsn-${index}`),
        notaryKey: notary.key,
        verifier: verifier(),
      }),
    );
    const other = tlsnClient.init({
      trusted: buildTrustedSet({
        registrySize: 2,
        attestors: attestors.map((attestor, registryIndex) => ({
          attestor: descriptorOf(attestor),
          registryIndex,
        })),
      }),
      transport: { request: () => Promise.reject(new Error('not reached')) },
      verifier: fakeSignatureVerifier,
      presentationVerifier: verifier(),
      policy,
      appId: APP_ID,
      valueSlots: 1,
      byteSlots: 1,
      provers: provers([0, 1]),
    });
    const error = await other
      .collect({ url: `https://${SERVER_NAME}/repos/x` }, options())
      .catch((caught: unknown) => caught);
    expect(error).toMatchObject({ reason: 'threshold' });
    expect(
      (error as { failures: { reason: string }[] }).failures.map(({ reason }) => reason),
    ).toEqual(['no-match', 'no-match']);
  }, 120_000);

  it('refuses a presentation from a notary the attestor does not pin', async () => {
    // Both provers use notary 0, so attestor 1 sees a key it does not pin.
    await expect(
      setup([0, 0]).collect({ url: `https://${SERVER_NAME}/repos/x` }, options()),
    ).rejects.toMatchObject({
      reason: 'threshold',
      failures: [{ registryIndex: 1, reason: 'attestation' }],
    });
  }, 120_000);
});
