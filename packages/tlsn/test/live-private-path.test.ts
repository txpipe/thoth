// End-to-end live test for tlsn-private@1 over real TLSNotary notaries and real
// Spartan2 zero-knowledge proofs: proves `host/path/{id}/baba` (and multi-param
// `/orgs/{org}/repos/{repo}/stats`) while keeping every `{param}` hidden from BOTH
// the notaries (MPC-TLS) and the attestors (unrevealed SHA-256 range + Spartan2 ZK proof).
//
// Skips unless THOTH_TLSN_BIN names a built binary (`npm run build:native --workspace=packages/tlsn`).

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
import type { TlsnNotaryKey } from '../src/index.js';
import { tlsnPrivateAttestor } from '../src/private-path/attestor.js';
import { tlsnPrivateClient } from '../src/private-path/client.js';
import {
  computePathParamIdCommit,
  type TlsnPrivateDefinition,
  type TlsnPrivateEvidence,
  type TlsnPrivatePolicy,
  tlsnPrivateSubjectHashOf,
  verifiedPrivatePresentationSchema,
} from '../src/private-path/index.js';
import { type TlsnPrivateProverRequest, tlsnPrivateProver } from '../src/private-path/prover.js';
import { nativeParamProofVerifier } from '../src/private-path/verifier.js';
import { nativePresentationVerifier } from '../src/verifier/index.js';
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

// 36-byte UUID — 3x larger than Reclaim/zkFetch's 12-byte MAX_REDACTIONS_IN_PATH limit.
const SECRET_USER_ID = '550e8400-e29b-41d4-a716-446655440000';
const SECRET_AUTH = 'Bearer super-secret-api-key';
const PRIVATE_EMAIL = 'hidden-email@example.com';

const SINGLE_PARAM_POLICY: TlsnPrivatePolicy = {
  allowedHosts: ['thoth'],
  pathTemplate: '/path/{id}/baba',
  pathParams: {
    id: { charset: 'uuid', maxLength: 36 },
  },
  slots: [
    { slot: 0, name: 'balance', parse: 'int' },
    { slot: 1, name: 'tier', parse: 'bytes' },
  ],
  responseMatches: [
    { type: 'regex', value: '"balance":(?<balance>\\d+)' },
    { type: 'regex', value: '"tier":"(?<tier>[^"]+)"' },
  ],
  responseRedactions: [{ jsonPath: '$.balance' }, { jsonPath: '$.tier' }],
  bodyPolicy: 'ignored',
};

const MULTI_PARAM_POLICY: TlsnPrivatePolicy = {
  allowedHosts: ['thoth'],
  pathTemplate: '/orgs/{org}/repos/{repo}/stats',
  pathParams: {
    org: { charset: 'slug', maxLength: 32 },
    repo: { charset: 'slug', maxLength: 32 },
  },
  slots: [{ slot: 0, name: 'stars', parse: 'int' }],
  responseMatches: [{ type: 'regex', value: '"stars":(?<stars>\\d+)' }],
  responseRedactions: [{ jsonPath: '$.stars' }],
  bodyPolicy: 'ignored',
};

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

describe.skipIf(binary === undefined)(
  'tlsn-private@1 live over real TLSNotary notaries + Spartan2 ZK proofs',
  () => {
    let server: Server;
    let serverPort: number;
    const seenPaths: string[] = [];
    const notaries: Awaited<ReturnType<typeof startNotary>>[] = [];

    const presVerifier = () => nativePresentationVerifier({ binary: binary as string, rootCert });
    const paramVerifier = () => nativeParamProofVerifier({ binary: binary as string });

    beforeAll(async () => {
      server = createServer(
        {
          key: readFileSync(join(fixtures, 'server.key')),
          cert: readFileSync(join(fixtures, 'server.crt')),
          maxVersion: 'TLSv1.2',
          ecdhCurve: 'prime256v1',
        },
        (request, response) => {
          seenPaths.push(request.url ?? '');
          let body: string;
          if (request.url === `/path/${SECRET_USER_ID}/baba`) {
            body = JSON.stringify({
              balance: 98765,
              tier: 'gold',
              email: PRIVATE_EMAIL,
            });
          } else if (request.url === '/orgs/secret-org-42/repos/hidden-repo-99/stats') {
            body = JSON.stringify({ stars: 4321, ownerEmail: PRIVATE_EMAIL });
          } else {
            body = JSON.stringify({ balance: 1, tier: 'other' });
          }
          response.writeHead(200, {
            'content-type': 'application/json',
            'content-length': Buffer.byteLength(body),
          });
          response.end(body);
        },
      );
      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
      serverPort = (server.address() as AddressInfo).port;
      notaries.push(await startNotary('33'.repeat(32)), await startNotary('44'.repeat(32)));
    });

    afterAll(() => {
      for (const notary of notaries) notary.child.kill();
      server?.close();
    });

    const setup = (
      policy: TlsnPrivatePolicy,
      valueSlots: number,
      byteSlots: number,
      evidences?: TlsnPrivateEvidence[],
    ) => {
      const attestors = notaries.map((notary, index) =>
        tlsnPrivateAttestor({
          id: `tlsn-priv-${index}`,
          keyPair: fakeKey(`tlsn-priv-${index}`),
          notaryKey: notary.key,
          verifier: presVerifier(),
          paramVerifier: paramVerifier(),
        }),
      );
      const transport: AttestorTransport<TlsnPrivateDefinition, FakePublicKey, FakeSignature> = {
        request: (descriptor, input) => {
          const attestor = attestors.find(({ id }) => id === descriptor.id);
          if (attestor === undefined) throw new Error('unknown attestor');
          return attestor.attest(input);
        },
      };
      const provers = Object.fromEntries(
        notaries.map((notary, index) => {
          const prover = tlsnPrivateProver({
            binary: binary as string,
            notary: notary.address,
            connect: `127.0.0.1:${serverPort}`,
            rootCert,
          });
          return [
            `tlsn-priv-${index}`,
            {
              prove: async (req: TlsnPrivateProverRequest) => {
                const evidence = await prover.prove(req);
                evidences?.push(evidence);
                return evidence;
              },
            },
          ];
        }),
      );
      const client = tlsnPrivateClient.init({
        trusted: buildTrustedSet({
          registrySize: 2,
          attestors: attestors.map((attestor, registryIndex) => ({
            attestor: descriptorOf(attestor),
            registryIndex,
          })),
        }),
        transport,
        verifier: fakeSignatureVerifier,
        presentationVerifier: presVerifier(),
        paramVerifier: paramVerifier(),
        policy,
        appId: APP_ID,
        valueSlots,
        byteSlots,
        provers,
      });
      return { client, attestors };
    };

    const now = () => BigInt(Math.floor(Date.now() / 1000));
    const options = () => ({
      holder: HOLDER,
      windowStart: now() - 60n,
      windowEnd: now() + 300n,
      threshold: 2,
      expiresAt: Date.now() + 180_000,
      attestorTimeoutMs: 120_000,
    });

    it('proves /path/{id}/baba (36-byte UUID) across 2 notaries while hiding {id} from attestors', async () => {
      seenPaths.length = 0;
      const evidences: TlsnPrivateEvidence[] = [];
      const { client } = setup(SINGLE_PARAM_POLICY, 1, 1, evidences);

      const attestment = await client.collect(
        {
          host: SERVER_NAME,
          pathParams: { id: SECRET_USER_ID },
          secretHeaders: { Authorization: SECRET_AUTH },
        },
        options(),
      );

      // Both attestors converged on the exact same claim and signed message.
      expect(attestment.collected.map(({ registryIndex }) => registryIndex)).toEqual([0, 1]);
      expect(attestment.failures).toEqual([]);
      expect(attestment.claim.values).toEqual([98765n]);
      expect(
        Buffer.from(attestment.claim.byteValues[0] as Uint8Array)
          .subarray(0, 4)
          .toString(),
      ).toBe('gold');

      // The HTTPS server actually received the real concrete URL on both sessions.
      expect(seenPaths).toEqual([`/path/${SECRET_USER_ID}/baba`, `/path/${SECRET_USER_ID}/baba`]);

      // Opening matches subjectHash (usable inside a Midnight contract if needed).
      const opening = attestment.paramOpenings.id;
      expect(opening).toBeDefined();
      const recomputedCommit = computePathParamIdCommit(
        SECRET_USER_ID,
        opening?.idSalt as Uint8Array,
      );
      expect(recomputedCommit).toEqual(opening?.idCommit);
      expect(
        tlsnPrivateSubjectHashOf({
          method: 'GET',
          host: SERVER_NAME,
          pathTemplate: '/path/{id}/baba',
          paramCommits: [recomputedCommit],
        }),
      ).toEqual(attestment.claim.subjectHash);

      // Inspect what BOTH attestors actually received: {id}, secret header, and email NEVER appear.
      expect(evidences).toHaveLength(2);
      const tlsnCommits = new Set<string>();
      for (const evidence of evidences) {
        const view = verifiedPrivatePresentationSchema.parse(
          await presVerifier().verify(evidence.presentation),
        );
        const visible = (dir: typeof view.sent) =>
          Buffer.from(
            dir.data.map((byte, idx) =>
              dir.revealed.some(([s, e]) => idx >= s && idx < e) ? byte : 0x2a,
            ),
          ).toString('latin1');
        const sentText = visible(view.sent);
        const recvText = visible(view.received);

        expect(sentText).toContain(`GET /path/${'*'.repeat(36)}/baba HTTP/1.1`);
        expect(sentText).not.toContain(SECRET_USER_ID);
        expect(sentText).not.toContain(SECRET_AUTH);
        expect(recvText).toContain('"balance":98765');
        expect(recvText).not.toContain(PRIVATE_EMAIL);

        // Two independent notaries produced two distinct blinded SHA-256 commitments!
        const shaCommit = view.commitments.find(
          (c) => c.direction === 'sent' && c.alg === 'sha256',
        );
        expect(shaCommit).toBeDefined();
        tlsnCommits.add(shaCommit?.hash as string);
      }
      expect(tlsnCommits.size).toBe(2);

      // Tampering check: swapping evidence 0's ZK proof onto evidence 1's presentation
      // fails real Spartan2 verification because their notary-signed tlsn_commitments differ.
      const ev0 = evidences[0] as TlsnPrivateEvidence;
      const ev1 = evidences[1] as TlsnPrivateEvidence;
      const view1 = verifiedPrivatePresentationSchema.parse(
        await presVerifier().verify(ev1.presentation),
      );
      const sha1 = view1.commitments.find((c) => c.direction === 'sent' && c.alg === 'sha256');
      await expect(
        paramVerifier().verifyParams([
          {
            tlsnCommitment: sha1?.hash as string,
            idCommit: ev0.paramProofs[0]?.idCommit as string,
            paramLen: 36,
            charset: 'uuid',
            proof: ev0.paramProofs[0]?.proof as string,
          },
        ]),
      ).rejects.toThrow();
    }, 180_000);

    it('proves multi-parameter /orgs/{org}/repos/{repo}/stats with both params hidden', async () => {
      const evidences: TlsnPrivateEvidence[] = [];
      const { client } = setup(MULTI_PARAM_POLICY, 1, 0, evidences);

      const attestment = await client.collect(
        {
          host: SERVER_NAME,
          pathParams: { org: 'secret-org-42', repo: 'hidden-repo-99' },
        },
        options(),
      );

      expect(attestment.collected.map(({ registryIndex }) => registryIndex)).toEqual([0, 1]);
      expect(attestment.claim.values).toEqual([4321n]);

      for (const evidence of evidences) {
        const view = verifiedPrivatePresentationSchema.parse(
          await presVerifier().verify(evidence.presentation),
        );
        const sentText = Buffer.from(
          view.sent.data.map((byte, idx) =>
            view.sent.revealed.some(([s, e]) => idx >= s && idx < e) ? byte : 0x2a,
          ),
        ).toString('latin1');
        expect(sentText).toContain(
          `GET /orgs/${'*'.repeat(13)}/repos/${'*'.repeat(14)}/stats HTTP/1.1`,
        );
        expect(sentText).not.toContain('secret-org-42');
        expect(sentText).not.toContain('hidden-repo-99');
      }
    }, 180_000);
  },
);
