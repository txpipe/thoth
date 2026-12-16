// The signed URL's request target: the policy check refuses a URL whose path and
// query the witness and the subject would spell differently.
import {
  CURRENT_ATTESTOR_VERSION,
  logger,
  PROVIDER_CTX,
  providers,
  strToUint8Array,
} from '@reclaimprotocol/attestor-core';
import {
  assertEvidenceMatchesPolicy,
  parsedEvidenceView,
  ZK_FETCH_CLAIM_CONTEXT_KEY,
  type ZkFetchPolicy,
  zkFetchClaimContextDigestOf,
  zkFetchSubjectHashOf,
} from '@txpipe/thoth-zk-tls';
import { describe, expect, it } from 'vitest';
import { disclosureRules } from './helpers/helper.js';
import { testWitness } from './helpers/witness.js';

const witness = testWitness(`0x${'11'.repeat(32)}`);

const policy: ZkFetchPolicy = {
  allowedHosts: ['api.example.com'],
  slots: [{ slot: 0, name: 'balance', parse: 'int' }],
  bodyPolicy: 'ignored',
  ...disclosureRules('balance'),
};

/** Check evidence a witness signed for `url` against {@link policy}. */
const check = async (url: string): Promise<string> => {
  const parameters = { url, method: 'GET', body: '', ...disclosureRules('balance') };
  const evidence = await witness.sign({
    values: { balance: '1' },
    timestampS: 1_786_000_000,
    parameters,
    context: {
      [ZK_FETCH_CLAIM_CONTEXT_KEY]: zkFetchClaimContextDigestOf({
        policy,
        request: { url, method: 'GET', body: '' },
        holder: new Uint8Array(32).fill(0xc1),
        windowStart: 1_786_000_000n,
        windowEnd: 1_786_000_010n,
      }),
    },
  });
  return assertEvidenceMatchesPolicy(parsedEvidenceView(evidence), policy);
};

/** Run Reclaim's receipt check for a GET of signed `url` whose request line sent `target`. */
const checkReceipt = (url: string, target: string): unknown =>
  providers.http.assertValidProviderReceipt({
    clientVersion: CURRENT_ATTESTOR_VERSION,
    receipt: [
      {
        sender: 'client',
        message: strToUint8Array(
          [
            `GET ${target} HTTP/1.1`,
            `Host: ${new URL(url).host}`,
            'Connection: close',
            'Accept-Encoding: identity',
            '',
          ].join('\r\n'),
        ),
      },
      {
        sender: 'server',
        message: strToUint8Array('HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}'),
      },
    ],
    params: {
      url,
      method: 'GET' as const,
      body: '',
      responseMatches: [{ type: 'regex' as const, value: '(?<data>.*)' }],
      responseRedactions: [],
    },
    logger,
    ctx: PROVIDER_CTX,
  });

describe('Reclaim request target check', () => {
  // The witness compares the sent query with the raw signed text, while URL parsing drops a
  // trailing control character, so the subject would not bind it.
  it('accepts a sent query ending in a control character the subject drops', () => {
    const url = 'https://httpbin.org/x?a=1\x01';
    expect(() => checkReceipt(url, '/x?a=1\x01')).not.toThrow();
    expect(zkFetchSubjectHashOf({ url, method: 'GET' })).toEqual(
      zkFetchSubjectHashOf({ url: 'https://httpbin.org/x?a=1', method: 'GET' }),
    );
  });

  // URL parsing percent-encodes `'` in a query, so two different sent targets share a subject.
  it("accepts a raw ' in the sent query, which the subject spells %27", () => {
    expect(() => checkReceipt("https://httpbin.org/x?a=1'", "/x?a=1'")).not.toThrow();
    expect(() => checkReceipt('https://httpbin.org/x?a=1%27', '/x?a=1%27')).not.toThrow();
    expect(zkFetchSubjectHashOf({ url: "https://httpbin.org/x?a=1'", method: 'GET' })).toEqual(
      zkFetchSubjectHashOf({ url: 'https://httpbin.org/x?a=1%27', method: 'GET' }),
    );
  });

  // The witness decodes `%7B` in the path to `{` before comparing, while the subject keeps `%7B`.
  it('accepts a sent { for a signed %7B in the path', () => {
    expect(() => checkReceipt('https://httpbin.org/a%7Bb', '/a{b')).not.toThrow();
  });
});

describe('the signed request target', () => {
  it.each([
    'https://api.example.com/x?a=1\x01',
    'https://api.example.com/x?\x01',
    'https://api.example.com/x?a=\x01b',
    'https://api.example.com/x?a=1 ',
    'https://api.example.com/x?a=1\tb',
    'https://api.example.com/x?a=1\nb',
    "https://api.example.com/x?a=1'",
    'https://api.example.com/x?a=b c',
    'https://api.example.com/x?a="b"',
    'https://api.example.com/x?a=<b>',
    'https://api.example.com/x?a=é',
    'https://api.example.com/x?a=\x7f',
  ])('refuses a query URL parsing would respell, case %#', async (url) => {
    await expect(check(url)).rejects.toThrow(/must spell its path and query as URL parsing does/);
  });

  it('names the spelling to write', async () => {
    await expect(check("https://api.example.com/x?a=b c'")).rejects.toThrow(
      /URL parsing does: \/x\?a=b%20c%27$/,
    );
  });

  it.each([
    'https://api.example.com/a{b',
    'https://api.example.com/a}b',
    'https://api.example.com/a%7Bb',
    'https://api.example.com/a%7Db',
    'https://api.example.com/a%7Bb?q=1',
  ])('refuses a brace in the path, case %#', async (url) => {
    await expect(check(url)).rejects.toThrow(/path cannot contain \{ or \}/);
  });

  it.each([
    'https://api.example.com',
    'https://api.example.com/x',
    'https://api.example.com/x?',
    'https://api.example.com/x?a=1&b=2',
    'https://api.example.com/x?a=1%27',
    'https://api.example.com/x?a=b%20c',
    'https://api.example.com/x?a=%C3%A9',
    'https://api.example.com/x?a={b}',
    'https://api.example.com/a%7bb',
    'https://api.example.com/a%7db',
    'https://api.example.com/café',
  ])('accepts a target both sides spell alike, case %#', async (url) => {
    await expect(check(url)).resolves.toBe('api.example.com');
  });
});
