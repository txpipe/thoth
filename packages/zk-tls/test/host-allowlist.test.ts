// The host allowlist: which attested URLs a policy's `allowedHosts` admits, and
// which entries the policy schema refuses.
import {
  assertEvidenceMatchesPolicy,
  normalizePolicy,
  parsedEvidenceView,
  ZK_FETCH_CLAIM_CONTEXT_KEY,
  type ZkFetchPolicy,
  zkFetchClaimContextDigestOf,
  zkFetchPolicyHashOf,
} from '@txpipe/thoth-zk-tls';
import { describe, expect, it } from 'vitest';
import { disclosureRules } from './helpers/helper.js';
import { testWitness } from './helpers/witness.js';

const witness = testWitness(`0x${'11'.repeat(32)}`);

const policyFor = (allowedHosts: string[]): ZkFetchPolicy => ({
  allowedHosts,
  slots: [{ slot: 0, name: 'balance', parse: 'int' }],
  bodyPolicy: 'ignored',
  ...disclosureRules('balance'),
});

/** Check evidence a witness signed for `url` against a policy allowing `allowedHosts`. */
const check = async (allowedHosts: string[], url: string): Promise<string> => {
  const policy = policyFor(allowedHosts);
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

/** The policy refusal for one entry, as its message text. */
const refused = (entry: string): string => {
  try {
    zkFetchPolicyHashOf(policyFor([entry]));
  } catch (error) {
    return error instanceof Error ? error.message : String(error);
  }
  throw new Error(`expected the policy to refuse ${JSON.stringify(entry)}`);
};

describe('allowedHosts entries', () => {
  it.each([[''], ['   '], ['.'], ['..']])('refuses the empty entry %j', (entry) => {
    expect(() => zkFetchPolicyHashOf(policyFor(['api.example.com', entry]))).toThrow(
      /allowedHosts/,
    );
  });

  it.each([
    ['api.example.com:0'],
    ['api.example.com:65536'],
    ['api.example.com:'],
    ['api.example.com/v1'],
    ['api.example.com?q'],
    ['user@api.example.com'],
    ['api example.com'],
  ])('refuses the malformed entry %j', (entry) => {
    expect(() => zkFetchPolicyHashOf(policyFor([entry]))).toThrow(/allowedHosts/);
  });

  it('normalizes case, trailing dots and the default port', () => {
    expect(
      normalizePolicy(
        policyFor(['API.example.com.', 'api.example.com:443', 'b.example:8443', 'b.example.:8443']),
      ).allowedHosts,
    ).toEqual(['api.example.com', 'b.example:8443']);
  });

  it('normalizes internationalized names to punycode', () => {
    expect(
      normalizePolicy(
        policyFor([
          'münchen.de',
          'mu\u0308nchen.de',
          'παράδειγμα.δοκιμή',
          '❤.la',
          '例子.测试',
          'faß.de',
          'MÜNCHEN.de.',
        ]),
      ).allowedHosts,
    ).toEqual([
      'xn--fa-hia.de',
      'xn--fsqu00a.xn--0zwm56d',
      'xn--hxajbheg2az3al.xn--jxalpdlp',
      'xn--mnchen-3ya.de',
      'xn--qei.la',
    ]);
  });

  it('normalizes IPv6 literals to their WHATWG spelling', () => {
    expect(
      normalizePolicy(policyFor(['[0:0::1]', '[0:0:0:0:0:0:0:1]', '[::FFFF:192.0.2.1]']))
        .allowedHosts,
    ).toEqual(['[::1]', '[::ffff:c000:201]']);
  });

  it('normalizes leading zeros in a port', () => {
    expect(
      normalizePolicy(policyFor(['a.example:000443', 'a.example:0008443', '[0:0::1]:08443']))
        .allowedHosts,
    ).toEqual(['[::1]:8443', 'a.example', 'a.example:8443']);
  });

  it('collapses equivalent admitted spellings', () => {
    expect(
      normalizePolicy(policyFor(['münchen.de', 'xn--mnchen-3ya.de', 'MÜNCHEN.de.'])).allowedHosts,
    ).toEqual(['xn--mnchen-3ya.de']);
  });

  it.each([
    ['ｅｘａｍｐｌｅ.com', 'example.com'],
    ['example。com', 'example.com'],
    ['ex\u00adample.com', 'example.com'], // A soft hyphen in an ASCII label.
    ['api%2Eexample.com', 'api.example.com'],
    ['m%C3%BCnchen.de', 'xn--mnchen-3ya.de'],
    ['münchen\u200b.de', 'xn--mnchen-3ya.de'], // A zero-width space in a non-ASCII label.
    ['münchen\u00ad.de', 'xn--mnchen-3ya.de'], // A soft hyphen in a non-ASCII label.
    ['\uff58\uff4e\uff0d\uff0dmnchen-3ya.de', 'xn--mnchen-3ya.de'], // Fullwidth punycode.
    ['127.1', '127.0.0.1'],
    ['0x7f.0.0.1', '127.0.0.1'],
    ['0177.0.0.1', '127.0.0.1'],
    ['2130706433', '127.0.0.1'],
  ])('refuses the rewritable spelling %j, naming %j', (entry, suggestion) => {
    const message = refused(entry);
    expect(message).toMatch(/allowedHosts/);
    expect(message).toContain(suggestion);
  });

  it.each([['%2E'], ['%2E%2E'], ['%2Ea.com']])(
    'names only an admitted entry as the way to write %j',
    (entry) => {
      const suggestion = /must be written as '([^']+)'/.exec(refused(entry))?.[1];
      if (suggestion !== undefined) {
        expect(() => zkFetchPolicyHashOf(policyFor([suggestion]))).not.toThrow();
      }
    },
  );

  it.each([
    ['*.example.com'],
    ['%2A.example'],
    ['[127.0.0.1]'],
    ['1.2.3.4.5'],
    ['a.example\u0000'],
    ['a.example\u0001'],
  ])('refuses the non-host spelling %j', (entry) => {
    expect(refused(entry)).toMatch(/allowedHosts/);
  });
});

describe('the host check', () => {
  it('admits the exact host and its subdomains on the default port', async () => {
    await expect(check(['example.com'], 'https://example.com/x')).resolves.toBe('example.com');
    await expect(check(['example.com'], 'https://api.example.com/x')).resolves.toBe(
      'api.example.com',
    );
    await expect(check(['example.com'], 'https://api.example.com:443/x')).resolves.toBe(
      'api.example.com',
    );
  });

  it('does not admit a host that only shares a suffix', async () => {
    await expect(check(['example.com'], 'https://evilexample.com/x')).rejects.toThrow(
      /not in allowlist/,
    );
  });

  it('treats a trailing dot on the attested host as the same host', async () => {
    await expect(check(['api.example.com'], 'https://api.example.com./x')).resolves.toBe(
      'api.example.com',
    );
    await expect(check(['api.example.com.'], 'https://api.example.com/x')).resolves.toBe(
      'api.example.com',
    );
  });

  it('does not admit a host with a trailing dot that no entry names', async () => {
    await expect(check(['api.example.com'], 'https://evil.com./x')).rejects.toThrow(
      /not in allowlist/,
    );
  });

  it('refuses a non-default port the entry does not name', async () => {
    await expect(check(['api.example.com'], 'https://api.example.com:8443/x')).rejects.toThrow(
      /not in allowlist/,
    );
  });

  it('admits only the port an entry names', async () => {
    await expect(check(['api.example.com:8443'], 'https://api.example.com:8443/x')).resolves.toBe(
      'api.example.com:8443',
    );
    await expect(check(['api.example.com:8443'], 'https://api.example.com/x')).rejects.toThrow(
      /not in allowlist/,
    );
    await expect(check(['api.example.com:8443'], 'https://api.example.com:9443/x')).rejects.toThrow(
      /not in allowlist/,
    );
  });

  it('admits an internationalized entry for the URL it canonicalizes to', async () => {
    await expect(check(['münchen.de'], 'https://münchen.de/x')).resolves.toBe('xn--mnchen-3ya.de');
    await expect(check(['münchen.de'], 'https://api.münchen.de/x')).resolves.toBe(
      'api.xn--mnchen-3ya.de',
    );
    await expect(check(['xn--mnchen-3ya.de'], 'https://münchen.de/x')).resolves.toBe(
      'xn--mnchen-3ya.de',
    );
    await expect(check(['faß.de'], 'https://faß.de/x')).resolves.toBe('xn--fa-hia.de');
    await expect(check(['例子.测试'], 'https://例子.测试/x')).resolves.toBe(
      'xn--fsqu00a.xn--0zwm56d',
    );
  });

  it('admits every WHATWG spelling of an IPv6 literal', async () => {
    await expect(check(['[0:0::1]'], 'https://[0:0:0:0:0:0:0:1]/x')).resolves.toBe('[::1]');
    await expect(check(['[::1]'], 'https://[0:0::1]/x')).resolves.toBe('[::1]');
    await expect(check(['[::FFFF:192.0.2.1]'], 'https://[::FFFF:192.0.2.1]/x')).resolves.toBe(
      '[::ffff:c000:201]',
    );
  });

  it('admits a port with leading zeros', async () => {
    await expect(check(['a.example:000443'], 'https://a.example/x')).resolves.toBe('a.example');
    await expect(check(['a.example:0008443'], 'https://a.example:8443/x')).resolves.toBe(
      'a.example:8443',
    );
    await expect(check(['[0:0::1]:08443'], 'https://[::1]:8443/x')).resolves.toBe('[::1]:8443');
  });

  it.each([
    'https://münchen.de/x',
    'https://[0:0:0:0:0:0:0:1]/x',
    'https://[::FFFF:192.0.2.1]/x',
    'https://api.example.com:8443/x',
  ])('admits the WHATWG host of %j as an entry', async (url) => {
    const host = new URL(url).host;
    await expect(check([host], url)).resolves.toBe(host);
  });
});
