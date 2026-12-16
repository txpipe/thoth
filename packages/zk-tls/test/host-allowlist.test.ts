// The host allowlist: which attested URLs a policy's `allowedHosts` admits, and
// which entries the policy schema refuses.
import {
  assertEvidenceMatchesPolicy,
  normalizePolicy,
  parsedEvidenceView,
  ZK_FETCH_CLAIM_CONTEXT_KEY,
  ZK_FETCH_DEFAULT_LIMITS,
  type ZkFetchPolicy,
  zkFetchClaimContextDigestOf,
  zkFetchPolicyHashOf,
  zkFetchSchemasWithin,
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
    ['api.example.com:00'],
    ['api.example.com:65536'],
    ['api.example.com:'],
    ['api.example.com/'],
    ['api.example.com/v1'],
    ['api.example.com?'],
    ['api.example.com?q'],
    ['api.example.com#'],
    ['api.example.com\\v1'],
    ['user@api.example.com'],
    ['@api.example.com'],
    ['api example.com'],
    [' api.example.com'],
    ['api.example.com..'],
    ['127.0.0.1..'],
    ['.a.com'],
    ['[::1].'],
  ])('refuses the malformed entry %j', (entry) => {
    expect(() => zkFetchPolicyHashOf(policyFor([entry]))).toThrow(/allowedHosts/);
  });

  it('normalizes ASCII case, a single trailing dot and the default port', () => {
    expect(
      normalizePolicy(
        policyFor([
          'API.example.com.',
          'api.example.com:443',
          'b.example:8443',
          'b.example.:8443',
          'XN--MNCHEN-3YA.DE.',
          '[::1]:443',
          '[::FFFF:C000:201]',
        ]),
      ).allowedHosts,
    ).toEqual([
      '[::1]',
      '[::ffff:c000:201]',
      'api.example.com',
      'b.example:8443',
      'xn--mnchen-3ya.de',
    ]);
  });

  it.each([
    ['münchen.de', 'xn--mnchen-3ya.de'],
    ['mu\u0308nchen.de', 'xn--mnchen-3ya.de'],
    ['MÜNCHEN.de.', 'xn--mnchen-3ya.de'],
    ['例子.测试', 'xn--fsqu00a.xn--0zwm56d'],
    ['faß.de', 'xn--fa-hia.de'],
    ['a\u13a0b.com', 'xn--ab-y8l.com'], // Cherokee uppercase
    ['api.ΒΊΟΣ', 'api.xn--kxaf4bq'], // Greek uppercase ending in sigma
    ['[0:0::1]', '[::1]'],
    ['[0:0:0:0:0:0:0:1]', '[::1]'],
    ['[::FFFF:192.0.2.1]', '[::ffff:c000:201]'],
    ['[0:0::1]:08443', '[::1]:8443'],
    ['a.example:000443', 'a.example'],
    ['a.example:0008443', 'a.example:8443'],
    ['ｅｘａｍｐｌｅ.com', 'example.com'],
    ['example。com', 'example.com'],
    ['example。com。', 'example.com'],
    ['ex\u00adample.com', 'example.com'], // A soft hyphen in an ASCII label.
    ['a\u212ab.com', 'akb.com'], // Kelvin sign
    ['api%2Eexample.com', 'api.example.com'],
    ['api.example.com%2E', 'api.example.com'],
    ['m%C3%BCnchen.de', 'xn--mnchen-3ya.de'],
    ['münchen\u200b.de', 'xn--mnchen-3ya.de'], // A zero-width space in a non-ASCII label.
    ['münchen\u00ad.de', 'xn--mnchen-3ya.de'], // A soft hyphen in a non-ASCII label.
    ['\uff58\uff4e\uff0d\uff0dmnchen-3ya.de', 'xn--mnchen-3ya.de'], // Fullwidth punycode.
    ['127.1', '127.0.0.1'],
    ['0x7f.0.0.1', '127.0.0.1'],
    ['0177.0.0.1', '127.0.0.1'],
    ['2130706433', '127.0.0.1'],
  ])('refuses the non-canonical spelling %j, naming %j', (entry, suggestion) => {
    const message = refused(entry);
    expect(message).toMatch(/allowedHosts/);
    expect(message).toContain(`'${suggestion}'`);
    expect(normalizePolicy(policyFor([suggestion])).allowedHosts).toEqual([suggestion]);
  });

  it.each([['%2E'], ['%2E%2E'], ['%2Ea.com'], ['%2A.example'], ['api.example.com%2E%2E']])(
    'never suggests a non-admitted entry for %j',
    (entry) => {
      const suggestion = /must be written as '([^']+)'/.exec(refused(entry))?.[1];
      expect(suggestion).toBeUndefined();
    },
  );

  it('omits the suggestion when the canonical punycode exceeds hostLength', () => {
    const schema = zkFetchSchemasWithin(ZK_FETCH_DEFAULT_LIMITS).policy;
    // Distinct CJK characters expand in punycode beyond the 253-character cap
    // while the Unicode spelling itself fits within hostLength.
    const label = Array.from({ length: 20 }, (_, i) => String.fromCharCode(0x4e00 + i * 97)).join(
      '',
    );
    const longIdn = `${Array.from({ length: 8 }, () => label).join('.')}.com`;
    expect(longIdn.length).toBeLessThanOrEqual(ZK_FETCH_DEFAULT_LIMITS.hostLength);
    expect(new URL(`https://${longIdn}`).host.length).toBeGreaterThan(
      ZK_FETCH_DEFAULT_LIMITS.hostLength,
    );
    const result = schema.safeParse(policyFor([longIdn]));
    expect(result.success).toBe(false);
    const message = result.success ? '' : result.error.message;
    expect(message).not.toContain('must be written as');
  });

  it('skips host parsing when an entry already exceeds hostLength', () => {
    const schema = zkFetchSchemasWithin(ZK_FETCH_DEFAULT_LIMITS).policy;
    const oversized = `münchen.de/${'x'.repeat(ZK_FETCH_DEFAULT_LIMITS.hostLength)}`;
    const result = schema.safeParse(policyFor([oversized]));
    expect(result.success).toBe(false);
    const issues = result.success ? [] : result.error.issues;
    expect(issues).toHaveLength(1);
    expect(issues[0]?.code).toBe('too_big');
  });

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

  it('treats a single trailing dot on the attested host as the same host', async () => {
    await expect(check(['api.example.com'], 'https://api.example.com./x')).resolves.toBe(
      'api.example.com',
    );
    await expect(check(['api.example.com.'], 'https://api.example.com/x')).resolves.toBe(
      'api.example.com',
    );
  });

  it('does not admit a host with multiple trailing dots', async () => {
    await expect(check(['127.0.0.1'], 'https://127.0.0.1../x')).rejects.toThrow(/not in allowlist/);
    await expect(check(['api.example.com'], 'https://api.example.com../x')).rejects.toThrow(
      /not in allowlist/,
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

  it('matches attested Unicode URLs against their canonical punycode entries', async () => {
    await expect(check(['xn--mnchen-3ya.de'], 'https://münchen.de/x')).resolves.toBe(
      'xn--mnchen-3ya.de',
    );
    await expect(check(['xn--mnchen-3ya.de'], 'https://api.münchen.de/x')).resolves.toBe(
      'api.xn--mnchen-3ya.de',
    );
    await expect(check(['xn--fa-hia.de'], 'https://faß.de/x')).resolves.toBe('xn--fa-hia.de');
    await expect(check(['xn--fsqu00a.xn--0zwm56d'], 'https://例子.测试/x')).resolves.toBe(
      'xn--fsqu00a.xn--0zwm56d',
    );
  });

  it('matches attested long-form IPv6 URLs against their canonical IPv6 entries', async () => {
    await expect(check(['[::1]'], 'https://[0:0:0:0:0:0:0:1]/x')).resolves.toBe('[::1]');
    await expect(check(['[::1]:8443'], 'https://[0:0::1]:08443/x')).resolves.toBe('[::1]:8443');
    await expect(check(['[::ffff:c000:201]'], 'https://[::FFFF:192.0.2.1]/x')).resolves.toBe(
      '[::ffff:c000:201]',
    );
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
