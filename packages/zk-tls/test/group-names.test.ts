// The group-name checks of zkFetchPolicySchema around regexes whose groups the schema
// cannot read: one RE2 refuses, and one that compiles only just under RE2's size limit.

import { createRequire } from 'node:module';
import { type ZkFetchPolicy, zkFetchPolicySchema } from '@txpipe/thoth-zk-tls';
import { describe, expect, it } from 'vitest';

const RE2 = createRequire(import.meta.url)('re2') as new (source: string, flags: string) => RegExp;

/** Whether RE2 compiles `source` with the flags attestor-core uses. */
const compiles = (source: string): boolean => {
  try {
    new RE2(source, 'sgiu');
    return true;
  } catch {
    return false;
  }
};

/**
 * A regex that RE2 compiles, padded so that one more alternative pushes it
 * over RE2's program-size limit.
 */
const nearLimit = (prefix: string): string =>
  `${prefix}${'\\p{L}{100}'.repeat(4)}\\p{L}{46}${'a?'.repeat(53)}`;

const policyWith = (
  slotName: string,
  responseMatches: ZkFetchPolicy['responseMatches'],
): unknown => ({
  allowedHosts: ['api.github.com'],
  slots: [{ slot: 0, name: slotName, parse: 'int' }],
  bodyPolicy: 'ignored',
  responseMatches,
  responseRedactions: [],
});
const regex = (value: string) => ({ type: 'regex' as const, value });

const issuesOf = (policy: unknown) => {
  const parsed = zkFetchPolicySchema.safeParse(policy);
  expect(parsed.success).toBe(false);
  return parsed.success ? [] : parsed.error.issues;
};

describe('zkFetchPolicySchema group names next to an unreadable regex', () => {
  it('still checks the other matches when RE2 refuses one', () => {
    const issues = issuesOf(
      policyWith('balance', [
        regex('(?<balance>\\d+)'),
        regex('(?<broken'),
        regex('(?<balance>\\d+)(?<constructor>x)'),
      ]),
    );
    expect(issues).toContainEqual(
      expect.objectContaining({
        path: ['responseMatches', 1, 'value'],
        message: expect.stringContaining('RE2'),
      }),
    );
    expect(issues).toContainEqual(
      expect.objectContaining({
        path: ['responseMatches', 2, 'value'],
        message: expect.stringContaining("'balance'"),
      }),
    );
    expect(issues).toContainEqual(
      expect.objectContaining({
        path: ['responseMatches', 2, 'value'],
        message: expect.stringContaining("'constructor'"),
      }),
    );
    // The refused regex may declare the slot's group, so no slot issue blames it.
    expect(issues.map((issue) => issue.path[0])).not.toContain('slots');
  });

  it('refuses a regex that compiles but whose groups it cannot read', () => {
    const source = nearLimit('(?<constructor>x)');
    // The precondition the test rests on: RE2 compiles the regex as written,
    // and refuses it with one more alternative.
    expect(compiles(source)).toBe(true);
    expect(compiles(`|${source}`)).toBe(false);

    const issues = issuesOf(policyWith('balance', [regex(source)]));
    expect(issues).toContainEqual(
      expect.objectContaining({
        path: ['responseMatches', 0, 'value'],
        message: expect.stringContaining('size limit'),
      }),
    );
  });

  it('accepts a regex well under the size limit', () => {
    const source = '(?<balance>\\d+)\\p{L}{100}';
    expect(compiles(`|${source}`)).toBe(true);
    expect(zkFetchPolicySchema.safeParse(policyWith('balance', [regex(source)])).success).toBe(
      true,
    );
  });
});
