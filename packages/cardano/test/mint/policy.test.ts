// Unit tests for the cardano@1 mint and burn policy schemas and hashes
// (`@txpipe/thoth-cardano`): the asset pin, the slot set of each variant, the
// facts no variant shares with another, and the pinned hash bytes.

import {
  type BurnPolicy,
  CARDANO_BYTE_FACTS,
  CARDANO_FACTS,
  type CardanoPolicy,
  cardanoPolicyHashOf,
  cardanoPolicySchema,
  type MintPolicy,
  normalizeCardanoPolicy,
} from '@txpipe/thoth-cardano';
import { describe, expect, it } from 'vitest';
import { POLICY as OUTPUT_POLICY } from '../output/fixtures.js';
import {
  ANY_NAME_BURN_POLICY,
  ANY_NAME_MINT_POLICY,
  BURN_POLICY,
  expectedPolicyHash,
  MINT_POLICY,
  OTHER_POLICY_ID,
  POLICY_ID,
} from './fixtures.js';

const parse = (policy: unknown): CardanoPolicy => cardanoPolicySchema.parse(policy);

/** Hash a policy written in a non-canonical form, which its type may not admit. */
const hashOfUnparsed = (policy: unknown): Uint8Array =>
  cardanoPolicyHashOf(policy as CardanoPolicy);

const hexOf = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');

/** The facts each variant measures: four numeric, four byte. */
const MINT_FACTS: readonly string[] = [
  'blockTime',
  'slot',
  'blockNumber',
  'minted',
  'txHash',
  'blockHash',
  'policyId',
  'assetNameHash',
];
const BURN_FACTS: readonly string[] = MINT_FACTS.map((name) =>
  name === 'minted' ? 'burned' : name,
);

/** The facts only the output variant measures. */
const OUTPUT_ONLY_FACTS = ['lovelace', 'outputIndex', 'assetQuantity', 'addressHash'] as const;

/** The facts only the mint and burn variants measure. */
const MINT_AND_BURN_ONLY_FACTS = ['minted', 'burned', 'policyId', 'assetNameHash'] as const;

const VARIANTS: readonly {
  kind: 'mint' | 'burn';
  policy: MintPolicy | BurnPolicy;
  /** Every fact the variant measures. */
  facts: readonly string[];
  /** The variant's own amount fact. */
  amount: string;
  /** The other variant's amount fact. */
  other: string;
}[] = [
  { kind: 'mint', policy: MINT_POLICY, facts: MINT_FACTS, amount: 'minted', other: 'burned' },
  { kind: 'burn', policy: BURN_POLICY, facts: BURN_FACTS, amount: 'burned', other: 'minted' },
];

describe.each(VARIANTS)(
  'cardanoPolicySchema, $kind variant',
  ({ kind, policy, facts, amount, other }) => {
    it('parses the canonical policy unchanged', () => {
      expect(parse(policy)).toEqual(policy);
    });

    it('sorts the slots by index', () => {
      const shuffled = { ...policy, slots: [...policy.slots].reverse() };
      expect(parse(shuffled)).toEqual(policy);
    });

    it('keeps the variant tag', () => {
      expect(parse(policy).kind).toBe(kind);
    });

    it('accepts a policy with no asset name', () => {
      const parsed = parse({ ...policy, asset: { policyId: POLICY_ID } });
      expect(parsed).toEqual({ ...policy, asset: { policyId: POLICY_ID } });
    });

    it("accepts the empty asset name and keeps it apart from 'no asset name'", () => {
      const parsed = parse({ ...policy, asset: { policyId: POLICY_ID, assetName: '' } });
      expect(parsed).toEqual({ ...policy, asset: { policyId: POLICY_ID, assetName: '' } });
    });

    it('accepts an asset name of the full 32 bytes', () => {
      const assetName = 'cd'.repeat(32);
      expect(() => parse({ ...policy, asset: { policyId: POLICY_ID, assetName } })).not.toThrow();
    });

    it('rejects an asset name longer than 32 bytes', () => {
      const assetName = 'cd'.repeat(33);
      expect(() => parse({ ...policy, asset: { policyId: POLICY_ID, assetName } })).toThrow();
    });

    it('rejects an asset name with an odd number of hex characters', () => {
      for (const assetName of ['c', 'cdc', 'cd'.repeat(31).concat('c')]) {
        expect(() => parse({ ...policy, asset: { policyId: POLICY_ID, assetName } })).toThrow();
      }
    });

    it('rejects an asset name that is not lowercase hex', () => {
      for (const assetName of ['CDCD', 'zz', 'cd cd', '0xcd']) {
        expect(() => parse({ ...policy, asset: { policyId: POLICY_ID, assetName } })).toThrow();
      }
    });

    it('rejects a policy id that is not 56 lowercase hex characters', () => {
      const malformed = [
        '',
        'ab',
        'ab'.repeat(27),
        'ab'.repeat(29),
        'ab'.repeat(32),
        'AB'.repeat(28),
        'zz'.repeat(28),
        `${'ab'.repeat(27)}a`,
      ];
      for (const policyId of malformed) {
        expect(() => parse({ ...policy, asset: { ...policy.asset, policyId } })).toThrow();
      }
    });

    it('requires the asset and its policy id', () => {
      const { asset: _asset, ...withoutAsset } = policy;
      expect(() => parse(withoutAsset)).toThrow();
      expect(() => parse({ ...policy, asset: {} })).toThrow();
      expect(() => parse({ ...policy, asset: { assetName: 'cd' } })).toThrow();
    });

    it('rejects an unknown key anywhere, so a typo cannot silently widen the policy', () => {
      expect(() => parse({ ...policy, extra: 1 })).toThrow();
      expect(() => parse({ ...policy, address: OUTPUT_POLICY.address })).toThrow();
      expect(() => parse({ ...policy, asset: { ...policy.asset, assetname: 'cd' } })).toThrow();
      expect(() => parse({ ...policy, asset: { ...policy.asset, quantity: 1n } })).toThrow();
      expect(() => parse({ ...policy, slots: [{ slot: 0, name: amount, extra: true }] })).toThrow();
    });

    it('accepts a policy that measures only the amount, which deploys at V=1 and W=0', () => {
      const minimal = parse({ ...policy, slots: [{ slot: 0, name: amount }] });
      expect(minimal).toEqual({ ...policy, slots: [{ slot: 0, name: amount }] });
    });

    it('accepts one entry per fact of the variant', () => {
      const allFacts = facts.map((name, slot) => ({ slot, name }));
      expect(parse({ ...policy, slots: allFacts }).slots).toEqual(allFacts);
    });

    it.each(facts)('accepts the fact %s on its own', (name) => {
      expect(parse({ ...policy, slots: [{ slot: 0, name }] }).slots).toEqual([{ slot: 0, name }]);
    });

    it("rejects the other variant's amount fact", () => {
      expect(() => parse({ ...policy, slots: [{ slot: 0, name: other }] })).toThrow();
      expect(() =>
        parse({ ...policy, slots: [...policy.slots.slice(0, 3), { slot: 3, name: other }] }),
      ).toThrow();
    });

    it.each(OUTPUT_ONLY_FACTS)('rejects the output fact %s', (name) => {
      expect(() => parse({ ...policy, slots: [{ slot: 0, name }] })).toThrow();
      expect(() => parse({ ...policy, slots: [...policy.slots, { slot: 6, name }] })).toThrow();
    });

    it('rejects a fact no variant carries', () => {
      expect(() => parse({ ...policy, slots: [{ slot: 0, name: 'quantity' }] })).toThrow();
      expect(() => parse({ ...policy, slots: [{ slot: 0, name: 'assetName' }] })).toThrow();
    });

    it('rejects an empty slot list', () => {
      expect(() => parse({ ...policy, slots: [] })).toThrow();
    });

    it('rejects duplicate slot indices across facts', () => {
      const duplicated = [...policy.slots.slice(0, 4), { slot: 0, name: 'blockHash' }];
      expect(() => parse({ ...policy, slots: duplicated })).toThrow('declared once');
    });

    it('rejects one fact mapped to more than one slot', () => {
      const duplicated = [...policy.slots, { slot: 6, name: amount }];
      expect(() => parse({ ...policy, slots: duplicated })).toThrow('mapped once');
    });

    it('rejects a negative or fractional slot index, and a bad depth', () => {
      expect(() => parse({ ...policy, slots: [{ slot: -1, name: amount }] })).toThrow();
      expect(() => parse({ ...policy, slots: [{ slot: 0.5, name: amount }] })).toThrow();
      expect(() => parse({ ...policy, confirmationDepth: 1.5 })).toThrow();
      expect(() => parse({ ...policy, confirmationDepth: -1 })).toThrow();
    });

    it('accepts a zero confirmation depth, leaving the depth to the app', () => {
      expect(parse({ ...policy, confirmationDepth: 0 }).confirmationDepth).toBe(0);
    });

    it('requires the fixed magic for each public network', () => {
      expect(() => parse({ ...policy, networkMagic: 1 })).toThrow('preview magic is 2');
      expect(parse({ ...policy, network: 'preprod', networkMagic: 1 }).network).toBe('preprod');
      expect(() => parse({ ...policy, network: 'mainnet', networkMagic: 2 })).toThrow(
        'mainnet magic is 764824073',
      );
      expect(parse({ ...policy, network: 'mainnet', networkMagic: 764824073 }).network).toBe(
        'mainnet',
      );
    });

    it('rejects a devnet that claims a public magic, and accepts its own', () => {
      expect(parse({ ...policy, network: 'devnet', networkMagic: 42 }).networkMagic).toBe(42);
      for (const magic of [1, 2, 764824073]) {
        expect(() => parse({ ...policy, network: 'devnet', networkMagic: magic })).toThrow(
          'cannot use the public magic',
        );
      }
    });

    it('rejects an unknown network and an unknown kind', () => {
      expect(() => parse({ ...policy, network: 'banana' })).toThrow();
      expect(() => parse({ ...policy, kind: 'banana' })).toThrow();
      expect(() => parse({ ...policy, kind: 'Mint' })).toThrow();
      const { kind: _kind, ...withoutKind } = policy;
      expect(() => parse(withoutKind)).toThrow();
    });

    it('rejects the policy retagged as an output policy', () => {
      expect(() => parse({ ...policy, kind: 'output' })).toThrow();
    });
  },
);

describe('cardanoPolicySchema, output variant next to mint and burn', () => {
  it('still parses the output policy', () => {
    expect(parse(OUTPUT_POLICY)).toEqual(OUTPUT_POLICY);
  });

  it.each(MINT_AND_BURN_ONLY_FACTS)('rejects the mint or burn fact %s', (name) => {
    expect(() => parse({ ...OUTPUT_POLICY, slots: [{ slot: 0, name }] })).toThrow();
    expect(() =>
      parse({ ...OUTPUT_POLICY, slots: [...OUTPUT_POLICY.slots, { slot: 6, name }] }),
    ).toThrow();
  });

  it('rejects the mint or burn facts even when the output policy pins an asset', () => {
    const asset = { policyId: POLICY_ID, assetName: 'cd' };
    for (const name of MINT_AND_BURN_ONLY_FACTS) {
      expect(() => parse({ ...OUTPUT_POLICY, asset, slots: [{ slot: 0, name }] })).toThrow();
    }
  });

  it('rejects an output policy retagged as a mint or a burn', () => {
    expect(() => parse({ ...OUTPUT_POLICY, kind: 'mint' })).toThrow();
    expect(() => parse({ ...OUTPUT_POLICY, kind: 'burn' })).toThrow();
  });

  it('still requires an asset name in the output asset pin', () => {
    expect(() => parse({ ...OUTPUT_POLICY, asset: { policyId: POLICY_ID } })).toThrow();
  });
});

describe('the fact lists', () => {
  it('list the mint and burn facts among the facts of the law', () => {
    for (const name of MINT_AND_BURN_ONLY_FACTS) {
      expect(CARDANO_FACTS).toContain(name);
    }
  });

  it('list policyId and assetNameHash as byte facts, and the amounts as numeric', () => {
    expect(CARDANO_BYTE_FACTS).toContain('policyId');
    expect(CARDANO_BYTE_FACTS).toContain('assetNameHash');
    expect(CARDANO_BYTE_FACTS).not.toContain('minted');
    expect(CARDANO_BYTE_FACTS).not.toContain('burned');
  });
});

describe('cardanoPolicyHashOf, mint and burn', () => {
  it.each(VARIANTS)('hashes the parsed $kind policy under the cardano@1 law', ({ policy }) => {
    expect(hexOf(cardanoPolicyHashOf(policy))).toBe(hexOf(expectedPolicyHash(parse(policy))));
    expect(hexOf(cardanoPolicyHashOf(policy))).toBe(hexOf(expectedPolicyHash(policy)));
  });

  it.each(VARIANTS)('hashes the $kind policy the same, whatever the entry order', ({ policy }) => {
    const reversed = { ...policy, slots: [...policy.slots].reverse() };
    const rotated = {
      ...policy,
      slots: [...policy.slots.slice(2), ...policy.slots.slice(0, 2)],
    };
    expect(hashOfUnparsed(reversed)).toEqual(cardanoPolicyHashOf(policy));
    expect(hashOfUnparsed(rotated)).toEqual(cardanoPolicyHashOf(policy));
  });

  it.each(VARIANTS)('normalizes the $kind policy before hashing', ({ policy }) => {
    expect(cardanoPolicyHashOf(policy)).toEqual(
      cardanoPolicyHashOf(normalizeCardanoPolicy(policy)),
    );
  });

  it('pins the canonical mint policy hash to its bytes', () => {
    expect(hexOf(cardanoPolicyHashOf(MINT_POLICY))).toBe(
      '02a4144c9ffa12f6d833c160b161df91e081c9408787aa3a738c130612444be0',
    );
  });

  it('pins the canonical burn policy hash to its bytes', () => {
    expect(hexOf(cardanoPolicyHashOf(BURN_POLICY))).toBe(
      '70ff92efab63d4806dacd41470ffcd5a93368bf872dd0a860a34850ecc874f5a',
    );
  });

  it('pins the policy hashes with no asset name to their bytes', () => {
    expect(hexOf(cardanoPolicyHashOf(ANY_NAME_MINT_POLICY))).toBe(
      '53295eda5eb83f5f5af625ca20242bb5649d02a085ce4bb738ac963fad2747b9',
    );
    expect(hexOf(cardanoPolicyHashOf(ANY_NAME_BURN_POLICY))).toBe(
      '0a52bdadf5bab7944f2ee37a649c9236d1aa49eeca1a868e5863e85c0b59341a',
    );
  });

  it('leaves the output policy hash pin unchanged', () => {
    const output = { ...OUTPUT_POLICY, slots: OUTPUT_POLICY.slots.slice(0, 5) };
    expect(hexOf(cardanoPolicyHashOf(output))).toBe(
      '43a36f36210e42c8d3357821afb855b739ec22c832ecf7a5df3b79b05221d907',
    );
  });

  it('hashes a mint policy and the burn policy with the same fields differently', () => {
    const mint: MintPolicy = { ...MINT_POLICY, slots: [{ slot: 0, name: 'blockTime' }] };
    const burn: BurnPolicy = { ...BURN_POLICY, slots: [{ slot: 0, name: 'blockTime' }] };
    expect(cardanoPolicyHashOf(mint)).not.toEqual(cardanoPolicyHashOf(burn));
  });

  it("hashes 'no asset name' and the empty asset name differently", () => {
    const empty: MintPolicy = { ...MINT_POLICY, asset: { policyId: POLICY_ID, assetName: '' } };
    expect(cardanoPolicyHashOf(ANY_NAME_MINT_POLICY)).not.toEqual(cardanoPolicyHashOf(empty));
    expect(hexOf(cardanoPolicyHashOf(empty))).toBe(
      'c9b82871c87aa352f9f1a360d6e4310012567d407056c8f05a4bb5116ab3c243',
    );
  });

  it('changes the hash when one field changes', () => {
    const baseline = cardanoPolicyHashOf(MINT_POLICY);
    const remapped = (name: string, slot: number) =>
      MINT_POLICY.slots.map((entry) => (entry.name === name ? { ...entry, slot } : entry));
    const mutations: MintPolicy[] = [
      { ...MINT_POLICY, network: 'preprod', networkMagic: 1 },
      { ...MINT_POLICY, network: 'mainnet', networkMagic: 764824073 },
      { ...MINT_POLICY, network: 'devnet', networkMagic: 42 },
      { ...MINT_POLICY, confirmationDepth: 4 },
      { ...MINT_POLICY, asset: { policyId: OTHER_POLICY_ID, assetName: 'cd'.repeat(4) } },
      { ...MINT_POLICY, asset: { policyId: POLICY_ID, assetName: 'cd'.repeat(5) } },
      { ...MINT_POLICY, asset: { policyId: POLICY_ID, assetName: `${'cd'.repeat(4)}00` } },
      { ...MINT_POLICY, slots: remapped('minted', 6) },
      { ...MINT_POLICY, slots: remapped('assetNameHash', 6) },
      { ...MINT_POLICY, slots: MINT_POLICY.slots.slice(0, 5) },
    ];
    const hashes = mutations.map((mutated) => hexOf(cardanoPolicyHashOf(mutated)));
    for (const hash of hashes) {
      expect(hash).not.toBe(hexOf(baseline));
    }
    expect(new Set(hashes).size).toBe(hashes.length);
  });
});
