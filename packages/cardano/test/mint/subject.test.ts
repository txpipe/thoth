// Unit tests for the mint subject fields, hash and salts (`@txpipe/thoth-cardano`):
// the five identity fields an app binds in-circuit, in struct order, the
// asset-name hash that keeps names of different lengths apart, and the salt of
// each variant.

import {
  cardanoAssetNameHashOf,
  cardanoBurnSaltOf,
  cardanoMintSaltOf,
  cardanoMintSubjectHashOf,
  cardanoMintSubjectOf,
  cardanoOutputSaltOf,
  type MintSubjectInput,
} from '@txpipe/thoth-cardano';
import { subjectHashOf } from '@txpipe/thoth-core/claim-context';
import { describe, expect, it } from 'vitest';
import {
  ASSET_NAME,
  BLOCK_HASH,
  BURN_SALT_TAG,
  bytesOfHex,
  expectedAssetNameHash,
  expectedSalt,
  expectedSubjectFields,
  expectedSubjectHash,
  IDENTITY,
  MINT_SALT_TAG,
  OTHER_ASSET_NAME,
  OTHER_POLICY_ID,
  POLICY_ID,
  TX_HASH,
  uint32Field,
} from './fixtures.js';

const INPUT: MintSubjectInput = {
  networkMagic: 2,
  txHash: TX_HASH,
  policyId: POLICY_ID,
  assetName: ASSET_NAME,
  blockHash: BLOCK_HASH,
};

const hexOf = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');

/** Asset names that differ only in trailing zero bytes, plus two others. */
const NAMES = ['', '00', '0000', '000000', ASSET_NAME, `${ASSET_NAME}00`, 'cd'.repeat(32)];

/** Inputs no asset name can be: odd length, over 32 bytes, or not lowercase hex. */
const MALFORMED_NAMES = ['c', 'cdc', 'cd'.repeat(33), 'CDCD', 'zz', '0xcd', 'cd cd'];

/** Inputs no policy id can be: not exactly 28 bytes of lowercase hex. */
const MALFORMED_POLICY_IDS = [
  '',
  'ab'.repeat(27),
  'ab'.repeat(29),
  'ab'.repeat(32),
  'AB'.repeat(28),
  'zz'.repeat(28),
];

describe('cardanoAssetNameHashOf', () => {
  it.each(NAMES)('hashes the name %j at its exact byte length', (name) => {
    expect(hexOf(cardanoAssetNameHashOf(name))).toBe(hexOf(expectedAssetNameHash(name)));
    expect(cardanoAssetNameHashOf(name)).toHaveLength(32);
  });

  it('hashes the empty name and names of zero bytes distinctly', () => {
    const hashes = NAMES.map((name) => hexOf(cardanoAssetNameHashOf(name)));
    expect(new Set(hashes).size).toBe(NAMES.length);
  });

  it('pins the hashes of the empty name and the one- and two-zero-byte names', () => {
    expect(hexOf(cardanoAssetNameHashOf(''))).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    );
    expect(hexOf(cardanoAssetNameHashOf('00'))).toBe(
      '6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d',
    );
    expect(hexOf(cardanoAssetNameHashOf('0000'))).toBe(
      '96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7',
    );
  });

  it('does not hash the name as a zero-padded 32-byte field', () => {
    const padded = new Uint8Array(32);
    padded.set(bytesOfHex(ASSET_NAME));
    expect(hexOf(cardanoAssetNameHashOf(ASSET_NAME))).not.toBe(hexOf(subjectHashOf([padded])));
    expect(hexOf(cardanoAssetNameHashOf(ASSET_NAME))).not.toBe(hexOf(padded));
  });

  it.each(MALFORMED_NAMES)('rejects %j, so a malformed name never hashes as another', (name) => {
    expect(() => cardanoAssetNameHashOf(name)).toThrow();
  });
});

describe('cardanoMintSubjectOf', () => {
  it('builds the five fields in struct order', () => {
    const subject = cardanoMintSubjectOf(INPUT);
    expect(Object.keys(subject)).toEqual([
      'networkMagic',
      'txHash',
      'policyId',
      'assetNameHash',
      'blockHash',
    ]);
    expect(subject).toEqual({
      networkMagic: uint32Field(2),
      txHash: bytesOfHex(TX_HASH),
      policyId: Uint8Array.from([...bytesOfHex(POLICY_ID), 0, 0, 0, 0]),
      assetNameHash: expectedAssetNameHash(ASSET_NAME),
      blockHash: bytesOfHex(BLOCK_HASH),
    });
  });

  it('makes every field 32 bytes, 160 bytes in all', () => {
    const fields = Object.values(cardanoMintSubjectOf(INPUT));
    expect(fields).toHaveLength(5);
    for (const field of fields) {
      expect(field).toHaveLength(32);
    }
  });

  it('left-aligns the 28-byte policy id and zero-pads it to 32 bytes', () => {
    const { policyId } = cardanoMintSubjectOf({ ...INPUT, policyId: 'ff'.repeat(28) });
    expect(hexOf(policyId)).toBe(`${'ff'.repeat(28)}00000000`);
  });

  it('carries the empty asset name as its hash, not as zero bytes', () => {
    const { assetNameHash } = cardanoMintSubjectOf({ ...INPUT, assetName: '' });
    expect(hexOf(assetNameHash)).toBe(hexOf(expectedAssetNameHash('')));
    expect(hexOf(assetNameHash)).not.toBe('00'.repeat(32));
  });

  it('rejects a non-uint32 magic', () => {
    expect(() => cardanoMintSubjectOf({ ...INPUT, networkMagic: -1 })).toThrow('uint32');
    expect(() => cardanoMintSubjectOf({ ...INPUT, networkMagic: 2 ** 32 })).toThrow('uint32');
    expect(() => cardanoMintSubjectOf({ ...INPUT, networkMagic: 1.5 })).toThrow('uint32');
  });

  it('rejects a hash that is not 64 lowercase hex characters', () => {
    expect(() => cardanoMintSubjectOf({ ...INPUT, txHash: TX_HASH.toUpperCase() })).toThrow(
      '64 lowercase hex',
    );
    expect(() => cardanoMintSubjectOf({ ...INPUT, blockHash: BLOCK_HASH.slice(2) })).toThrow(
      '64 lowercase hex',
    );
  });

  it.each(MALFORMED_POLICY_IDS)('rejects the policy id %j', (policyId) => {
    expect(() => cardanoMintSubjectOf({ ...INPUT, policyId })).toThrow();
  });

  it.each(MALFORMED_NAMES)('rejects the asset name %j', (assetName) => {
    expect(() => cardanoMintSubjectOf({ ...INPUT, assetName })).toThrow();
  });
});

describe('cardanoMintSubjectHashOf', () => {
  it('hashes the fields in the order the struct declares', () => {
    const subject = cardanoMintSubjectOf(INPUT);
    expect(cardanoMintSubjectHashOf(INPUT)).toEqual(
      subjectHashOf([
        subject.networkMagic,
        subject.txHash,
        subject.policyId,
        subject.assetNameHash,
        subject.blockHash,
      ]),
    );
  });

  it('equals the hash of the expected field encodings', () => {
    expect(hexOf(cardanoMintSubjectHashOf(INPUT))).toBe(hexOf(expectedSubjectHash(IDENTITY)));
    expect(hexOf(cardanoMintSubjectHashOf(INPUT))).toBe(
      '86f85651423149537d4133d5fdb9f409be42ccf19bf2104b4cbb4be6e4c39eb2',
    );
  });

  it('is not the hash of the fields in another order', () => {
    const [magic, txHash, policyId, nameHash, blockHash] = expectedSubjectFields(IDENTITY);
    if (!magic || !txHash || !policyId || !nameHash || !blockHash) {
      throw new Error('the expected subject has five fields');
    }
    const actual = hexOf(cardanoMintSubjectHashOf(INPUT));
    expect(actual).not.toBe(hexOf(subjectHashOf([magic, txHash, nameHash, policyId, blockHash])));
    expect(actual).not.toBe(hexOf(subjectHashOf([magic, txHash, policyId, blockHash, nameHash])));
    expect(actual).not.toBe(hexOf(subjectHashOf([magic, txHash, policyId, nameHash])));
  });

  it('changes when any identity field changes', () => {
    const variations: MintSubjectInput[] = [
      { ...INPUT, networkMagic: 1 },
      { ...INPUT, txHash: 'ce'.repeat(32) },
      { ...INPUT, policyId: OTHER_POLICY_ID },
      { ...INPUT, assetName: OTHER_ASSET_NAME },
      { ...INPUT, assetName: '' },
      { ...INPUT, assetName: `${ASSET_NAME}00` },
      { ...INPUT, blockHash: 'ef'.repeat(32) },
    ];
    const hashes = [INPUT, ...variations].map((input) => hexOf(cardanoMintSubjectHashOf(input)));
    expect(new Set(hashes).size).toBe(hashes.length);
  });

  it('keeps the empty name and names of zero bytes apart', () => {
    const hashes = ['', '00', '0000'].map((assetName) =>
      hexOf(cardanoMintSubjectHashOf({ ...INPUT, assetName })),
    );
    expect(new Set(hashes).size).toBe(3);
  });
});

describe('cardanoMintSaltOf and cardanoBurnSaltOf', () => {
  const identity = { networkMagic: 2, txHash: TX_HASH, policyId: POLICY_ID, assetName: ASSET_NAME };

  it('derives the mint salt under its domain tag', () => {
    expect(hexOf(cardanoMintSaltOf(2, TX_HASH, POLICY_ID, ASSET_NAME))).toBe(
      hexOf(expectedSalt(MINT_SALT_TAG, identity)),
    );
    expect(hexOf(cardanoMintSaltOf(2, TX_HASH, POLICY_ID, ASSET_NAME))).toBe(
      '5c82271d7b2dd15e6a6c3a8fb854415a45e163f28c5830579501b1a36b952dc7',
    );
  });

  it('derives the burn salt under its domain tag', () => {
    expect(hexOf(cardanoBurnSaltOf(2, TX_HASH, POLICY_ID, ASSET_NAME))).toBe(
      hexOf(expectedSalt(BURN_SALT_TAG, identity)),
    );
    expect(hexOf(cardanoBurnSaltOf(2, TX_HASH, POLICY_ID, ASSET_NAME))).toBe(
      '1e6350cb3fa572af7165545efeafe2dd7811c4c2a09b553bbd6415e670da1bbf',
    );
  });

  it('keeps the salts of one transaction and its subject hash apart', () => {
    const salts = [
      cardanoMintSaltOf(2, TX_HASH, POLICY_ID, ASSET_NAME),
      cardanoBurnSaltOf(2, TX_HASH, POLICY_ID, ASSET_NAME),
      cardanoOutputSaltOf(2, TX_HASH, 0),
      cardanoMintSubjectHashOf(INPUT),
    ].map(hexOf);
    expect(new Set(salts).size).toBe(4);
  });

  it.each([
    { name: 'mint', saltOf: cardanoMintSaltOf },
    { name: 'burn', saltOf: cardanoBurnSaltOf },
  ])('changes the $name salt when any identity field changes', ({ saltOf }) => {
    const salts = [
      saltOf(2, TX_HASH, POLICY_ID, ASSET_NAME),
      saltOf(1, TX_HASH, POLICY_ID, ASSET_NAME),
      saltOf(2, 'ce'.repeat(32), POLICY_ID, ASSET_NAME),
      saltOf(2, TX_HASH, OTHER_POLICY_ID, ASSET_NAME),
      saltOf(2, TX_HASH, POLICY_ID, OTHER_ASSET_NAME),
      saltOf(2, TX_HASH, POLICY_ID, ''),
      saltOf(2, TX_HASH, POLICY_ID, '00'),
      saltOf(2, TX_HASH, POLICY_ID, '0000'),
      saltOf(2, TX_HASH, POLICY_ID, `${ASSET_NAME}00`),
    ].map(hexOf);
    expect(new Set(salts).size).toBe(salts.length);
  });

  it.each([
    { name: 'mint', saltOf: cardanoMintSaltOf },
    { name: 'burn', saltOf: cardanoBurnSaltOf },
  ])('rejects malformed input to the $name salt', ({ saltOf }) => {
    expect(() => saltOf(-1, TX_HASH, POLICY_ID, ASSET_NAME)).toThrow('uint32');
    expect(() => saltOf(2 ** 32, TX_HASH, POLICY_ID, ASSET_NAME)).toThrow('uint32');
    expect(() => saltOf(2, TX_HASH.toUpperCase(), POLICY_ID, ASSET_NAME)).toThrow(
      '64 lowercase hex',
    );
    for (const policyId of MALFORMED_POLICY_IDS) {
      expect(() => saltOf(2, TX_HASH, policyId, ASSET_NAME)).toThrow();
    }
    for (const assetName of MALFORMED_NAMES) {
      expect(() => saltOf(2, TX_HASH, POLICY_ID, assetName)).toThrow();
    }
  });
});
