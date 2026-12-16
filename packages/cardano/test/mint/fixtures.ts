// Fixed cardano@1 mint and burn values shared by the kind's tests, plus the
// expected encodings built from the core primitives instead of the kind's own code.

import { CompactTypeBytes, persistentHash } from '@midnight-ntwrk/compact-runtime';
import type { BurnPolicy, MintLocator, MintObservation, MintPolicy } from '@txpipe/thoth-cardano';
import { policyHashOf, subjectHashOf } from '@txpipe/thoth-core/claim-context';

/** The minting policy id: 28 bytes as 56 lowercase hex characters. */
export const POLICY_ID = 'ab'.repeat(28);

/** Another minting policy id, for the mismatch tests. */
export const OTHER_POLICY_ID = 'ba'.repeat(28);

/** The pinned asset name: 4 bytes as lowercase hex. */
export const ASSET_NAME = 'cd'.repeat(4);

/** Another asset name under the same policy id. */
export const OTHER_ASSET_NAME = 'ef'.repeat(4);

/** The event's transaction hash. */
export const TX_HASH = 'cd'.repeat(32);

/** The block hash the event landed in. */
export const BLOCK_HASH = 'ab'.repeat(32);

/** The canonical mint policy: preview, depth 3, the asset name pinned, V=4 and W=2. */
export const MINT_POLICY: MintPolicy = {
  kind: 'mint',
  network: 'preview',
  networkMagic: 2,
  confirmationDepth: 3,
  asset: { policyId: POLICY_ID, assetName: ASSET_NAME },
  slots: [
    { slot: 0, name: 'blockTime' },
    { slot: 1, name: 'slot' },
    { slot: 2, name: 'blockNumber' },
    { slot: 3, name: 'minted' },
    { slot: 4, name: 'txHash' },
    { slot: 5, name: 'assetNameHash' },
  ],
};

/** The mint policy with no asset name, so any token under the policy id qualifies. */
export const ANY_NAME_MINT_POLICY: MintPolicy = {
  ...MINT_POLICY,
  asset: { policyId: POLICY_ID },
};

/** The canonical burn policy: the mint policy's shape with `burned` at slot 3. */
export const BURN_POLICY: BurnPolicy = {
  kind: 'burn',
  network: 'preview',
  networkMagic: 2,
  confirmationDepth: 3,
  asset: { policyId: POLICY_ID, assetName: ASSET_NAME },
  slots: [
    { slot: 0, name: 'blockTime' },
    { slot: 1, name: 'slot' },
    { slot: 2, name: 'blockNumber' },
    { slot: 3, name: 'burned' },
    { slot: 4, name: 'txHash' },
    { slot: 5, name: 'assetNameHash' },
  ],
};

/** The burn policy with no asset name, so any token under the policy id qualifies. */
export const ANY_NAME_BURN_POLICY: BurnPolicy = {
  ...BURN_POLICY,
  asset: { policyId: POLICY_ID },
};

/** The client's evidence for both variants: the locator only. */
export const LOCATOR: MintLocator = {
  txHash: TX_HASH,
  policyId: POLICY_ID,
  assetName: ASSET_NAME,
};

/** A net mint of 700 as an attestor reads it, with the tip exactly at the policy depth. */
export const MINT_OBSERVATION: MintObservation = {
  networkMagic: 2,
  tipBlockNumber: 1003,
  block: { hash: BLOCK_HASH, slot: 123_456, blockNumber: 1000, time: 1_700_000_000 },
  mint: { txHash: TX_HASH, policyId: POLICY_ID, assetName: ASSET_NAME, quantity: 700n },
};

/** A net burn of 700 of the same asset in the same transaction and block. */
export const BURN_OBSERVATION: MintObservation = {
  ...MINT_OBSERVATION,
  mint: { ...MINT_OBSERVATION.mint, quantity: -700n },
};

/** A fixed app id, 32 bytes. */
export const APP_ID = new Uint8Array(32).fill(0xaa);

/** A fixed holder commitment, 32 bytes. */
export const HOLDER = new Uint8Array(32).fill(0xbb);

/** The mint salt's domain tag. */
export const MINT_SALT_TAG = 'thoth:cardano-mint-salt:v1';

/** The burn salt's domain tag. */
export const BURN_SALT_TAG = 'thoth:cardano-burn-salt:v1';

/** Decode lowercase hex into its bytes. */
export const bytesOfHex = (hex: string): Uint8Array => Uint8Array.from(Buffer.from(hex, 'hex'));

/** A uint32 as a 32-byte field: big-endian, right-aligned. */
export const uint32Field = (value: number): Uint8Array => {
  const field = new Uint8Array(32);
  new DataView(field.buffer).setUint32(28, value, false);
  return field;
};

/** Bytes as a 32-byte field: left-aligned and zero-padded. */
export const leftAlignedField = (bytes: Uint8Array): Uint8Array => {
  const field = new Uint8Array(32);
  field.set(bytes);
  return field;
};

/** The expected `policyId` field: its 28 bytes, then four zero bytes. */
export const expectedPolicyIdField = (policyId: string): Uint8Array =>
  leftAlignedField(bytesOfHex(policyId));

/** The expected asset-name hash: the circuit hash of the name at its exact byte length. */
export const expectedAssetNameHash = (assetName: string): Uint8Array => {
  const bytes = bytesOfHex(assetName);
  return persistentHash(new CompactTypeBytes(bytes.length), bytes);
};

/** The fields of one mint or burn event that the subject and the salt commit to. */
export type ExpectedIdentity = {
  networkMagic: number;
  txHash: string;
  policyId: string;
  assetName: string;
  blockHash: string;
};

/** The identity of the fixed mint and burn observations. */
export const IDENTITY: ExpectedIdentity = {
  networkMagic: 2,
  txHash: TX_HASH,
  policyId: POLICY_ID,
  assetName: ASSET_NAME,
  blockHash: BLOCK_HASH,
};

/** The expected subject fields, in the order the subject struct declares them. */
export const expectedSubjectFields = (identity: ExpectedIdentity): Uint8Array[] => [
  uint32Field(identity.networkMagic),
  bytesOfHex(identity.txHash),
  expectedPolicyIdField(identity.policyId),
  expectedAssetNameHash(identity.assetName),
  bytesOfHex(identity.blockHash),
];

/** The expected subject hash of one mint or burn event. */
export const expectedSubjectHash = (identity: ExpectedIdentity): Uint8Array =>
  subjectHashOf(expectedSubjectFields(identity));

/** The expected salt of one event under a variant's domain tag. */
export const expectedSalt = (tag: string, identity: Omit<ExpectedIdentity, 'blockHash'>) =>
  subjectHashOf([
    leftAlignedField(new TextEncoder().encode(tag)),
    uint32Field(identity.networkMagic),
    bytesOfHex(identity.txHash),
    expectedPolicyIdField(identity.policyId),
    expectedAssetNameHash(identity.assetName),
  ]);

/**
 * The expected policy hash: the core hash of the policy's JSON form under the
 * `cardano@1` law tag. The policy must already be canonical, with its slots
 * sorted by index.
 */
export const expectedPolicyHash = (policy: unknown): Uint8Array =>
  policyHashOf('cardano@1', JSON.parse(JSON.stringify(policy)));
