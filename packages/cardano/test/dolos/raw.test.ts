// Unit tests for the raw Dolos UTxO-RPC source: one output, or one mint or burn,
// read from synthetic protocol messages as the kind's observation, with one
// rejection per check. No network is used.

import type { KeyPair } from '@txpipe/thoth-attestor';
import { deriveCardanoClaim, type MintPolicy, type OutputPolicy } from '@txpipe/thoth-cardano';
import { cardanoAttestor } from '@txpipe/thoth-cardano/attestor';
import type { FlatMessage } from '@txpipe/thoth-core/claim';
import { cardano, query } from '@utxorpc/spec';
import { describe, expect, it } from 'vitest';
import {
  bech32AddressOf,
  createDolosReader,
  createDolosSource,
  type DolosSource,
  lovelaceOf,
  readMintObservation,
  readOutputObservation,
} from '../../src/dolos/index.js';

const BLOCK_HASH = 'ab'.repeat(32);
const TX_HASH = 'cd'.repeat(32);
const TIP_HASH = 'ef'.repeat(32);

// A CIP-19 base address: type 0 (key payment + key stake), testnet network id.
// The bytes are a fixture; the encoded form is the expected lowercase bech32.
const ADDRESS_BYTES = new Uint8Array(57);
const ADDRESS = `addr_test1${'q'.repeat(92)}0uk53y`;

/** The minting policy id of the mint tests: 28 bytes as lowercase hex. */
const POLICY_ID = 'ab'.repeat(28);

/** The asset name of the mint tests: 4 bytes as lowercase hex. */
const ASSET_NAME = 'cd'.repeat(4);

/** The largest quantity a mint entry can carry in either direction. */
const MAX_QUANTITY = 2n ** 64n - 1n;

const bytesOf = (hex: string): Uint8Array<ArrayBuffer> => Uint8Array.from(Buffer.from(hex, 'hex'));

const coin = (value: bigint): cardano.BigInt =>
  new cardano.BigInt({ bigInt: { case: 'int', value } });

/** A non-negative amount as big-endian magnitude bytes. */
const bigUInt = (hex: string): cardano.BigInt =>
  new cardano.BigInt({ bigInt: { case: 'bigUInt', value: bytesOf(hex) } });

/** A negative amount as the big-endian bytes of its magnitude. */
const bigNInt = (hex: string): cardano.BigInt =>
  new cardano.BigInt({ bigInt: { case: 'bigNInt', value: bytesOf(hex) } });

/** One asset of a transaction's `mint` field; no quantity leaves the amount absent. */
const mintAsset = (name: string, quantity?: cardano.BigInt): cardano.Asset =>
  new cardano.Asset({
    name: bytesOf(name),
    ...(quantity ? { quantity: { case: 'mintCoin' as const, value: quantity } } : {}),
  });

/** The assets a transaction mints or burns under one policy id. */
const mintGroup = (policyId: string, assets: cardano.Asset[]): cardano.Multiasset =>
  new cardano.Multiasset({ policyId: bytesOf(policyId), assets });

/** A `mint` field with the one entry the mint tests read. */
const mintOf = (quantity: cardano.BigInt): cardano.Multiasset[] => [
  mintGroup(POLICY_ID, [mintAsset(ASSET_NAME, quantity)]),
];

const point = (overrides: Partial<query.ChainPoint> = {}): query.ChainPoint =>
  new query.ChainPoint({
    slot: 123_456n,
    hash: Uint8Array.from(Buffer.from(BLOCK_HASH, 'hex')),
    height: 1000n,
    timestamp: 1_700_000_000_000n,
    ...overrides,
  });

const output = (overrides: Partial<cardano.TxOutput> = {}): cardano.TxOutput =>
  new cardano.TxOutput({
    address: ADDRESS_BYTES,
    coin: coin(5_000_000n),
    ...overrides,
  });

const readTxResponse = (
  options: {
    outputs?: cardano.TxOutput[];
    /** The transaction's `mint` field; defaults to no mint. */
    mint?: cardano.Multiasset[];
    successful?: boolean;
    /** The response's transaction hash; defaults to the requested one. */
    hash?: Uint8Array<ArrayBuffer>;
    blockRef?: query.ChainPoint;
    /** `null` omits the ledger tip, so the source's `readTip` is used. */
    ledgerTip?: query.ChainPoint | null;
    omitChain?: boolean;
  } = {},
): query.ReadTxResponse =>
  new query.ReadTxResponse({
    tx: new query.AnyChainTx({
      chain: options.omitChain
        ? undefined
        : {
            case: 'cardano',
            value: new cardano.Tx({
              outputs: options.outputs ?? [output()],
              mint: options.mint ?? [],
              successful: options.successful ?? true,
              hash: options.hash ?? Uint8Array.from(Buffer.from(TX_HASH, 'hex')),
            }),
          },
      blockRef: options.blockRef ?? point(),
    }),
    ledgerTip: options.ledgerTip === null ? undefined : (options.ledgerTip ?? point()),
  });

const genesis = (networkMagic = 2): cardano.Genesis => new cardano.Genesis({ networkMagic });

const tipBlock = (height = 1003n): cardano.Block =>
  new cardano.Block({
    header: new cardano.BlockHeader({
      height,
      slot: 123_459n,
      hash: Uint8Array.from(Buffer.from(TIP_HASH, 'hex')),
    }),
    timestamp: 1_700_000_003_000n,
  });

const sourceWith = (
  options: {
    response?: query.ReadTxResponse;
    genesis?: cardano.Genesis;
    tip?: cardano.Block;
    tipPoint?: { slot: bigint; hash: Uint8Array };
  } = {},
): DolosSource => ({
  readTx: async () => options.response ?? readTxResponse(),
  readGenesis: async () => options.genesis ?? genesis(),
  readTip: async () =>
    options.tipPoint ?? {
      slot: 123_456n,
      hash: Uint8Array.from(Buffer.from(BLOCK_HASH, 'hex')),
    },
  fetchBlock: async () => options.tip ?? tipBlock(),
});

const read = (source: DolosSource = sourceWith(), outputIndex = 0) =>
  readOutputObservation({ source, txHash: TX_HASH, outputIndex });

describe('readOutputObservation', () => {
  it('reads one output and its block as raw fields', async () => {
    expect(await read()).toEqual({
      networkMagic: 2,
      tipBlockNumber: 1003,
      block: {
        hash: BLOCK_HASH,
        slot: 123_456,
        blockNumber: 1000,
        time: 1_700_000_000,
      },
      output: {
        txHash: TX_HASH,
        outputIndex: 0,
        address: ADDRESS,
        lovelace: 5_000_000n,
        assets: [],
      },
    });
  });

  it('decodes the output native assets', async () => {
    const withAssets = output({
      assets: [
        new cardano.Multiasset({
          policyId: Uint8Array.from({ length: 28 }, () => 0xab),
          assets: [
            new cardano.Asset({
              name: Uint8Array.from([0xcd, 0xef]),
              quantity: { case: 'outputCoin', value: coin(700n) },
            }),
          ],
        }),
      ],
    });
    const event = await read(sourceWith({ response: readTxResponse({ outputs: [withAssets] }) }));
    expect(event.output.assets).toEqual([
      { policyId: 'ab'.repeat(28), assetName: 'cdef', quantity: 700n },
    ]);
  });

  it('selects the output at the requested index', async () => {
    const response = readTxResponse({
      outputs: [output(), output({ coin: coin(7n) })],
    });
    const event = await read(sourceWith({ response }), 1);
    expect(event.output.outputIndex).toBe(1);
    expect(event.output.lovelace).toBe(7n);
  });

  it('falls back to readTip when the response has no ledger tip', async () => {
    const response = readTxResponse({ ledgerTip: null });
    const event = await read(sourceWith({ response }));
    expect(event.tipBlockNumber).toBe(1003);
  });

  it('rejects a transaction that is not successful', async () => {
    const response = readTxResponse({ successful: false });
    await expect(read(sourceWith({ response }))).rejects.toThrow('not successful');
  });

  it('rejects a response whose transaction hash is not the requested one', async () => {
    const response = readTxResponse({ hash: Uint8Array.from(Buffer.from(BLOCK_HASH, 'hex')) });
    await expect(read(sourceWith({ response }))).rejects.toThrow(`not ${TX_HASH}`);
  });

  it('rejects a response whose transaction carries no hash', async () => {
    const response = readTxResponse({ hash: new Uint8Array(0) });
    await expect(read(sourceWith({ response }))).rejects.toThrow('carries no hash');
  });

  it('rejects a transaction that is not Cardano', async () => {
    const response = readTxResponse({ omitChain: true });
    await expect(read(sourceWith({ response }))).rejects.toThrow('non-Cardano');
  });

  it('rejects a missing output', async () => {
    const response = readTxResponse({ outputs: [] });
    await expect(read(sourceWith({ response }))).rejects.toThrow('has no output 0');
  });

  it('rejects a missing block reference', async () => {
    const response = new query.ReadTxResponse({
      tx: new query.AnyChainTx({
        chain: {
          case: 'cardano',
          value: new cardano.Tx({
            outputs: [output()],
            successful: true,
            hash: Uint8Array.from(Buffer.from(TX_HASH, 'hex')),
          }),
        },
      }),
      ledgerTip: point(),
    });
    await expect(read(sourceWith({ response }))).rejects.toThrow('no block reference');
  });

  it('rejects a zero network magic', async () => {
    await expect(read(sourceWith({ genesis: genesis(0) }))).rejects.toThrow('network magic 0');
  });

  it('rejects a missing tip header', async () => {
    await expect(read(sourceWith({ tip: new cardano.Block({}) }))).rejects.toThrow('no header');
  });

  it('rejects a missing block time', async () => {
    const response = readTxResponse({ blockRef: point({ timestamp: 0n }) });
    await expect(read(sourceWith({ response }))).rejects.toThrow('timestamp is missing');
  });

  it('rejects a missing block height', async () => {
    const response = readTxResponse({ blockRef: point({ height: 0n }) });
    await expect(read(sourceWith({ response }))).rejects.toThrow('height is missing');
  });

  it('rejects a missing block slot', async () => {
    const response = readTxResponse({ blockRef: point({ slot: 0n }) });
    await expect(read(sourceWith({ response }))).rejects.toThrow('slot is missing');
  });

  it('rejects a block time that is not whole seconds', async () => {
    const response = readTxResponse({ blockRef: point({ timestamp: 1_700_000_000_500n }) });
    await expect(read(sourceWith({ response }))).rejects.toThrow('whole seconds');
  });

  it('rejects a non-uint32 output index', async () => {
    await expect(
      readOutputObservation({ source: sourceWith(), txHash: TX_HASH, outputIndex: -1 }),
    ).rejects.toThrow('uint32');
    await expect(
      readOutputObservation({ source: sourceWith(), txHash: TX_HASH, outputIndex: 2 ** 32 }),
    ).rejects.toThrow('uint32');
  });

  it('rejects a transaction hash that is not 64 lowercase hex characters', async () => {
    await expect(
      readOutputObservation({
        source: sourceWith(),
        txHash: TX_HASH.toUpperCase(),
        outputIndex: 0,
      }),
    ).rejects.toThrow('64 lowercase hex');
  });

  it('rejects a read whose assets do not fit the observation schema', async () => {
    const badAsset = output({
      assets: [
        new cardano.Multiasset({
          policyId: Uint8Array.from({ length: 32 }, () => 0xab),
          assets: [
            new cardano.Asset({
              name: Uint8Array.from([0xcd]),
              quantity: { case: 'outputCoin', value: coin(1n) },
            }),
          ],
        }),
      ],
    });
    await expect(
      read(sourceWith({ response: readTxResponse({ outputs: [badAsset] }) })),
    ).rejects.toThrow('56 lowercase hex');
  });
});

type TxOptions = NonNullable<Parameters<typeof readTxResponse>[0]>;

/** A source whose transaction carries `mint` as its `mint` field. */
const mintSource = (
  mint: cardano.Multiasset[],
  options: Omit<TxOptions, 'mint'> = {},
): DolosSource => sourceWith({ response: readTxResponse({ ...options, mint }) });

const readMint = (
  source: DolosSource = mintSource(mintOf(coin(700n))),
  asset: { policyId?: string; assetName?: string } = {},
) =>
  readMintObservation({
    source,
    txHash: TX_HASH,
    policyId: asset.policyId ?? POLICY_ID,
    assetName: asset.assetName ?? ASSET_NAME,
  });

describe('readMintObservation', () => {
  it('reads one mint and its block as raw fields', async () => {
    expect(await readMint()).toEqual({
      networkMagic: 2,
      tipBlockNumber: 1003,
      block: {
        hash: BLOCK_HASH,
        slot: 123_456,
        blockNumber: 1000,
        time: 1_700_000_000,
      },
      mint: {
        txHash: TX_HASH,
        policyId: POLICY_ID,
        assetName: ASSET_NAME,
        quantity: 700n,
      },
    });
  });

  it('reads a burn as a negative quantity', async () => {
    const event = await readMint(mintSource(mintOf(coin(-700n))));
    expect(event.mint.quantity).toBe(-700n);
  });

  it('reads a big-uint amount as a mint', async () => {
    expect((await readMint(mintSource(mintOf(bigUInt('02bc'))))).mint.quantity).toBe(700n);
    expect((await readMint(mintSource(mintOf(bigUInt('0100'))))).mint.quantity).toBe(256n);
  });

  it('reads a big-negative-int amount as a burn of its magnitude', async () => {
    expect((await readMint(mintSource(mintOf(bigNInt('02bc'))))).mint.quantity).toBe(-700n);
    expect((await readMint(mintSource(mintOf(bigNInt('01'))))).mint.quantity).toBe(-1n);
  });

  it('reads the largest mint and the largest burn', async () => {
    const mint = await readMint(mintSource(mintOf(bigUInt('ff'.repeat(8)))));
    expect(mint.mint.quantity).toBe(MAX_QUANTITY);
    const burn = await readMint(mintSource(mintOf(bigNInt('ff'.repeat(8)))));
    expect(burn.mint.quantity).toBe(-MAX_QUANTITY);
  });

  it('reads the int64 extremes', async () => {
    const mint = await readMint(mintSource(mintOf(coin(2n ** 63n - 1n))));
    expect(mint.mint.quantity).toBe(2n ** 63n - 1n);
    const burn = await readMint(mintSource(mintOf(coin(-(2n ** 63n)))));
    expect(burn.mint.quantity).toBe(-(2n ** 63n));
  });

  it('rejects an amount beyond 2^64-1 in either direction', async () => {
    const beyond = `01${'00'.repeat(8)}`;
    await expect(readMint(mintSource(mintOf(bigUInt(beyond))))).rejects.toThrow();
    await expect(readMint(mintSource(mintOf(bigNInt(beyond))))).rejects.toThrow();
  });

  it('rejects a zero quantity in every encoding', async () => {
    for (const zero of [coin(0n), bigUInt('00'), bigUInt(''), bigNInt('00'), bigNInt('')]) {
      await expect(readMint(mintSource(mintOf(zero)))).rejects.toThrow();
    }
  });

  it('rejects a mint entry with no amount', async () => {
    const mint = [mintGroup(POLICY_ID, [mintAsset(ASSET_NAME)])];
    await expect(readMint(mintSource(mint))).rejects.toThrow();
  });

  it('rejects a transaction that mints nothing', async () => {
    await expect(readMint(mintSource([]))).rejects.toThrow('has no mint');
    await expect(readMint(mintSource([mintGroup(POLICY_ID, [])]))).rejects.toThrow('has no mint');
  });

  it('rejects a transaction that mints only other assets', async () => {
    const others = [
      mintGroup('ba'.repeat(28), [mintAsset(ASSET_NAME, coin(700n))]),
      mintGroup(POLICY_ID, [
        mintAsset('ef'.repeat(4), coin(700n)),
        mintAsset(`${ASSET_NAME}00`, coin(700n)),
        mintAsset(ASSET_NAME.slice(2), coin(700n)),
        mintAsset('', coin(700n)),
      ]),
    ];
    await expect(readMint(mintSource(others))).rejects.toThrow('has no mint');
  });

  it('does not read an output that carries the asset as a mint', async () => {
    const carrying = output({
      assets: [
        new cardano.Multiasset({
          policyId: bytesOf(POLICY_ID),
          assets: [
            new cardano.Asset({
              name: bytesOf(ASSET_NAME),
              quantity: { case: 'outputCoin', value: coin(700n) },
            }),
          ],
        }),
      ],
    });
    await expect(readMint(mintSource([], { outputs: [carrying] }))).rejects.toThrow('has no mint');
  });

  it('selects the entry of the requested asset among several', async () => {
    const mint = [
      mintGroup('ba'.repeat(28), [mintAsset(ASSET_NAME, coin(1n))]),
      mintGroup(POLICY_ID, [
        mintAsset('', coin(2n)),
        mintAsset('ef'.repeat(4), coin(-3n)),
        mintAsset(ASSET_NAME, coin(700n)),
        mintAsset(`${ASSET_NAME}00`, coin(4n)),
      ]),
    ];
    const source = mintSource(mint);
    expect((await readMint(source)).mint).toEqual({
      txHash: TX_HASH,
      policyId: POLICY_ID,
      assetName: ASSET_NAME,
      quantity: 700n,
    });
    expect((await readMint(source, { assetName: 'ef'.repeat(4) })).mint.quantity).toBe(-3n);
    expect((await readMint(source, { assetName: `${ASSET_NAME}00` })).mint.quantity).toBe(4n);
    expect((await readMint(source, { policyId: 'ba'.repeat(28) })).mint.quantity).toBe(1n);
  });

  it('reads the empty asset name as its own asset', async () => {
    const mint = [mintGroup(POLICY_ID, [mintAsset('', coin(2n)), mintAsset('00', coin(5n))])];
    const source = mintSource(mint);
    expect((await readMint(source, { assetName: '' })).mint).toEqual({
      txHash: TX_HASH,
      policyId: POLICY_ID,
      assetName: '',
      quantity: 2n,
    });
    expect((await readMint(source, { assetName: '00' })).mint.quantity).toBe(5n);
    await expect(readMint(source, { assetName: '0000' })).rejects.toThrow('has no mint');
  });

  it('rejects two entries for the asset under one policy group, never summing them', async () => {
    const duplicated = [
      mintGroup(POLICY_ID, [mintAsset(ASSET_NAME, coin(700n)), mintAsset(ASSET_NAME, coin(1n))]),
    ];
    await expect(readMint(mintSource(duplicated))).rejects.toThrow('more than one mint');
  });

  it('rejects two policy groups that both carry the asset, never taking the first', async () => {
    const duplicated = [
      mintGroup(POLICY_ID, [mintAsset(ASSET_NAME, coin(700n))]),
      mintGroup(POLICY_ID, [mintAsset(ASSET_NAME, coin(700n))]),
    ];
    await expect(readMint(mintSource(duplicated))).rejects.toThrow('more than one mint');
  });

  it('rejects duplicate entries whose quantities cancel or disagree in sign', async () => {
    const cancelling = [
      mintGroup(POLICY_ID, [mintAsset(ASSET_NAME, coin(700n))]),
      mintGroup(POLICY_ID, [mintAsset(ASSET_NAME, coin(-700n))]),
    ];
    await expect(readMint(mintSource(cancelling))).rejects.toThrow('more than one mint');
    const withZero = [
      mintGroup(POLICY_ID, [mintAsset(ASSET_NAME, coin(700n)), mintAsset(ASSET_NAME, coin(0n))]),
    ];
    await expect(readMint(mintSource(withZero))).rejects.toThrow();
  });

  it('rejects a transaction that is not successful', async () => {
    const source = mintSource(mintOf(coin(700n)), { successful: false });
    await expect(readMint(source)).rejects.toThrow('not successful');
  });

  it('rejects a response whose transaction hash is not the requested one', async () => {
    const source = mintSource(mintOf(coin(700n)), { hash: bytesOf(BLOCK_HASH) });
    await expect(readMint(source)).rejects.toThrow(`not ${TX_HASH}`);
  });

  it('rejects a response whose transaction carries no hash', async () => {
    const source = mintSource(mintOf(coin(700n)), { hash: new Uint8Array(0) });
    await expect(readMint(source)).rejects.toThrow('carries no hash');
  });

  it('rejects a transaction that is not Cardano', async () => {
    const source = mintSource(mintOf(coin(700n)), { omitChain: true });
    await expect(readMint(source)).rejects.toThrow('non-Cardano');
  });

  it('rejects a missing block time, height or slot', async () => {
    for (const blockRef of [
      point({ timestamp: 0n }),
      point({ height: 0n }),
      point({ slot: 0n }),
      point({ timestamp: 1_700_000_000_500n }),
    ]) {
      await expect(readMint(mintSource(mintOf(coin(700n)), { blockRef }))).rejects.toThrow();
    }
  });

  it('rejects a zero network magic', async () => {
    const source = sourceWith({
      response: readTxResponse({ mint: mintOf(coin(700n)) }),
      genesis: genesis(0),
    });
    await expect(readMint(source)).rejects.toThrow('network magic 0');
  });

  it('falls back to readTip when the response has no ledger tip', async () => {
    const event = await readMint(mintSource(mintOf(coin(700n)), { ledgerTip: null }));
    expect(event.tipBlockNumber).toBe(1003);
  });

  it('rejects a transaction hash that is not 64 lowercase hex characters', async () => {
    await expect(
      readMintObservation({
        source: mintSource(mintOf(coin(700n))),
        txHash: TX_HASH.toUpperCase(),
        policyId: POLICY_ID,
        assetName: ASSET_NAME,
      }),
    ).rejects.toThrow('64 lowercase hex');
  });

  it('rejects a malformed policy id or asset name', async () => {
    const source = mintSource(mintOf(coin(700n)));
    for (const policyId of ['', 'ab'.repeat(27), 'ab'.repeat(32), POLICY_ID.toUpperCase()]) {
      await expect(readMint(source, { policyId })).rejects.toThrow();
    }
    for (const assetName of ['cdc', 'cd'.repeat(33), ASSET_NAME.toUpperCase(), 'zz']) {
      await expect(readMint(source, { assetName })).rejects.toThrow();
    }
  });
});

describe('createDolosReader', () => {
  const source = mintSource(mintOf(coin(700n)));

  it('builds a reader for every variant', () => {
    const reader = createDolosReader(source);
    expect(typeof reader.output).toBe('function');
    expect(typeof reader.mint).toBe('function');
  });

  it('reads an output locator with readOutputObservation', async () => {
    const reader = createDolosReader(source);
    expect(await reader.output({ txHash: TX_HASH, outputIndex: 0 })).toEqual(
      await readOutputObservation({ source, txHash: TX_HASH, outputIndex: 0 }),
    );
  });

  it('reads a mint locator with readMintObservation', async () => {
    const reader = createDolosReader(source);
    const locator = { txHash: TX_HASH, policyId: POLICY_ID, assetName: ASSET_NAME };
    expect(await reader.mint(locator)).toEqual(await readMintObservation({ source, ...locator }));
  });

  it('fails closed through the reader as the read does', async () => {
    const reader = createDolosReader(mintSource([]));
    await expect(
      reader.mint({ txHash: TX_HASH, policyId: POLICY_ID, assetName: ASSET_NAME }),
    ).rejects.toThrow('has no mint');
    await expect(reader.output({ txHash: TX_HASH, outputIndex: 7 })).rejects.toThrow(
      'has no output 7',
    );
  });

  it('wires both variants into an attestor', async () => {
    const keyPair: KeyPair<string, string, FlatMessage> = {
      publicKey: 'test-public-key',
      signer: { sign: (message) => `signed:${message.length}` },
    };
    const attestor = cardanoAttestor({
      id: 'cardano-dolos-1',
      keyPair,
      reader: createDolosReader(source),
    });
    const shared = { appId: new Uint8Array(32).fill(0xaa), holder: new Uint8Array(32).fill(0xbb) };

    const mintPolicy: MintPolicy = {
      kind: 'mint',
      network: 'preview',
      networkMagic: 2,
      confirmationDepth: 3,
      asset: { policyId: POLICY_ID, assetName: ASSET_NAME },
      slots: [{ slot: 0, name: 'minted' }],
    };
    const mintLocator = { txHash: TX_HASH, policyId: POLICY_ID, assetName: ASSET_NAME };
    const mint = await attestor.attest({
      policy: mintPolicy,
      evidence: mintLocator,
      claim: deriveCardanoClaim({
        ...shared,
        policy: mintPolicy,
        observation: await readMintObservation({ source, ...mintLocator }),
        valueSlots: 1,
        byteSlots: 0,
      }),
    });
    expect(mint.claim.values).toEqual([700n]);

    const outputPolicy: OutputPolicy = {
      kind: 'output',
      network: 'preview',
      networkMagic: 2,
      confirmationDepth: 3,
      address: ADDRESS,
      slots: [{ slot: 0, name: 'lovelace' }],
    };
    const outputLocator = { txHash: TX_HASH, outputIndex: 0 };
    const paid = await attestor.attest({
      policy: outputPolicy,
      evidence: outputLocator,
      claim: deriveCardanoClaim({
        ...shared,
        policy: outputPolicy,
        observation: await readOutputObservation({ source, ...outputLocator }),
        valueSlots: 1,
        byteSlots: 0,
      }),
    });
    expect(paid.claim.values).toEqual([5_000_000n]);
  });
});

describe('bech32AddressOf', () => {
  it('encodes a testnet payment address above the default bech32 length limit', () => {
    expect(bech32AddressOf(ADDRESS_BYTES)).toBe(ADDRESS);
  });

  it('uses the mainnet prefix for a mainnet network id', () => {
    const mainnet = new Uint8Array(57);
    mainnet[0] = 0x01;
    expect(bech32AddressOf(mainnet)).toBe(
      'addr1qyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqv2t5am',
    );
  });

  it('rejects a non-payment address type', () => {
    const stake = new Uint8Array(57);
    stake[0] = 0xe0;
    expect(() => bech32AddressOf(stake)).toThrow('not a payment address');
  });

  it('rejects a payment address with the wrong length', () => {
    expect(() => bech32AddressOf(new Uint8Array(28))).toThrow('must be 57 bytes');
    expect(() => bech32AddressOf(new Uint8Array(56))).toThrow('must be 57 bytes');
    const enterprise = new Uint8Array(28);
    enterprise[0] = 0x60;
    expect(() => bech32AddressOf(enterprise)).toThrow('must be 29 bytes');
  });

  it('rejects an empty address', () => {
    expect(() => bech32AddressOf(new Uint8Array())).toThrow('empty');
  });
});

describe('lovelaceOf', () => {
  it('reads an int amount', () => {
    expect(lovelaceOf(coin(5_000_000n))).toBe(5_000_000n);
  });

  it('reads a big-uint amount', () => {
    const big = new cardano.BigInt({
      bigInt: { case: 'bigUInt', value: Uint8Array.from([0x01, 0x00]) },
    });
    expect(lovelaceOf(big)).toBe(256n);
  });

  it('rejects an absent or negative amount', () => {
    expect(() => lovelaceOf(undefined)).toThrow('has no amount');
    expect(() => lovelaceOf(coin(-1n))).toThrow('negative');
    const negative = new cardano.BigInt({
      bigInt: { case: 'bigNInt', value: Uint8Array.from([0x01]) },
    });
    expect(() => lovelaceOf(negative)).toThrow('negative');
  });
});

describe('createDolosSource', () => {
  it('builds a source with the four calls', () => {
    const source = createDolosSource({ uri: 'http://127.0.0.1:50051' });
    expect(typeof source.readTx).toBe('function');
    expect(typeof source.readGenesis).toBe('function');
    expect(typeof source.readTip).toBe('function');
    expect(typeof source.fetchBlock).toBe('function');
  });
});
