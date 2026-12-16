// Unit tests for the cardano@1 client (`@txpipe/thoth-cardano/client`): one read, one
// derived proposal, a threshold of vetted attestations, and the failure paths,
// for the output variant and then for the mint and burn variants.

import type { KeyPair } from '@txpipe/thoth-attestor';
import { descriptorOf } from '@txpipe/thoth-attestor';
import {
  type BurnPolicy,
  CARDANO_LIMITS,
  type CardanoDefinition,
  deriveCardanoClaim,
  type MintLocator,
  type MintObservation,
  type MintPolicy,
  type OutputPolicy,
} from '@txpipe/thoth-cardano';
import { cardanoAttestor } from '@txpipe/thoth-cardano/attestor';
import {
  type CardanoAttestationInput,
  type CardanoAttestment,
  type CardanoCollectOptions,
  CardanoThresholdError,
  cardanoClient,
} from '@txpipe/thoth-cardano/client';
import type { AttestationVerifier, AttestorTransport, TrustedSet } from '@txpipe/thoth-client';
import { buildTrustedSet } from '@txpipe/thoth-client';
import type { Attestation } from '@txpipe/thoth-core';
import type { FlatMessage } from '@txpipe/thoth-core/claim';
import { describe, expect, it } from 'vitest';
import {
  ANY_NAME_MINT_POLICY,
  BURN_OBSERVATION,
  BURN_POLICY,
  LOCATOR as MINT_LOCATOR,
  MINT_OBSERVATION,
  MINT_POLICY,
  OTHER_ASSET_NAME,
  OTHER_POLICY_ID,
} from '../mint/fixtures.js';
import { APP_ID, HOLDER, LOCATOR, OBSERVATION, POLICY } from '../output/fixtures.js';

type FakePublicKey = { readonly id: string };
type FakeSignature = string;
type FakeAttestor = ReturnType<typeof makeAttestor>;

const keyPair = (id: string): KeyPair<FakePublicKey, FakeSignature, FlatMessage> => ({
  publicKey: { id },
  signer: { sign: (message) => `sig:${message.length}` },
});

const makeAttestor = (id: string, observation: typeof OBSERVATION = OBSERVATION) =>
  cardanoAttestor({ id, keyPair: keyPair(id), reader: { output: () => observation } });

const trustedOf = (attestors: FakeAttestor[]): TrustedSet<CardanoDefinition, FakePublicKey> =>
  buildTrustedSet({
    registrySize: 3,
    attestors: attestors.map((attestor, registryIndex) => ({
      attestor: descriptorOf(attestor),
      registryIndex,
    })),
  });

const transportFor = (
  attestors: FakeAttestor[],
): AttestorTransport<CardanoDefinition, FakePublicKey, FakeSignature> => ({
  request: (descriptor, input) => {
    const attestor = attestors.find((candidate) => candidate.id === descriptor.id);
    if (!attestor) {
      throw new Error(`unknown attestor ${descriptor.id}`);
    }
    return attestor.attest(input as CardanoAttestationInput);
  },
});

const verifier = (
  rejected: readonly string[] = [],
): AttestationVerifier<FakePublicKey, FakeSignature> => ({
  verify: (key, message, signature) =>
    !rejected.includes(key.id) && signature === `sig:${message.length}`,
});

const expectedClaim = deriveCardanoClaim({
  policy: POLICY,
  observation: OBSERVATION,
  appId: APP_ID,
  holder: HOLDER,
  valueSlots: 5,
  byteSlots: 1,
});

const options = (overrides: Partial<CardanoCollectOptions> = {}) => ({
  holder: HOLDER,
  expiresAt: Date.now() + 60_000,
  threshold: 2,
  attestorTimeoutMs: 5_000,
  ...overrides,
});

const clientFor = (
  attestors: FakeAttestor[],
  parts: {
    transport?: AttestorTransport<CardanoDefinition, FakePublicKey, FakeSignature>;
    verifier?: AttestationVerifier<FakePublicKey, FakeSignature>;
    read?: () => typeof OBSERVATION | Promise<typeof OBSERVATION>;
  } = {},
) =>
  cardanoClient.init({
    trusted: trustedOf(attestors),
    transport: parts.transport ?? transportFor(attestors),
    verifier: parts.verifier ?? verifier(),
    policy: POLICY,
    appId: APP_ID,
    valueSlots: 5,
    byteSlots: 1,
    read: parts.read ?? (() => OBSERVATION),
  });

const collectedSlots = (attestment: CardanoAttestment<FakePublicKey, FakeSignature>) =>
  attestment.collected.map((entry) => entry.registryIndex);

describe('cardanoClient', () => {
  it('collects a threshold of attestations over the derived claim', async () => {
    const attestors = [makeAttestor('attestor-0'), makeAttestor('attestor-1')];
    const attestment = await clientFor(attestors).collect(LOCATOR, options());

    expect(attestment.claim).toEqual(expectedClaim);
    expect(attestment.claim.appId).toEqual(APP_ID);
    expect(attestment.claim.holder).toEqual(HOLDER);
    expect(collectedSlots(attestment)).toEqual([0, 1]);
    expect(attestment.failures).toEqual([]);
  });

  it('rejects the whole collection when the threshold is not met', async () => {
    const attestors = [makeAttestor('attestor-0'), makeAttestor('attestor-1')];
    const transport = transportFor(attestors);
    const oneDown: AttestorTransport<CardanoDefinition, FakePublicKey, FakeSignature> = {
      request: (descriptor, input) => {
        if (descriptor.id === 'attestor-1') {
          throw new Error('attestor down');
        }
        return transport.request(descriptor, input);
      },
    };

    const error = await clientFor(attestors, { transport: oneDown })
      .collect(LOCATOR, options())
      .catch((failure: unknown) => failure);

    expect(error).toBeInstanceOf(CardanoThresholdError);
    expect(error).toMatchObject({
      reason: 'threshold',
      failures: [{ registryIndex: 1, reason: 'attestation' }],
    });
  });

  it('recovers from a timed-out attestor to meet the threshold', async () => {
    const attestors = [makeAttestor('attestor-0'), makeAttestor('attestor-1')];
    const transport = transportFor(attestors);
    const slow: AttestorTransport<CardanoDefinition, FakePublicKey, FakeSignature> = {
      request: (descriptor, input) =>
        descriptor.id === 'attestor-0'
          ? new Promise<Attestation<typeof expectedClaim, FakePublicKey, FakeSignature>>(() => {})
          : transport.request(descriptor, input),
    };

    const attestment = await clientFor(attestors, { transport: slow }).collect(
      LOCATOR,
      options({ threshold: 1, attestorTimeoutMs: 10, attestorIds: ['attestor-0', 'attestor-1'] }),
    );

    expect(collectedSlots(attestment)).toEqual([1]);
    expect(attestment.failures).toEqual([{ registryIndex: 0, reason: 'timeout' }]);
  });

  it('returns at the threshold without waiting for the remaining candidates', async () => {
    const attestors = [
      makeAttestor('attestor-0'),
      makeAttestor('attestor-1'),
      makeAttestor('attestor-2'),
    ];
    const transport = transportFor(attestors);
    const slow: AttestorTransport<CardanoDefinition, FakePublicKey, FakeSignature> = {
      request: (descriptor, input) =>
        descriptor.id === 'attestor-2'
          ? new Promise<Attestation<typeof expectedClaim, FakePublicKey, FakeSignature>>(() => {})
          : transport.request(descriptor, input),
    };

    const attestment = await clientFor(attestors, { transport: slow }).collect(
      LOCATOR,
      options({ threshold: 1, attestorTimeoutMs: 5_000 }),
    );

    expect(collectedSlots(attestment)).toEqual([0]);
    expect(attestment.failures).toEqual([]);
  });

  it('drops an attestor that signs another claim', async () => {
    const attestors = [makeAttestor('attestor-0'), makeAttestor('attestor-1')];
    const transport = transportFor(attestors);
    const tampered: AttestorTransport<CardanoDefinition, FakePublicKey, FakeSignature> = {
      request: async (descriptor, input) => {
        const attestation = await transport.request(descriptor, input);
        if (descriptor.id !== 'attestor-1') {
          return attestation;
        }
        return {
          ...attestation,
          claim: {
            ...attestation.claim,
            values: attestation.claim.values.map((value, index) =>
              index === 0 ? value + 1n : value,
            ),
          },
        };
      },
    };

    const attestment = await clientFor(attestors, { transport: tampered }).collect(
      LOCATOR,
      options({ threshold: 1, attestorIds: ['attestor-1', 'attestor-0'] }),
    );

    expect(collectedSlots(attestment)).toEqual([0]);
    expect(attestment.failures).toEqual([{ registryIndex: 1, reason: 'attestation' }]);
  });

  it('drops an attestor whose read derives another claim', async () => {
    // A fork: attestor 1 saw the event in another block, so its subject differs.
    const forked = {
      ...OBSERVATION,
      block: { ...OBSERVATION.block, hash: 'ef'.repeat(32) },
    };
    const attestors = [makeAttestor('attestor-0'), makeAttestor('attestor-1', forked)];

    const error = await clientFor(attestors)
      .collect(LOCATOR, options())
      .catch((failure: unknown) => failure);

    expect(error).toBeInstanceOf(CardanoThresholdError);
    expect(error).toMatchObject({
      reason: 'threshold',
      failures: [{ registryIndex: 1, reason: 'attestation' }],
    });
  });

  it('drops an attestor whose signature does not verify', async () => {
    const attestors = [makeAttestor('attestor-0'), makeAttestor('attestor-1')];
    const attestment = await clientFor(attestors, {
      verifier: verifier(['attestor-1']),
    }).collect(LOCATOR, options({ threshold: 1, attestorIds: ['attestor-1', 'attestor-0'] }));

    expect(collectedSlots(attestment)).toEqual([0]);
    expect(attestment.failures).toEqual([{ registryIndex: 1, reason: 'attestation' }]);
  });

  it('rejects invalid options with a safe reason', async () => {
    const attestors = [makeAttestor('attestor-0'), makeAttestor('attestor-1')];
    const client = clientFor(attestors);

    for (const invalid of [
      options({ threshold: 3 }),
      options({ attestorTimeoutMs: 0 }),
      options({ attestorIds: ['missing'] }),
    ]) {
      const error = await client.collect(LOCATOR, invalid).catch((failure: unknown) => failure);
      expect(error).toBeInstanceOf(CardanoThresholdError);
      expect(error).toMatchObject({ reason: 'invalid-options' });
    }
  });

  it('rejects an expired collection', async () => {
    const attestors = [makeAttestor('attestor-0'), makeAttestor('attestor-1')];
    const error = await clientFor(attestors)
      .collect(LOCATOR, options({ expiresAt: Date.now() - 1 }))
      .catch((failure: unknown) => failure);

    expect(error).toBeInstanceOf(CardanoThresholdError);
    expect(error).toMatchObject({ reason: 'expired' });
  });

  it('rejects as expired when its own read outlives the deadline', async () => {
    const attestors = [makeAttestor('attestor-0'), makeAttestor('attestor-1')];
    const client = clientFor(attestors, { read: () => new Promise(() => {}) });

    const error = await client
      .collect(LOCATOR, options({ expiresAt: Date.now() + 50 }))
      .catch((failure: unknown) => failure);

    expect(error).toBeInstanceOf(CardanoThresholdError);
    expect(error).toMatchObject({ reason: 'expired' });
  });

  it('does not hide a failed read behind a threshold error', async () => {
    const attestors = [makeAttestor('attestor-0'), makeAttestor('attestor-1')];
    const client = clientFor(attestors, {
      read: () => {
        throw new Error('read failed');
      },
    });

    await expect(client.collect(LOCATOR, options())).rejects.toThrow('read failed');
  });

  it('rejects its own read that is not at the policy address', async () => {
    const attestors = [makeAttestor('attestor-0')];
    const client = clientFor(attestors, {
      read: () => ({
        ...OBSERVATION,
        output: { ...OBSERVATION.output, address: `addr_test1${'p'.repeat(53)}` },
      }),
    });

    await expect(client.collect(LOCATOR, options({ threshold: 1 }))).rejects.toThrow(
      'is not the policy address',
    );
  });

  it('rejects at init a policy whose slots do not fit the claim size', () => {
    expect(() =>
      cardanoClient.init({
        trusted: trustedOf([makeAttestor('attestor-0')]),
        transport: transportFor([makeAttestor('attestor-0')]),
        verifier: verifier(),
        policy: POLICY,
        appId: APP_ID,
        valueSlots: 2,
        byteSlots: 0,
        read: () => OBSERVATION,
      }),
    ).toThrow("outside the claim's 2 slots");
  });

  it('rejects a byte slot count above the limit at init', () => {
    expect(() =>
      cardanoClient.init({
        trusted: trustedOf([makeAttestor('attestor-0')]),
        transport: transportFor([makeAttestor('attestor-0')]),
        verifier: verifier(),
        policy: POLICY,
        appId: APP_ID,
        valueSlots: 5,
        byteSlots: CARDANO_LIMITS.byteSlots + 1,
        read: () => OBSERVATION,
      }),
    ).toThrow();
  });

  it('rejects a value slot count above the limit at init', () => {
    const numericOnly: OutputPolicy = { ...POLICY, slots: [{ slot: 0, name: 'lovelace' }] };
    expect(() =>
      cardanoClient.init({
        trusted: trustedOf([makeAttestor('attestor-0')]),
        transport: transportFor([makeAttestor('attestor-0')]),
        verifier: verifier(),
        policy: numericOnly,
        appId: APP_ID,
        valueSlots: CARDANO_LIMITS.valueSlots + 1,
        byteSlots: 0,
        read: () => OBSERVATION,
      }),
    ).toThrow();
  });

  it('validates the locator before reading', async () => {
    let reads = 0;
    const client = clientFor([makeAttestor('attestor-0')], {
      read: () => {
        reads += 1;
        return OBSERVATION;
      },
    });

    await expect(
      client.collect(
        { ...LOCATOR, txHash: LOCATOR.txHash.toUpperCase() },
        options({ threshold: 1 }),
      ),
    ).rejects.toThrow('64 lowercase hex');
    expect(reads).toBe(0);
  });
});

/** An attestor with a reader for each variant; its mint reader returns `observation`. */
const makeMintAttestor = (id: string, observation: MintObservation = MINT_OBSERVATION) =>
  cardanoAttestor({
    id,
    keyPair: keyPair(id),
    reader: { output: () => OBSERVATION, mint: () => observation },
  });

/** A transport over `attestors` that counts the requests it carries. */
const countingTransportFor = (attestors: FakeAttestor[]) => {
  const inner = transportFor(attestors);
  const counter = { requests: 0 };
  const transport: AttestorTransport<CardanoDefinition, FakePublicKey, FakeSignature> = {
    request: (descriptor, input) => {
      counter.requests += 1;
      return inner.request(descriptor, input);
    },
  };
  return { transport, counter };
};

/** The client parts every mint and burn client below shares: V=4 and W=2. */
const mintPartsFor = (
  attestors: FakeAttestor[],
  transport: AttestorTransport<CardanoDefinition, FakePublicKey, FakeSignature> = transportFor(
    attestors,
  ),
) => ({
  trusted: trustedOf(attestors),
  transport,
  verifier: verifier(),
  appId: APP_ID,
  valueSlots: 4,
  byteSlots: 2,
});

const mintClaimFor = (policy: MintPolicy | BurnPolicy, observation: MintObservation) =>
  deriveCardanoClaim({
    policy,
    observation,
    appId: APP_ID,
    holder: HOLDER,
    valueSlots: 4,
    byteSlots: 2,
  });

/** The mint observation for another asset. */
const mintOf = (asset: { policyId?: string; assetName?: string }): MintObservation => ({
  ...MINT_OBSERVATION,
  mint: { ...MINT_OBSERVATION.mint, ...asset },
});

describe('cardanoClient, mint and burn', () => {
  it('collects a threshold of attestations over the derived mint claim', async () => {
    const attestors = [makeMintAttestor('attestor-0'), makeMintAttestor('attestor-1')];
    const reads: MintLocator[] = [];
    const client = cardanoClient.init({
      ...mintPartsFor(attestors),
      policy: MINT_POLICY,
      read: (locator) => {
        reads.push(locator);
        return MINT_OBSERVATION;
      },
    });

    const attestment = await client.collect(MINT_LOCATOR, options());

    expect(attestment.claim).toEqual(mintClaimFor(MINT_POLICY, MINT_OBSERVATION));
    expect(attestment.claim.values).toEqual([1_700_000_000n, 123_456n, 1000n, 700n]);
    expect(attestment.claim.appId).toEqual(APP_ID);
    expect(attestment.claim.holder).toEqual(HOLDER);
    expect(collectedSlots(attestment)).toEqual([0, 1]);
    expect(attestment.failures).toEqual([]);
    expect(reads).toEqual([MINT_LOCATOR]);
  });

  it('collects a threshold of attestations over the derived burn claim', async () => {
    const attestors = [
      makeMintAttestor('attestor-0', BURN_OBSERVATION),
      makeMintAttestor('attestor-1', BURN_OBSERVATION),
    ];
    const reads: MintLocator[] = [];
    const client = cardanoClient.init({
      ...mintPartsFor(attestors),
      policy: BURN_POLICY,
      read: async (locator) => {
        reads.push(locator);
        return BURN_OBSERVATION;
      },
    });

    const attestment = await client.collect(MINT_LOCATOR, options());

    expect(attestment.claim).toEqual(mintClaimFor(BURN_POLICY, BURN_OBSERVATION));
    expect(attestment.claim.values).toEqual([1_700_000_000n, 123_456n, 1000n, 700n]);
    expect(collectedSlots(attestment)).toEqual([0, 1]);
    expect(attestment.failures).toEqual([]);
    expect(reads).toEqual([MINT_LOCATOR]);
  });

  it('collects for the asset the locator names when the policy pins no asset name', async () => {
    const observation = mintOf({ assetName: '' });
    const locator: MintLocator = { ...MINT_LOCATOR, assetName: '' };
    const attestors = [
      makeMintAttestor('attestor-0', observation),
      makeMintAttestor('attestor-1', observation),
    ];
    const client = cardanoClient.init({
      ...mintPartsFor(attestors),
      policy: ANY_NAME_MINT_POLICY,
      read: () => observation,
    });

    const attestment = await client.collect(locator, options());

    expect(attestment.claim).toEqual(mintClaimFor(ANY_NAME_MINT_POLICY, observation));
    expect(collectedSlots(attestment)).toEqual([0, 1]);
  });

  it('gives a mint and a burn of one event different claims', async () => {
    const mintAttestors = [makeMintAttestor('attestor-0')];
    const burnAttestors = [makeMintAttestor('attestor-0', BURN_OBSERVATION)];
    const mint = await cardanoClient
      .init({ ...mintPartsFor(mintAttestors), policy: MINT_POLICY, read: () => MINT_OBSERVATION })
      .collect(MINT_LOCATOR, options({ threshold: 1 }));
    const burn = await cardanoClient
      .init({ ...mintPartsFor(burnAttestors), policy: BURN_POLICY, read: () => BURN_OBSERVATION })
      .collect(MINT_LOCATOR, options({ threshold: 1 }));

    expect(burn.claim.policyHash).not.toEqual(mint.claim.policyHash);
    expect(burn.claim.salt).not.toEqual(mint.claim.salt);
    expect(burn.claim.subjectHash).toEqual(mint.claim.subjectHash);
  });

  it('rejects its own read of a burn under a mint policy before asking any attestor', async () => {
    const attestors = [makeMintAttestor('attestor-0', BURN_OBSERVATION)];
    const { transport, counter } = countingTransportFor(attestors);
    const client = cardanoClient.init({
      ...mintPartsFor(attestors, transport),
      policy: MINT_POLICY,
      read: () => BURN_OBSERVATION,
    });

    await expect(client.collect(MINT_LOCATOR, options({ threshold: 1 }))).rejects.toThrow(
      'not a mint',
    );
    expect(counter.requests).toBe(0);
  });

  it('rejects its own read of a mint under a burn policy before asking any attestor', async () => {
    const attestors = [makeMintAttestor('attestor-0')];
    const { transport, counter } = countingTransportFor(attestors);
    const client = cardanoClient.init({
      ...mintPartsFor(attestors, transport),
      policy: BURN_POLICY,
      read: () => MINT_OBSERVATION,
    });

    await expect(client.collect(MINT_LOCATOR, options({ threshold: 1 }))).rejects.toThrow(
      'not a burn',
    );
    expect(counter.requests).toBe(0);
  });

  it('rejects its own read of another asset than the locator names', async () => {
    const observation = mintOf({ assetName: OTHER_ASSET_NAME });
    const attestors = [makeMintAttestor('attestor-0', observation)];
    const { transport, counter } = countingTransportFor(attestors);
    const client = cardanoClient.init({
      ...mintPartsFor(attestors, transport),
      policy: ANY_NAME_MINT_POLICY,
      read: () => observation,
    });

    await expect(client.collect(MINT_LOCATOR, options({ threshold: 1 }))).rejects.toThrow(
      'assetName does not match the locator',
    );
    expect(counter.requests).toBe(0);
  });

  it('rejects a locator for an asset the policy does not cover', async () => {
    for (const asset of [{ policyId: OTHER_POLICY_ID }, { assetName: OTHER_ASSET_NAME }]) {
      const observation = mintOf(asset);
      const attestors = [makeMintAttestor('attestor-0', observation)];
      const { transport, counter } = countingTransportFor(attestors);
      const client = cardanoClient.init({
        ...mintPartsFor(attestors, transport),
        policy: MINT_POLICY,
        read: () => observation,
      });

      await expect(
        client.collect({ ...MINT_LOCATOR, ...asset }, options({ threshold: 1 })),
      ).rejects.toThrow('not the policy asset');
      expect(counter.requests).toBe(0);
    }
  });

  it('rejects an output locator on a mint client before reading', async () => {
    const attestors = [makeMintAttestor('attestor-0')];
    const { transport, counter } = countingTransportFor(attestors);
    let reads = 0;
    const client = cardanoClient.init({
      ...mintPartsFor(attestors, transport),
      policy: MINT_POLICY,
      read: () => {
        reads += 1;
        return MINT_OBSERVATION;
      },
    });

    // @ts-expect-error a mint client collects a mint locator, not an output locator
    const pending = client.collect(LOCATOR, options({ threshold: 1 }));

    await expect(pending).rejects.toThrow();
    expect(reads).toBe(0);
    expect(counter.requests).toBe(0);
  });

  it('rejects a mint locator on an output client before reading', async () => {
    const attestors = [makeMintAttestor('attestor-0')];
    const { transport, counter } = countingTransportFor(attestors);
    let reads = 0;
    const client = clientFor(attestors, {
      transport,
      read: () => {
        reads += 1;
        return OBSERVATION;
      },
    });

    // @ts-expect-error an output client collects an output locator, not a mint locator
    const pending = client.collect(MINT_LOCATOR, options({ threshold: 1 }));

    await expect(pending).rejects.toThrow();
    expect(reads).toBe(0);
    expect(counter.requests).toBe(0);
  });

  it('rejects its own read of an output on a mint client before asking any attestor', async () => {
    const attestors = [makeMintAttestor('attestor-0')];
    const { transport, counter } = countingTransportFor(attestors);
    const client = cardanoClient.init({
      ...mintPartsFor(attestors, transport),
      policy: MINT_POLICY,
      read: (() => OBSERVATION) as never,
    });

    await expect(client.collect(MINT_LOCATOR, options({ threshold: 1 }))).rejects.toThrow();
    expect(counter.requests).toBe(0);
  });

  it('validates the mint locator before reading', async () => {
    let reads = 0;
    const client = cardanoClient.init({
      ...mintPartsFor([makeMintAttestor('attestor-0')]),
      policy: MINT_POLICY,
      read: () => {
        reads += 1;
        return MINT_OBSERVATION;
      },
    });

    for (const locator of [
      { ...MINT_LOCATOR, txHash: MINT_LOCATOR.txHash.toUpperCase() },
      { ...MINT_LOCATOR, policyId: MINT_LOCATOR.policyId.slice(2) },
      { ...MINT_LOCATOR, assetName: 'cdc' },
    ]) {
      await expect(client.collect(locator, options({ threshold: 1 }))).rejects.toThrow();
    }
    expect(reads).toBe(0);
  });

  it('leaves the confirmation depth to the attestors', async () => {
    // The client's own read sees the block at the tip; the attestors see it deep enough.
    const attestors = [makeMintAttestor('attestor-0'), makeMintAttestor('attestor-1')];
    const atTip: MintObservation = {
      ...MINT_OBSERVATION,
      tipBlockNumber: MINT_OBSERVATION.block.blockNumber,
    };
    const client = cardanoClient.init({
      ...mintPartsFor(attestors),
      policy: MINT_POLICY,
      read: () => atTip,
    });

    const attestment = await client.collect(MINT_LOCATOR, options());

    expect(attestment.claim).toEqual(mintClaimFor(MINT_POLICY, MINT_OBSERVATION));
    expect(collectedSlots(attestment)).toEqual([0, 1]);
  });

  it('drops an attestor whose read is not deep enough', async () => {
    const shallow: MintObservation = { ...MINT_OBSERVATION, tipBlockNumber: 1002 };
    const attestors = [makeMintAttestor('attestor-0'), makeMintAttestor('attestor-1', shallow)];
    const client = cardanoClient.init({
      ...mintPartsFor(attestors),
      policy: MINT_POLICY,
      read: () => MINT_OBSERVATION,
    });

    const error = await client
      .collect(MINT_LOCATOR, options())
      .catch((failure: unknown) => failure);

    expect(error).toBeInstanceOf(CardanoThresholdError);
    expect(error).toMatchObject({
      reason: 'threshold',
      failures: [{ registryIndex: 1, reason: 'attestation' }],
    });
  });

  it('drops an attestor that read a burn where the client read a mint', async () => {
    const attestors = [
      makeMintAttestor('attestor-0'),
      makeMintAttestor('attestor-1', BURN_OBSERVATION),
    ];
    const client = cardanoClient.init({
      ...mintPartsFor(attestors),
      policy: MINT_POLICY,
      read: () => MINT_OBSERVATION,
    });

    const attestment = await client.collect(
      MINT_LOCATOR,
      options({ threshold: 1, attestorIds: ['attestor-1', 'attestor-0'] }),
    );

    expect(collectedSlots(attestment)).toEqual([0]);
    expect(attestment.failures).toEqual([{ registryIndex: 1, reason: 'attestation' }]);
  });

  it('drops an attestor that has no mint reader', async () => {
    const attestors = [makeMintAttestor('attestor-0'), makeAttestor('attestor-1')];
    const client = cardanoClient.init({
      ...mintPartsFor(attestors),
      policy: MINT_POLICY,
      read: () => MINT_OBSERVATION,
    });

    const error = await client
      .collect(MINT_LOCATOR, options())
      .catch((failure: unknown) => failure);

    expect(error).toBeInstanceOf(CardanoThresholdError);
    expect(error).toMatchObject({
      reason: 'threshold',
      failures: [{ registryIndex: 1, reason: 'attestation' }],
    });
  });

  it('rejects at init a mint policy whose slots do not fit the claim size', () => {
    const attestors = [makeMintAttestor('attestor-0')];
    expect(() =>
      cardanoClient.init({
        ...mintPartsFor(attestors),
        valueSlots: 2,
        byteSlots: 0,
        policy: MINT_POLICY,
        read: () => MINT_OBSERVATION,
      }),
    ).toThrow("outside the claim's 2 slots");
  });

  it('rejects at init a mint policy that measures a burn fact', () => {
    const attestors = [makeMintAttestor('attestor-0')];
    expect(() =>
      cardanoClient.init({
        ...mintPartsFor(attestors),
        policy: { ...MINT_POLICY, slots: [{ slot: 0, name: 'burned' }] } as never,
        read: (() => MINT_OBSERVATION) as never,
      }),
    ).toThrow();
  });
});
