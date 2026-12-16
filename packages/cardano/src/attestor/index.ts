// The cardano@1 attestor instance: the law paired with an operator's key and
// per-variant Cardano readers.

import type { Attestor, KeyPair } from '@txpipe/thoth-attestor';
import { buildAttestor } from '@txpipe/thoth-attestor';
import type { FlatMessage } from '@txpipe/thoth-core/claim';
import {
  type CardanoDefinition,
  cardanoMintEvidenceSchema,
  cardanoMintObservationSchema,
  cardanoOutputEvidenceSchema,
  cardanoOutputObservationSchema,
  deriveCardanoClaim,
  type MintLocator,
  type MintObservation,
  type OutputLocator,
  type OutputObservation,
} from '../index.js';
import { createCardanoDefinition } from './law.js';

export type { CardanoDefinition };
export { createCardanoDefinition };

/**
 * Per-variant chain reader for {@link cardanoAttestor}. Operators configure
 * one or both methods; requests for an unconfigured variant fail closed before
 * reading.
 */
export interface CardanoReader {
  /** Read an output event from the operator's own Cardano endpoint. */
  output?: (locator: OutputLocator) => OutputObservation | Promise<OutputObservation>;
  /** Read a mint or burn event from the operator's own Cardano endpoint. */
  mint?: (locator: MintLocator) => MintObservation | Promise<MintObservation>;
}

/**
 * Build a deployable cardano@1 attestor.
 *
 * `reader` holds the operator's own Cardano endpoint queries, keyed by event
 * shape (`output` for `output` policies; `mint` for `mint` and `burn`
 * policies). Each method receives the client's locator and must return the
 * event and the block that contains it; the attestor derives every field that
 * describes the event from that read. Only the app id, holder and slot counts
 * come from the proposal.
 *
 * The returned `attest` throws to reject a policy, evidence or claim that does
 * not match the observation, an unconfigured variant, or a read that does not
 * match its schema.
 *
 * @throws if `reader` provides no reader method.
 *
 * @example
 * ```ts
 * import { cardanoAttestor } from '@txpipe/thoth-cardano/attestor';
 * import { createDolosReader, createDolosSource } from '@txpipe/thoth-cardano/dolos';
 *
 * const source = createDolosSource({ uri: 'http://localhost:50051' });
 * const attestor = cardanoAttestor({
 *   id: 'cardano-preview-1',
 *   keyPair, // the attestor's signing key
 *   reader: createDolosReader(source),
 * });
 * ```
 */
export function cardanoAttestor<PK, S>(parts: {
  id: string;
  keyPair: KeyPair<PK, S, FlatMessage>;
  /** Read events from the operator's own Cardano endpoint, keyed by variant. */
  reader: CardanoReader;
}): Attestor<CardanoDefinition, PK, S> {
  const { id, keyPair, reader } = parts;
  if (reader.output === undefined && reader.mint === undefined) {
    throw new Error('cardanoAttestor requires at least one reader method');
  }
  const definition = createCardanoDefinition();
  const publicKey = keyPair.publicKey;
  return buildAttestor({
    id,
    definition,
    keyPair,
    attest: async (definition, signer, input) => {
      const policy = definition.policy.parse(input.policy);
      const proposed = definition.claim.parse(input.claim);

      let claim: ReturnType<typeof deriveCardanoClaim>;
      switch (policy.kind) {
        case 'output': {
          const locator = cardanoOutputEvidenceSchema.parse(input.evidence);
          const readOutput = reader.output;
          if (readOutput === undefined) {
            throw new Error('no output reader configured for this attestor');
          }
          const observation = cardanoOutputObservationSchema.parse(await readOutput(locator));
          // The evidence schema parses only the client's locator; the observation
          // comes from this attestor's own read, so verify receives both.
          definition.verify({ policy, evidence: { ...locator, observation }, claim: proposed });
          claim = deriveCardanoClaim({
            policy,
            observation,
            appId: proposed.appId,
            holder: proposed.holder,
            valueSlots: proposed.values.length,
            byteSlots: proposed.byteValues.length,
          });
          break;
        }
        case 'mint':
        case 'burn': {
          const locator = cardanoMintEvidenceSchema.parse(input.evidence);
          const readMint = reader.mint;
          if (readMint === undefined) {
            throw new Error(`no mint reader configured for ${policy.kind} policies`);
          }
          const observation = cardanoMintObservationSchema.parse(await readMint(locator));
          definition.verify({ policy, evidence: { ...locator, observation }, claim: proposed });
          claim = deriveCardanoClaim({
            policy,
            observation,
            appId: proposed.appId,
            holder: proposed.holder,
            valueSlots: proposed.values.length,
            byteSlots: proposed.byteValues.length,
          });
          break;
        }
      }

      const message = definition.message(claim);
      const signature = await signer.sign(message);
      return { claim, message, publicKey, signature };
    },
  });
}
