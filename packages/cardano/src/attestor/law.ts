// The cardano@1 law: the schemas and checks every cardano@1 attestor runs, with
// no key material. Paired with a key by `cardanoAttestor` in `./index.js`.

import { defineAttestor } from '@txpipe/thoth-attestor';
import type { Claim, FlatMessage } from '@txpipe/thoth-core/claim';
import { claimToMessage } from '@txpipe/thoth-core/claim';
import {
  CARDANO_LAW,
  type CardanoDefinition,
  type CardanoObservedEvidence,
  cardanoClaimSchema,
  cardanoEvidenceSchema,
  cardanoPolicySchema,
  type MintObservation,
  type MintObservedEvidence,
  type OutputObservation,
  type OutputObservedEvidence,
} from '../index.js';
import { verifyMintObservation } from '../mint/verify.js';
import { verifyOutputObservation } from '../output/verify.js';

const isOutputEvidence = (evidence: CardanoObservedEvidence): evidence is OutputObservedEvidence =>
  'outputIndex' in evidence && !('policyId' in evidence) && !('assetName' in evidence);

const isMintEvidence = (evidence: CardanoObservedEvidence): evidence is MintObservedEvidence =>
  'policyId' in evidence && 'assetName' in evidence && !('outputIndex' in evidence);

const isOutputObservation = (observation: unknown): observation is OutputObservation =>
  typeof observation === 'object' &&
  observation !== null &&
  'output' in observation &&
  !('mint' in observation);

const isMintObservation = (observation: unknown): observation is MintObservation =>
  typeof observation === 'object' &&
  observation !== null &&
  'mint' in observation &&
  !('output' in observation);

/**
 * Create the cardano@1 law: the policy union, the evidence schema, variant
 * verification dispatch, the claim schema, and `claimToMessage`.
 */
export const createCardanoDefinition = (): CardanoDefinition =>
  defineAttestor({
    kind: CARDANO_LAW,
    policy: cardanoPolicySchema,
    evidence: cardanoEvidenceSchema,
    claim: cardanoClaimSchema,
    verify: (input) => {
      switch (input.policy.kind) {
        case 'output': {
          if (!isOutputEvidence(input.evidence)) {
            throw new Error('evidence does not match the output policy');
          }
          if (input.evidence.observation === undefined) {
            throw new Error('observation missing');
          }
          if (!isOutputObservation(input.evidence.observation)) {
            throw new Error('observation does not match the output policy');
          }
          verifyOutputObservation({
            policy: input.policy,
            evidence: input.evidence,
            claim: input.claim,
          });
          return;
        }
        case 'mint':
        case 'burn': {
          if (!isMintEvidence(input.evidence)) {
            throw new Error(`evidence does not match the ${input.policy.kind} policy`);
          }
          if (input.evidence.observation === undefined) {
            throw new Error('observation missing');
          }
          if (!isMintObservation(input.evidence.observation)) {
            throw new Error(`observation does not match the ${input.policy.kind} policy`);
          }
          verifyMintObservation({
            policy: input.policy,
            evidence: input.evidence,
            claim: input.claim,
          });
          return;
        }
      }
    },
    message: (claim: Claim<number, number>): FlatMessage => claimToMessage(claim),
  });
