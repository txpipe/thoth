// The cardano@1 law: the schemas and checks every cardano@1 attestor runs, with
// no key material. Paired with a key by `cardanoAttestor` in `./index.js`.

import { defineAttestor } from '@txpipe/thoth-attestor';
import type { Claim, FlatMessage } from '@txpipe/thoth-core/claim';
import { claimToMessage } from '@txpipe/thoth-core/claim';
import {
  CARDANO_LAW,
  type CardanoDefinition,
  cardanoClaimSchema,
  cardanoEvidenceSchema,
  cardanoPolicySchema,
} from '../index.js';
import { verifyMintObservation } from '../mint/verify.js';
import { verifyOutputObservation } from '../output/verify.js';
import {
  isMintEvidence,
  isMintObservation,
  isOutputEvidence,
  isOutputObservation,
} from '../verify.js';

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
          const { observation } = input.evidence;
          if (observation === undefined) {
            throw new Error('observation missing');
          }
          if (!isOutputObservation(observation)) {
            throw new Error('observation does not match the output policy');
          }
          verifyOutputObservation({
            policy: input.policy,
            evidence: { ...input.evidence, observation },
            claim: input.claim,
          });
          return;
        }
        case 'mint':
        case 'burn': {
          if (!isMintEvidence(input.evidence)) {
            throw new Error(`evidence does not match the ${input.policy.kind} policy`);
          }
          const { observation } = input.evidence;
          if (observation === undefined) {
            throw new Error('observation missing');
          }
          if (!isMintObservation(observation)) {
            throw new Error(`observation does not match the ${input.policy.kind} policy`);
          }
          verifyMintObservation({
            policy: input.policy,
            evidence: { ...input.evidence, observation },
            claim: input.claim,
          });
          return;
        }
        default: {
          const _exhaustive: never = input.policy;
          throw new Error(
            `unsupported cardano policy kind: ${String((_exhaustive as { kind?: unknown })?.kind)}`,
          );
        }
      }
    },
    message: (claim: Claim<number, number>): FlatMessage => claimToMessage(claim),
  });
