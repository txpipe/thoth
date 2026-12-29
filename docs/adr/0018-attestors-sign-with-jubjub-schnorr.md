# Attestors sign with Jubjub Schnorr, and a second scheme is a sibling module

Status: accepted

Attestors sign the flat claim with Jubjub Schnorr. `attestation.compact` defines
the seven-field message and `attestor_registry.compact` checks each of the N
signatures against its slot's key. The contract's keys are the ones
`initRegistry` was given, so a signature means only what the key it is checked
against means: the app elects attestors, and each attestor elects its witness.

The first question is whether the contract should verify the zkFetch witness's
signature itself. The witness signs with secp256k1 ECDSA over an EIP-191
digest, and the toolchain offers, since ledger-9, in-circuit ECDSA over
secp256k1 and Keccak, so the contract could. It does not:

- Keeping the attestor and adding the witness check pins a second key per
  attestor, one the attestor chose (`createZkFetchDefinition({ witnessAddress })`).
  It does not add trust.
- Dropping the attestor and checking the witness pins one key, but puts
  Reclaim's format in the contract: the signed `parameters` and
  `context` are JSON, the identifier is a Keccak over their canonical form, and
  each disclosed value is a string to parse. The contract checks only the flat
  claim today, which is why one module serves every kind; a witness check would
  put one kind's format in it, and the others would have to fit that or fork.

The second question is whether the contract should accept any scheme. It
verifies exactly one: the scheme its registry module fixes at compile time.
Another scheme is another contract, built from a sibling module that counts the
N valid signatures the same way. The scheme is a type parameter off-chain too:
`AttestorSigner<S, Msg>` and `KeyPair<PK, S, Msg>` take the signature type,
`AttestationVerifier<PK, S, Msg>` checks it, and `jubjubVerifier` is the one
this repo ships. A new scheme plugs in with a signer and a verifier, and no
other interface changes.

Jubjub Schnorr is the default scheme because it is cheaper to prove: it signs
the seven fields directly, while ECDSA signs a Keccak digest, so ECDSA proofs
pay for the hash too. Proving-key size on Compact 0.36.0, one check over a
24-field message:

| Circuit                         | Proving key |
| ------------------------------- | ----------- |
| One Jubjub Schnorr check        | 2 MB        |
| Keccak-256 of the message       | 42 MB       |
| Keccak-256 plus one ECDSA check | 212 MB      |

Key size is a proxy for proving cost, and Thoth checks N signatures. The ECDSA
module's proving key is about a hundred times that of a Jubjub module.

A sibling module is added when an operator needs one. The need seen so far is
attestor keys in a cloud KMS or HSM, which commonly offer secp256k1 and not
Jubjub (#171); that is an inference, not a request.

Consequences:

- The scheme is a deployment property. A deployed contract keeps it; switching
  means building and deploying another contract, while the claim, the
  nullifier, the vault and every predicate are unchanged.
- Only the apps that embed the ECDSA module pay its proving key.
