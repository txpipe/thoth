// Zero-knowledge proof for one hidden param in a TLSNotary sent transcript.
//
// Proves, without revealing the bytes, the TLSNotary blinder, or the client salt:
//   1. H = SHA256(value[len] || blinder[16]) — matches the notary-signed transcript commitment.
//   2. Every byte of `value` belongs to `[0-9A-Za-z_-]`.
//   3. C = SHA256("thoth:hidden-param:v1" || value zero-padded to 64 || salt[32]) — matches
//      the session-independent commitment carried in the claim subject.
//
// The circuit is specialized per length (`1..=64`), with transparent setup and no disk cache.
// Nothing outside this module knows which proof system is used.

use std::{
    collections::HashMap,
    marker::PhantomData,
    sync::{Arc, Mutex, OnceLock},
};

use anyhow::{Context, Result, anyhow, bail};
use bellpepper::gadgets::sha256::sha256;
use bellpepper_core::{
    ConstraintSystem, LinearCombination, SynthesisError,
    boolean::{AllocatedBit, Boolean},
    num::AllocatedNum,
};
use ff::PrimeField;
use serde_json::Value;
use sha2::{Digest, Sha256};
use spartan2::{
    provider::T256HyraxEngine,
    spartan_zk::{SpartanProverKey, SpartanVerifierKey, SpartanZkSNARK},
    traits::{Engine, circuit::SpartanCircuit, snark::R1CSSNARKTrait},
};

use crate::common::{MAX_PROOF_BYTES, bincode_deserialize};

/// Maximum hidden param length in bytes.
pub const MAX_VALUE_LEN: usize = 64;

/// Length of a TLSNotary plaintext hash blinder in bytes.
pub const BLINDER_LEN: usize = 16;

/// Length of the client salt in bytes.
pub const SALT_LEN: usize = 32;

/// 21-byte domain tag for the hidden-param commitment, matching Compact `Bytes<21>`.
const COMMIT_TAG: &[u8; 21] = b"thoth:hidden-param:v1";

type E = T256HyraxEngine;
type S = SpartanZkSNARK<E>;
type Scalar = <E as Engine>::Scalar;

/// Whether one byte belongs to the hidden-param charset `[0-9A-Za-z_-]`.
pub const fn is_allowed_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn compute_tlsn_hash(value: &[u8], blinder: &[u8; BLINDER_LEN]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(value);
    hasher.update(blinder);
    hasher.finalize().into()
}

fn compute_commit(value: &[u8], salt: &[u8; SALT_LEN]) -> [u8; 32] {
    let mut padded = [0u8; MAX_VALUE_LEN];
    padded[..value.len()].copy_from_slice(value);
    let mut hasher = Sha256::new();
    hasher.update(COMMIT_TAG);
    hasher.update(padded);
    hasher.update(salt);
    hasher.finalize().into()
}

/// Encode `(H, C)` as 16 big-endian `u32` public scalars.
fn public_scalars<F: PrimeField>(tlsn_hash: &[u8; 32], commit: &[u8; 32]) -> Vec<F> {
    let mut out = Vec::with_capacity(16);
    for &chunk in tlsn_hash.as_chunks::<4>().0 {
        out.push(F::from(u32::from_be_bytes(chunk) as u64));
    }
    for &chunk in commit.as_chunks::<4>().0 {
        out.push(F::from(u32::from_be_bytes(chunk) as u64));
    }
    out
}

#[derive(Clone, Debug)]
struct HiddenParamCircuit<F: PrimeField> {
    value: Vec<u8>,
    blinder: [u8; BLINDER_LEN],
    salt: [u8; SALT_LEN],
    tlsn_hash: [u8; 32],
    commit: [u8; 32],
    _p: PhantomData<F>,
}

impl<F: PrimeField> HiddenParamCircuit<F> {
    fn from_witness(
        value: &[u8],
        blinder: &[u8; BLINDER_LEN],
        salt: &[u8; SALT_LEN],
    ) -> Result<Self> {
        if value.is_empty() || value.len() > MAX_VALUE_LEN {
            bail!(
                "hidden param length must be in 1..={MAX_VALUE_LEN}, got {}",
                value.len()
            );
        }
        if !value.iter().all(|&b| is_allowed_byte(b)) {
            bail!("hidden param contains a disallowed byte");
        }
        Ok(Self {
            value: value.to_vec(),
            blinder: *blinder,
            salt: *salt,
            tlsn_hash: compute_tlsn_hash(value, blinder),
            commit: compute_commit(value, salt),
            _p: PhantomData,
        })
    }

    /// A fixed valid witness of `len` bytes used to derive the circuit shape and reference proof.
    fn dummy(len: usize) -> Self {
        Self::from_witness(&vec![b'0'; len], &[0u8; BLINDER_LEN], &[0u8; SALT_LEN])
            .expect("dummy witness is valid")
    }
}

/// Linear combination packing big-endian bits into a scalar (`bits[0]` is MSB).
fn pack_be_lc<F: PrimeField, CS: ConstraintSystem<F>>(bits: &[Boolean]) -> LinearCombination<F> {
    let mut lc = LinearCombination::zero();
    let mut coeff = F::ONE;
    for bit in bits.iter().rev() {
        lc = lc + &bit.lc(CS::one(), coeff);
        coeff = coeff.double();
    }
    lc
}

/// Allocate 8 big-endian bits for one byte.
fn alloc_byte_bits<F: PrimeField, CS: ConstraintSystem<F>>(
    mut cs: CS,
    byte: u8,
) -> Result<[Boolean; 8], SynthesisError> {
    let mut bits = Vec::with_capacity(8);
    for i in 0..8 {
        let bit = (byte >> (7 - i)) & 1 == 1;
        let alloc = AllocatedBit::alloc(cs.namespace(|| format!("b{i}")), Some(bit))?;
        bits.push(Boolean::from(alloc));
    }
    Ok(bits.try_into().unwrap())
}

/// Allocate 8 public input words with a shared namespace prefix.
fn alloc_public_words<F: PrimeField, CS: ConstraintSystem<F>>(
    cs: &mut CS,
    prefix: &str,
    vals: &[F],
) -> Result<Vec<AllocatedNum<F>>, SynthesisError> {
    vals.iter()
        .enumerate()
        .map(|(i, &val)| {
            AllocatedNum::alloc_input(cs.namespace(|| format!("{prefix}_{i}")), || Ok(val))
        })
        .collect()
}

/// Constrain 256 big-endian SHA-256 output bits to match 8 public `u32` words.
fn enforce_hash_words<F: PrimeField, CS: ConstraintSystem<F>>(
    cs: &mut CS,
    prefix: &str,
    bits: &[Boolean],
    pub_words: &[AllocatedNum<F>],
) {
    for (w, pub_word) in pub_words.iter().enumerate() {
        let word_lc = pack_be_lc::<F, CS>(&bits[w * 32..(w + 1) * 32]);
        cs.enforce(
            || format!("{prefix}_{w}"),
            |_| word_lc,
            |lc| lc + CS::one(),
            |lc| lc + pub_word.get_variable(),
        );
    }
}

/// Enforce that `bits` (8 bits, MSB first) encodes a byte in `[0-9A-Za-z_-]`.
///
/// The four character classes are pairwise disjoint, so their sum equals 1 iff the byte is
/// allowed, and every witness allocated here stays a bit.
fn enforce_allowed_byte<F: PrimeField, CS: ConstraintSystem<F>>(
    mut cs: CS,
    bits: &[Boolean; 8],
) -> Result<(), SynthesisError> {
    let [b7, b6, b5, b4, b3, b2, b1, b0] = bits;
    let nb7 = b7.not();
    let nb6 = b6.not();
    let nb5 = b5.not();
    let nb4 = b4.not();
    let nb3 = b3.not();
    let nb2 = b2.not();
    let nb1 = b1.not();
    let nb0 = b0.not();

    let top_00 = Boolean::and(cs.namespace(|| "top_00"), &nb7, &nb6)?; // 0x00..=0x3f
    let top_01 = Boolean::and(cs.namespace(|| "top_01"), &nb7, b6)?; // 0x40..=0x7f

    // is_digit: 0x30..=0x39 -> b7=0, b6=0, b5=1, b4=1, and (b3=0 || (b2=0 && b1=0)).
    let p_001 = Boolean::and(cs.namespace(|| "p_001"), &top_00, b5)?;
    let p_0011 = Boolean::and(cs.namespace(|| "p_0011"), &p_001, b4)?;
    let nb2_and_nb1 = Boolean::and(cs.namespace(|| "nb2_nb1"), &nb2, &nb1)?;
    let low_le_9 = Boolean::or(cs.namespace(|| "low_le_9"), &nb3, &nb2_and_nb1)?;
    let is_digit = Boolean::and(cs.namespace(|| "is_digit"), &p_0011, &low_le_9)?;

    // is_letter: 'A'..'Z' (0x41..=0x5a) or 'a'..'z' (0x61..=0x7a).
    // b7=0, b6=1, low 5 bits v in 1..=26:
    //   not (v == 0) AND not (b4 && b3 && (b2 || (b1 && b0))).
    let nb4_and_nb3 = Boolean::and(cs.namespace(|| "nb4_nb3"), &nb4, &nb3)?;
    let low3_zero = Boolean::and(cs.namespace(|| "low3_zero"), &nb2_and_nb1, &nb0)?;
    let low5_zero = Boolean::and(cs.namespace(|| "low5_zero"), &nb4_and_nb3, &low3_zero)?;
    let b1_and_b0 = Boolean::and(cs.namespace(|| "b1_b0"), b1, b0)?;
    let b2_or_b1b0 = Boolean::or(cs.namespace(|| "b2_or_b1b0"), b2, &b1_and_b0)?;
    let b4_and_b3 = Boolean::and(cs.namespace(|| "b4_b3"), b4, b3)?;
    let low5_gt_26 = Boolean::and(cs.namespace(|| "low5_gt_26"), &b4_and_b3, &b2_or_b1b0)?;
    let low5_in_1_26 = Boolean::and(
        cs.namespace(|| "low5_in_1_26"),
        &low5_zero.not(),
        &low5_gt_26.not(),
    )?;
    let is_letter = Boolean::and(cs.namespace(|| "is_letter"), &top_01, &low5_in_1_26)?;

    // is_dash: 0x2d = 0010_1101.
    let p_0010 = Boolean::and(cs.namespace(|| "p_0010"), &p_001, &nb4)?;
    let d_lo1 = Boolean::and(cs.namespace(|| "d_lo1"), b3, b2)?;
    let d_lo2 = Boolean::and(cs.namespace(|| "d_lo2"), &nb1, b0)?;
    let d_lo = Boolean::and(cs.namespace(|| "d_lo"), &d_lo1, &d_lo2)?;
    let is_dash = Boolean::and(cs.namespace(|| "is_dash"), &p_0010, &d_lo)?;

    // is_underscore: 0x5f = 0101_1111.
    let u_hi1 = Boolean::and(cs.namespace(|| "u_hi1"), &top_01, &nb5)?;
    let u_hi = Boolean::and(cs.namespace(|| "u_hi"), &u_hi1, b4)?;
    let b2_and_b1 = Boolean::and(cs.namespace(|| "b2_b1"), b2, b1)?;
    let low3_seven = Boolean::and(cs.namespace(|| "low3_seven"), &b2_and_b1, b0)?;
    let u_lo = Boolean::and(cs.namespace(|| "u_lo"), b3, &low3_seven)?;
    let is_underscore = Boolean::and(cs.namespace(|| "is_underscore"), &u_hi, &u_lo)?;

    let allowed = is_digit.lc(CS::one(), F::ONE)
        + &is_letter.lc(CS::one(), F::ONE)
        + &is_dash.lc(CS::one(), F::ONE)
        + &is_underscore.lc(CS::one(), F::ONE);
    cs.enforce(
        || "allowed_charset",
        |_| allowed,
        |lc| lc + CS::one(),
        |lc| lc + CS::one(),
    );
    Ok(())
}

impl<E: Engine> SpartanCircuit<E> for HiddenParamCircuit<E::Scalar> {
    fn public_values(&self) -> Result<Vec<E::Scalar>, SynthesisError> {
        Ok(public_scalars(&self.tlsn_hash, &self.commit))
    }

    fn shared<CS: ConstraintSystem<E::Scalar>>(
        &self,
        _: &mut CS,
    ) -> Result<Vec<AllocatedNum<E::Scalar>>, SynthesisError> {
        Ok(vec![])
    }

    fn precommitted<CS: ConstraintSystem<E::Scalar>>(
        &self,
        _: &mut CS,
        _: &[AllocatedNum<E::Scalar>],
    ) -> Result<Vec<AllocatedNum<E::Scalar>>, SynthesisError> {
        Ok(vec![])
    }

    fn num_challenges(&self) -> usize {
        0
    }

    fn synthesize<CS: ConstraintSystem<E::Scalar>>(
        &self,
        cs: &mut CS,
        _: &[AllocatedNum<E::Scalar>],
        _: &[AllocatedNum<E::Scalar>],
        _: Option<&[E::Scalar]>,
    ) -> Result<(), SynthesisError> {
        let pub_vals: Vec<E::Scalar> = public_scalars(&self.tlsn_hash, &self.commit);
        let pub_h_words = alloc_public_words(cs, "pub_h", &pub_vals[..8])?;
        let pub_c_words = alloc_public_words(cs, "pub_c", &pub_vals[8..16])?;

        // Value bits: each byte is constrained to `[0-9A-Za-z_-]`.
        let len = self.value.len();
        let mut value_bits = Vec::with_capacity(len * 8);
        for (i, &byte) in self.value.iter().enumerate() {
            let bits = alloc_byte_bits(cs.namespace(|| format!("value_{i}")), byte)?;
            enforce_allowed_byte(cs.namespace(|| format!("charset_{i}")), &bits)?;
            value_bits.extend_from_slice(&bits);
        }

        // Blinder bits (16 bytes) and salt bits (32 bytes).
        let mut blinder_bits = Vec::with_capacity(BLINDER_LEN * 8);
        for (i, &byte) in self.blinder.iter().enumerate() {
            let bits = alloc_byte_bits(cs.namespace(|| format!("blinder_{i}")), byte)?;
            blinder_bits.extend_from_slice(&bits);
        }
        let mut salt_bits = Vec::with_capacity(SALT_LEN * 8);
        for (i, &byte) in self.salt.iter().enumerate() {
            let bits = alloc_byte_bits(cs.namespace(|| format!("salt_{i}")), byte)?;
            salt_bits.extend_from_slice(&bits);
        }

        // Hash 1: H = SHA256(value[len] || blinder[16]).
        let mut h_preimage = Vec::with_capacity((len + BLINDER_LEN) * 8);
        h_preimage.extend_from_slice(&value_bits);
        h_preimage.extend_from_slice(&blinder_bits);
        let h_bits = sha256(cs.namespace(|| "tlsn_sha256"), &h_preimage)?;
        enforce_hash_words(cs, "tlsn_hash_word", &h_bits, &pub_h_words);

        // Hash 2: C = SHA256(COMMIT_TAG(21) || value[len] || zeros[64 - len] || salt[32]).
        let mut c_preimage = Vec::with_capacity((COMMIT_TAG.len() + MAX_VALUE_LEN + SALT_LEN) * 8);
        for &byte in COMMIT_TAG {
            for i in 0..8 {
                c_preimage.push(Boolean::constant((byte >> (7 - i)) & 1 == 1));
            }
        }
        c_preimage.extend_from_slice(&value_bits);
        for _ in 0..((MAX_VALUE_LEN - len) * 8) {
            c_preimage.push(Boolean::constant(false));
        }
        c_preimage.extend_from_slice(&salt_bits);
        let c_bits = sha256(cs.namespace(|| "commit_sha256"), &c_preimage)?;
        enforce_hash_words(cs, "commit_word", &c_bits, &pub_c_words);

        Ok(())
    }
}

struct LengthKeys {
    pk: SpartanProverKey<E>,
    vk: SpartanVerifierKey<E>,
    reference: OnceLock<Value>,
}

static KEYS: OnceLock<Mutex<HashMap<usize, Arc<LengthKeys>>>> = OnceLock::new();

fn keys_for(len: usize) -> Result<Arc<LengthKeys>> {
    let map = KEYS.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(cached) = map
        .lock()
        .map_err(|_| anyhow!("key cache poisoned"))?
        .get(&len)
        .cloned()
    {
        return Ok(cached);
    }
    let (pk, vk) = S::setup(HiddenParamCircuit::<Scalar>::dummy(len))
        .map_err(|err| anyhow!("proof setup failed: {err:?}"))?;
    let entry = Arc::new(LengthKeys {
        pk,
        vk,
        reference: OnceLock::new(),
    });
    let mut guard = map.lock().map_err(|_| anyhow!("key cache poisoned"))?;
    Ok(guard.entry(len).or_insert_with(|| entry).clone())
}

fn prove_circuit(pk: &SpartanProverKey<E>, circuit: HiddenParamCircuit<Scalar>) -> Result<S> {
    // Every allocated witness in the circuit is a bit (or a 32-bit public input), so the
    // small-scalar proving path is exact.
    let prep = S::prep_prove(pk, circuit.clone(), true)
        .map_err(|err| anyhow!("proof preparation failed: {err:?}"))?;
    let (proof, _) =
        S::prove(pk, circuit, prep, true).map_err(|err| anyhow!("proving failed: {err:?}"))?;
    Ok(proof)
}

fn reference_structure_for(keys: &LengthKeys, len: usize) -> Result<&Value> {
    if let Some(value) = keys.reference.get() {
        return Ok(value);
    }
    let dummy_proof = prove_circuit(&keys.pk, HiddenParamCircuit::<Scalar>::dummy(len))?;
    let value = serde_json::to_value(&dummy_proof)
        .context("failed to inspect reference proof structure")?;
    let _ = keys.reference.set(value);
    Ok(keys.reference.get().expect("reference initialized"))
}

/// Require `candidate` and `reference` to match recursively in everything except leaf content:
/// same variant, arrays of equal length, objects with the same keys, strings of equal length.
fn same_structure(candidate: &Value, reference: &Value) -> bool {
    match (candidate, reference) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(_), Value::Bool(_)) => true,
        (Value::Number(_), Value::Number(_)) => true,
        (Value::String(a), Value::String(b)) => a.len() == b.len(),
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(x, y)| same_structure(x, y))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && b.iter()
                    .all(|(k, vb)| a.get(k).is_some_and(|va| same_structure(va, vb)))
        }
        _ => false,
    }
}

/// Prove one hidden param, returning `(H, C, proof_bytes)`.
pub fn prove(
    value: &[u8],
    blinder: &[u8; BLINDER_LEN],
    salt: &[u8; SALT_LEN],
) -> Result<([u8; 32], [u8; 32], Vec<u8>)> {
    let circuit = HiddenParamCircuit::<Scalar>::from_witness(value, blinder, salt)?;
    let tlsn_hash = circuit.tlsn_hash;
    let commit = circuit.commit;
    let keys = keys_for(value.len())?;
    let proof = prove_circuit(&keys.pk, circuit)?;
    let bytes = bincode::serialize(&proof).context("failed to serialize hidden-param proof")?;
    Ok((tlsn_hash, commit, bytes))
}

/// Verify a hidden-param proof against `(H, C)` for a value of exact length `len`.
pub fn verify(
    tlsn_hash: &[u8; 32],
    commit: &[u8; 32],
    len: usize,
    proof_bytes: &[u8],
) -> Result<()> {
    if len == 0 || len > MAX_VALUE_LEN {
        bail!("hidden param length must be in 1..={MAX_VALUE_LEN}, got {len}");
    }
    let proof: S = bincode_deserialize(proof_bytes, MAX_PROOF_BYTES)
        .context("malformed hidden-param proof")?;
    let keys = keys_for(len)?;
    // A proof is prover-supplied, so it must have exactly the structure an honest proof has
    // before the library verifies it.
    let reference = reference_structure_for(&keys, len)?;
    let candidate =
        serde_json::to_value(&proof).context("failed to inspect hidden-param proof structure")?;
    if !same_structure(&candidate, reference) {
        bail!("hidden-param proof does not match the expected structure");
    }
    let verified_publics = proof
        .verify(&keys.vk)
        .map_err(|err| anyhow!("hidden-param proof failed verification: {err:?}"))?;
    let expected_publics = public_scalars::<Scalar>(tlsn_hash, commit);
    if verified_publics != expected_publics {
        bail!("hidden-param proof public inputs do not match the expected commitments");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use bellpepper_core::test_cs::TestConstraintSystem;

    use super::*;

    fn lit(
        value: &[u8],
        blinder: [u8; BLINDER_LEN],
        salt: [u8; SALT_LEN],
        tlsn_hash: [u8; 32],
        commit: [u8; 32],
    ) -> HiddenParamCircuit<Scalar> {
        HiddenParamCircuit {
            value: value.to_vec(),
            blinder,
            salt,
            tlsn_hash,
            commit,
            _p: PhantomData,
        }
    }

    fn run_r1cs(circuit: &HiddenParamCircuit<Scalar>) -> TestConstraintSystem<Scalar> {
        let mut cs = TestConstraintSystem::<Scalar>::new();
        SpartanCircuit::<E>::synthesize(circuit, &mut cs, &[], &[], None).expect("synthesize");
        cs
    }

    #[test]
    fn commit_matches_fixed_cross_language_vector() {
        let commit = compute_commit(b"user_42-abc", &[0x55; SALT_LEN]);
        assert_eq!(
            hex::encode(commit),
            "308d005d94340820fa086a26b5ed4ff4ab5b6191b8e804e9814a74f623e43344"
        );
    }

    #[test]
    fn charset_predicate_matches_all_256_bytes_in_circuit() {
        for b in 0u8..=255 {
            let mut cs = TestConstraintSystem::<Scalar>::new();
            let bits = alloc_byte_bits(cs.namespace(|| "byte"), b).unwrap();
            enforce_allowed_byte(cs.namespace(|| "charset"), &bits).unwrap();
            assert_eq!(
                cs.is_satisfied(),
                is_allowed_byte(b),
                "charset mismatch on byte 0x{b:02x}"
            );
        }
    }

    #[test]
    fn r1cs_binds_every_public_word_and_every_byte_position() {
        let blinder = [0x33; BLINDER_LEN];
        let salt = [0x44; SALT_LEN];
        for len in [1usize, 39, 40, 64] {
            let value: Vec<u8> = (0..len).map(|i| b'a' + (i % 26) as u8).collect();
            let h = compute_tlsn_hash(&value, &blinder);
            let c = compute_commit(&value, &salt);
            let cs = run_r1cs(&lit(&value, blinder, salt, h, c));
            assert!(
                cs.is_satisfied(),
                "unsatisfied at len={len}: {:?}",
                cs.which_is_unsatisfied()
            );

            // Flip one bit in each of the 8 big-endian u32 words of H and C.
            for word in 0..8 {
                let mut bad_h = h;
                bad_h[word * 4] ^= 0x80;
                let cs = run_r1cs(&lit(&value, blinder, salt, bad_h, c));
                assert!(!cs.is_satisfied());
                assert_eq!(
                    cs.which_is_unsatisfied(),
                    Some(format!("tlsn_hash_word_{word}").as_str())
                );

                let mut bad_c = c;
                bad_c[word * 4 + 3] ^= 0x01;
                let cs = run_r1cs(&lit(&value, blinder, salt, h, bad_c));
                assert!(!cs.is_satisfied());
                assert_eq!(
                    cs.which_is_unsatisfied(),
                    Some(format!("commit_word_{word}").as_str())
                );
            }

            // Disallowed bytes at position 0 and position len - 1, even with consistent H and C.
            let positions: Vec<usize> = if len == 1 { vec![0] } else { vec![0, len - 1] };
            for pos in positions {
                for bad in [0u8, b'/', b'.', 0xff] {
                    let mut v = value.clone();
                    v[pos] = bad;
                    let cs = run_r1cs(&lit(
                        &v,
                        blinder,
                        salt,
                        compute_tlsn_hash(&v, &blinder),
                        compute_commit(&v, &salt),
                    ));
                    assert!(!cs.is_satisfied());
                    assert_eq!(
                        cs.which_is_unsatisfied(),
                        Some(format!("charset_{pos}/allowed_charset").as_str())
                    );
                }
            }

            // Commit over a different value than H must fail.
            let mut other = value.clone();
            other[len - 1] = b'Z';
            assert!(
                !run_r1cs(&lit(
                    &value,
                    blinder,
                    salt,
                    h,
                    compute_commit(&other, &salt)
                ))
                .is_satisfied()
            );

            // Commit over a different length (zero-padding check) must fail.
            if len < MAX_VALUE_LEN {
                let mut longer = value.clone();
                longer.push(b'0');
                assert!(
                    !run_r1cs(&lit(
                        &value,
                        blinder,
                        salt,
                        h,
                        compute_commit(&longer, &salt)
                    ))
                    .is_satisfied()
                );
            }

            // Blinder and salt must enter their respective hashes.
            let mut other_blinder = blinder;
            other_blinder[0] ^= 1;
            assert!(!run_r1cs(&lit(&value, other_blinder, salt, h, c)).is_satisfied());
            let mut other_salt = salt;
            other_salt[0] ^= 1;
            assert!(!run_r1cs(&lit(&value, blinder, other_salt, h, c)).is_satisfied());
        }
    }

    #[test]
    fn r1cs_pins_constraint_and_input_counts_per_length() {
        // Pinning exact constraint and public-input counts per length guards the circuit shape
        // and catches allocating separate value bits for H and C instead of sharing `value_bits`
        // (which would add `8 * len` boolean constraints).
        for (len, expected_constraints) in [(36, 76_764), (39, 77_016), (40, 96_118), (64, 103_902)]
        {
            let cs = run_r1cs(&HiddenParamCircuit::<Scalar>::dummy(len));
            assert!(cs.is_satisfied());
            assert_eq!(cs.num_constraints(), expected_constraints, "len={len}");
            assert_eq!(cs.num_inputs(), 17, "len={len}");
        }
    }

    #[test]
    fn r1cs_enforces_charset_at_every_position_of_len_64() {
        let blinder = [0x33; BLINDER_LEN];
        let salt = [0x44; SALT_LEN];
        let base = vec![b'a'; MAX_VALUE_LEN];
        let bad_bytes = [b'/', b'.', 0u8, 0xff];
        for pos in 0..MAX_VALUE_LEN {
            let mut v = base.clone();
            v[pos] = bad_bytes[pos % bad_bytes.len()];
            let cs = run_r1cs(&lit(
                &v,
                blinder,
                salt,
                compute_tlsn_hash(&v, &blinder),
                compute_commit(&v, &salt),
            ));
            assert!(!cs.is_satisfied(), "bad byte accepted at pos={pos}");
            assert_eq!(
                cs.which_is_unsatisfied(),
                Some(format!("charset_{pos}/allowed_charset").as_str())
            );
        }
    }

    #[test]
    fn prove_rejects_invalid_length_and_disallowed_bytes_before_setup() {
        let blinder = [0x11; BLINDER_LEN];
        let salt = [0x22; SALT_LEN];
        let err_empty = prove(&[], &blinder, &salt).unwrap_err();
        assert!(
            err_empty.to_string().contains("hidden param length"),
            "{err_empty:#}"
        );
        let err_long = prove(&[b'a'; MAX_VALUE_LEN + 1], &blinder, &salt).unwrap_err();
        assert!(
            err_long.to_string().contains("hidden param length"),
            "{err_long:#}"
        );
        let err_bad = prove(b"bad/val", &blinder, &salt).unwrap_err();
        assert!(
            err_bad.to_string().contains("disallowed byte"),
            "{err_bad:#}"
        );
    }

    #[test]
    fn prove_and_verify_boundary_lengths_and_reject_mismatches() {
        let mut real_proof_for_guard: Option<([u8; 32], [u8; 32], Vec<u8>)> = None;
        for len in [1usize, 39, 40, 64] {
            let value: Vec<u8> = (0..len).map(|i| b'A' + (i % 26) as u8).collect();
            let blinder = [0x11; BLINDER_LEN];
            let salt = [0x22; SALT_LEN];
            let (h, c, proof) = prove(&value, &blinder, &salt).unwrap();
            verify(&h, &c, len, &proof).unwrap();
            if real_proof_for_guard.is_none() {
                real_proof_for_guard = Some((h, c, proof.clone()));
            }

            // Wrong H fails.
            let mut bad_h = h;
            bad_h[0] ^= 1;
            assert!(verify(&bad_h, &c, len, &proof).is_err());

            // Wrong C fails.
            let mut bad_c = c;
            bad_c[31] ^= 1;
            assert!(verify(&h, &bad_c, len, &proof).is_err());

            // Wrong length shape fails.
            let other_len = if len == 1 { 2 } else { len - 1 };
            assert!(verify(&h, &c, other_len, &proof).is_err());
        }

        // Lengths outside 1..=64 are refused by the length guard even with a valid serialized proof.
        let (h, c, real_proof) = real_proof_for_guard.unwrap();
        let err0 = verify(&h, &c, 0, &real_proof).unwrap_err();
        assert!(err0.to_string().contains("hidden param length"), "{err0:#}");
        let err65 = verify(&h, &c, MAX_VALUE_LEN + 1, &real_proof).unwrap_err();
        assert!(
            err65.to_string().contains("hidden param length"),
            "{err65:#}"
        );
    }

    /// Recursively collect structural mutations across every array, `null`, string, and object
    /// in a JSON value.
    fn collect_structural_mutations(
        root: &Value,
        path: &mut Vec<PathStep>,
        out: &mut Vec<(&'static str, Value)>,
    ) {
        let current = follow(root, path);
        match current {
            Value::Array(items) => {
                if !items.is_empty() {
                    let mut shorter = root.clone();
                    follow_mut(&mut shorter, path).as_array_mut().unwrap().pop();
                    out.push(("array_remove", shorter));

                    let mut longer = root.clone();
                    let dup = items[0].clone();
                    follow_mut(&mut longer, path)
                        .as_array_mut()
                        .unwrap()
                        .push(dup);
                    out.push(("array_duplicate", longer));

                    // Recurse into the first element of each array to avoid redundant copies
                    // across thousands of identical leaf elements.
                    path.push(PathStep::Index(0));
                    collect_structural_mutations(root, path, out);
                    path.pop();
                }
            }
            Value::Object(map) => {
                // Rename one key and insert one extra key so object key equality (both names
                // and count) is enforced.
                if let Some((first_key, first_val)) = map.iter().next() {
                    let mut renamed = root.clone();
                    let obj = follow_mut(&mut renamed, path).as_object_mut().unwrap();
                    obj.remove(first_key);
                    obj.insert(format!("{first_key}_renamed"), first_val.clone());
                    out.push(("object_rename_key", renamed));
                }
                let mut with_extra = root.clone();
                follow_mut(&mut with_extra, path)
                    .as_object_mut()
                    .unwrap()
                    .insert("__extra_key".to_string(), Value::Null);
                out.push(("object_insert_key", with_extra));

                // For every `null` entry, substitute each non-null sibling object/array value.
                let siblings: Vec<Value> = map.values().filter(|v| !v.is_null()).cloned().collect();
                for (key, val) in map {
                    if val.is_null() {
                        for sibling in &siblings {
                            let mut filled = root.clone();
                            let obj = follow_mut(&mut filled, path).as_object_mut().unwrap();
                            obj.insert(key.clone(), sibling.clone());
                            out.push(("null_substituted", filled));
                        }
                    } else {
                        path.push(PathStep::Key(key.clone()));
                        collect_structural_mutations(root, path, out);
                        path.pop();
                    }
                }
            }
            Value::String(s) => {
                let mut shorter = root.clone();
                let mut mutated = s.clone();
                mutated.pop();
                *follow_mut(&mut shorter, path) = Value::String(mutated);
                out.push(("string_length", shorter));
            }
            _ => {}
        }
    }

    #[derive(Clone)]
    enum PathStep {
        Key(String),
        Index(usize),
    }

    fn follow<'a>(mut v: &'a Value, path: &[PathStep]) -> &'a Value {
        for step in path {
            v = match step {
                PathStep::Key(k) => &v[k],
                PathStep::Index(i) => &v[*i],
            };
        }
        v
    }

    fn follow_mut<'a>(mut v: &'a mut Value, path: &[PathStep]) -> &'a mut Value {
        for step in path {
            v = match step {
                PathStep::Key(k) => v.get_mut(k).unwrap(),
                PathStep::Index(i) => v.get_mut(*i).unwrap(),
            };
        }
        v
    }

    #[test]
    fn structure_check_rejects_all_generic_structural_mutations() {
        let value = b"user-42";
        let blinder = [0x11; BLINDER_LEN];
        let salt = [0x22; SALT_LEN];
        let (h, c, honest_bytes) = prove(value, &blinder, &salt).unwrap();
        verify(&h, &c, value.len(), &honest_bytes).unwrap();

        let honest: S = bincode_deserialize(&honest_bytes, MAX_PROOF_BYTES).unwrap();
        let honest_json = serde_json::to_value(&honest).unwrap();

        let mut mutations = Vec::new();
        collect_structural_mutations(&honest_json, &mut Vec::new(), &mut mutations);
        assert!(!mutations.is_empty());

        let mut roundtripped_categories = std::collections::HashSet::new();
        for (kind, mutated_json) in &mutations {
            assert!(
                !same_structure(mutated_json, &honest_json),
                "same_structure accepted {kind} mutation"
            );
            // Any structural mutation that survives deserialization into a distinct proof
            // must be rejected by `verify`'s structure check before the proof library verifies it.
            if let Ok(tampered) = serde_json::from_value::<S>(mutated_json.clone())
                && serde_json::to_value(&tampered).unwrap() != honest_json
            {
                let bytes = bincode::serialize(&tampered).unwrap();
                let err = verify(&h, &c, value.len(), &bytes).unwrap_err();
                assert!(
                    err.to_string().contains("structure"),
                    "{kind} mutation failed with unexpected error: {err:#}"
                );
                roundtripped_categories.insert(*kind);
            }
        }
        // Confirm end-to-end `verify` exercised all three round-trippable structural classes.
        assert!(roundtripped_categories.contains("array_remove"));
        assert!(roundtripped_categories.contains("array_duplicate"));
        assert!(roundtripped_categories.contains("null_substituted"));
    }
}
