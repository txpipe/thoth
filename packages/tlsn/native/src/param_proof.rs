// Zero-knowledge proof for one hidden URL path parameter in a TLSNotary request line.
//
// Proves, without revealing the parameter bytes, the TLSNotary blinder, or the client salt:
//   1. Transcript binding: SHA256(param[0..len] || blinder[0..16]) == tlsn_commitment
//      (matching TLSNotary's PlaintextHash with HashAlgId::SHA256 for the unrevealed range).
//   2. Anti-smuggling / charset: 1 <= len <= MAX_PARAM_LEN, every active byte belongs to the
//      policy's allowed ASCII path-segment charset, and every padding byte at >= len is 0.
//   3. Cross-attestor binding: SHA256(ID_COMMIT_DOMAIN || param_padded[0..64] || len_u8 || id_salt)
//      == id_commit, so independent N-of-M notary sessions converge on one hiding commitment.
//
// Uses Spartan2's transparent zero-knowledge SNARK (SpartanZkSNARK over T256HyraxEngine):
// no trusted setup, deterministic public parameters, pure Rust.

use std::{
    fs,
    marker::PhantomData,
    path::{Path, PathBuf},
    sync::OnceLock,
};

use anyhow::{Context, Result, anyhow, bail};
use bellpepper::gadgets::{
    sha256::{sha256, sha256_compression_function},
    uint32::UInt32,
};
use bellpepper_core::{
    ConstraintSystem, LinearCombination, SynthesisError,
    boolean::{AllocatedBit, Boolean},
    num::AllocatedNum,
};
use ff::{Field, PrimeField};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spartan2::{
    provider::T256HyraxEngine,
    spartan_zk::{SpartanProverKey, SpartanVerifierKey, SpartanZkSNARK},
    traits::{Engine, circuit::SpartanCircuit, snark::R1CSSNARKTrait},
};

/// Maximum hidden path parameter length in bytes.
///
/// Chosen so both `param || blinder` (<= 80 bytes) and
/// `ID_COMMIT_DOMAIN || param_padded || len_u8 || id_salt` (117 bytes)
/// fit in at most two SHA-256 blocks (<= 119 bytes).
pub const MAX_PARAM_LEN: usize = 64;

/// Length of a TLSNotary plaintext hash blinder.
pub const BLINDER_LEN: usize = 16;

/// Length of the client-only random salt inside `id_commit`.
pub const ID_SALT_LEN: usize = 32;

/// Domain tag for `id_commit`, 20 bytes.
pub const ID_COMMIT_DOMAIN: &[u8; 20] = b"thoth:tlsn-param:v1\0";

/// SHA-256 initial hash values (FIPS 180-4).
const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Spartan2 engine: transparent Hyrax over T256, no trusted setup.
type E = T256HyraxEngine;
type S = SpartanZkSNARK<E>;
type Scalar = <E as Engine>::Scalar;

/// Allowed ASCII path-segment charsets. Every variant forbids whitespace, CR, LF,
/// control characters, `/`, `?`, `#`, `%`, `.`, `\`, and `@`, preventing HTTP
/// request smuggling and path traversal inside the hidden range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Charset {
    /// `[0-9]`
    Digits = 0,
    /// `[0-9a-fA-F]`
    Hex = 1,
    /// `[0-9a-fA-F-]`
    Uuid = 2,
    /// `[0-9A-Za-z]`
    Alnum = 3,
    /// `[0-9A-Za-z_-]`
    Slug = 4,
}

impl Charset {
    /// Numeric identifier committed as a public input in the ZK proof.
    pub const fn id(self) -> u32 {
        self as u32
    }

    /// Parse a charset name from JSON or CLI.
    pub fn parse(name: &str) -> Result<Self> {
        match name {
            "digits" => Ok(Self::Digits),
            "hex" => Ok(Self::Hex),
            "uuid" => Ok(Self::Uuid),
            "alnum" => Ok(Self::Alnum),
            "slug" => Ok(Self::Slug),
            other => bail!("unknown path parameter charset {other:?}"),
        }
    }

    /// Whether one byte belongs to this charset.
    pub const fn allows_byte(self, b: u8) -> bool {
        match self {
            Self::Digits => b.is_ascii_digit(),
            Self::Hex => b.is_ascii_hexdigit(),
            Self::Uuid => b.is_ascii_hexdigit() || b == b'-',
            Self::Alnum => b.is_ascii_alphanumeric(),
            Self::Slug => b.is_ascii_alphanumeric() || b == b'_' || b == b'-',
        }
    }
}

/// Compute `tlsn_commitment = SHA256(param || blinder)`, matching TLSNotary's
/// `hash_plaintext` with `HashAlgId::SHA256`.
pub fn compute_tlsn_commitment(param: &[u8], blinder: &[u8; BLINDER_LEN]) -> Result<[u8; 32]> {
    if param.is_empty() || param.len() > MAX_PARAM_LEN {
        bail!("parameter length must be in 1..={MAX_PARAM_LEN}, got {}", param.len());
    }
    let mut hasher = Sha256::new();
    hasher.update(param);
    hasher.update(blinder);
    Ok(hasher.finalize().into())
}

/// Compute `id_commit = SHA256(ID_COMMIT_DOMAIN || param_padded[64] || len_u8 || id_salt[32])`.
pub fn compute_id_commit(param: &[u8], id_salt: &[u8; ID_SALT_LEN]) -> Result<[u8; 32]> {
    if param.is_empty() || param.len() > MAX_PARAM_LEN {
        bail!("parameter length must be in 1..={MAX_PARAM_LEN}, got {}", param.len());
    }
    let mut padded = [0u8; MAX_PARAM_LEN];
    padded[..param.len()].copy_from_slice(param);
    let mut hasher = Sha256::new();
    hasher.update(ID_COMMIT_DOMAIN);
    hasher.update(padded);
    hasher.update([param.len() as u8]);
    hasher.update(id_salt);
    Ok(hasher.finalize().into())
}

/// Public statement checked by the ZK verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParamStatement {
    pub tlsn_commitment: [u8; 32],
    pub id_commit: [u8; 32],
    pub param_len: usize,
    pub charset: Charset,
}

impl ParamStatement {
    /// Encode the 18 public inputs as field scalars:
    /// 8 u32 words of `tlsn_commitment`, 8 u32 words of `id_commit`, `param_len`, `charset.id()`.
    fn to_scalars<F: PrimeField>(&self) -> Vec<F> {
        let mut out = Vec::with_capacity(18);
        for &chunk in self.tlsn_commitment.as_chunks::<4>().0 {
            out.push(F::from(u32::from_be_bytes(chunk) as u64));
        }
        for &chunk in self.id_commit.as_chunks::<4>().0 {
            out.push(F::from(u32::from_be_bytes(chunk) as u64));
        }
        out.push(F::from(self.param_len as u64));
        out.push(F::from(self.charset.id() as u64));
        out
    }
}

/// Private witness held only on the client machine.
#[derive(Clone)]
pub struct ParamWitness {
    pub param: Vec<u8>,
    pub blinder: [u8; BLINDER_LEN],
    pub id_salt: [u8; ID_SALT_LEN],
    pub charset: Charset,
}

/// Build the exact 128-byte (2 SHA-256 block) padded buffer for `param || blinder`.
fn build_tlsn_padded_buffer(param: &[u8], blinder: &[u8; BLINDER_LEN]) -> [u8; 128] {
    let mut buf = [0u8; 128];
    let len = param.len();
    buf[..len].copy_from_slice(param);
    buf[len..len + BLINDER_LEN].copy_from_slice(blinder);
    let msg_len = len + BLINDER_LEN;
    buf[msg_len] = 0x80;
    let bit_len = (msg_len as u64) * 8;
    let len_offset = if msg_len <= 55 { 56 } else { 120 };
    buf[len_offset..len_offset + 8].copy_from_slice(&bit_len.to_be_bytes());
    buf
}

/// R1CS circuit proving transcript binding, charset validity, and cross-attestor `id_commit`.
#[derive(Clone, Debug)]
struct PathParamCircuit<F: PrimeField> {
    param_padded: [u8; MAX_PARAM_LEN],
    param_len: usize,
    blinder: [u8; BLINDER_LEN],
    id_salt: [u8; ID_SALT_LEN],
    charset: Charset,
    tlsn_commitment: [u8; 32],
    id_commit: [u8; 32],
    _p: PhantomData<F>,
}

impl<F: PrimeField> PathParamCircuit<F> {
    /// A dummy valid instance used only to extract the R1CS shape during transparent setup.
    fn shape_dummy() -> Self {
        let param = b"0";
        let blinder = [0u8; BLINDER_LEN];
        let id_salt = [0u8; ID_SALT_LEN];
        let mut param_padded = [0u8; MAX_PARAM_LEN];
        param_padded[0] = param[0];
        let tlsn_commitment = compute_tlsn_commitment(param, &blinder).unwrap();
        let id_commit = compute_id_commit(param, &id_salt).unwrap();
        Self {
            param_padded,
            param_len: 1,
            blinder,
            id_salt,
            charset: Charset::Digits,
            tlsn_commitment,
            id_commit,
            _p: PhantomData,
        }
    }

    fn from_witness(w: &ParamWitness) -> Result<Self> {
        if w.param.is_empty() || w.param.len() > MAX_PARAM_LEN {
            bail!(
                "parameter length must be in 1..={MAX_PARAM_LEN}, got {}",
                w.param.len()
            );
        }
        for &b in &w.param {
            if !w.charset.allows_byte(b) {
                bail!("parameter contains a byte forbidden by charset {:?}", w.charset);
            }
        }
        let mut param_padded = [0u8; MAX_PARAM_LEN];
        param_padded[..w.param.len()].copy_from_slice(&w.param);
        let tlsn_commitment = compute_tlsn_commitment(&w.param, &w.blinder)?;
        let id_commit = compute_id_commit(&w.param, &w.id_salt)?;
        Ok(Self {
            param_padded,
            param_len: w.param.len(),
            blinder: w.blinder,
            id_salt: w.id_salt,
            charset: w.charset,
            tlsn_commitment,
            id_commit,
            _p: PhantomData,
        })
    }

    fn statement(&self) -> ParamStatement {
        ParamStatement {
            tlsn_commitment: self.tlsn_commitment,
            id_commit: self.id_commit,
            param_len: self.param_len,
            charset: self.charset,
        }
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

/// Boolean OR: `a || b == !(!a && !b)`.
fn bool_or<F: PrimeField, CS: ConstraintSystem<F>>(
    mut cs: CS,
    a: &Boolean,
    b: &Boolean,
) -> Result<Boolean, SynthesisError> {
    let both_false = Boolean::and(cs.namespace(|| "or"), &a.not(), &b.not())?;
    Ok(both_false.not())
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

/// Enforce that `bytes_bits` (8 bits, MSB first) satisfies the charset selected by `is_charset`
/// whenever `active_lc` is 1.
fn enforce_byte_charset<F: PrimeField, CS: ConstraintSystem<F>>(
    mut cs: CS,
    bits: &[Boolean; 8],
    is_charset: &[Boolean; 5],
    active_lc: &LinearCombination<F>,
    is_active: bool,
    byte_val: u8,
    charset: Charset,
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

    // Common prefixes.
    let top_00 = Boolean::and(cs.namespace(|| "top_00"), &nb7, &nb6)?; // 0x00..=0x3f
    let top_01 = Boolean::and(cs.namespace(|| "top_01"), &nb7, b6)?; // 0x40..=0x7f

    // is_digit: 0x30..=0x39 -> b7=0, b6=0, b5=1, b4=1, and (b3=0 || (b2=0 && b1=0)).
    let p_001 = Boolean::and(cs.namespace(|| "p_001"), &top_00, b5)?;
    let p_0011 = Boolean::and(cs.namespace(|| "p_0011"), &p_001, b4)?;
    let nb2_and_nb1 = Boolean::and(cs.namespace(|| "nb2_nb1"), &nb2, &nb1)?;
    let low_le_9 = bool_or(cs.namespace(|| "low_le_9"), &nb3, &nb2_and_nb1)?;
    let is_digit = Boolean::and(cs.namespace(|| "is_digit"), &p_0011, &low_le_9)?;

    // is_hex_letter: 'A'..'F' (0x41..=0x46) or 'a'..'f' (0x61..=0x66).
    // b7=0, b6=1, b4=0, b3=0, and low 3 bits not 000 and not 111.
    let nb4_and_nb3 = Boolean::and(cs.namespace(|| "nb4_nb3"), &nb4, &nb3)?;
    let hex_hi = Boolean::and(cs.namespace(|| "hex_hi"), &top_01, &nb4_and_nb3)?;
    let low3_zero = Boolean::and(cs.namespace(|| "low3_zero"), &nb2_and_nb1, &nb0)?;
    let b2_and_b1 = Boolean::and(cs.namespace(|| "b2_b1"), b2, b1)?;
    let low3_seven = Boolean::and(cs.namespace(|| "low3_seven"), &b2_and_b1, b0)?;
    let low3_in_1_6 = Boolean::and(
        cs.namespace(|| "low3_in_1_6"),
        &low3_zero.not(),
        &low3_seven.not(),
    )?;
    let is_hex_letter = Boolean::and(cs.namespace(|| "is_hex_letter"), &hex_hi, &low3_in_1_6)?;

    // is_alpha: 'A'..'Z' (0x41..=0x5a) or 'a'..'z' (0x61..=0x7a).
    // b7=0, b6=1, low 5 bits v in 1..=26:
    //   not (v == 0) AND not (b4 && b3 && (b2 || (b1 && b0))).
    let low5_zero = Boolean::and(cs.namespace(|| "low5_zero"), &nb4_and_nb3, &low3_zero)?;
    let b1_and_b0 = Boolean::and(cs.namespace(|| "b1_b0"), b1, b0)?;
    let b2_or_b1b0 = bool_or(cs.namespace(|| "b2_or_b1b0"), b2, &b1_and_b0)?;
    let b4_and_b3 = Boolean::and(cs.namespace(|| "b4_b3"), b4, b3)?;
    let low5_gt_26 = Boolean::and(cs.namespace(|| "low5_gt_26"), &b4_and_b3, &b2_or_b1b0)?;
    let low5_in_1_26 = Boolean::and(
        cs.namespace(|| "low5_in_1_26"),
        &low5_zero.not(),
        &low5_gt_26.not(),
    )?;
    let is_alpha = Boolean::and(cs.namespace(|| "is_alpha"), &top_01, &low5_in_1_26)?;

    // is_dash: 0x2d = 0010_1101.
    let p_0010 = Boolean::and(cs.namespace(|| "p_0010"), &p_001, &nb4)?;
    let d_lo1 = Boolean::and(cs.namespace(|| "d_lo1"), b3, b2)?;
    let d_lo2 = Boolean::and(cs.namespace(|| "d_lo2"), &nb1, b0)?;
    let d_lo = Boolean::and(cs.namespace(|| "d_lo"), &d_lo1, &d_lo2)?;
    let is_dash = Boolean::and(cs.namespace(|| "is_dash"), &p_0010, &d_lo)?;

    // is_underscore: 0x5f = 0101_1111.
    let u_hi1 = Boolean::and(cs.namespace(|| "u_hi1"), &top_01, &nb5)?;
    let u_hi = Boolean::and(cs.namespace(|| "u_hi"), &u_hi1, b4)?;
    let u_lo = Boolean::and(cs.namespace(|| "u_lo"), b3, &low3_seven)?;
    let is_underscore = Boolean::and(cs.namespace(|| "is_underscore"), &u_hi, &u_lo)?;

    // Because digits, hex letters, alpha, dash, and underscore are disjoint except
    // hex_letter ⊂ alpha, each charset's acceptance indicator is a 0/1 linear sum.
    let ok_vals = [
        Charset::Digits.allows_byte(byte_val),
        Charset::Hex.allows_byte(byte_val),
        Charset::Uuid.allows_byte(byte_val),
        Charset::Alnum.allows_byte(byte_val),
        Charset::Slug.allows_byte(byte_val),
    ];
    let ok_lcs: [LinearCombination<F>; 5] = [
        is_digit.lc(CS::one(), F::ONE),
        is_digit.lc(CS::one(), F::ONE) + &is_hex_letter.lc(CS::one(), F::ONE),
        is_digit.lc(CS::one(), F::ONE)
            + &is_hex_letter.lc(CS::one(), F::ONE)
            + &is_dash.lc(CS::one(), F::ONE),
        is_digit.lc(CS::one(), F::ONE) + &is_alpha.lc(CS::one(), F::ONE),
        is_digit.lc(CS::one(), F::ONE)
            + &is_alpha.lc(CS::one(), F::ONE)
            + &is_dash.lc(CS::one(), F::ONE)
            + &is_underscore.lc(CS::one(), F::ONE),
    ];

    // Select the active charset's indicator: byte_ok = sum_c is_charset[c] * ok_c.
    let mut byte_ok_lc = LinearCombination::zero();
    for c in 0..5 {
        let selected = charset.id() as usize == c;
        let prod = AllocatedNum::alloc(cs.namespace(|| format!("ok_c{c}")), || {
            Ok(if selected && ok_vals[c] {
                F::ONE
            } else {
                F::ZERO
            })
        })?;
        cs.enforce(
            || format!("select_charset_{c}"),
            |_| is_charset[c].lc(CS::one(), F::ONE),
            |_| ok_lcs[c].clone(),
            |lc| lc + prod.get_variable(),
        );
        byte_ok_lc = byte_ok_lc + prod.get_variable();
    }

    // Enforce: active * (1 - byte_ok) == 0.
    let _ = is_active;
    cs.enforce(
        || "active_implies_charset_ok",
        |_| active_lc.clone(),
        |lc| lc + CS::one() - &byte_ok_lc,
        |lc| lc,
    );

    Ok(())
}

impl<E: Engine> SpartanCircuit<E> for PathParamCircuit<E::Scalar> {
    fn public_values(&self) -> Result<Vec<E::Scalar>, SynthesisError> {
        Ok(self.statement().to_scalars())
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
        let pub_vals: Vec<E::Scalar> = self.statement().to_scalars();

        // 1. Allocate the 18 public inputs in exact order matching `public_values()`.
        let mut pub_tlsn_words = Vec::with_capacity(8);
        for (i, &val) in pub_vals.iter().enumerate().take(8) {
            pub_tlsn_words.push(AllocatedNum::alloc_input(
                cs.namespace(|| format!("pub_tlsn_{i}")),
                || Ok(val),
            )?);
        }
        let mut pub_id_commit_words = Vec::with_capacity(8);
        for i in 0..8 {
            pub_id_commit_words.push(AllocatedNum::alloc_input(
                cs.namespace(|| format!("pub_id_commit_{i}")),
                || Ok(pub_vals[8 + i]),
            )?);
        }
        let pub_param_len = AllocatedNum::alloc_input(cs.namespace(|| "pub_param_len"), || {
            Ok(pub_vals[16])
        })?;
        let pub_charset_id = AllocatedNum::alloc_input(cs.namespace(|| "pub_charset_id"), || {
            Ok(pub_vals[17])
        })?;

        // 2. Length one-hot selector: is_len[k - 1] == 1 iff param_len == k (1 <= k <= 64).
        let mut is_len = Vec::with_capacity(MAX_PARAM_LEN);
        let mut len_sum = LinearCombination::<E::Scalar>::zero();
        let mut len_weighted = LinearCombination::<E::Scalar>::zero();
        for k in 1..=MAX_PARAM_LEN {
            let bit = AllocatedBit::alloc(
                cs.namespace(|| format!("is_len_{k}")),
                Some(self.param_len == k),
            )?;
            let b = Boolean::from(bit);
            len_sum = len_sum + &b.lc(CS::one(), E::Scalar::ONE);
            len_weighted = len_weighted + &b.lc(CS::one(), E::Scalar::from(k as u64));
            is_len.push(b);
        }
        cs.enforce(
            || "len_one_hot",
            |_| len_sum,
            |lc| lc + CS::one(),
            |lc| lc + CS::one(),
        );
        cs.enforce(
            || "len_matches_public",
            |_| len_weighted,
            |lc| lc + CS::one(),
            |lc| lc + pub_param_len.get_variable(),
        );

        // one_block == 1 iff param_len <= 39 (so param_len + 16 <= 55 fits in 1 SHA-256 block).
        let one_block_bit = AllocatedBit::alloc(
            cs.namespace(|| "one_block"),
            Some(self.param_len + BLINDER_LEN <= 55),
        )?;
        let mut one_block_lc = LinearCombination::<E::Scalar>::zero();
        for b in &is_len[..39] {
            one_block_lc = one_block_lc + &b.lc(CS::one(), E::Scalar::ONE);
        }
        cs.enforce(
            || "one_block_def",
            |_| one_block_lc,
            |lc| lc + CS::one(),
            |lc| lc + one_block_bit.get_variable(),
        );

        // 3. Charset one-hot selector: is_charset[c] == 1 iff charset == c (0..5).
        let mut is_charset_vec = Vec::with_capacity(5);
        let mut charset_sum = LinearCombination::<E::Scalar>::zero();
        let mut charset_weighted = LinearCombination::<E::Scalar>::zero();
        for c in 0..5u32 {
            let bit = AllocatedBit::alloc(
                cs.namespace(|| format!("is_charset_{c}")),
                Some(self.charset.id() == c),
            )?;
            let b = Boolean::from(bit);
            charset_sum = charset_sum + &b.lc(CS::one(), E::Scalar::ONE);
            charset_weighted = charset_weighted + &b.lc(CS::one(), E::Scalar::from(c as u64));
            is_charset_vec.push(b);
        }
        let is_charset: [Boolean; 5] = is_charset_vec.try_into().unwrap();
        cs.enforce(
            || "charset_one_hot",
            |_| charset_sum,
            |lc| lc + CS::one(),
            |lc| lc + CS::one(),
        );
        cs.enforce(
            || "charset_matches_public",
            |_| charset_weighted,
            |lc| lc + CS::one(),
            |lc| lc + pub_charset_id.get_variable(),
        );

        // 4. Allocate private witness bits: param_padded[64], blinder[16], id_salt[32].
        let mut param_bits: Vec<[Boolean; 8]> = Vec::with_capacity(MAX_PARAM_LEN);
        let mut param_byte_lcs: Vec<LinearCombination<E::Scalar>> =
            Vec::with_capacity(MAX_PARAM_LEN);
        for p in 0..MAX_PARAM_LEN {
            let bits = alloc_byte_bits(cs.namespace(|| format!("param_{p}")), self.param_padded[p])?;
            let byte_lc = pack_be_lc::<E::Scalar, CS>(&bits);

            // active[p] = sum_{i=p..64} is_len[i] == (p < param_len).
            let mut active_lc = LinearCombination::<E::Scalar>::zero();
            for b in &is_len[p..MAX_PARAM_LEN] {
                active_lc = active_lc + &b.lc(CS::one(), E::Scalar::ONE);
            }

            // Inactive bytes must be zero: (1 - active[p]) * param[p] == 0.
            cs.enforce(
                || format!("param_zero_pad_{p}"),
                |lc| lc + CS::one() - &active_lc,
                |_| byte_lc.clone(),
                |lc| lc,
            );

            // Active bytes must belong to the policy's allowed charset.
            enforce_byte_charset(
                cs.namespace(|| format!("charset_{p}")),
                &bits,
                &is_charset,
                &active_lc,
                p < self.param_len,
                self.param_padded[p],
                self.charset,
            )?;

            param_bits.push(bits);
            param_byte_lcs.push(byte_lc);
        }

        let mut blinder_byte_lcs = Vec::with_capacity(BLINDER_LEN);
        for j in 0..BLINDER_LEN {
            let bits = alloc_byte_bits(cs.namespace(|| format!("blinder_{j}")), self.blinder[j])?;
            blinder_byte_lcs.push(pack_be_lc::<E::Scalar, CS>(&bits));
        }

        let mut salt_bits = Vec::with_capacity(ID_SALT_LEN * 8);
        for j in 0..ID_SALT_LEN {
            let bits = alloc_byte_bits(cs.namespace(|| format!("salt_{j}")), self.id_salt[j])?;
            salt_bits.extend_from_slice(&bits);
        }

        // 5. Hash 1: tlsn_commitment = SHA256(param[0..param_len] || blinder[0..16]).
        // Build the 128-byte (2-block) padded buffer in-circuit and bind every byte.
        let tlsn_buf_bytes =
            build_tlsn_padded_buffer(&self.param_padded[..self.param_len], &self.blinder);
        let mut expected_buf_lcs: Vec<LinearCombination<E::Scalar>> =
            vec![LinearCombination::zero(); 128];

        // 5a. Parameter bytes at indices 0..64 (already zero-padded for p >= param_len).
        for p in 0..MAX_PARAM_LEN {
            expected_buf_lcs[p] = expected_buf_lcs[p].clone() + &param_byte_lcs[p];
        }

        // 5b. Shifted blinder bytes: for each k in 1..=64 and j in 0..16,
        // add is_len[k-1] * blinder[j] at position p = k + j.
        for k in 1..=MAX_PARAM_LEN {
            let active_k = self.param_len == k;
            for j in 0..BLINDER_LEN {
                let prod = AllocatedNum::alloc(
                    cs.namespace(|| format!("blinder_shift_k{k}_j{j}")),
                    || {
                        Ok(if active_k {
                            E::Scalar::from(self.blinder[j] as u64)
                        } else {
                            E::Scalar::ZERO
                        })
                    },
                )?;
                cs.enforce(
                    || format!("blinder_shift_eq_k{k}_j{j}"),
                    |_| is_len[k - 1].lc(CS::one(), E::Scalar::ONE),
                    |_| blinder_byte_lcs[j].clone(),
                    |lc| lc + prod.get_variable(),
                );
                expected_buf_lcs[k + j] = expected_buf_lcs[k + j].clone() + prod.get_variable();
            }
        }

        // 5c. 0x80 padding byte at position param_len + 16 (range 17..=80).
        let c80 = E::Scalar::from(0x80u64);
        for k in 1..=MAX_PARAM_LEN {
            expected_buf_lcs[k + BLINDER_LEN] =
                expected_buf_lcs[k + BLINDER_LEN].clone() + &is_len[k - 1].lc(CS::one(), c80);
        }

        // 5d. Big-endian 64-bit bit-length ((k + 16) * 8 <= 640, so only bytes 62..64 or 126..128).
        for k in 1..=MAX_PARAM_LEN {
            let bit_len = ((k + BLINDER_LEN) * 8) as u64;
            let hi = E::Scalar::from(bit_len >> 8);
            let lo = E::Scalar::from(bit_len & 0xff);
            let (hi_idx, lo_idx) = if k + BLINDER_LEN <= 55 {
                (62, 63)
            } else {
                (126, 127)
            };
            expected_buf_lcs[hi_idx] =
                expected_buf_lcs[hi_idx].clone() + &is_len[k - 1].lc(CS::one(), hi);
            expected_buf_lcs[lo_idx] =
                expected_buf_lcs[lo_idx].clone() + &is_len[k - 1].lc(CS::one(), lo);
        }

        // Allocate bits for the 128-byte buffer and enforce pack(bits) == expected_buf_lcs[p].
        let mut tlsn_buf_bits = Vec::with_capacity(128 * 8);
        for p in 0..128 {
            let bits = alloc_byte_bits(cs.namespace(|| format!("tlsn_buf_{p}")), tlsn_buf_bytes[p])?;
            let packed = pack_be_lc::<E::Scalar, CS>(&bits);
            cs.enforce(
                || format!("tlsn_buf_bind_{p}"),
                |_| packed,
                |lc| lc + CS::one(),
                |_| expected_buf_lcs[p].clone(),
            );
            tlsn_buf_bits.extend_from_slice(&bits);
        }

        // Compress block 0 and block 1; select block 0 if one_block == 1 else block 1.
        let iv: Vec<UInt32> = SHA256_IV.iter().map(|&v| UInt32::constant(v)).collect();
        let h1 = sha256_compression_function(
            cs.namespace(|| "tlsn_sha256_block0"),
            &tlsn_buf_bits[0..512],
            &iv,
        )?;
        let h2 = sha256_compression_function(
            cs.namespace(|| "tlsn_sha256_block1"),
            &tlsn_buf_bits[512..1024],
            &h1,
        )?;
        for w in 0..8 {
            let w1_lc = pack_be_lc::<E::Scalar, CS>(&h1[w].clone().into_bits_be());
            let w2_lc = pack_be_lc::<E::Scalar, CS>(&h2[w].clone().into_bits_be());
            // one_block * (h1[w] - h2[w]) == pub_tlsn_words[w] - h2[w]
            cs.enforce(
                || format!("tlsn_digest_select_{w}"),
                |lc| lc + one_block_bit.get_variable(),
                |_| w1_lc - &w2_lc,
                |lc| lc + pub_tlsn_words[w].get_variable() - &w2_lc,
            );
        }

        // 6. Hash 2: id_commit = SHA256(ID_COMMIT_DOMAIN(20) || param_padded(64) || len_u8(1) || salt(32)).
        // Fixed 117 bytes -> always 2 SHA-256 blocks, no dynamic shifting.
        let len_bits = alloc_byte_bits(cs.namespace(|| "len_u8"), self.param_len as u8)?;
        cs.enforce(
            || "len_u8_matches_public",
            |_| pack_be_lc::<E::Scalar, CS>(&len_bits),
            |lc| lc + CS::one(),
            |lc| lc + pub_param_len.get_variable(),
        );

        let mut id_preimage_bits = Vec::with_capacity((20 + MAX_PARAM_LEN + 1 + ID_SALT_LEN) * 8);
        for &byte in ID_COMMIT_DOMAIN {
            for i in 0..8 {
                id_preimage_bits.push(Boolean::constant((byte >> (7 - i)) & 1 == 1));
            }
        }
        for bits in &param_bits {
            id_preimage_bits.extend_from_slice(bits);
        }
        id_preimage_bits.extend_from_slice(&len_bits);
        id_preimage_bits.extend_from_slice(&salt_bits);

        let id_hash_bits = sha256(cs.namespace(|| "id_commit_sha256"), &id_preimage_bits)?;
        for w in 0..8 {
            let word_lc = pack_be_lc::<E::Scalar, CS>(&id_hash_bits[w * 32..(w + 1) * 32]);
            cs.enforce(
                || format!("id_commit_digest_{w}"),
                |_| word_lc,
                |lc| lc + CS::one(),
                |lc| lc + pub_id_commit_words[w].get_variable(),
            );
        }

        Ok(())
    }
}

/// Transparent Spartan2 keys, cached once per process (and optionally on disk).
struct Keys {
    pk: SpartanProverKey<E>,
    vk: SpartanVerifierKey<E>,
}

static KEYS: OnceLock<Keys> = OnceLock::new();

/// Versioned filename for on-disk key caching so layout changes invalidate stale caches.
const CACHE_FILENAME: &str = "thoth-tlsn-param-proof-v1.bin";

#[derive(Serialize, Deserialize)]
struct CachedKeys {
    pk: SpartanProverKey<E>,
    vk: SpartanVerifierKey<E>,
}

fn cache_path() -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("THOTH_TLSN_ZK_CACHE_DIR")
        && !dir.is_empty()
    {
        return Some(PathBuf::from(dir).join(CACHE_FILENAME));
    }
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
        && !xdg.is_empty()
    {
        return Some(PathBuf::from(xdg).join("thoth-tlsn").join(CACHE_FILENAME));
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        return Some(
            PathBuf::from(home)
                .join(".cache")
                .join("thoth-tlsn")
                .join(CACHE_FILENAME),
        );
    }
    None
}

fn load_cached(path: &Path) -> Option<Keys> {
    let bytes = fs::read(path).ok()?;
    let cached: CachedKeys = bincode::deserialize(&bytes).ok()?;
    Some(Keys {
        pk: cached.pk,
        vk: cached.vk,
    })
}

fn save_cached(path: &Path, keys: &Keys) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(bytes) = bincode::serialize(&(&keys.pk, &keys.vk)) {
        let tmp = path.with_extension("tmp");
        if fs::write(&tmp, &bytes).is_ok() {
            let _ = fs::rename(&tmp, path);
        }
    }
}

fn keys() -> Result<&'static Keys> {
    if let Some(cached) = KEYS.get() {
        return Ok(cached);
    }
    let path = cache_path();
    let built = if let Some(ref p) = path {
        if let Some(loaded) = load_cached(p) {
            loaded
        } else {
            let (pk, vk) = S::setup(PathParamCircuit::<Scalar>::shape_dummy())
                .map_err(|err| anyhow!("spartan setup failed: {err:?}"))?;
            let k = Keys { pk, vk };
            save_cached(p, &k);
            k
        }
    } else {
        let (pk, vk) = S::setup(PathParamCircuit::<Scalar>::shape_dummy())
            .map_err(|err| anyhow!("spartan setup failed: {err:?}"))?;
        Keys { pk, vk }
    };
    let _ = KEYS.set(built);
    Ok(KEYS.get().expect("keys initialized"))
}

/// Generate a serialized SpartanZkSNARK proof for one hidden path parameter.
pub fn prove_param(witness: &ParamWitness) -> Result<(ParamStatement, Vec<u8>)> {
    let circuit = PathParamCircuit::<Scalar>::from_witness(witness)?;
    let statement = circuit.statement();
    let Keys { pk, .. } = keys()?;
    let prep = S::prep_prove(pk, circuit.clone(), true)
        .map_err(|err| anyhow!("spartan prep_prove failed: {err:?}"))?;
    let (proof, _) = S::prove(pk, circuit, prep, true)
        .map_err(|err| anyhow!("spartan prove failed: {err:?}"))?;
    let bytes = bincode::serialize(&proof).context("failed to serialize param proof")?;
    Ok((statement, bytes))
}

/// Verify a serialized SpartanZkSNARK proof against its expected public statement.
pub fn verify_param(statement: &ParamStatement, proof_bytes: &[u8]) -> Result<()> {
    if statement.param_len == 0 || statement.param_len > MAX_PARAM_LEN {
        bail!(
            "parameter length {} is outside 1..={MAX_PARAM_LEN}",
            statement.param_len
        );
    }
    let proof: S = bincode::deserialize(proof_bytes).context("malformed param proof")?;
    let Keys { vk, .. } = keys()?;
    let verified_publics = proof
        .verify(vk)
        .map_err(|err| anyhow!("param ZK proof failed verification: {err:?}"))?;
    let expected_publics = statement.to_scalars::<Scalar>();
    if verified_publics != expected_publics {
        bail!("param ZK proof public inputs do not match expected statement");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    fn prove_and_verify(param: &[u8], charset: Charset) -> Result<()> {
        let witness = ParamWitness {
            param: param.to_vec(),
            blinder: [0x11; BLINDER_LEN],
            id_salt: [0x22; ID_SALT_LEN],
            charset,
        };
        let (stmt, proof) = prove_param(&witness)?;
        verify_param(&stmt, &proof)
    }

    fn run_r1cs(
        circuit: &PathParamCircuit<Scalar>,
    ) -> bellpepper_core::test_cs::TestConstraintSystem<Scalar> {
        let mut cs = bellpepper_core::test_cs::TestConstraintSystem::<Scalar>::new();
        SpartanCircuit::<E>::synthesize(circuit, &mut cs, &[], &[], None).expect("synthesize");
        cs
    }

    #[test]
    fn charset_predicate_in_circuit_matches_all_256_bytes() {
        // Test the in-circuit charset gadget directly across all 256 byte values for all 5
        // charsets (1,280 cases), verifying zero false accepts and zero false rejects.
        use bellpepper_core::test_cs::TestConstraintSystem;

        for charset in [
            Charset::Digits,
            Charset::Hex,
            Charset::Uuid,
            Charset::Alnum,
            Charset::Slug,
        ] {
            for b in 0u8..=255 {
                let mut cs = TestConstraintSystem::<Scalar>::new();
                let bits = alloc_byte_bits(cs.namespace(|| "b"), b).unwrap();
                let is_charset: [Boolean; 5] = (0..5u32)
                    .map(|c| {
                        Boolean::from(
                            AllocatedBit::alloc(
                                cs.namespace(|| format!("c{c}")),
                                Some(charset.id() == c),
                            )
                            .unwrap(),
                        )
                    })
                    .collect::<Vec<_>>()
                    .try_into()
                    .unwrap();
                let active_lc = LinearCombination::<Scalar>::zero()
                    + TestConstraintSystem::<Scalar>::one();
                enforce_byte_charset(
                    cs.namespace(|| "charset"),
                    &bits,
                    &is_charset,
                    &active_lc,
                    true,
                    b,
                    charset,
                )
                .unwrap();
                assert_eq!(
                    cs.is_satisfied(),
                    charset.allows_byte(b),
                    "charset {charset:?} mismatch on byte 0x{b:02x} ({:?})",
                    b as char
                );
            }
        }
    }

    #[test]
    fn r1cs_boundary_lengths_and_negative_cases() {
        // Every SHA-256 block boundary for param_len + 16:
        // 1 (17B), 39 (55B, max 1-block), 40 (56B, min 2-block with 0x80 in block 0),
        // 47 (63B, 0x80 at byte 63), 48 (64B, 0x80 at byte 64 = block 1 byte 0),
        // 49 (65B, blinder splits across blocks), 64 (80B, max len).
        for len in [1usize, 2, 36, 39, 40, 47, 48, 49, 64] {
            let param: Vec<u8> = (0..len).map(|i| b'a' + (i % 26) as u8).collect();
            let witness = ParamWitness {
                param,
                blinder: [0x33; BLINDER_LEN],
                id_salt: [0x44; ID_SALT_LEN],
                charset: Charset::Slug,
            };
            let circuit = PathParamCircuit::<Scalar>::from_witness(&witness).unwrap();
            let cs = run_r1cs(&circuit);
            assert!(
                cs.is_satisfied(),
                "unsatisfied at len={len}: {:?}",
                cs.which_is_unsatisfied()
            );
            if len == 64 {
                eprintln!("PathParamCircuit constraints: {}", cs.num_constraints());
            }
        }

        // Negative: smuggling payload with space / CR / LF / slash / dot / query / percent.
        for bad in [
            b"42 HTTP/1.1\r\n".as_slice(),
            b"../admin".as_slice(),
            b"42?x=1".as_slice(),
            b"42#frag".as_slice(),
            b"42%2fother".as_slice(),
            b"a/b".as_slice(),
            b"a.b".as_slice(),
        ] {
            let blinder = [0x55; BLINDER_LEN];
            let id_salt = [0x66; ID_SALT_LEN];
            let mut param_padded = [0u8; MAX_PARAM_LEN];
            param_padded[..bad.len()].copy_from_slice(bad);
            let circuit = PathParamCircuit::<Scalar> {
                param_padded,
                param_len: bad.len(),
                blinder,
                id_salt,
                charset: Charset::Slug,
                tlsn_commitment: compute_tlsn_commitment(bad, &blinder).unwrap(),
                id_commit: compute_id_commit(bad, &id_salt).unwrap(),
                _p: PhantomData,
            };
            let cs = run_r1cs(&circuit);
            assert!(
                !cs.is_satisfied(),
                "smuggling payload {:?} should fail R1CS",
                String::from_utf8_lossy(bad)
            );
        }

        // Negative: tampered tlsn_commitment.
        {
            let witness = ParamWitness {
                param: b"42".to_vec(),
                blinder: [0x11; BLINDER_LEN],
                id_salt: [0x22; ID_SALT_LEN],
                charset: Charset::Digits,
            };
            let mut circuit = PathParamCircuit::<Scalar>::from_witness(&witness).unwrap();
            circuit.tlsn_commitment[0] ^= 1;
            let cs = run_r1cs(&circuit);
            assert!(!cs.is_satisfied());
        }

        // Negative: tampered id_commit.
        {
            let witness = ParamWitness {
                param: b"42".to_vec(),
                blinder: [0x11; BLINDER_LEN],
                id_salt: [0x22; ID_SALT_LEN],
                charset: Charset::Digits,
            };
            let mut circuit = PathParamCircuit::<Scalar>::from_witness(&witness).unwrap();
            circuit.id_commit[31] ^= 1;
            let cs = run_r1cs(&circuit);
            assert!(!cs.is_satisfied());
        }
    }

    #[test]
    fn full_spartan_zk_prove_and_verify_roundtrip() {
        let t0 = Instant::now();
        let _ = keys().unwrap();
        let setup_ms = t0.elapsed().as_millis();

        let t1 = Instant::now();
        let witness = ParamWitness {
            param: b"550e8400-e29b-41d4-a716-446655440000".to_vec(), // 36-byte UUID
            blinder: [0x11; BLINDER_LEN],
            id_salt: [0x22; ID_SALT_LEN],
            charset: Charset::Uuid,
        };
        let (stmt, proof) = prove_param(&witness).unwrap();
        let prove_ms = t1.elapsed().as_millis();

        let t2 = Instant::now();
        verify_param(&stmt, &proof).unwrap();
        let verify_ms = t2.elapsed().as_millis();

        eprintln!(
            "SpartanZkSNARK stats: setup={setup_ms}ms, prove={prove_ms}ms, verify={verify_ms}ms, proof_bytes={}",
            proof.len()
        );

        // Wrong commitment must fail verification.
        let mut bad_stmt = stmt.clone();
        bad_stmt.tlsn_commitment[0] ^= 0xff;
        assert!(verify_param(&bad_stmt, &proof).is_err());

        // Wrong id_commit must fail verification.
        let mut bad_id = stmt.clone();
        bad_id.id_commit[0] ^= 0xff;
        assert!(verify_param(&bad_id, &proof).is_err());

        // Wrong charset must fail verification.
        let mut bad_charset = stmt.clone();
        bad_charset.charset = Charset::Digits;
        assert!(verify_param(&bad_charset, &proof).is_err());

        // 2-block boundary length (48 bytes) also proves and verifies end-to-end.
        prove_and_verify(&[b'a'; 48], Charset::Alnum).unwrap();
    }
}
