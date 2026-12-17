// Shared pieces: the claim context extension, size budget, bounded bincode reader,
// notary key and root stores.

use std::path::Path;

use anyhow::{Context, Result, bail};
use bincode::Options as _;
use serde::{Deserialize, Serialize};
use tlsn::{
    attestation::{
        CryptoProvider,
        signing::{Secp256k1Signer, Signer, VerifyingKey},
    },
    verifier::ServerCertVerifier,
    webpki::{CertificateDer, RootCertStore},
};

/// The extension id under which a prover asks the notary to sign the claim context digest.
pub const CLAIM_CONTEXT_EXTENSION_ID: &[u8] = b"thoth.claim-context";

/// Byte length of the claim context digest.
pub const CLAIM_CONTEXT_BYTES: usize = 32;

/// Maximum number of hidden params in one request.
pub const MAX_HIDDEN_PARAMS: usize = 8;

/// Maximum serialized presentation size in bytes (8 MiB hex in TypeScript).
pub const MAX_PRESENTATION_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum hex length of one serialized presentation.
pub const MAX_PRESENTATION_HEX: usize = (MAX_PRESENTATION_BYTES as usize) * 2;

/// Maximum serialized hidden-param proof size in bytes (1 MiB hex in TypeScript).
pub const MAX_PROOF_BYTES: u64 = 512 * 1024;

/// Maximum hex length of one serialized hidden-param proof.
pub const MAX_PROOF_HEX: usize = (MAX_PROOF_BYTES as usize) * 2;

/// Maximum stdin size for `verify`: one presentation, eight proofs, and JSON framing.
pub const MAX_VERIFY_STDIN_BYTES: u64 =
    (MAX_PRESENTATION_HEX + MAX_HIDDEN_PARAMS * MAX_PROOF_HEX + 64 * 1024) as u64;

/// Maximum declared length of one transcript direction, bounding memory before reading it.
pub const MAX_TRANSCRIPT_BYTES: usize = MAX_PRESENTATION_BYTES as usize;

/// Deserialize untrusted bytes written by `bincode::serialize`, bounded to `limit` bytes.
pub fn bincode_deserialize<T: for<'de> Deserialize<'de>>(bytes: &[u8], limit: u64) -> Result<T> {
    Ok(bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(limit)
        .deserialize(bytes)?)
}

/// A notary's public key as the attestor pins it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotaryKeyJson {
    /// The key algorithm, as TLSNotary names it (`k256`, `p256`).
    pub alg: String,
    /// The key bytes, as lowercase hex.
    pub key: String,
}

impl From<&VerifyingKey> for NotaryKeyJson {
    fn from(key: &VerifyingKey) -> Self {
        Self {
            alg: key.alg.to_string(),
            key: hex::encode(&key.data),
        }
    }
}

/// Build the notary's secp256k1 signer from a 32-byte hex key.
pub fn notary_signer(signing_key_hex: &str) -> Result<Secp256k1Signer> {
    let bytes = hex::decode(signing_key_hex.trim().trim_start_matches("0x"))
        .context("the notary signing key is not hex")?;
    if bytes.len() != 32 {
        bail!(
            "the notary signing key must be 32 bytes, got {}",
            bytes.len()
        );
    }
    Secp256k1Signer::new(&bytes).map_err(|err| anyhow::anyhow!("invalid notary signing key: {err}"))
}

/// The public key a notary signing key signs under.
pub fn notary_verifying_key(signing_key_hex: &str) -> Result<NotaryKeyJson> {
    Ok(NotaryKeyJson::from(
        &notary_signer(signing_key_hex)?.verifying_key(),
    ))
}

/// The roots the server certificate must chain to: one DER file, or the Mozilla roots.
pub fn root_store(root_cert: Option<&Path>) -> Result<RootCertStore> {
    match root_cert {
        Some(path) => {
            let der = std::fs::read(path)
                .with_context(|| format!("cannot read root certificate {}", path.display()))?;
            Ok(RootCertStore {
                roots: vec![CertificateDer(der)],
            })
        }
        None => Ok(RootCertStore::mozilla()),
    }
}

/// A crypto provider whose certificate verifier trusts `root_cert`, or the Mozilla roots.
pub fn crypto_provider(root_cert: Option<&Path>) -> Result<CryptoProvider> {
    Ok(match root_cert {
        Some(path) => CryptoProvider {
            cert: ServerCertVerifier::new(&root_store(Some(path))?)?,
            ..Default::default()
        },
        None => CryptoProvider::default(),
    })
}
