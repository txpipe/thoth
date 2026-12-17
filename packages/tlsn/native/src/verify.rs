// The presentation verifier a tlsn@1 attestor calls: it checks the notary's signature,
// the server identity and the transcript proof, and prints what they authenticate.
// It does not decide whether to trust the notary; the attestor pins its key.

use std::{io::Read as _, path::PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use tlsn::{
    attestation::{
        Field,
        presentation::{Presentation, PresentationOutput},
    },
    hash::HashAlgId,
    transcript::{Direction as TranscriptDirection, TranscriptCommitment},
};

use crate::{
    common::{NotaryKeyJson, crypto_provider},
    param_proof::{Charset, ParamStatement, verify_param},
};

/// The largest presentation the verifier reads from stdin.
const MAX_PRESENTATION_HEX: u64 = 4 << 20;

/// The largest param-proof batch the verifier reads from stdin.
const MAX_PARAM_CHECKS_JSON: u64 = 8 << 20;

#[derive(Deserialize)]
struct Input {
    presentation: String,
}

/// Mirror of `tlsn_attestation::Body`'s `transcript_commitments` field, read only from
/// the already-verified `Attestation.body` returned by `Presentation::verify`.
#[derive(Deserialize)]
struct BodyCommitments {
    transcript_commitments: Vec<Field<TranscriptCommitment>>,
}

/// One direction of the transcript: its full length, the bytes, and which of them are revealed.
#[derive(Serialize)]
struct Direction {
    length: usize,
    /// Every byte as lowercase hex; a byte outside `revealed` is `00` and carries no data.
    data: String,
    /// Revealed byte ranges, `[start, end)`, sorted and disjoint.
    revealed: Vec<[usize; 2]>,
}

/// One notary-signed plaintext hash commitment from the verified attestation body.
#[derive(Serialize)]
struct CommitmentJson {
    direction: &'static str,
    ranges: Vec<[usize; 2]>,
    alg: String,
    hash: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Output {
    notary_key: NotaryKeyJson,
    /// The DNS name the server's certificate was verified for.
    server_name: String,
    /// When the notary saw the server's hello, Unix seconds, by the notary's clock.
    time: u64,
    sent: Direction,
    received: Direction,
    extensions: Vec<ExtensionJson>,
    /// All notary-signed plaintext hash commitments in the attestation, including unrevealed ones.
    commitments: Vec<CommitmentJson>,
}

#[derive(Serialize)]
struct ExtensionJson {
    id: String,
    value: String,
}

fn alg_name(alg: HashAlgId) -> String {
    if alg == HashAlgId::SHA256 {
        "sha256".to_string()
    } else if alg == HashAlgId::BLAKE3 {
        "blake3".to_string()
    } else if alg == HashAlgId::KECCAK256 {
        "keccak256".to_string()
    } else {
        alg.to_string()
    }
}

/// Read `{ "presentation": "<hex>" }` from stdin, verify it, and print the result as JSON.
pub async fn run(root_cert: Option<PathBuf>) -> Result<()> {
    let mut raw = String::new();
    std::io::stdin()
        .take(MAX_PRESENTATION_HEX)
        .read_to_string(&mut raw)
        .context("cannot read stdin")?;
    let input: Input = serde_json::from_str(&raw).context("stdin is not a presentation")?;
    let bytes = hex::decode(input.presentation.trim()).context("the presentation is not hex")?;
    let presentation: Presentation =
        bincode::deserialize(&bytes).context("the presentation does not decode")?;

    let notary_key = NotaryKeyJson::from(presentation.verifying_key());
    let provider = crypto_provider(root_cert.as_deref())?;
    let PresentationOutput {
        attestation,
        server_name,
        connection_info,
        transcript,
        extensions,
        ..
    } = presentation
        .verify(&provider)
        .map_err(|err| anyhow!("the presentation does not verify: {err}"))?;

    let Some(server_name) = server_name else {
        bail!("the presentation carries no server identity proof");
    };
    let Some(transcript) = transcript else {
        bail!("the presentation carries no transcript proof");
    };
    let sent = transcript.sent_unsafe(transcript.len_sent())?;
    let received = transcript.received_unsafe(transcript.len_received())?;
    let ranges = |set: &tlsn::rangeset::set::RangeSet<usize>| -> Vec<[usize; 2]> {
        set.iter().map(|range| [range.start, range.end]).collect()
    };

    let body_value = serde_json::to_value(&attestation.body)
        .context("cannot inspect verified attestation body")?;
    let body_commitments: BodyCommitments = serde_json::from_value(body_value)
        .context("cannot decode verified transcript commitments")?;
    let commitments: Vec<CommitmentJson> = body_commitments
        .transcript_commitments
        .into_iter()
        .map(|field| match field.data {
            TranscriptCommitment::Hash(h) => CommitmentJson {
                direction: match h.direction {
                    TranscriptDirection::Sent => "sent",
                    TranscriptDirection::Received => "received",
                },
                ranges: ranges(&h.idx),
                alg: alg_name(h.hash.alg),
                hash: hex::encode(h.hash.value.as_bytes()),
            },
            other => panic!("unsupported transcript commitment kind: {other:?}"),
        })
        .collect();

    let output = Output {
        notary_key,
        server_name: server_name.to_string(),
        time: connection_info.time,
        sent: Direction {
            length: sent.len(),
            data: hex::encode(&sent),
            revealed: ranges(transcript.sent_authed()),
        },
        received: Direction {
            length: received.len(),
            data: hex::encode(&received),
            revealed: ranges(transcript.received_authed()),
        },
        extensions: extensions
            .iter()
            .map(|extension| ExtensionJson {
                id: hex::encode(&extension.id),
                value: hex::encode(&extension.value),
            })
            .collect(),
        commitments,
    };
    println!("{}", serde_json::to_string(&output)?);
    Ok(())
}

#[derive(Deserialize)]
struct VerifyParamsInput {
    checks: Vec<ParamCheckJson>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ParamCheckJson {
    tlsn_commitment: String,
    id_commit: String,
    param_len: usize,
    charset: String,
    proof: String,
}

fn decode_bytes32(hex_str: &str, label: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(hex_str.trim()).with_context(|| format!("{label} is not hex"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("{label} must be 32 bytes"))
}

/// Read `{ "checks": [...] }` from stdin, verify every path-parameter ZK proof, and print `{"ok": true}`.
pub async fn run_verify_params() -> Result<()> {
    let mut raw = String::new();
    std::io::stdin()
        .take(MAX_PARAM_CHECKS_JSON)
        .read_to_string(&mut raw)
        .context("cannot read stdin")?;
    let input: VerifyParamsInput =
        serde_json::from_str(&raw).context("stdin is not a param check batch")?;
    if input.checks.is_empty() {
        bail!("at least one param check is required");
    }
    for (index, check) in input.checks.iter().enumerate() {
        let statement = ParamStatement {
            tlsn_commitment: decode_bytes32(&check.tlsn_commitment, "tlsnCommitment")?,
            id_commit: decode_bytes32(&check.id_commit, "idCommit")?,
            param_len: check.param_len,
            charset: Charset::parse(&check.charset)?,
        };
        let proof_bytes = hex::decode(check.proof.trim())
            .with_context(|| format!("param check {index} proof is not hex"))?;
        verify_param(&statement, &proof_bytes)
            .with_context(|| format!("param check {index} failed"))?;
    }
    println!("{}", serde_json::json!({ "ok": true }));
    Ok(())
}
