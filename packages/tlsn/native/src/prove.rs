// The tlsn@1 prover: fetch one HTTPS request through MPC-TLS with a notary, let the caller
// choose which bytes to reveal and which hidden params to commit, prove each hidden param
// in zero knowledge, and build the presentation.
//
// It talks to its caller over stdin and stdout, one JSON object per line, because
// TLSNotary's hash commitments must be fixed before the notary signs, and the caller
// decides the reveal from the response:
//
//   stdin  → {"host": "…", "target": "/…", "method": "GET", "headers": {…}, "secretHeaders": {…}, "body"?: "…"}
//   stdout ← {"transcript": {"sent": "<hex>", "received": "<hex>"}}
//   stdin  → {"reveal": {"sent": [[start, end], …], "received": [[start, end], …]}, "hidden"?: [{"range": [start, end], "salt": "<hex>"}]}
//   stdout ← {"presentation": "<hex>", "hidden"?: [{"commit": "<hex>", "proof": "<hex>"}]}
//
// Closing stdin instead of sending the reveal aborts without an attestation.

use std::{
    collections::BTreeMap,
    future::IntoFuture,
    io::{BufRead as _, Write as _},
    ops::Range,
    path::PathBuf,
};

use anyhow::{Context, Result, anyhow, bail};
use clap::Args;
use futures::io::{AsyncReadExt as _, AsyncWriteExt as _};
use http_body_util::{BodyExt as _, Full};
use hyper::{Request, body::Bytes};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use tlsn::{
    Session,
    attestation::{
        Attestation, CryptoProvider, Extension,
        presentation::Presentation,
        request::{Request as AttestationRequest, RequestConfig},
    },
    config::{
        prove::ProveConfig, prover::ProverConfig, tls::TlsClientConfig,
        tls_commit::mpc::MpcTlsConfig,
    },
    connection::{HandshakeData, ServerName},
    hash::HashAlgId,
    prover::ProverOutput,
    rangeset::{ops::Set as _, set::RangeSet},
    transcript::{
        Direction, TranscriptCommitConfig, TranscriptCommitment, TranscriptCommitmentKind,
        TranscriptSecret,
    },
};
use tokio::net::TcpStream;
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

use crate::{
    common::{
        CLAIM_CONTEXT_BYTES, CLAIM_CONTEXT_EXTENSION_ID, MAX_HIDDEN_PARAMS, bincode_deserialize,
        crypto_provider, root_store,
    },
    proof::{self, BLINDER_LEN, MAX_VALUE_LEN, SALT_LEN},
};

/// The largest attestation the prover reads back from a notary.
const MAX_ATTESTATION_BYTES: u64 = 1 << 20;

#[derive(Args, Debug)]
pub struct ProveArgs {
    /// The notary's address, `host:port`.
    #[arg(long)]
    notary: String,
    /// The 32-byte claim context digest the notary signs, as hex.
    #[arg(long)]
    claim_context: String,
    /// Connect to this `host:port` instead of `<host>:443`, keeping the request host as SNI.
    #[arg(long)]
    connect: Option<String>,
    /// A DER root certificate to trust in place of the Mozilla roots, for test servers.
    #[arg(long)]
    root_cert: Option<PathBuf>,
    /// Bytes the prover may send; the MPC cost grows with it.
    #[arg(long, default_value_t = 1 << 12)]
    max_sent: usize,
    /// Bytes the prover may receive; the MPC cost grows with it.
    #[arg(long, default_value_t = 1 << 14)]
    max_recv: usize,
}

fn default_method() -> String {
    "GET".to_string()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Setup {
    /// Server DNS name, sent as SNI and as the `Host` header.
    host: String,
    /// Exact origin-form request target sent verbatim (never passed on argv).
    target: String,
    #[serde(default = "default_method")]
    method: String,
    /// Public headers revealed to attestors.
    #[serde(default)]
    headers: BTreeMap<String, String>,
    /// Headers sent with the request whose values the caller keeps hidden.
    #[serde(default)]
    secret_headers: BTreeMap<String, String>,
    #[serde(default)]
    body: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Reveal {
    reveal: RevealRanges,
    /// Optional unrevealed sent ranges to SHA-256 commit and prove in zero knowledge.
    #[serde(default)]
    hidden: Vec<HiddenRequest>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HiddenRequest {
    range: [usize; 2],
    salt: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevealRanges {
    sent: Vec<[usize; 2]>,
    received: Vec<[usize; 2]>,
}

#[derive(Serialize)]
struct ProveOutput {
    presentation: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    hidden: Vec<HiddenProofJson>,
}

#[derive(Serialize)]
struct HiddenProofJson {
    commit: String,
    proof: String,
}

#[derive(Debug)]
struct ParsedHidden {
    range: Range<usize>,
    salt: [u8; SALT_LEN],
}

/// The largest line the caller may send.
const MAX_LINE_BYTES: u64 = 1 << 20;

/// Read one JSON line from the caller; `None` when it closed stdin.
fn read_line<T: for<'de> Deserialize<'de>>(input: &mut impl std::io::BufRead) -> Result<Option<T>> {
    let mut line = String::new();
    if std::io::Read::take(input, MAX_LINE_BYTES).read_line(&mut line)? == 0 {
        return Ok(None);
    }
    Ok(Some(
        serde_json::from_str(&line).context("the caller sent malformed JSON")?,
    ))
}

/// Check that ranges are sorted, disjoint, non-empty and inside `len`.
fn ranges_within(ranges: &[[usize; 2]], len: usize) -> Result<Vec<Range<usize>>> {
    let mut previous_end = 0;
    ranges
        .iter()
        .map(|&[start, end]| {
            if start < previous_end || end <= start || end > len {
                bail!("reveal ranges must be sorted, disjoint and inside the transcript");
            }
            previous_end = end;
            Ok(start..end)
        })
        .collect()
}

/// Validate hidden ranges with the same rules `verify` applies: at most 8, sorted,
/// non-touching, 1..=64 bytes, inside `sent`, disjoint from `reveal_sent`, allowed charset.
fn parse_hidden_requests(
    hidden: &[HiddenRequest],
    sent: &[u8],
    reveal_sent: &RangeSet<usize>,
) -> Result<Vec<ParsedHidden>> {
    if hidden.len() > MAX_HIDDEN_PARAMS {
        bail!("at most {MAX_HIDDEN_PARAMS} hidden params are allowed");
    }
    let mut parsed = Vec::with_capacity(hidden.len());
    let mut previous_end: Option<usize> = None;
    for (index, item) in hidden.iter().enumerate() {
        let [start, end] = item.range;
        if end <= start || end > sent.len() {
            bail!("hidden param {index} range is out of bounds");
        }
        let len = end - start;
        if len > MAX_VALUE_LEN {
            bail!("hidden param {index} exceeds {MAX_VALUE_LEN} bytes");
        }
        if let Some(prev) = previous_end
            && start <= prev
        {
            bail!("hidden param {index} must be sorted and non-touching");
        }
        let range = start..end;
        if !reveal_sent.is_disjoint(&RangeSet::from(range.clone())) {
            bail!("hidden param {index} overlaps revealed bytes");
        }
        if !sent[range.clone()]
            .iter()
            .all(|&b| proof::is_allowed_byte(b))
        {
            bail!("hidden param {index} contains a disallowed byte");
        }
        let salt_bytes = hex::decode(item.salt.trim())
            .map_err(|_| anyhow!("hidden param {index} salt is not hex"))?;
        let salt: [u8; SALT_LEN] = salt_bytes
            .try_into()
            .map_err(|_| anyhow!("hidden param {index} salt must be {SALT_LEN} bytes"))?;
        previous_end = Some(end);
        parsed.push(ParsedHidden { range, salt });
    }
    Ok(parsed)
}

/// Prove the request and print `{ "presentation": "<hex>", "hidden"?: [...] }`.
pub async fn run(args: ProveArgs) -> Result<()> {
    let claim_context = hex::decode(&args.claim_context).context("claim context is not hex")?;
    if claim_context.len() != CLAIM_CONTEXT_BYTES {
        bail!("the claim context digest must be 32 bytes");
    }

    let mut stdin = std::io::stdin().lock();
    let Some(setup) = read_line::<Setup>(&mut stdin)? else {
        bail!("the caller closed stdin before the setup line");
    };
    if setup.host.is_empty() {
        bail!("the request host cannot be empty");
    }
    if !setup.target.starts_with('/') {
        bail!("the request target must be in origin form");
    }

    let notary_socket = TcpStream::connect(&args.notary)
        .await
        .with_context(|| format!("cannot reach notary {}", args.notary))?;
    notary_socket.set_nodelay(true)?;
    let session = Session::new(notary_socket.compat());
    let (driver, mut handle) = session.split();
    let driver_task = tokio::spawn(driver);

    let prover = handle
        .new_prover(ProverConfig::builder().build()?)?
        .commit(
            MpcTlsConfig::builder()
                .max_sent_data(args.max_sent)
                .max_recv_data(args.max_recv)
                .build()?,
        )
        .await?;

    let connect_addr = args
        .connect
        .clone()
        .unwrap_or_else(|| format!("{}:443", setup.host));
    let server_socket = TcpStream::connect(&connect_addr)
        .await
        .with_context(|| format!("cannot reach server {connect_addr}"))?;
    server_socket.set_nodelay(true)?;

    let (tls_connection, prover) = prover.connect(
        TlsClientConfig::builder()
            .server_name(ServerName::Dns(setup.host.clone().try_into()?))
            .root_store(root_store(args.root_cert.as_deref())?)
            .build()?,
        server_socket.compat(),
    )?;
    let prover_task = tokio::spawn(prover.into_future());

    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .title_case_headers(true)
        .handshake(TokioIo::new(tls_connection.compat()))
        .await?;
    tokio::spawn(connection);

    let mut request = Request::builder()
        .method(setup.method.as_str())
        .uri(setup.target.as_str())
        // Host and Connection come first, as the zkFetch witness requires: an attestor
        // reads the request only through that fixed prefix.
        .header("Host", setup.host.as_str())
        .header("Connection", "close")
        // The attestor matches on the response text, which a compressed body would hide.
        .header("Accept-Encoding", "identity");
    for (name, value) in setup.headers.iter().chain(setup.secret_headers.iter()) {
        request = request.header(name.as_str(), value.as_str());
    }
    let body = Bytes::from(setup.body.unwrap_or_default());
    let response = sender.send_request(request.body(Full::new(body))?).await?;
    // Read the whole body so the transcript holds the complete response.
    response.into_body().collect().await?;

    let mut prover = prover_task.await??;

    // Hand the plaintext to the caller, and commit exactly the bytes it chooses to reveal
    // plus any hidden params.
    {
        let mut stdout = std::io::stdout().lock();
        serde_json::to_writer(
            &mut stdout,
            &serde_json::json!({ "transcript": {
                "sent": hex::encode(prover.transcript().sent()),
                "received": hex::encode(prover.transcript().received()),
            }}),
        )?;
        stdout.write_all(b"\n")?;
        stdout.flush()?;
    }
    let Some(Reveal { reveal, hidden }) = read_line::<Reveal>(&mut stdin)? else {
        bail!("the caller aborted before choosing what to reveal");
    };
    let sent_snapshot = prover.transcript().sent().to_vec();
    let reveal_sent = RangeSet::from(ranges_within(&reveal.sent, sent_snapshot.len())?);
    let reveal_received = RangeSet::from(ranges_within(
        &reveal.received,
        prover.transcript().received().len(),
    )?);
    let parsed_hidden = parse_hidden_requests(&hidden, &sent_snapshot, &reveal_sent)?;

    let mut commit = TranscriptCommitConfig::builder(prover.transcript());
    if !reveal_sent.is_empty() {
        commit.commit_sent(&reveal_sent)?;
    }
    if !reveal_received.is_empty() {
        commit.commit_recv(&reveal_received)?;
    }
    for item in &parsed_hidden {
        commit.commit_with_kind(
            &item.range,
            Direction::Sent,
            TranscriptCommitmentKind::Hash {
                alg: HashAlgId::SHA256,
            },
        )?;
    }
    let mut request_config = RequestConfig::builder();
    request_config.transcript_commit(commit.build()?);
    request_config.extension(Extension {
        id: CLAIM_CONTEXT_EXTENSION_ID.to_vec(),
        value: claim_context,
    });
    let request_config = request_config.build()?;

    let mut prove_config = ProveConfig::builder(prover.transcript());
    if let Some(config) = request_config.transcript_commit() {
        prove_config.transcript_commit(config.clone());
    }
    let ProverOutput {
        transcript_commitments,
        transcript_secrets,
        ..
    } = prover.prove(&prove_config.build()?).await?;

    let mut hidden_proofs = Vec::with_capacity(parsed_hidden.len());
    for (index, item) in parsed_hidden.iter().enumerate() {
        let target_idx = RangeSet::from(item.range.clone());
        let secret = transcript_secrets
            .iter()
            .find_map(|s| match s {
                TranscriptSecret::Hash(h)
                    if h.direction == Direction::Sent
                        && h.idx == target_idx
                        && h.alg == HashAlgId::SHA256 =>
                {
                    Some(h)
                }
                _ => None,
            })
            .ok_or_else(|| anyhow!("missing SHA-256 transcript secret for hidden param {index}"))?;
        let commitment = transcript_commitments
            .iter()
            .find_map(|c| match c {
                TranscriptCommitment::Hash(h)
                    if h.direction == Direction::Sent
                        && h.idx == target_idx
                        && h.hash.alg == HashAlgId::SHA256 =>
                {
                    Some(h)
                }
                _ => None,
            })
            .ok_or_else(|| {
                anyhow!("missing SHA-256 transcript commitment for hidden param {index}")
            })?;
        let blinder: [u8; BLINDER_LEN] = secret
            .blinder
            .as_bytes()
            .try_into()
            .map_err(|_| anyhow!("unexpected TLSNotary blinder length"))?;
        let (tlsn_hash, param_commit, proof_bytes) =
            proof::prove(&sent_snapshot[item.range.clone()], &blinder, &item.salt)
                .with_context(|| format!("failed to prove hidden param {index}"))?;
        if commitment.hash.value.as_bytes() != tlsn_hash.as_slice() {
            bail!("TLSNotary SHA-256 commitment mismatch for hidden param {index}");
        }
        hidden_proofs.push(HiddenProofJson {
            commit: hex::encode(param_commit),
            proof: hex::encode(proof_bytes),
        });
    }

    let prover_transcript = prover.transcript().clone();
    let tls_transcript = prover.tls_transcript().clone();
    prover.close().await?;

    let mut builder = AttestationRequest::builder(&request_config);
    builder
        .server_name(ServerName::Dns(setup.host.try_into()?))
        .handshake_data(HandshakeData {
            certs: tls_transcript
                .server_cert_chain()
                .ok_or_else(|| anyhow!("the server sent no certificate chain"))?
                .to_vec(),
            sig: tls_transcript
                .server_signature()
                .ok_or_else(|| anyhow!("the server sent no signature"))?
                .clone(),
            binding: tls_transcript.certificate_binding().clone(),
        })
        .transcript(prover_transcript)
        .transcript_commitments(transcript_secrets, transcript_commitments);
    let provider = crypto_provider(args.root_cert.as_deref())?;
    let (attestation_request, secrets) = builder.build(&provider)?;

    handle.close();
    let mut socket = driver_task.await??;
    socket
        .write_all(&bincode::serialize(&attestation_request)?)
        .await?;
    socket.close().await?;
    let mut attestation_bytes = Vec::new();
    (&mut socket)
        .take(MAX_ATTESTATION_BYTES)
        .read_to_end(&mut attestation_bytes)
        .await?;
    let attestation: Attestation = bincode_deserialize(&attestation_bytes, MAX_ATTESTATION_BYTES)
        .context("the notary returned no attestation")?;
    attestation_request.validate(&attestation, &CryptoProvider::default())?;

    let mut transcript_proof = secrets.transcript_proof_builder();
    if !reveal_sent.is_empty() {
        transcript_proof.reveal_sent(&reveal_sent)?;
    }
    if !reveal_received.is_empty() {
        transcript_proof.reveal_recv(&reveal_received)?;
    }

    let mut presentation = attestation.presentation_builder(&provider);
    presentation
        .identity_proof(secrets.identity_proof())
        .transcript_proof(transcript_proof.build()?);
    let presentation: Presentation = presentation.build()?;

    let output = ProveOutput {
        presentation: hex::encode(bincode::serialize(&presentation)?),
        hidden: hidden_proofs,
    };
    println!("{}", serde_json::to_string(&output)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(range: [usize; 2]) -> HiddenRequest {
        HiddenRequest {
            range,
            salt: "55".repeat(SALT_LEN),
        }
    }

    #[test]
    fn prove_stdin_structs_reject_unknown_fields() {
        let bad_setup = r#"{"host":"a.example","target":"/","extra":1}"#;
        assert!(serde_json::from_str::<Setup>(bad_setup).is_err());
        let bad_reveal = r#"{"reveal":{"sent":[],"received":[]},"extra":1}"#;
        assert!(serde_json::from_str::<Reveal>(bad_reveal).is_err());
        let bad_ranges = r#"{"reveal":{"sent":[],"received":[],"extra":1}}"#;
        assert!(serde_json::from_str::<Reveal>(bad_ranges).is_err());
        let bad_hidden = format!(
            r#"{{"reveal":{{"sent":[],"received":[]}},"hidden":[{{"range":[0,1],"salt":"{}","extra":1}}]}}"#,
            "55".repeat(SALT_LEN)
        );
        assert!(serde_json::from_str::<Reveal>(&bad_hidden).is_err());
    }

    #[test]
    fn ranges_within_requires_sorted_non_empty_ranges_inside_the_transcript() {
        assert_eq!(ranges_within(&[[0, 2], [2, 5]], 5).unwrap(), [0..2, 2..5]);
        assert!(ranges_within(&[[0, 6]], 5).is_err());
        assert!(ranges_within(&[[3, 3]], 5).is_err());
        assert!(ranges_within(&[[2, 4], [3, 5]], 5).is_err());
    }

    #[test]
    fn parse_hidden_requests_accepts_valid_sorted_non_touching_ranges() {
        let sent = b"GET /path/user_1/item-2 HTTP/1.1\r\n";
        let reveal_sent = RangeSet::from(vec![0..10, 16..17, 23..sent.len()]);
        let parsed =
            parse_hidden_requests(&[req([10, 16]), req([17, 23])], sent, &reveal_sent).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].range, 10..16);
        assert_eq!(parsed[1].range, 17..23);
    }

    #[test]
    fn parse_hidden_requests_rejects_overlap_touching_bounds_charset_and_salt() {
        let sent = b"GET /path/ab.def/zzzz HTTP/1.1\r\n";
        let reveal_none = RangeSet::default();

        // Overlap with revealed bytes.
        let reveal_all = RangeSet::from(0..sent.len());
        let err_overlap = parse_hidden_requests(&[req([17, 21])], sent, &reveal_all).unwrap_err();
        assert!(
            err_overlap.to_string().contains("overlaps revealed"),
            "{err_overlap:#}"
        );

        // Touching ranges.
        let err_touch =
            parse_hidden_requests(&[req([17, 19]), req([19, 21])], sent, &reveal_none).unwrap_err();
        assert!(
            err_touch.to_string().contains("non-touching"),
            "{err_touch:#}"
        );

        // Unsorted ranges.
        let err_unsorted =
            parse_hidden_requests(&[req([19, 21]), req([17, 18])], sent, &reveal_none).unwrap_err();
        assert!(
            err_unsorted.to_string().contains("sorted"),
            "{err_unsorted:#}"
        );

        // Out of bounds / empty.
        assert!(
            parse_hidden_requests(&[req([17, 17])], sent, &reveal_none)
                .unwrap_err()
                .to_string()
                .contains("out of bounds")
        );
        assert!(
            parse_hidden_requests(&[req([17, sent.len() + 1])], sent, &reveal_none)
                .unwrap_err()
                .to_string()
                .contains("out of bounds")
        );

        // Over 64 bytes.
        let long_sent = vec![b'a'; MAX_VALUE_LEN + 2];
        assert!(
            parse_hidden_requests(&[req([0, MAX_VALUE_LEN + 1])], &long_sent, &reveal_none)
                .unwrap_err()
                .to_string()
                .contains("exceeds")
        );

        // More than 8 hidden params.
        let nine: Vec<_> = (0..9).map(|i| req([i * 2, i * 2 + 1])).collect();
        assert!(
            parse_hidden_requests(&nine, &long_sent, &reveal_none)
                .unwrap_err()
                .to_string()
                .contains("at most")
        );

        // Disallowed byte (must not echo the secret value).
        let err_bad = parse_hidden_requests(&[req([10, 16])], sent, &reveal_none).unwrap_err();
        assert!(err_bad.to_string().contains("disallowed byte"));
        assert!(!err_bad.to_string().contains("ab.def"));

        // Bad salt hex / length.
        let bad_salt = HiddenRequest {
            range: [17, 21],
            salt: "55".repeat(31),
        };
        assert!(
            parse_hidden_requests(&[bad_salt], sent, &reveal_none)
                .unwrap_err()
                .to_string()
                .contains("32 bytes")
        );
    }
}
