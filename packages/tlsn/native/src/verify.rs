// The presentation verifier a tlsn@1 attestor calls: it checks the pinned notary key (when
// supplied), the notary's signature, the server identity, the transcript proof, and any
// hidden-param ZK proofs, and prints what they authenticate.

use std::{io::Read as _, path::PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use tlsn::{
    attestation::{
        Field,
        presentation::{Presentation, PresentationOutput},
    },
    hash::HashAlgId,
    rangeset::{ops::Set as _, set::RangeSet},
    transcript::{Direction as TranscriptDirection, PartialTranscript, TranscriptCommitment},
};

use crate::{
    common::{
        MAX_HIDDEN_PARAMS, MAX_PRESENTATION_BYTES, MAX_PRESENTATION_HEX, MAX_PROOF_HEX,
        MAX_TRANSCRIPT_BYTES, MAX_VERIFY_STDIN_BYTES, NotaryKeyJson, bincode_deserialize,
        crypto_provider,
    },
    proof::{self, MAX_VALUE_LEN},
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Input {
    presentation: String,
    #[serde(default)]
    hidden: Vec<HiddenProofInput>,
    #[serde(default)]
    notary_key: Option<NotaryKeyJson>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HiddenProofInput {
    commit: String,
    proof: String,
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

/// One verified hidden param: its byte range in `sent` and its 32-byte commitment.
#[derive(Serialize)]
struct VerifiedHiddenJson {
    range: [usize; 2],
    commit: String,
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
    hidden: Vec<VerifiedHiddenJson>,
}

#[derive(Serialize)]
struct ExtensionJson {
    id: String,
    value: String,
}

/// A validated hidden-param candidate: one contiguous unrevealed sent range and its SHA-256 hash.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HiddenCandidate {
    range: [usize; 2],
    hash: [u8; 32],
}

/// Compare the presentation's verifying key against the caller's pinned notary key
/// (exact algorithm match, case-insensitive hex key match).
fn check_notary_key(actual: &NotaryKeyJson, expected: &NotaryKeyJson) -> Result<()> {
    if actual.alg != expected.alg || !actual.key.eq_ignore_ascii_case(&expected.key) {
        bail!("the presentation is signed by another notary key");
    }
    Ok(())
}

/// Read both transcript directions after capping their declared lengths so untrusted
/// lengths cannot allocate unbounded memory.
fn read_bounded_transcript(transcript: &PartialTranscript) -> Result<(Vec<u8>, Vec<u8>)> {
    let sent_len = transcript.len_sent();
    let recv_len = transcript.len_received();
    if sent_len > MAX_TRANSCRIPT_BYTES || recv_len > MAX_TRANSCRIPT_BYTES {
        bail!("declared transcript length exceeds maximum size");
    }
    Ok((
        transcript.sent_unsafe(sent_len)?,
        transcript.received_unsafe(recv_len)?,
    ))
}

fn ranges_of(set: &RangeSet<usize>) -> Vec<[usize; 2]> {
    set.iter().map(|range| [range.start, range.end]).collect()
}

/// Raw sent-direction SHA-256 commitment ranges paired with its 32-byte digest.
type RawCommitment = (Vec<[usize; 2]>, [u8; 32]);

/// Extract every sent-direction SHA-256 hash commitment from the verified attestation body.
fn extract_sha256_commitments(commitments: &[TranscriptCommitment]) -> Result<Vec<RawCommitment>> {
    let mut out = Vec::new();
    for commitment in commitments {
        match commitment {
            TranscriptCommitment::Hash(h) => {
                if h.direction == TranscriptDirection::Sent && h.hash.alg == HashAlgId::SHA256 {
                    let hash: [u8; 32] = h
                        .hash
                        .value
                        .as_bytes()
                        .try_into()
                        .map_err(|_| anyhow!("unexpected SHA-256 commitment digest length"))?;
                    out.push((ranges_of(&h.idx), hash));
                }
            }
            _ => bail!("unsupported transcript commitment kind"),
        }
    }
    Ok(out)
}

/// Pure candidate selection rule over sent-direction SHA-256 commitments:
/// each must be one contiguous range of `1..=64` bytes, inside `sent_len`, disjoint from
/// `sent_revealed`, sorted and non-touching (`next.start > prev.end`), and their count must
/// equal `expected_count <= 8`.
fn select_hidden_candidates(
    commitments: &[RawCommitment],
    sent_len: usize,
    sent_revealed: &[[usize; 2]],
    expected_count: usize,
) -> Result<Vec<HiddenCandidate>> {
    if expected_count > MAX_HIDDEN_PARAMS {
        bail!("at most {MAX_HIDDEN_PARAMS} hidden params are allowed");
    }
    let revealed_set = RangeSet::from(
        sent_revealed
            .iter()
            .map(|&[start, end]| start..end)
            .collect::<Vec<_>>(),
    );
    let mut candidates = Vec::with_capacity(commitments.len());
    for (index, (ranges, hash)) in commitments.iter().enumerate() {
        if ranges.len() != 1 {
            bail!(
                "hidden commitment {index} must cover one contiguous range, got {}",
                ranges.len()
            );
        }
        let [start, end] = ranges[0];
        if end <= start || end > sent_len {
            bail!("hidden commitment {index} range is out of bounds");
        }
        let len = end - start;
        if len > MAX_VALUE_LEN {
            bail!("hidden commitment {index} exceeds {MAX_VALUE_LEN} bytes");
        }
        if !revealed_set.is_disjoint(&RangeSet::from(start..end)) {
            bail!("hidden commitment {index} overlaps revealed sent bytes");
        }
        candidates.push(HiddenCandidate {
            range: [start, end],
            hash: *hash,
        });
    }
    candidates.sort_by_key(|c| c.range[0]);
    for pair in candidates.windows(2) {
        if pair[1].range[0] <= pair[0].range[1] {
            bail!("hidden commitments must be disjoint and non-touching");
        }
    }
    if candidates.len() != expected_count {
        bail!(
            "hidden commitment count ({}) does not match hidden proof count ({expected_count})",
            candidates.len()
        );
    }
    Ok(candidates)
}

fn decode_bytes32(hex_str: &str, label: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(hex_str.trim()).with_context(|| format!("{label} is not hex"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("{label} must be 32 bytes"))
}

/// Read `{ "presentation": "<hex>", "hidden"?: [...], "notaryKey"?: {...} }` from stdin,
/// verify it, and print the result as JSON.
pub async fn run(root_cert: Option<PathBuf>) -> Result<()> {
    let mut raw = String::new();
    std::io::stdin()
        .take(MAX_VERIFY_STDIN_BYTES + 1)
        .read_to_string(&mut raw)
        .context("cannot read stdin")?;
    if raw.len() as u64 > MAX_VERIFY_STDIN_BYTES {
        bail!("stdin exceeds maximum verify input size");
    }
    let input: Input =
        serde_json::from_str(&raw).map_err(|err| anyhow!("malformed verify input: {err}"))?;
    let presentation_hex = input.presentation.trim();
    if presentation_hex.len() > MAX_PRESENTATION_HEX {
        bail!("presentation exceeds maximum size");
    }
    let bytes = hex::decode(presentation_hex).context("the presentation is not hex")?;
    let presentation: Presentation = bincode_deserialize(&bytes, MAX_PRESENTATION_BYTES)
        .context("the presentation does not decode")?;

    let notary_key = NotaryKeyJson::from(presentation.verifying_key());
    // When the caller pins a notary key, reject any other key before `Presentation::verify`,
    // because an untrusted presentation can declare arbitrary transcript lengths.
    if let Some(expected) = &input.notary_key {
        check_notary_key(&notary_key, expected)?;
    }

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
    let (sent, received) = read_bounded_transcript(&transcript)?;
    let sent_revealed = ranges_of(transcript.sent_authed());
    let received_revealed = ranges_of(transcript.received_authed());

    let body_value = serde_json::to_value(&attestation.body)
        .context("cannot inspect verified attestation body")?;
    let body_commitments: BodyCommitments = serde_json::from_value(body_value)
        .context("cannot decode verified transcript commitments")?;
    let commitments: Vec<TranscriptCommitment> = body_commitments
        .transcript_commitments
        .into_iter()
        .map(|field| field.data)
        .collect();
    let sha256_commitments = extract_sha256_commitments(&commitments)?;

    let candidates = select_hidden_candidates(
        &sha256_commitments,
        sent.len(),
        &sent_revealed,
        input.hidden.len(),
    )?;

    let mut verified_hidden = Vec::with_capacity(candidates.len());
    for (index, (candidate, item)) in candidates.iter().zip(input.hidden.iter()).enumerate() {
        let commit = decode_bytes32(&item.commit, &format!("hidden param {index} commit"))?;
        let proof_hex = item.proof.trim();
        if proof_hex.len() > MAX_PROOF_HEX {
            bail!("hidden param {index} proof exceeds maximum size");
        }
        let proof_bytes = hex::decode(proof_hex)
            .with_context(|| format!("hidden param {index} proof is not hex"))?;
        let len = candidate.range[1] - candidate.range[0];
        proof::verify(&candidate.hash, &commit, len, &proof_bytes)
            .with_context(|| format!("hidden param {index} proof failed verification"))?;
        verified_hidden.push(VerifiedHiddenJson {
            range: candidate.range,
            commit: hex::encode(commit),
        });
    }

    let output = Output {
        notary_key,
        server_name: server_name.to_string(),
        time: connection_info.time,
        sent: Direction {
            length: sent.len(),
            data: hex::encode(&sent),
            revealed: sent_revealed,
        },
        received: Direction {
            length: received.len(),
            data: hex::encode(&received),
            revealed: received_revealed,
        },
        extensions: extensions
            .iter()
            .map(|extension| ExtensionJson {
                id: hex::encode(&extension.id),
                value: hex::encode(&extension.value),
            })
            .collect(),
        hidden: verified_hidden,
    };
    println!("{}", serde_json::to_string(&output)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use tlsn::{
        hash::{Hash, TypedHash},
        transcript::hash::PlaintextHash,
    };

    use super::*;

    fn commit(ranges: Vec<[usize; 2]>, tag: u8) -> (Vec<[usize; 2]>, [u8; 32]) {
        (ranges, [tag; 32])
    }

    #[test]
    fn verify_input_rejects_unknown_fields() {
        let bad_top = r#"{"presentation":"aa","notary_key":{"alg":"k256","key":"02"}}"#;
        assert!(serde_json::from_str::<Input>(bad_top).is_err());
        let bad_notary = r#"{"presentation":"aa","notaryKey":{"alg":"k256","key":"02","extra":1}}"#;
        assert!(serde_json::from_str::<Input>(bad_notary).is_err());
        let bad_hidden =
            r#"{"presentation":"aa","hidden":[{"commit":"aa","proof":"bb","extra":1}]}"#;
        assert!(serde_json::from_str::<Input>(bad_hidden).is_err());
        let ok = r#"{"presentation":"aa","notaryKey":{"alg":"k256","key":"02"},"hidden":[{"commit":"aa","proof":"bb"}]}"#;
        assert!(serde_json::from_str::<Input>(ok).is_ok());
    }

    #[test]
    fn extract_sha256_commitments_filters_by_sent_direction_and_sha256_alg() {
        let make = |direction: TranscriptDirection, alg: HashAlgId, start: usize, tag: u8| {
            TranscriptCommitment::Hash(PlaintextHash {
                direction,
                idx: RangeSet::from(start..start + 4),
                hash: TypedHash {
                    alg,
                    value: Hash::try_from(vec![tag; 32]).unwrap(),
                },
            })
        };
        let commitments = vec![
            make(TranscriptDirection::Received, HashAlgId::SHA256, 10, 0x11),
            make(TranscriptDirection::Sent, HashAlgId::BLAKE3, 20, 0x22),
            make(TranscriptDirection::Sent, HashAlgId::SHA256, 30, 0x33),
        ];
        let extracted = extract_sha256_commitments(&commitments).unwrap();
        assert_eq!(extracted, vec![(vec![[30, 34]], [0x33; 32])]);
    }

    #[test]
    fn notary_key_check_matches_case_insensitively_and_rejects_mismatch() {
        let actual = NotaryKeyJson {
            alg: "k256".to_string(),
            key: "03abcdef".to_string(),
        };
        check_notary_key(
            &actual,
            &NotaryKeyJson {
                alg: "k256".to_string(),
                key: "03ABCDEF".to_string(),
            },
        )
        .unwrap();
        let wrong_key = check_notary_key(
            &actual,
            &NotaryKeyJson {
                alg: "k256".to_string(),
                key: "02abcdef".to_string(),
            },
        )
        .unwrap_err();
        assert!(wrong_key.to_string().contains("another notary key"));
        let wrong_alg = check_notary_key(
            &actual,
            &NotaryKeyJson {
                alg: "p256".to_string(),
                key: "03abcdef".to_string(),
            },
        )
        .unwrap_err();
        assert!(wrong_alg.to_string().contains("another notary key"));
    }

    #[test]
    fn read_bounded_transcript_accepts_within_limit_and_rejects_above() {
        let ok = PartialTranscript::new(16, 24);
        let (sent, recv) = read_bounded_transcript(&ok).unwrap();
        assert_eq!(sent.len(), 16);
        assert_eq!(recv.len(), 24);

        let err_sent =
            read_bounded_transcript(&PartialTranscript::new(MAX_TRANSCRIPT_BYTES + 1, 0))
                .unwrap_err();
        assert!(err_sent.to_string().contains("declared transcript length"));

        let err_recv =
            read_bounded_transcript(&PartialTranscript::new(0, MAX_TRANSCRIPT_BYTES + 1))
                .unwrap_err();
        assert!(err_recv.to_string().contains("declared transcript length"));
    }

    #[test]
    fn candidate_rule_sorts_valid_unrevealed_commitments() {
        let commitments = vec![commit(vec![[20, 25]], 2), commit(vec![[10, 14]], 1)];
        let revealed = [[0, 10], [14, 20], [25, 40]];
        let selected = select_hidden_candidates(&commitments, 40, &revealed, 2).unwrap();
        assert_eq!(
            selected,
            vec![
                HiddenCandidate {
                    range: [10, 14],
                    hash: [1; 32]
                },
                HiddenCandidate {
                    range: [20, 25],
                    hash: [2; 32]
                },
            ]
        );
    }

    #[test]
    fn candidate_rule_rejects_out_of_bounds_or_empty_range() {
        let past_end = vec![commit(vec![[35, 41]], 1)];
        let err_past = select_hidden_candidates(&past_end, 40, &[], 1).unwrap_err();
        assert!(
            err_past.to_string().contains("out of bounds"),
            "{err_past:#}"
        );

        let empty = vec![commit(vec![[10, 10]], 1)];
        let err_empty = select_hidden_candidates(&empty, 40, &[], 1).unwrap_err();
        assert!(
            err_empty.to_string().contains("out of bounds"),
            "{err_empty:#}"
        );
    }

    #[test]
    fn candidate_rule_rejects_revealed_sha256_commitment() {
        let commitments = vec![commit(vec![[10, 14]], 1)];
        let revealed = [[0, 40]];
        let err = select_hidden_candidates(&commitments, 40, &revealed, 1).unwrap_err();
        assert!(err.to_string().contains("overlaps revealed"), "{err:#}");
    }

    #[test]
    fn candidate_rule_rejects_multi_range_commitment() {
        let commitments = vec![commit(vec![[10, 12], [14, 16]], 1)];
        let revealed = [[0, 10], [12, 14], [16, 40]];
        let err = select_hidden_candidates(&commitments, 40, &revealed, 1).unwrap_err();
        assert!(err.to_string().contains("contiguous"), "{err:#}");
    }

    #[test]
    fn candidate_rule_rejects_touching_commitments() {
        let commitments = vec![commit(vec![[10, 14]], 1), commit(vec![[14, 18]], 2)];
        let revealed = [[0, 10], [18, 40]];
        let err = select_hidden_candidates(&commitments, 40, &revealed, 2).unwrap_err();
        assert!(err.to_string().contains("non-touching"), "{err:#}");
    }

    #[test]
    fn candidate_rule_rejects_count_mismatch() {
        let commitments = vec![commit(vec![[10, 14]], 1)];
        let revealed = [[0, 10], [14, 40]];
        assert!(select_hidden_candidates(&commitments, 40, &revealed, 0).is_err());
        assert!(select_hidden_candidates(&commitments, 40, &revealed, 2).is_err());
    }

    #[test]
    fn candidate_rule_rejects_oversized_or_too_many_commitments() {
        let oversized = vec![commit(vec![[10, 10 + MAX_VALUE_LEN + 1]], 1)];
        let revealed = [[0, 10]];
        assert!(select_hidden_candidates(&oversized, 100, &revealed, 1).is_err());

        let nine: Vec<_> = (0..9)
            .map(|i| commit(vec![[i * 3, i * 3 + 2]], i as u8))
            .collect();
        assert!(select_hidden_candidates(&nine, 40, &[], 9).is_err());
        assert!(select_hidden_candidates(&nine, 40, &[], 8).is_err());
    }
}
