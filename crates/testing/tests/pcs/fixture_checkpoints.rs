use b_spartan_core::{CodecReader, TowerBytes};
use sha2::{Digest, Sha256};

use super::*;

mod fixture_data {
    include!("../../../pcs/tests/support/fixture_data.rs");
}

const MANIFEST: &str =
    include_str!("../../../pcs/tests/fixtures/opening-v1/manifest.tsv");
const MANIFEST_HASH: &str =
    "1b0237d01b16edf43514fb3df9d9ea1c9d30e8c7a7c9c1c6f7bf2edb80ae1117";

struct Fixture {
    variables: u32,
    identity: &'static str,
    bytes: &'static [u8],
}

impl Fixture {
    fn selected(variables: u32) -> TestResult<Self> {
        let (identity, bytes): (_, &[u8]) = match variables {
            9 => (
                "pcs/opening-v1/n9/full_field",
                include_bytes!(
                    "../../../pcs/tests/fixtures/opening-v1/proofs/009.bin"
                ),
            ),
            16 => (
                "pcs/opening-v1/n16/full_field",
                include_bytes!(
                    "../../../pcs/tests/fixtures/opening-v1/proofs/012.bin"
                ),
            ),
            17 => (
                "pcs/opening-v1/n17/full_field",
                include_bytes!(
                    "../../../pcs/tests/fixtures/opening-v1/proofs/015.bin"
                ),
            ),
            _ => return Err("unsupported private fixture checkpoint".into()),
        };
        Ok(Self {
            variables,
            identity,
            bytes,
        })
    }

    fn record(&self) -> TestResult<[&'static str; 24]> {
        let actual: [u8; 32] = Sha256::digest(MANIFEST.as_bytes()).into();
        assert_eq!(actual, expected_root(MANIFEST_HASH)?);
        let mut selected = MANIFEST.lines().filter(|line| {
            let mut fields = line.split('\t');
            fields.next() == Some("case")
                && fields.next() == Some(self.identity)
        });
        let record = selected.next().ok_or("missing installed fixture")?;
        assert!(selected.next().is_none());
        let fields: [&str; 24] = record
            .split('\t')
            .collect::<Vec<_>>()
            .try_into()
            .map_err(|_| "wrong installed fixture columns")?;
        assert_eq!(fields[2].parse::<u32>()?, self.variables);
        assert_eq!(&fields[14..17], &["-", "-", "accept"]);
        assert_eq!(fields[19].parse::<usize>()?, self.bytes.len());
        let actual: [u8; 32] = Sha256::digest(self.bytes).into();
        assert_eq!(actual, expected_root(fields[20])?);
        Ok(fields)
    }

    fn load(&self, limits: &TestOpeningLimits) -> TestResult<Case> {
        let fields = self.record()?;
        let geometry = CandidateGeometry::new(
            1 << self.variables,
            &limits.commitment.geometry,
        )?;
        let shape = fixture_shape(self.variables)?;
        let point = fields[22]
            .as_bytes()
            .as_chunks::<32>()
            .0
            .iter()
            .map(|bytes| field(std::str::from_utf8(bytes)?))
            .collect::<TestResult<Vec<_>>>()?;
        assert_eq!(point.len(), self.variables as usize);
        let value = field(fields[23])?;
        let root = CommitmentRoot::from(expected_root(fields[21])?);
        let claim = PackedClaim::new(PointView::new(&point), value, &shape)?;
        let request = OpeningRequest {
            caller_memory: crate::CallerMemory {
                live_bytes: self.bytes.len() + point.capacity() * 16,
                retained_bytes: point.capacity() * 16,
            },
            wire_version: crate::OpeningWireVersion::V1,
            profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
            geometry: &geometry,
            root,
            claim: &claim,
            limits,
        };
        let mut engine = Transcript::fresh();
        let mut budget = limits.budget();
        let mut reader = CodecReader::new(self.bytes, &mut budget);
        let proof =
            crate::component::decode_from(&mut reader, &request, &engine)?;
        reader.finish()?;
        proof.validate_shape(&geometry)?;
        let mut transcript =
            PcsTranscript::new(&mut engine, &mut budget, &limits.transcript)?;
        proof.verify_inner(&request, &mut transcript)?;
        let calls = transcript.probe.calls;
        Ok(Case {
            geometry,
            shape,
            point,
            value,
            honest_value: value,
            root,
            proof,
            initial_alpha: None,
            calls,
        })
    }
}

fn field(text: &str) -> TestResult<BinaryField128> {
    assert_eq!(text.len(), 32);
    let mut bytes = [0; 16];
    for (byte, pair) in bytes.iter_mut().zip(text.as_bytes().as_chunks::<2>().0)
    {
        *byte = u8::from_str_radix(std::str::from_utf8(pair)?, 16)?;
    }
    Ok(BinaryField128::from(TowerBytes::from(bytes)))
}

fn accepted(variables: u32) -> TestResult<(Case, Replay)> {
    let limits = fixture_limits();
    let case = Fixture::selected(variables)?.load(&limits)?;
    let replay = replay(&case, &limits)?;
    assert_eq!(replay.levels.len(), case.geometry.levels().len());
    for checkpoint in &replay.levels {
        assert_eq!(checkpoint.queries.len(), 160);
        assert!(checkpoint.queries.windows(2).all(|pair| pair[0] < pair[1]));
    }
    Ok((case, replay))
}

fn fixture_limits() -> TestOpeningLimits {
    let caps = &fixture_data::FIXTURE_CAPS[5];
    let commitment = &caps.opening.commitment;
    let geometry = &commitment.geometry;
    let transcript = &caps.opening.transcript;
    TestOpeningLimits {
        owner: super::super::OpeningLimits {
            commitment: crate::CommitmentLimits {
                geometry: crate::GeometryLimits {
                    max_packed_elements: geometry.max_packed_elements,
                    max_row_width: geometry.max_row_width,
                    max_encoded_rows: geometry.max_encoded_rows,
                    max_tree_depth: geometry.max_tree_depth,
                    max_allocation_bytes: geometry.max_allocation_bytes,
                    max_work_units: geometry.max_work_units,
                },
                max_peak_bytes: commitment.max_peak_bytes,
                max_retained_bytes: commitment.max_retained_bytes,
                max_work_units: commitment.max_work_units,
            },
            transcript: TranscriptLimits {
                max_frame_bytes: transcript.max_frame_bytes,
                max_buffer_bytes: transcript.max_buffer_bytes,
                max_draws: transcript.max_draws,
            },
        },
        cumulative: b_spartan_core::CodecLimits {
            bytes: caps.codec.bytes,
            allocation: caps.codec.allocation,
            work: caps.codec.work,
        },
    }
}

fn fixture_shape(variables: u32) -> TestResult<PackedShape> {
    Ok(PackedShape::new(
        OriginalDimensions {
            batch_size: 1 << variables,
            rows: 1,
            public_bits: 0,
            private_bits: 0,
        },
        &LayoutLimits {
            max_batch_size: 1 << 17,
            max_rows: 1,
            max_input_wires: 1,
            max_public_bits: 0,
            max_private_bits: 0,
            max_table_elements: 1 << 25,
            max_table_bytes: 1 << 29,
        },
    )?)
}

fn query_association(variables: u32) -> TestResult {
    let (case, replay) = accepted(variables)?;
    assert_query_association_rejects_changed_indices(&case, &replay)
}

fn final_row(variables: u32) -> TestResult {
    let (case, replay) = accepted(variables)?;
    assert_final_row_rejects_compensated_terminal(&case, &replay)
}

fn residual(variables: u32) -> TestResult {
    let (case, replay) = accepted(variables)?;
    assert_residual_rejects_changed_claim(&case, &replay)
}

#[test]
fn installed_n9_query_association() -> TestResult {
    query_association(9)
}

#[test]
fn installed_n16_query_association() -> TestResult {
    query_association(16)
}

#[test]
fn installed_n17_query_association() -> TestResult {
    query_association(17)
}

#[test]
fn installed_n9_final_row() -> TestResult {
    final_row(9)
}

#[test]
fn installed_n16_final_row() -> TestResult {
    final_row(16)
}

#[test]
fn installed_n17_final_row() -> TestResult {
    final_row(17)
}

#[test]
fn installed_n9_residual() -> TestResult {
    residual(9)
}

#[test]
fn installed_n16_residual() -> TestResult {
    residual(16)
}

#[test]
fn installed_n17_residual() -> TestResult {
    residual(17)
}
