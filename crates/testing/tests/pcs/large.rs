use std::error::Error;

use b_spartan_core::{
    BinaryField128, CodecBudget, CodecError, CodecLimits, CodecResource,
    LayoutLimits, OriginalDimensions, PackedClaim, PackedShape, Transcript,
    TranscriptFrameLimits, TranscriptLabel, TranscriptWork,
};
use b_spartan_pcs::{
    CallerMemory, CandidateGeometry, CommitmentLimits, CommitmentRequest,
    CommitmentRoot, CommitmentScratch, GeometryLimits, OpeningError,
    OpeningLimits, OpeningProof, OpeningRequest, OpeningWireVersion,
    PcsProfile, TranscriptLimits, component,
};
use p3_binary_field::TowerLevel;
use p3_challenger::CanSample;
use p3_field::PrimeCharacteristicRing;
use p3_multilinear_util::point::PointView;

type TestResult = Result<(), Box<dyn Error>>;

const SEED: u128 = 0x00b1_2026_1117;
const MIB: usize = 1 << 20;
const GIB: usize = 1 << 30;
const CALLER_BYTES: usize = 16 * MIB;

#[derive(Debug, thiserror::Error)]
enum HarnessError {
    #[error("unsupported resource harness dimension {variables}")]
    Dimension { variables: u32 },
    #[error("resource runner contract must contain host:RSS:seconds")]
    RunnerContract,
    #[error("invalid resource runner integer")]
    RunnerInteger(#[from] std::num::ParseIntError),
    #[error(
        "resource runner limits disagree: host {host}, RSS {rss}, seconds {seconds}"
    )]
    RunnerLimits { host: u64, rss: u64, seconds: u64 },
}

struct Evaluation {
    value: BinaryField128,
    last_slope: BinaryField128,
}

struct Harness {
    geometry: CandidateGeometry,
    shape: PackedShape,
    limits: OpeningLimits,
    allocation: usize,
    work: usize,
}

impl Harness {
    fn new(variables: u32) -> Result<Self, Box<dyn Error>> {
        if !(9..=28).contains(&variables) {
            return Err(HarnessError::Dimension { variables }.into());
        }
        let elements = 1_usize
            .checked_shl(variables)
            .ok_or(CodecError::SizeOverflow)?;
        let peak = match variables {
            28 => 64 * GIB,
            25..=27 => 12 * GIB,
            _ => 8 * GIB,
        };
        let allocation = elements
            .checked_mul(1024)
            .and_then(|bytes| bytes.checked_add(64 * MIB))
            .ok_or(CodecError::SizeOverflow)?;
        let work = elements
            .checked_mul(1 << 18)
            .and_then(|units| units.checked_add(4 * GIB))
            .ok_or(CodecError::SizeOverflow)?;
        let limits = OpeningLimits {
            commitment: CommitmentLimits {
                geometry: GeometryLimits {
                    max_packed_elements: elements,
                    max_row_width: 256,
                    max_encoded_rows: elements
                        .checked_mul(4)
                        .ok_or(CodecError::SizeOverflow)?,
                    max_tree_depth: 30,
                    max_allocation_bytes: peak,
                    max_work_units: work,
                },
                max_peak_bytes: peak,
                max_retained_bytes: peak,
                max_work_units: work,
            },
            transcript: TranscriptLimits {
                max_frame_bytes: MIB,
                max_buffer_bytes: MIB,
                max_draws: 4 * 4096 + 128,
            },
        };
        Ok(Self {
            geometry: CandidateGeometry::new(
                elements,
                &limits.commitment.geometry,
            )?,
            shape: shape(elements)?,
            limits,
            allocation,
            work,
        })
    }

    fn budget(&self) -> CodecBudget {
        CodecBudget::new(CodecLimits {
            bytes: 16 * MIB,
            allocation: self.allocation,
            work: self.work,
        })
    }

    fn request<'a>(
        &'a self,
        root: CommitmentRoot,
        claim: &'a PackedClaim<'a>,
    ) -> OpeningRequest<'a> {
        OpeningRequest {
            wire_version: OpeningWireVersion::V1,
            caller_memory: CallerMemory {
                live_bytes: CALLER_BYTES,
                retained_bytes: 0,
            },
            profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
            geometry: &self.geometry,
            root,
            claim,
            limits: &self.limits,
        }
    }

    fn verify(
        &self,
        proof: &OpeningProof,
        original_root: CommitmentRoot,
        expected_root: CommitmentRoot,
        claim: &PackedClaim<'_>,
    ) -> Result<(), Box<dyn Error>> {
        let mut budget = self.budget();
        let (mut transcript, _) = context(
            original_root,
            self.geometry.packed_elements().ilog2(),
            &mut budget,
        )?;
        component::verify(
            proof,
            &self.request(expected_root, claim),
            &mut transcript,
            &mut budget,
        )?;
        Ok(())
    }
}

fn shape(elements: usize) -> Result<PackedShape, Box<dyn Error>> {
    let table_elements =
        elements.checked_mul(256).ok_or(CodecError::SizeOverflow)?;
    Ok(PackedShape::new(
        OriginalDimensions {
            batch_size: elements,
            rows: 1,
            public_bits: 0,
            private_bits: 0,
        },
        &LayoutLimits {
            max_batch_size: elements,
            max_rows: 1,
            max_input_wires: 1,
            max_public_bits: 0,
            max_private_bits: 0,
            max_table_elements: table_elements,
            max_table_bytes: table_elements
                .checked_mul(16)
                .ok_or(CodecError::SizeOverflow)?,
        },
    )?)
}

fn context(
    root: CommitmentRoot,
    variables: u32,
    budget: &mut CodecBudget,
) -> Result<(Transcript, Vec<BinaryField128>), Box<dyn Error>> {
    let mut transcript = Transcript::fresh();
    let frames = TranscriptFrameLimits {
        max_frame_bytes: 256,
        max_frame_capacity_bytes: 256,
    };
    budget.charge(
        CodecResource::Allocation,
        transcript.allocation_bound(1024)?,
    )?;
    let draw_work = TranscriptWork::draw(1024)? * u128::from(variables);
    budget.charge(CodecResource::Work, usize::try_from(draw_work)?)?;
    transcript.append_message_budgeted(
        &TranscriptLabel::from(b"b1/dense-resource/seed".as_slice()),
        &SEED.to_le_bytes(),
        &frames,
        budget,
    )?;
    transcript.append_message_budgeted(
        &TranscriptLabel::from(b"b1/dense-resource/original-root".as_slice()),
        &<[u8; 32]>::from(root),
        &frames,
        budget,
    )?;
    let mut point = budget.allocate(u64::from(variables), 28)?;
    point.extend(
        (0..variables).map(|_| transcript.borrow_challenger().sample()),
    );
    Ok((transcript, point))
}

fn dense_table(
    elements: usize,
    budget: &mut CodecBudget,
) -> Result<Vec<BinaryField128>, CodecError> {
    let count =
        u64::try_from(elements).map_err(|_| CodecError::SizeOverflow)?;
    let mut table = budget.allocate(count, count)?;
    budget.charge(CodecResource::Work, elements)?;
    let seed = SEED ^ u128::from(elements.ilog2());
    table.extend((0..elements).map(|index| {
        BinaryField128::from_repr(
            seed ^ (index as u128)
                .wrapping_mul(0x9e37_79b9_7f4a_7c15_d1b5_4a32_d192_ed03)
                ^ (1 << 127),
        )
    }));
    Ok(table)
}

fn mle(table: &mut [BinaryField128], point: &[BinaryField128]) -> Evaluation {
    let mut width = table.len();
    let mut last_slope = BinaryField128::ZERO;
    for coordinate in point {
        if width == 2 {
            last_slope = table[0] + table[1];
        }
        width /= 2;
        let (low, high) = table[..2 * width].split_at_mut(width);
        for (left, right) in low.iter_mut().zip(high) {
            *left = *left * (BinaryField128::ONE + *coordinate)
                + *right * *coordinate;
        }
    }
    Evaluation {
        value: table[0],
        last_slope,
    }
}

pub(super) fn run_large(variables: u32) -> TestResult {
    resource_contract(
        variables,
        &std::env::var("B_SPARTAN_PCS_RESOURCE_RUNNER")?,
    )?;
    run(variables)
}

fn resource_contract(
    variables: u32,
    contract: &str,
) -> Result<(), HarnessError> {
    let (host_gib, rss_gib, hours) = match variables {
        20 | 22 | 24 => (16, 8, 4),
        25 => (32, 12, 8),
        28 => (96, 64, 72),
        _ => return Err(HarnessError::Dimension { variables }),
    };
    let mut fields = contract.split(':');
    let host = fields
        .next()
        .ok_or(HarnessError::RunnerContract)?
        .parse::<u64>()?;
    let rss = fields
        .next()
        .ok_or(HarnessError::RunnerContract)?
        .parse::<u64>()?;
    let seconds = fields
        .next()
        .ok_or(HarnessError::RunnerContract)?
        .parse::<u64>()?;
    if fields.next().is_some() {
        return Err(HarnessError::RunnerContract);
    }
    if host < host_gib * (1 << 30)
        || rss != rss_gib * (1 << 30)
        || seconds != hours * 3600
    {
        return Err(HarnessError::RunnerLimits { host, rss, seconds });
    }
    Ok(())
}

fn run(variables: u32) -> TestResult {
    let harness = Harness::new(variables)?;
    let mut budget = harness.budget();
    let elements = harness.geometry.packed_elements();
    let mut table = dense_table(elements, &mut budget)?;
    let table_bytes = table
        .capacity()
        .checked_mul(16)
        .ok_or(CodecError::SizeOverflow)?;
    let mut scratch = CommitmentScratch::default();
    let state = component::commit(
        &mut scratch,
        CommitmentRequest {
            caller_memory: CallerMemory {
                live_bytes: table_bytes
                    .checked_add(CALLER_BYTES)
                    .ok_or(CodecError::SizeOverflow)?,
                retained_bytes: 0,
            },
            profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
            geometry: &harness.geometry,
            table: &table,
            limits: &harness.limits.commitment,
        },
        &mut budget,
    )?;
    let root = state.root();
    let (mut transcript, point) = context(root, variables, &mut budget)?;
    budget.charge(CodecResource::Work, 2 * (elements - 1))?;
    let evaluation = mle(&mut table, &point);
    assert_ne!(evaluation.last_slope, BinaryField128::ZERO);
    drop(table);
    let claim = PackedClaim::new(
        PointView::new(&point),
        evaluation.value,
        &harness.shape,
    )?;
    let proof = component::open(
        state,
        &harness.request(root, &claim),
        &mut transcript,
        &mut budget,
    )?;
    drop(scratch);
    harness.verify(&proof, root, root, &claim)?;
    reject_mutations(&harness, &proof, root, &point, &evaluation)
}

fn reject_mutations(
    harness: &Harness,
    proof: &OpeningProof,
    root: CommitmentRoot,
    point: &[BinaryField128],
    evaluation: &Evaluation,
) -> TestResult {
    let mut changed_root = <[u8; 32]>::from(root);
    changed_root[0] ^= 1;
    let mut setup_budget = harness.budget();
    let mut changed_point =
        setup_budget.allocate(u64::try_from(point.len())?, 28)?;
    changed_point.extend_from_slice(point);
    changed_point[point.len() - 1] += BinaryField128::ONE;
    let value = evaluation.value;
    assert_ne!(value + evaluation.last_slope, value);
    for (expected_root, expected_point, expected_value) in [
        (CommitmentRoot::from(changed_root), point, value),
        (root, changed_point.as_slice(), value),
        (root, point, value + BinaryField128::ONE),
    ] {
        let claim = PackedClaim::new(
            PointView::new(expected_point),
            expected_value,
            &harness.shape,
        )?;
        let result = harness.verify(proof, root, expected_root, &claim);
        assert!(
            matches!(
                result
                    .as_ref()
                    .map_err(|error| error.downcast_ref::<OpeningError>()),
                Err(Some(OpeningError::Sumcheck { level: 0, round: 0 }))
            ),
            "unexpected mutation result: {result:?}"
        );
    }
    Ok(())
}

#[test]
fn harness_accepts_dense_control_and_rejects_three_context_changes()
-> TestResult {
    run(9)
}

#[test]
#[expect(clippy::unnecessary_wraps, reason = "Repository tests return Result.")]
fn mle_preserves_msb_order_at_full_field_and_boundary_points() -> TestResult {
    let table = [2, 3, 5, 7].map(BinaryField128::from_repr);
    for point in [[0, 0], [0, 1], [1, 0], [1, 1], [0x87, 1 << 127]] {
        let [x, y] = point.map(BinaryField128::from_repr);
        let expected =
            table[0] * (BinaryField128::ONE + x) * (BinaryField128::ONE + y)
                + table[1] * (BinaryField128::ONE + x) * y
                + table[2] * x * (BinaryField128::ONE + y)
                + table[3] * x * y;
        let actual = mle(&mut table.to_owned(), &[x, y]);
        assert_eq!(actual.value, expected);
        assert_eq!(
            actual.last_slope,
            (table[0] + table[1]) * (BinaryField128::ONE + x)
                + (table[2] + table[3]) * x
        );
    }
    Ok(())
}

#[test]
fn selected_resource_lanes_preflight_without_dense_allocation() -> TestResult {
    for (variables, peak) in [(20, 8), (22, 8), (24, 8), (25, 12), (28, 64)] {
        let harness = Harness::new(variables)?;
        assert_eq!(harness.geometry.packed_elements(), 1 << variables);
        assert_eq!(harness.limits.commitment.max_peak_bytes, peak * GIB);
        assert!(
            harness
                .geometry
                .levels()
                .iter()
                .all(|level| level.queries == 160)
        );
    }
    let invalid = Harness::new(29);
    assert!(matches!(
        invalid
            .as_ref()
            .map_err(|error| error.downcast_ref::<HarnessError>()),
        Err(Some(HarnessError::Dimension { variables: 29 }))
    ));
    Ok(())
}

#[test]
fn runner_contract_requires_host_capacity_and_exact_caps() -> TestResult {
    for variables in [20, 22, 24] {
        resource_contract(variables, "17179869184:8589934592:14400")?;
    }
    resource_contract(25, "34359738368:12884901888:28800")?;
    resource_contract(28, "103079215104:68719476736:259200")?;
    for contract in [
        "8589934592:8589934592:14400",
        "17179869184:1:14400",
        "17179869184:8589934592:1",
    ] {
        assert!(matches!(
            resource_contract(20, contract),
            Err(HarnessError::RunnerLimits { .. })
        ));
    }
    for contract in [
        "17179869184",
        "17179869184:8589934592",
        "17179869184:8589934592:14400:extra",
    ] {
        assert!(matches!(
            resource_contract(20, contract),
            Err(HarnessError::RunnerContract)
        ));
    }
    assert!(matches!(
        resource_contract(20, "invalid"),
        Err(HarnessError::RunnerInteger(_))
    ));
    assert!(matches!(
        resource_contract(9, "17179869184:8589934592:14400"),
        Err(HarnessError::Dimension { variables: 9 })
    ));
    Ok(())
}
