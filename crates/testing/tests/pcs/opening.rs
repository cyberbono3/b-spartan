use std::error::Error;

use b_spartan_core::{
    BinaryField128, CodecLimits, CodecWriter, LayoutLimits, OriginalDimensions,
    PackedShape, TranscriptAllocation,
};
use p3_binary_field::{Ghash128, TowerLevel};
use p3_multilinear_util::point::PointView;

use super::*;
use crate::CommitmentScratch;
use crate::commitment::CommitmentRequest;
use crate::commitment::tests::{
    commit_for_opening, direct_root_vectors, expected_root,
    limits as commitment_limits, open_for_test,
};
use crate::transcript::{TranscriptCall, TranscriptProbe};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

#[test]
#[expect(clippy::unnecessary_wraps, reason = "Repository tests return Result.")]
fn fixture_descriptor_ceiling_covers_actual_owner_layout() -> TestResult {
    assert!(size_of::<LevelOpening>() <= 128);
    Ok(())
}

pub(crate) struct CallbackFaultCase {
    pub(crate) family: TranscriptCall,
    pub(crate) occurrence: usize,
    pub(crate) ordinal: usize,
}

pub(crate) fn callback_fault_cases(
    calls: &[TranscriptCall],
) -> TestResult<Vec<CallbackFaultCase>> {
    let mut cases = Vec::new();
    for family in [
        TranscriptCall::Context,
        TranscriptCall::Level,
        TranscriptCall::Root,
        TranscriptCall::Terminal,
        TranscriptCall::Field,
        TranscriptCall::Challenge,
        TranscriptCall::Queries,
    ] {
        let total = calls.iter().filter(|&&call| call == family).count();
        assert!(total > 0);
        for occurrence in std::iter::once(1).chain((total > 1).then_some(total))
        {
            let ordinal = calls
                .iter()
                .enumerate()
                .filter(|(_, call)| **call == family)
                .nth(occurrence - 1)
                .map(|(index, _)| index + 1)
                .ok_or("missing callback control")?;
            cases.push(CallbackFaultCase {
                family,
                occurrence,
                ordinal,
            });
        }
    }
    Ok(cases)
}

pub(crate) fn verify_control(
    proof: &OpeningProof,
    request: &OpeningRequest<'_>,
    transcript: &mut Transcript,
) -> Result<(), OpeningError> {
    super::verify_component(
        proof,
        request,
        transcript,
        &mut crate::opening::tests::budget(),
    )
}

pub(crate) fn encode_capture_proof(
    proof: &OpeningProof,
    request: &OpeningRequest<'_>,
    allocation: &TranscriptAllocation,
) -> TestResult<Vec<u8>> {
    let mut budget = CodecBudget::new(CodecLimits {
        bytes: 2 << 20,
        allocation: 8 << 20,
        work: 1 << 32,
    });
    let length = wire::encoded_len(proof, request, allocation, &mut budget)?;
    if length > 1 << 20 {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidData).into());
    }
    let count = u64::try_from(length)?;
    let mut bytes = budget.allocate::<u8>(count, count)?;
    if bytes.capacity() > 2 << 20 {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidData).into());
    }
    bytes.resize(length, 0);
    let mut writer = CodecWriter::new(&mut bytes, &mut budget);
    wire::encode_into(proof, request, allocation, &mut writer)?;
    writer.finish()?;
    Ok(bytes)
}

pub(crate) fn assert_same_proof(
    left: &OpeningProof,
    right: &OpeningProof,
) -> TestResult {
    match (left, right) {
        (OpeningProof::Direct(left), OpeningProof::Direct(right)) => {
            assert_eq!(left.table, right.table);
        }
        (OpeningProof::Recursive(left), OpeningProof::Recursive(right)) => {
            assert_eq!(left.terminal, right.terminal);
            assert_eq!(left.levels.len(), right.levels.len());
            for (left, right) in left.levels.iter().zip(&right.levels) {
                assert_eq!(left.rounds, right.rounds);
                assert_eq!(left.next_root, right.next_root);
                assert_eq!(left.rows, right.rows);
                assert_eq!(
                    left.authentication.siblings,
                    right.authentication.siblings
                );
            }
        }
        (OpeningProof::Direct(_), OpeningProof::Recursive(_))
        | (OpeningProof::Recursive(_), OpeningProof::Direct(_)) => {
            return Err("opening branches differ".into());
        }
    }
    Ok(())
}

pub(crate) struct TestOpeningLimits {
    owner: super::OpeningLimits,
    pub(crate) cumulative: b_spartan_core::CodecLimits,
}

impl std::ops::Deref for TestOpeningLimits {
    type Target = super::OpeningLimits;
    fn deref(&self) -> &Self::Target {
        &self.owner
    }
}

impl std::ops::DerefMut for TestOpeningLimits {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.owner
    }
}

impl TestOpeningLimits {
    pub(crate) fn budget(&self) -> CodecBudget {
        CodecBudget::new(b_spartan_core::CodecLimits {
            bytes: self.cumulative.bytes,
            allocation: self.cumulative.allocation,
            work: self.cumulative.work,
        })
    }
}

pub(crate) fn budget() -> CodecBudget {
    limits().budget()
}

pub(crate) fn limits() -> TestOpeningLimits {
    TestOpeningLimits {
        cumulative: b_spartan_core::CodecLimits {
            bytes: usize::MAX,
            allocation: usize::MAX,
            work: usize::MAX,
        },
        owner: super::OpeningLimits {
            commitment: commitment_limits(),
            transcript: TranscriptLimits {
                max_frame_bytes: 8192,
                max_buffer_bytes: 1 << 20,
                max_draws: 20_000,
            },
        },
    }
}

pub(crate) fn shape(variables: u32) -> TestResult<PackedShape> {
    Ok(PackedShape::new(
        OriginalDimensions {
            batch_size: 1 << variables,
            rows: 1,
            public_bits: 0,
            private_bits: 0,
        },
        &LayoutLimits {
            max_batch_size: usize::MAX,
            max_rows: usize::MAX,
            max_input_wires: usize::MAX,
            max_public_bits: usize::MAX,
            max_private_bits: usize::MAX,
            max_table_elements: usize::MAX,
            max_table_bytes: usize::MAX,
        },
    )?)
}

fn tower(value: u128) -> BinaryField128 {
    BinaryField128::from(Ghash128::from_repr(value))
}

fn native(value: u128) -> BinaryElem128 {
    BinaryElem128::from_value(value)
}

fn mle(
    table: &[BinaryField128],
    point_msb: &[BinaryField128],
) -> BinaryField128 {
    let mut values: Vec<_> =
        table.iter().copied().map(Ghash128::from).collect();
    for &coordinate in point_msb {
        let r = Ghash128::from(coordinate);
        let half = values.len() / 2;
        for index in 0..half {
            values[index] = (Ghash128::from_repr(1) + r) * values[index]
                + r * values[index + half];
        }
        values.truncate(half);
    }
    BinaryField128::from(values[0])
}

#[derive(Clone, Copy)]
enum DataMode {
    FullField,
    MixedPoint,
    BoundaryUnit,
}

fn table(variables: u32, mode: DataMode) -> Vec<BinaryField128> {
    let length = 1_usize << variables;
    (0..length)
        .map(|index| {
            let raw = match mode {
                DataMode::FullField | DataMode::MixedPoint => {
                    let seed = 0x00b1_2026_1117_u128
                        ^ u128::from(variables)
                        ^ (u128::from(matches!(mode, DataMode::MixedPoint))
                            << 96);
                    seed ^ (index as u128)
                        .wrapping_mul(0x9e37_79b9_7f4a_7c15_d1b5_4a32_d192_ed03)
                        ^ (1 << 127)
                }
                DataMode::BoundaryUnit => {
                    u128::from(index + 1 == length) * (0x87_u128 << 112)
                }
            };
            tower(raw)
        })
        .collect()
}

fn point(variables: u32, mode: DataMode) -> Vec<BinaryField128> {
    (0..variables)
        .map(|index| {
            tower(match mode {
                DataMode::FullField => {
                    (1 << 127) ^ (0x00b1_2026_1117 + u128::from(index))
                }
                DataMode::MixedPoint => u128::from(index % 2),
                DataMode::BoundaryUnit => 2 + u128::from(index % 3),
            })
        })
        .collect()
}

struct Case {
    geometry: CandidateGeometry,
    shape: PackedShape,
    point: Vec<BinaryField128>,
    value: BinaryField128,
    honest_value: BinaryField128,
    root: CommitmentRoot,
    proof: OpeningProof,
    initial_alpha: Option<BinaryField128>,
    calls: Vec<TranscriptCall>,
}

struct VerificationAttempt {
    result: Result<(), OpeningError>,
    probe: TranscriptProbe,
}

impl Case {
    fn new(
        variables: u32,
        mode: DataMode,
        limits: &TestOpeningLimits,
    ) -> TestResult<Self> {
        Self::configured(variables, mode, tower(0), None, limits)
    }

    fn configured(
        variables: u32,
        mode: DataMode,
        error: BinaryField128,
        initial_alpha: Option<BinaryField128>,
        limits: &TestOpeningLimits,
    ) -> TestResult<Self> {
        let table = table(variables, mode);
        let geometry =
            CandidateGeometry::new(table.len(), &limits.commitment.geometry)?;
        let mut scratch = CommitmentScratch::default();
        let state = commit_for_opening(
            &mut scratch,
            CommitmentRequest {
                caller_memory: crate::CallerMemory {
                    live_bytes: 0,
                    retained_bytes: 0,
                },
                profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
                geometry: &geometry,
                table: &table,
                limits: &limits.commitment,
            },
        )?;
        let root = state.root();
        let point = point(variables, mode);
        let honest_value = mle(&table, &point);
        let value = honest_value + error;
        let shape = shape(variables)?;
        let claim =
            PackedClaim::new(PointView::new(point.as_slice()), value, &shape)?;
        let request = OpeningRequest {
            caller_memory: crate::CallerMemory {
                live_bytes: 0,
                retained_bytes: 0,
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
        let mut transcript =
            PcsTranscript::new(&mut engine, &mut budget, &limits.transcript)?;
        transcript.probe.script.extend(initial_alpha);
        let proof = open_for_test(state, &request, &mut transcript)?;
        let calls = transcript.probe.calls;
        let case = Self {
            geometry,
            shape,
            point,
            value,
            honest_value,
            root,
            proof,
            initial_alpha,
            calls,
        };
        case.check(limits)?;
        Ok(case)
    }

    fn claim(&self) -> TestResult<PackedClaim<'_>> {
        Ok(PackedClaim::new(
            PointView::new(self.point.as_slice()),
            self.value,
            &self.shape,
        )?)
    }

    fn request<'a>(
        &'a self,
        claim: &'a PackedClaim<'a>,
        limits: &'a TestOpeningLimits,
    ) -> OpeningRequest<'a> {
        OpeningRequest {
            caller_memory: crate::CallerMemory {
                live_bytes: 0,
                retained_bytes: 0,
            },
            wire_version: crate::OpeningWireVersion::V1,
            profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
            geometry: &self.geometry,
            root: self.root,
            claim,
            limits,
        }
    }

    fn attempt(
        &self,
        limits: &TestOpeningLimits,
        failure: Option<(TranscriptCall, usize)>,
    ) -> TestResult<VerificationAttempt> {
        let claim = self.claim()?;
        let request = self.request(&claim, limits);
        let mut engine = Transcript::fresh();
        let mut budget = limits.budget();
        let mut transcript =
            PcsTranscript::new(&mut engine, &mut budget, &limits.transcript)?;
        transcript.probe.script.extend(self.initial_alpha);
        transcript.probe.failure = failure;
        let result = self.proof.verify_inner(&request, &mut transcript);
        Ok(VerificationAttempt {
            result,
            probe: transcript.probe,
        })
    }

    fn check(&self, limits: &TestOpeningLimits) -> TestResult {
        let attempt = self.attempt(limits, None)?;
        attempt.result?;
        assert_eq!(attempt.probe.calls, self.calls);
        self.proof.validate_shape(&self.geometry)?;
        Ok(())
    }

    fn recursive(&self) -> TestResult<&RecursiveOpening> {
        match &self.proof {
            OpeningProof::Recursive(proof) => Ok(proof),
            OpeningProof::Direct(_) => Err("expected recursive fixture".into()),
        }
    }

    fn recursive_mut(&mut self) -> TestResult<&mut RecursiveOpening> {
        match &mut self.proof {
            OpeningProof::Recursive(proof) => Ok(proof),
            OpeningProof::Direct(_) => Err("expected recursive fixture".into()),
        }
    }
}

fn opening_error(
    case: &Case,
    limits: &TestOpeningLimits,
) -> TestResult<OpeningError> {
    match case.attempt(limits, None)?.result {
        Err(error) => Ok(error),
        Ok(()) => Err("mutated opening unexpectedly accepted".into()),
    }
}

#[test]
fn ordered_branch_controls_cover_fifty_four_real_openings() -> TestResult {
    let limits = limits();
    let scalar_modes = [
        table(0, DataMode::FullField),
        table(0, DataMode::MixedPoint),
        table(0, DataMode::BoundaryUnit),
    ];
    assert_ne!(scalar_modes[0], scalar_modes[1]);
    assert_ne!(scalar_modes[0], scalar_modes[2]);
    assert_ne!(scalar_modes[1], scalar_modes[2]);
    let mut positives = 0;
    for variables in 0..=17 {
        for mode in [
            DataMode::FullField,
            DataMode::MixedPoint,
            DataMode::BoundaryUnit,
        ] {
            let case = Case::new(variables, mode, &limits)?;
            assert_eq!(case.value, case.honest_value);
            let events = case.geometry.events();
            assert_eq!(
                case.calls
                    .iter()
                    .filter(|&&call| call == TranscriptCall::Queries)
                    .count(),
                events.query_events
            );
            assert_eq!(
                case.calls
                    .iter()
                    .filter(|&&call| call == TranscriptCall::Level)
                    .count(),
                usize::from(variables > 8) * events.commitments
            );
            if variables <= 8 {
                assert_eq!(
                    case.calls,
                    [TranscriptCall::Context, TranscriptCall::Terminal]
                );
            }
            positives += 1;
        }
    }
    assert_eq!(positives, 54);
    Ok(())
}

#[test]
fn direct_reconstruction_matches_all_preserved_independent_roots() -> TestResult
{
    for (values, root) in direct_root_vectors() {
        let table: Vec<_> = values.iter().copied().map(native).collect();
        assert_eq!(
            <[u8; 32]>::from(direct_root(&table)?),
            expected_root(root)?
        );
    }
    Ok(())
}

#[test]
fn normal_verification_admission_remains_closed() -> TestResult {
    let limits = limits();
    for variables in [0, 9] {
        let case = Case::new(variables, DataMode::FullField, &limits)?;
        let claim = case.claim()?;
        let request = case.request(&claim, &limits);
        assert!(matches!(
            case.proof.verify(
                &request,
                &mut Transcript::fresh(),
                &mut crate::opening::tests::budget()
            ),
            Err(OpeningError::Admission(
                AdmissionError::UnapprovedProfile { .. }
            ))
        ));
    }
    Ok(())
}

#[test]
fn direct_semantic_mutations_reach_root_and_value_checks() -> TestResult {
    let limits = limits();
    let mut case = Case::new(2, DataMode::FullField, &limits)?;
    let original_value = case.value;
    case.value += tower(1);
    case.proof.validate_shape(&case.geometry)?;
    assert!(matches!(
        opening_error(&case, &limits)?,
        OpeningError::DirectValue
    ));
    case.value = original_value;
    case.point[0] += tower(1);
    assert!(matches!(
        opening_error(&case, &limits)?,
        OpeningError::DirectValue
    ));
    case.point[0] += tower(1);
    let original_root = case.root;
    let mut changed: [u8; 32] = original_root.into();
    changed[0] ^= 1;
    case.root = CommitmentRoot::from(changed);
    assert!(matches!(
        opening_error(&case, &limits)?,
        OpeningError::DirectRoot
    ));
    case.root = original_root;
    case.check(&limits)?;
    Ok(())
}

struct LevelCheckpoint {
    queries: Vec<usize>,
    challenges: Vec<BinaryElem128>,
    variables: usize,
    batch: Option<(BinaryElem128, BinaryElem128)>,
}

struct Replay {
    alpha: BinaryElem128,
    functional: FactoredFunctional,
    claim: BinaryElem128,
    levels: Vec<LevelCheckpoint>,
}

fn replay(case: &Case, limits: &TestOpeningLimits) -> TestResult<Replay> {
    let claim = case.claim()?;
    let request = case.request(&claim, limits);
    request.validate()?;
    case.proof.validate_shape(&case.geometry)?;
    let proof = case.recursive()?;
    let mut engine = Transcript::fresh();
    let mut budget = limits.budget();
    let mut transcript =
        PcsTranscript::new(&mut engine, &mut budget, &limits.transcript)?;
    transcript.probe.script.extend(case.initial_alpha);
    transcript.context(&request)?;
    let point = request.point()?;
    let alpha = transcript.challenge()?;
    let mut functional = FactoredFunctional::equality(&point, alpha)?;
    let mut claim = alpha.mul(&request.value());
    let mut root = case.root;
    let mut levels = Vec::new();
    for (index, (opening, geometry)) in
        proof.levels.iter().zip(case.geometry.levels()).enumerate()
    {
        transcript.level(index, geometry)?;
        let challenges = verify_rounds(
            index,
            &opening.rounds,
            &mut claim,
            &mut functional,
            &mut transcript,
        )?;
        bind_next(opening.next_root, &proof.terminal, &mut transcript)?;
        let queries = transcript.queries(geometry)?;
        authenticate(index, root, opening, geometry, &queries)?;
        let variables = geometry.row_count.ilog2() as usize;
        let batch = if let Some(next_root) = opening.next_root {
            let start = transcript.probe.samples.len();
            glue(
                &mut functional,
                &mut claim,
                RowClaims {
                    rows: &opening.rows,
                    queries: &queries,
                    challenges: &challenges,
                    variables,
                },
                &mut transcript,
            )?;
            assert_eq!(transcript.probe.samples.len(), start + 2);
            root = next_root;
            Some((
                NativeValue::from(transcript.probe.samples[start]).into(),
                NativeValue::from(transcript.probe.samples[start + 1]).into(),
            ))
        } else {
            final_rows(&opening.rows, &queries, &challenges, &proof.terminal)?;
            None
        };
        levels.push(LevelCheckpoint {
            queries,
            challenges,
            variables,
            batch,
        });
    }
    verify_residual(&functional, &proof.terminal, claim)?;
    assert_eq!(transcript.probe.calls, case.calls);
    Ok(Replay {
        alpha,
        functional,
        claim,
        levels,
    })
}

fn assert_residual_rejects_changed_claim(
    case: &Case,
    replay: &Replay,
) -> TestResult {
    let proof = case.recursive()?;
    let last = proof.levels.len() - 1;
    let checkpoint = &replay.levels[last];
    final_rows(
        &proof.levels[last].rows,
        &checkpoint.queries,
        &checkpoint.challenges,
        &proof.terminal,
    )?;
    assert!(matches!(
        verify_residual(
            &replay.functional,
            &proof.terminal,
            replay.claim.add(&native(1))
        ),
        Err(OpeningError::Residual)
    ));
    Ok(())
}

fn assert_final_row_rejects_compensated_terminal(
    case: &Case,
    replay: &Replay,
) -> TestResult {
    let proof = case.recursive()?;
    let last = proof.levels.len() - 1;
    let checkpoint = &replay.levels[last];
    let mut false_terminal = proof.terminal.clone();
    false_terminal[0] = false_terminal[0].add(&native(1));
    let compensating_claim = replay.functional.inner(&false_terminal)?;
    verify_residual(&replay.functional, &false_terminal, compensating_claim)?;
    assert!(matches!(
        final_rows(
            &proof.levels[last].rows,
            &checkpoint.queries,
            &checkpoint.challenges,
            &false_terminal
        ),
        Err(OpeningError::FinalRow { query }) if query == checkpoint.queries[0]
    ));
    Ok(())
}

#[test]
fn both_terminal_obligations_fail_independently_after_authentication()
-> TestResult {
    let limits = limits();
    let case = Case::new(9, DataMode::FullField, &limits)?;
    let replay = replay(&case, &limits)?;
    assert_residual_rejects_changed_claim(&case, &replay)?;
    assert_final_row_rejects_compensated_terminal(&case, &replay)?;
    Ok(())
}

#[test]
fn recursive_round_row_and_sibling_mutations_reach_their_checks() -> TestResult
{
    let limits = limits();
    let mut case = Case::new(9, DataMode::FullField, &limits)?;
    case.recursive_mut()?.levels[0].rounds[0].0 =
        case.recursive()?.levels[0].rounds[0].0.add(&native(1));
    case.proof.validate_shape(&case.geometry)?;
    assert!(matches!(
        opening_error(&case, &limits)?,
        OpeningError::Sumcheck { level: 0, round: 0 }
    ));
    case.recursive_mut()?.levels[0].rounds[0].0 =
        case.recursive()?.levels[0].rounds[0].0.add(&native(1));
    case.check(&limits)?;
    case.recursive_mut()?.levels[0].rows[0][0] =
        case.recursive()?.levels[0].rows[0][0].add(&native(1));
    case.proof.validate_shape(&case.geometry)?;
    assert!(matches!(
        opening_error(&case, &limits)?,
        OpeningError::Authentication { level: 0 }
    ));
    case.recursive_mut()?.levels[0].rows[0][0] =
        case.recursive()?.levels[0].rows[0][0].add(&native(1));
    case.check(&limits)?;
    case.recursive_mut()?.levels[0].authentication.siblings[0][0] ^= 1;
    case.proof.validate_shape(&case.geometry)?;
    assert!(matches!(
        opening_error(&case, &limits)?,
        OpeningError::Authentication { level: 0 }
    ));
    case.recursive_mut()?.levels[0].authentication.siblings[0][0] ^= 1;
    case.check(&limits)?;
    Ok(())
}

#[test]
fn recursive_shape_mutations_do_not_count_as_algebra_failures() -> TestResult {
    let limits = limits();
    let mut case = Case::new(9, DataMode::FullField, &limits)?;
    let round = case.recursive_mut()?.levels[0]
        .rounds
        .pop()
        .ok_or("missing control round")?;
    assert!(matches!(
        opening_error(&case, &limits)?,
        OpeningError::Count {
            part: OpeningPart::Rounds,
            expected: 1,
            actual: 0
        }
    ));
    case.recursive_mut()?.levels[0].rounds.push(round);
    let value = case
        .recursive_mut()?
        .terminal
        .pop()
        .ok_or("missing terminal control")?;
    assert!(matches!(
        opening_error(&case, &limits)?,
        OpeningError::Count {
            part: OpeningPart::Terminal,
            expected: 128,
            actual: 127
        }
    ));
    case.recursive_mut()?.terminal.push(value);
    let row = case.recursive_mut()?.levels[0]
        .rows
        .pop()
        .ok_or("missing control row")?;
    assert!(matches!(
        opening_error(&case, &limits)?,
        OpeningError::Count {
            part: OpeningPart::Rows,
            expected: 160,
            actual: 159
        }
    ));
    case.recursive_mut()?.levels[0].rows.push(row);
    case.check(&limits)?;
    Ok(())
}

fn changed_queries(
    queries: &[usize],
    level: &LevelGeometry,
) -> TestResult<Vec<usize>> {
    let expected = sibling_count(queries, level.tree_depth)?;
    for candidate in 0..level.encoded_rows {
        if queries.contains(&candidate) {
            continue;
        }
        let mut changed = queries.to_vec();
        changed[0] = candidate;
        changed.sort_unstable();
        if sibling_count(&changed, level.tree_depth)? == expected {
            return Ok(changed);
        }
    }
    Err("no valid-sized query mutation found".into())
}

fn assert_query_association_rejects_changed_indices(
    case: &Case,
    replay: &Replay,
) -> TestResult {
    let proof = &case.recursive()?.levels[0];
    let geometry = &case.geometry.levels()[0];
    let queries = &replay.levels[0].queries;
    authenticate(0, case.root, proof, geometry, queries)?;
    let changed = changed_queries(queries, geometry)?;
    assert_eq!(changed.len(), 160);
    assert_ne!(&changed, queries);
    assert!(changed.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(changed.iter().all(|&query| query < geometry.encoded_rows));
    assert_eq!(
        sibling_count(&changed, geometry.tree_depth)?,
        sibling_count(queries, geometry.tree_depth)?
    );
    assert!(matches!(
        authenticate(0, case.root, proof, geometry, &changed),
        Err(OpeningError::Authentication { level: 0 })
    ));
    Ok(())
}

#[test]
fn unrelated_root_and_in_range_queries_fail_authentication_locally()
-> TestResult {
    let limits = limits();
    let case = Case::new(9, DataMode::FullField, &limits)?;
    let other = Case::new(9, DataMode::BoundaryUnit, &limits)?;
    assert_ne!(case.root, other.root);
    let replay = replay(&case, &limits)?;
    assert_query_association_rejects_changed_indices(&case, &replay)?;
    assert!(matches!(
        authenticate(
            0,
            other.root,
            &case.recursive()?.levels[0],
            &case.geometry.levels()[0],
            &replay.levels[0].queries
        ),
        Err(OpeningError::Authentication { level: 0 })
    ));
    Ok(())
}

#[derive(Clone, Copy)]
enum FunctionalMutation {
    DroppedEquality,
    WrongFold,
    RepeatedFirstChallenge,
}

fn mutated_functional(
    case: &Case,
    replay: &Replay,
    mutation: FunctionalMutation,
) -> TestResult<FactoredFunctional> {
    let point: Vec<_> = case
        .point
        .iter()
        .rev()
        .copied()
        .map(|value| BinaryElem128::from(NativeValue::from(value)))
        .collect();
    let coefficient = match mutation {
        FunctionalMutation::DroppedEquality => native(0),
        FunctionalMutation::WrongFold
        | FunctionalMutation::RepeatedFirstChallenge => replay.alpha,
    };
    let mut functional = FactoredFunctional::equality(&point, coefficient)?;
    for (level, checkpoint) in replay.levels.iter().enumerate() {
        for (round, &challenge) in checkpoint.challenges.iter().enumerate() {
            let selected = match (mutation, level, round) {
                (FunctionalMutation::WrongFold, 0, 0) => {
                    challenge.add(&native(1))
                }
                (FunctionalMutation::RepeatedFirstChallenge, 0, 1) => {
                    checkpoint.challenges[0]
                }
                _ => challenge,
            };
            functional.restrict(selected)?;
        }
        if let Some((alpha, beta)) = checkpoint.batch {
            functional.add_queries(GeneratorBatch {
                queries: &checkpoint.queries,
                variables: checkpoint.variables,
                alpha,
                beta,
            })?;
        }
    }
    Ok(functional)
}

#[test]
fn dropped_equality_and_wrong_restrictions_fail_the_residual() -> TestResult {
    let limits = limits();
    let case = Case::new(10, DataMode::FullField, &limits)?;
    let replay = replay(&case, &limits)?;
    assert_ne!(replay.alpha, native(0));
    let terminal = &case.recursive()?.terminal;
    for mutation in [
        FunctionalMutation::DroppedEquality,
        FunctionalMutation::WrongFold,
        FunctionalMutation::RepeatedFirstChallenge,
    ] {
        let functional = mutated_functional(&case, &replay, mutation)?;
        assert!(matches!(
            verify_residual(&functional, terminal, replay.claim),
            Err(OpeningError::Residual)
        ));
    }
    Ok(())
}

#[test]
fn zero_initial_coefficient_is_recorded_as_a_claim_erasure_exception()
-> TestResult {
    let limits = limits();
    let case = Case::configured(
        9,
        DataMode::FullField,
        tower(1),
        Some(tower(0)),
        &limits,
    )?;
    assert_ne!(case.value, case.honest_value);
    Ok(())
}

#[test]
fn nonzero_initial_claim_and_recursive_context_are_enforced() -> TestResult {
    let limits = limits();
    let rejected = Case::configured(
        9,
        DataMode::FullField,
        tower(1),
        Some(tower(1)),
        &limits,
    );
    let Err(error) = rejected else {
        return Err("false nonzero-coefficient claim accepted".into());
    };
    assert!(matches!(
        error.downcast_ref::<OpeningError>(),
        Some(OpeningError::Sumcheck { level: 0, round: 0 })
    ));
    let mut case = Case::new(9, DataMode::FullField, &limits)?;
    case.value += tower(1);
    case.proof.validate_shape(&case.geometry)?;
    assert!(matches!(
        opening_error(&case, &limits)?,
        OpeningError::Sumcheck { level: 0, round: 0 }
    ));
    case.value += tower(1);
    case.point[0] += tower(1);
    assert!(matches!(
        opening_error(&case, &limits)?,
        OpeningError::Sumcheck { level: 0, round: 0 }
    ));
    case.point[0] += tower(1);
    case.check(&limits)?;
    Ok(())
}

fn authenticated_error_rows(
    errors: [u128; 2],
    geometry: &LevelGeometry,
) -> TestResult<(CommitmentRoot, LevelOpening, Vec<usize>)> {
    let hashes: Vec<_> = (0..geometry.encoded_rows)
        .map(|index| {
            let value = errors.get(index).copied().unwrap_or_default();
            hash_row(&vec![native(value); geometry.row_width])
        })
        .collect();
    let tree = build_merkle_tree(&hashes);
    let root = CommitmentRoot::from(
        tree.get_root().root.ok_or("missing error-row root")?,
    );
    let queries: Vec<_> = (0..geometry.queries).collect();
    let rows = queries
        .iter()
        .map(|&index| {
            vec![
                native(errors.get(index).copied().unwrap_or_default());
                geometry.row_width
            ]
        })
        .collect();
    let opening = LevelOpening {
        rounds: vec![
            (native(0), native(0), native(0));
            geometry.fold_variables as usize
        ],
        next_root: None,
        rows,
        authentication: tree.prove(&queries),
    };
    authenticate(0, root, &opening, geometry, &queries)?;
    Ok((root, opening, queries))
}

#[derive(Clone, Copy)]
struct Compensation {
    row_errors: [u128; 2],
    residual_error: u128,
    alpha: u128,
    beta: u128,
    expected_error: u128,
}

fn check_compensation(
    case: Compensation,
    limits: &TestOpeningLimits,
) -> TestResult {
    let geometry = CandidateGeometry::new(512, &limits.commitment.geometry)?;
    let level = &geometry.levels()[0];
    let (root, opening, queries) =
        authenticated_error_rows(case.row_errors, level)?;
    let mut functional =
        FactoredFunctional::equality(&[native(0); 8], native(1))?;
    let mut claim = native(case.residual_error);
    let mut engine = Transcript::fresh();
    let mut budget = limits.budget();
    let mut transcript =
        PcsTranscript::new(&mut engine, &mut budget, &limits.transcript)?;
    transcript.root(root)?;
    transcript
        .probe
        .script
        .extend([tower(case.alpha), tower(case.beta)]);
    glue(
        &mut functional,
        &mut claim,
        RowClaims {
            rows: &opening.rows,
            queries: &queries,
            challenges: &[native(3)],
            variables: 8,
        },
        &mut transcript,
    )?;
    assert_eq!(claim, native(case.expected_error));
    assert_eq!(
        transcript.probe.calls,
        [
            TranscriptCall::Root,
            TranscriptCall::Challenge,
            TranscriptCall::Field,
            TranscriptCall::Challenge
        ]
    );
    let terminal = [native(0); 256];
    if case.expected_error == 0 {
        verify_residual(&functional, &terminal, claim)?;
    } else {
        assert!(matches!(
            verify_residual(&functional, &terminal, claim),
            Err(OpeningError::Residual)
        ));
    }
    Ok(())
}

#[test]
fn authenticated_local_alpha_and_beta_compensations_have_exact_exceptions()
-> TestResult {
    let limits = limits();
    Case::new(9, DataMode::FullField, &limits)?;
    let cases = [
        Compensation {
            row_errors: [0, 0],
            residual_error: 0,
            alpha: 3,
            beta: 1,
            expected_error: 0,
        },
        Compensation {
            row_errors: [2, 1],
            residual_error: 0,
            alpha: 3,
            beta: 1,
            expected_error: 1,
        },
        Compensation {
            row_errors: [2, 1],
            residual_error: 0,
            alpha: 2,
            beta: 1,
            expected_error: 0,
        },
        Compensation {
            row_errors: [0, 0],
            residual_error: 0,
            alpha: 0,
            beta: 3,
            expected_error: 0,
        },
        Compensation {
            row_errors: [1, 0],
            residual_error: 2,
            alpha: 0,
            beta: 3,
            expected_error: 1,
        },
        Compensation {
            row_errors: [1, 0],
            residual_error: 2,
            alpha: 0,
            beta: 2,
            expected_error: 0,
        },
    ];
    for case in cases {
        check_compensation(case, &limits)?;
    }
    Ok(())
}

#[test]
fn verifier_callback_faults_abort_at_first_and_last_family_calls() -> TestResult
{
    let limits = limits();
    let case = Case::new(9, DataMode::FullField, &limits)?;
    let mut attempts = 0;
    for fault in callback_fault_cases(&case.calls)? {
        let attempt =
            case.attempt(&limits, Some((fault.family, fault.occurrence)))?;
        assert!(
            matches!(attempt.result, Err(OpeningError::Transcript(PcsTranscriptError::Injected { ordinal: actual })) if actual == fault.ordinal)
        );
        assert_eq!(attempt.probe.calls, case.calls[..fault.ordinal]);
        attempts += 1;
    }
    assert_eq!(attempts, 11);
    case.check(&limits)?;
    Ok(())
}

fn exact_resource_limits(
    case: &Case,
    baseline: &TestOpeningLimits,
) -> TestResult<TestOpeningLimits> {
    let engine = Transcript::fresh();
    let claim = case.claim()?;
    let request = case.request(&claim, baseline);
    let preflight = request.preflight(&engine, OpeningOperation::Verify)?;
    let resources = OpeningResources::new(
        &case.geometry,
        false,
        case.proof
            .retained_bytes()?
            .max(preflight.requested_proof_bytes()),
    )?;
    let transcript = resource::TranscriptResources::new(
        request.profile,
        &case.geometry,
        &engine.allocation_snapshot(),
        baseline,
    )?;
    let mut exact = limits();
    exact.commitment.max_peak_bytes =
        resources.peak + transcript.buffer + transcript.overlap;
    exact.commitment.max_retained_bytes = resources.retained;
    exact.commitment.max_work_units = REQUEST_WORK
        + preflight.shape_work()
        + resources.work
        + transcript.work;
    Ok(exact)
}

fn lower_resource_cap(
    limits: &mut TestOpeningLimits,
    quantity: CommitmentQuantity,
) -> usize {
    let cap = match quantity {
        CommitmentQuantity::PeakBytes => &mut limits.commitment.max_peak_bytes,
        CommitmentQuantity::RetainedBytes => {
            &mut limits.commitment.max_retained_bytes
        }
        CommitmentQuantity::WorkUnits => &mut limits.commitment.max_work_units,
    };
    let original = *cap;
    *cap -= 1;
    original
}

#[test]
fn verifier_exact_resource_caps_pass_and_one_below_rejects_before_callbacks()
-> TestResult {
    let baseline = limits();
    for variables in [0, 9] {
        let case = Case::new(variables, DataMode::FullField, &baseline)?;
        case.check(&exact_resource_limits(&case, &baseline)?)?;
        for quantity in [
            CommitmentQuantity::PeakBytes,
            CommitmentQuantity::RetainedBytes,
            CommitmentQuantity::WorkUnits,
        ] {
            let mut tightened = exact_resource_limits(&case, &baseline)?;
            let expected = lower_resource_cap(&mut tightened, quantity);
            let attempt = case.attempt(&tightened, None)?;
            assert!(
                matches!(attempt.result, Err(OpeningError::Commitment(CommitmentError::LimitExceeded { quantity: actual_quantity, actual, limit })) if actual_quantity == quantity && actual == expected && limit + 1 == expected)
            );
            assert!(attempt.probe.calls.is_empty());
            assert!(attempt.probe.samples.is_empty());
        }
    }
    Ok(())
}

#[test]
fn verifier_exact_draw_cap_and_exhausted_shared_budget_are_checked()
-> TestResult {
    let baseline = limits();
    let case = Case::new(9, DataMode::FullField, &baseline)?;
    let control = case.attempt(&baseline, None)?;
    control.result?;
    let draws = control.probe.samples.len();
    let mut capped = limits();
    capped.transcript.max_draws = draws;
    case.check(&capped)?;
    capped.transcript.max_draws -= 1;
    let attempt = case.attempt(&capped, None)?;
    assert!(
        matches!(attempt.result, Err(OpeningError::Transcript(PcsTranscriptError::DrawLimit { requested, limit })) if requested == draws && limit + 1 == draws)
    );
    assert_eq!(attempt.probe.samples.len(), draws - 1);
    let mut exhausted = limits();
    exhausted.cumulative.allocation = 0;
    let attempt = case.attempt(&exhausted, None)?;
    assert!(
        matches!(attempt.result, Err(OpeningError::Transcript(PcsTranscriptError::Budget(b_spartan_core::CodecError::ResourceLimit { resource: CodecResource::Allocation, requested, remaining: 0 }))) if requested > 0)
    );
    assert!(attempt.probe.calls.is_empty());
    assert!(attempt.probe.samples.is_empty());
    Ok(())
}

#[test]
fn recursive_levels_width_and_next_root_counts_are_exact() -> TestResult {
    let limits = limits();
    let mut case = Case::new(9, DataMode::FullField, &limits)?;
    let level = case
        .recursive_mut()?
        .levels
        .pop()
        .ok_or("missing control level")?;
    assert!(matches!(
        opening_error(&case, &limits)?,
        OpeningError::Count {
            part: OpeningPart::Levels,
            expected: 2,
            actual: 1
        }
    ));
    case.recursive_mut()?.levels.push(level);
    let value = case.recursive_mut()?.levels[0].rows[0]
        .pop()
        .ok_or("missing control row entry")?;
    assert!(matches!(
        opening_error(&case, &limits)?,
        OpeningError::Count {
            part: OpeningPart::RowWidth,
            expected: 2,
            actual: 1
        }
    ));
    case.recursive_mut()?.levels[0].rows[0].push(value);
    let root = case.recursive_mut()?.levels[0].next_root.take();
    assert!(matches!(
        opening_error(&case, &limits)?,
        OpeningError::Count {
            part: OpeningPart::NextRoot,
            expected: 1,
            actual: 0
        }
    ));
    case.recursive_mut()?.levels[0].next_root = root;
    case.check(&limits)?;
    Ok(())
}

#[test]
fn batched_authentication_consumes_exactly_the_derived_siblings() -> TestResult
{
    let limits = limits();
    let mut case = Case::new(9, DataMode::FullField, &limits)?;
    let expected = case.recursive()?.levels[0].authentication.siblings.len();
    case.recursive_mut()?.levels[0]
        .authentication
        .siblings
        .push([0; 32]);
    case.proof.validate_shape(&case.geometry)?;
    assert!(
        matches!(opening_error(&case, &limits)?, OpeningError::Count { part: OpeningPart::Siblings, expected: count, actual } if count == expected && actual == expected + 1)
    );
    case.recursive_mut()?.levels[0]
        .authentication
        .siblings
        .pop()
        .ok_or("missing added sibling")?;
    let sibling = case.recursive_mut()?.levels[0]
        .authentication
        .siblings
        .pop()
        .ok_or("missing original sibling")?;
    case.proof.validate_shape(&case.geometry)?;
    assert!(
        matches!(opening_error(&case, &limits)?, OpeningError::Count { part: OpeningPart::Siblings, expected: count, actual } if count == expected && actual + 1 == expected)
    );
    case.recursive_mut()?.levels[0]
        .authentication
        .siblings
        .push(sibling);
    case.check(&limits)?;
    Ok(())
}

#[test]
fn enlarged_proof_capacity_is_charged_with_unchanged_semantic_lengths()
-> TestResult {
    let baseline = limits();
    let mut case = Case::new(8, DataMode::FullField, &baseline)?;
    let mut tightened = limits();
    let old_retained = case.proof.retained_bytes()?;
    let resources = OpeningResources::new(&case.geometry, false, old_retained)?;
    tightened.commitment.max_retained_bytes = resources.retained;
    case.check(&tightened)?;
    match &mut case.proof {
        OpeningProof::Direct(proof) => {
            let length = proof.table.len();
            proof.table.try_reserve_exact(proof.table.capacity())?;
            assert_eq!(proof.table.len(), length);
        }
        OpeningProof::Recursive(_) => {
            return Err("expected direct capacity control".into());
        }
    }
    assert!(case.proof.retained_bytes()? > old_retained);
    case.check(&baseline)?;
    let attempt = case.attempt(&tightened, None)?;
    assert!(
        matches!(attempt.result, Err(OpeningError::Commitment(CommitmentError::LimitExceeded { quantity: CommitmentQuantity::RetainedBytes, actual, limit })) if actual > limit && limit == resources.retained)
    );
    assert!(attempt.probe.calls.is_empty());
    assert!(attempt.probe.samples.is_empty());
    Ok(())
}

#[test]
fn independently_valid_claim_shape_cannot_replace_expected_pcs_dimension()
-> TestResult {
    let limits = limits();
    let case = Case::new(9, DataMode::FullField, &limits)?;
    let other_shape = shape(8)?;
    let other_claim = PackedClaim::new(
        PointView::new(&case.point[..8]),
        case.value,
        &other_shape,
    )?;
    let request = OpeningRequest {
        caller_memory: crate::CallerMemory {
            live_bytes: 0,
            retained_bytes: 0,
        },
        wire_version: crate::OpeningWireVersion::V1,
        profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
        geometry: &case.geometry,
        root: case.root,
        claim: &other_claim,
        limits: &limits,
    };
    let mut engine = Transcript::fresh();
    let mut budget = limits.budget();
    let mut transcript =
        PcsTranscript::new(&mut engine, &mut budget, &limits.transcript)?;
    assert!(matches!(
        case.proof.verify_inner(&request, &mut transcript),
        Err(OpeningError::PointLength {
            expected: 9,
            actual: 8
        })
    ));
    assert!(transcript.probe.calls.is_empty());
    assert!(transcript.probe.samples.is_empty());
    Ok(())
}

fn verifier_spent_budget(
    case: &Case,
    limits: &TestOpeningLimits,
    resource: CodecResource,
) -> TestResult<usize> {
    let claim = case.claim()?;
    let request = case.request(&claim, limits);
    let mut engine = Transcript::fresh();
    let mut budget = limits.budget();
    {
        let mut transcript =
            PcsTranscript::new(&mut engine, &mut budget, &limits.transcript)?;
        case.proof.verify_inner(&request, &mut transcript)?;
    }
    spent_budget(&mut budget, resource)
}

pub(crate) fn spent_budget(
    budget: &mut b_spartan_core::CodecBudget,
    resource: CodecResource,
) -> TestResult<usize> {
    match budget.charge(resource, usize::MAX) {
        Err(b_spartan_core::CodecError::ResourceLimit {
            resource: actual,
            requested: usize::MAX,
            remaining,
        }) => {
            assert_eq!(actual, resource);
            Ok(usize::MAX - remaining)
        }
        Err(error) => Err(Box::new(error)),
        Ok(()) => Err("successful verification charged no resource".into()),
    }
}

pub(crate) fn cumulative_cap(
    limits: &mut TestOpeningLimits,
    resource: CodecResource,
) -> &mut usize {
    match resource {
        CodecResource::Bytes => &mut limits.cumulative.bytes,
        CodecResource::Allocation => &mut limits.cumulative.allocation,
        CodecResource::Work => &mut limits.cumulative.work,
    }
}

#[test]
fn verifier_exact_cumulative_caps_pass_and_one_below_fails_by_resource()
-> TestResult {
    let baseline = limits();
    for variables in [0, 9] {
        let case = Case::new(variables, DataMode::FullField, &baseline)?;
        for resource in [
            CodecResource::Bytes,
            CodecResource::Allocation,
            CodecResource::Work,
        ] {
            let spent = verifier_spent_budget(&case, &baseline, resource)?;
            assert!(spent > 0);
            let mut current = limits();
            *cumulative_cap(&mut current, resource) = spent;
            case.check(&current)?;
            *cumulative_cap(&mut current, resource) = spent - 1;
            let attempt = case.attempt(&current, None)?;
            assert!(matches!(
                attempt.result,
                Err(OpeningError::Transcript(
                    PcsTranscriptError::Budget(
                        b_spartan_core::CodecError::ResourceLimit {
                            resource: actual, ..
                        }
                    )
                    | PcsTranscriptError::Core(
                        b_spartan_core::TranscriptError::Budget(
                            b_spartan_core::CodecError::ResourceLimit {
                                resource: actual, ..
                            }
                        )
                    )
                )) if actual == resource
            ));
        }
    }
    Ok(())
}

#[test]
fn ordering_swapped_round_claims_preserve_initial_sum() -> TestResult {
    let limits = limits();
    let mut case = Case::new(10, DataMode::FullField, &limits)?;
    let original = case.recursive()?.levels[0].rounds[0];
    assert_ne!(original.0, original.1);
    let initial_sum = original.0.add(&original.1);
    case.recursive_mut()?.levels[0].rounds[0] =
        (original.1, original.0, original.2);
    case.proof.validate_shape(&case.geometry)?;
    let swapped = case.recursive()?.levels[0].rounds[0];
    assert_eq!(swapped.0.add(&swapped.1), initial_sum);
    assert!(matches!(
        opening_error(&case, &limits)?,
        OpeningError::Sumcheck { level: 0, round: 1 }
    ));
    Ok(())
}

#[test]
fn ordering_swapped_round_stages_reject() -> TestResult {
    let limits = limits();
    let mut case = Case::new(10, DataMode::FullField, &limits)?;
    let rounds = &mut case.recursive_mut()?.levels[0].rounds;
    assert_ne!(rounds[0], rounds[1]);
    rounds.swap(0, 1);
    case.proof.validate_shape(&case.geometry)?;
    assert!(matches!(
        opening_error(&case, &limits)?,
        OpeningError::Sumcheck { level: 0, round: 0 }
    ));
    Ok(())
}

enum InitialOrder {
    LevelBeforeContext,
    CoefficientBeforeContext,
}

fn assert_reordered_initialization_rejected(
    order: &InitialOrder,
) -> TestResult {
    let limits = limits();
    let case = Case::new(9, DataMode::FullField, &limits)?;
    let claim = case.claim()?;
    let request = case.request(&claim, &limits);
    request.validate()?;
    case.proof.validate_shape(&case.geometry)?;
    let rounds = &case.recursive()?.levels[0].rounds;
    let accepted_sum = rounds[0].0.add(&rounds[0].1);
    assert_ne!(accepted_sum, native(0));
    assert_ne!(request.value(), native(0));
    let mut core = Transcript::fresh();
    let mut budget = limits.budget();
    let mut transcript =
        PcsTranscript::new(&mut core, &mut budget, &limits.transcript)?;
    let alpha = match order {
        InitialOrder::LevelBeforeContext => {
            transcript.level(0, &case.geometry.levels()[0])?;
            transcript.context(&request)?;
            transcript.challenge()?
        }
        InitialOrder::CoefficientBeforeContext => {
            let alpha = transcript.challenge()?;
            transcript.context(&request)?;
            transcript.level(0, &case.geometry.levels()[0])?;
            alpha
        }
    };
    let mut functional =
        FactoredFunctional::equality(&request.point()?, alpha)?;
    let mut running = alpha.mul(&request.value());
    assert_ne!(running, accepted_sum);
    assert!(matches!(
        verify_rounds(
            0,
            rounds,
            &mut running,
            &mut functional,
            &mut transcript
        ),
        Err(OpeningError::Sumcheck { level: 0, round: 0 })
    ));
    Ok(())
}

#[test]
fn ordering_level_before_context_rejects() -> TestResult {
    assert_reordered_initialization_rejected(&InitialOrder::LevelBeforeContext)
}

#[test]
fn ordering_coefficient_before_context_rejects() -> TestResult {
    assert_reordered_initialization_rejected(
        &InitialOrder::CoefficientBeforeContext,
    )
}

#[test]
fn s4_point_conversion_preserves_table_order() -> TestResult {
    let limits = limits();
    let geometry = CandidateGeometry::new(4, &limits.commitment.geometry)?;
    let shape = shape(2)?;
    let table = [0, 1, 2, 4].map(tower);
    let point = [BinaryField128::from_repr(2), BinaryField128::from_repr(4)];
    let value = tower(0x2b19_afa5_ce42_ec02_da37_4f2e_04f9_cb41);
    let claim = PackedClaim::new(PointView::new(&point), value, &shape)?;
    let mut scratch = CommitmentScratch::default();
    let state = commit_for_opening(
        &mut scratch,
        CommitmentRequest {
            caller_memory: crate::CallerMemory {
                live_bytes: 0,
                retained_bytes: 0,
            },
            profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
            geometry: &geometry,
            table: &table,
            limits: &limits.commitment,
        },
    )?;
    assert_eq!(
        table.map(|value| Ghash128::from(value).to_repr()),
        [0, 1, 2, 4]
    );
    let request = OpeningRequest {
        caller_memory: crate::CallerMemory {
            live_bytes: 0,
            retained_bytes: 0,
        },
        wire_version: crate::OpeningWireVersion::V1,
        profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
        geometry: &geometry,
        root: state.root(),
        claim: &claim,
        limits: &limits,
    };
    let expected_point = [
        native(0x7959_d70c_e1ee_6942_53b8_5b64_02b1_e849),
        native(0x295a_c0b1_f473_1af9_676a_ac9f_a4b2_0b08),
    ];
    assert_eq!(request.point()?, expected_point);
    let mut engine = Transcript::fresh();
    let mut budget = limits.budget();
    let mut transcript =
        PcsTranscript::new(&mut engine, &mut budget, &limits.transcript)?;
    let proof = open_for_test(state, &request, &mut transcript)?;
    assert!(transcript.probe.samples.is_empty());
    proof.verify_component(
        &request,
        &mut Transcript::fresh(),
        &mut crate::opening::tests::budget(),
    )?;
    let OpeningProof::Direct(direct) = &proof else {
        return Err("expected direct opening".into());
    };
    assert_eq!(direct.table, [0, 1, 2, 4].map(native));
    assert!(matches!(
        verify_direct(
            &direct.table,
            &[expected_point[1], expected_point[0]],
            &request
        ),
        Err(OpeningError::DirectValue)
    ));
    Ok(())
}
