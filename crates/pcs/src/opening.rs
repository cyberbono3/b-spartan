use std::collections::TryReserveError;
use std::mem::{align_of, size_of};

use b_spartan_core::{
    CodecBudget, CodecLimits, CodecResource, PackedClaim, Transcript,
};
use ligerito::sumcheck_polys::{eval_round_poly, tensorized_dot_product};
use ligerito::utils::hash_row;
use ligerito_binary_fields::{BinaryElem128, BinaryFieldElement};
use ligerito_merkle::{BatchedMerkleProof, MerkleRoot, build_merkle_tree};
use ligerito_reed_solomon::{ReedSolomon, encode_non_systematic_with_parallel};
use thiserror::Error;

use crate::field::NativeValue;
use crate::functional::{FactoredFunctional, FunctionalError, GeneratorBatch};
use crate::resources::{
    CommitmentContext, CommitmentResources, bounded_size, check_layout,
    check_limit,
};
use crate::transcript::{PcsTranscript, PcsTranscriptError, TranscriptLimits};
use crate::{
    AdmissionError, CandidateGeometry, CommitmentError, CommitmentLimits,
    CommitmentQuantity, CommitmentRoot, LevelGeometry, ParameterError,
    PcsBranch, PcsProfile,
};

#[cfg(feature = "prover")]
#[path = "opening/prover.rs"]
mod prover;
#[cfg(feature = "prover")]
pub(crate) use prover::prove;

/// Current aggregate limits for a native opening attempt.
pub struct OpeningLimits {
    pub commitment: CommitmentLimits,
    pub cumulative: CodecLimits,
    pub transcript: TranscriptLimits,
}

/// Independently expected commitment, packed claim, geometry and current policy.
pub struct OpeningRequest<'a> {
    pub profile: PcsProfile,
    pub geometry: &'a CandidateGeometry,
    pub root: CommitmentRoot,
    pub claim: &'a PackedClaim<'a>,
    pub limits: &'a OpeningLimits,
}

/// Branch-specific component data; application profile admission remains closed.
pub enum OpeningProof {
    Direct(DirectOpening),
    Recursive(RecursiveOpening),
}

/// Opaque values revealed by the bounded direct branch.
pub struct DirectOpening {
    table: Vec<BinaryElem128>,
}

/// Opaque recursive rounds, authenticated rows and terminal values.
pub struct RecursiveOpening {
    levels: Vec<LevelOpening>,
    terminal: Vec<BinaryElem128>,
}

struct LevelOpening {
    rounds: Vec<(BinaryElem128, BinaryElem128, BinaryElem128)>,
    next_root: Option<CommitmentRoot>,
    rows: Vec<Vec<BinaryElem128>>,
    authentication: BatchedMerkleProof,
}

/// Native opening policy, shape, transcript, authentication and algebra failures.
#[derive(Debug, Error)]
pub enum OpeningError {
    #[error(transparent)]
    Admission(#[from] AdmissionError),
    #[error(transparent)]
    Parameters(#[from] ParameterError),
    #[error(transparent)]
    Commitment(#[from] CommitmentError),
    #[error(transparent)]
    Transcript(#[from] PcsTranscriptError),
    #[error("packed point has {actual} coordinates; expected {expected}")]
    PointLength { expected: usize, actual: usize },
    #[error("retained state and expected commitment roots differ")]
    StateRoot,
    #[error("opening branch differs from the expected geometry")]
    Branch,
    #[error("{part:?} count {actual} differs from expected {expected}")]
    Count {
        part: OpeningPart,
        expected: usize,
        actual: usize,
    },
    #[error("sumcheck claim failed at level {level}, round {round}")]
    Sumcheck { level: usize, round: usize },
    #[error("row authentication failed at level {level}")]
    Authentication { level: usize },
    #[error("final row fold failed at query {query}")]
    FinalRow { query: usize },
    #[error("terminal residual claim failed")]
    Residual,
    #[error("direct reconstruction differs from expected root")]
    DirectRoot,
    #[error("direct multilinear evaluation differs from expected value")]
    DirectValue,
    #[error("functional invariant failed")]
    Functional(#[source] FunctionalError),
    #[error("opening allocation failed")]
    Allocation(#[from] TryReserveError),
}

/// The bounded opening component involved in a shape failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpeningPart {
    Levels,
    Rounds,
    NextRoot,
    Terminal,
    Rows,
    RowWidth,
    Siblings,
}

impl From<FunctionalError> for OpeningError {
    fn from(error: FunctionalError) -> Self {
        Self::Functional(error)
    }
}

impl OpeningLimits {
    pub(crate) fn budget(&self) -> CodecBudget {
        CodecBudget::new(CodecLimits {
            bytes: self.cumulative.bytes,
            allocation: self.cumulative.allocation,
            work: self.cumulative.work,
        })
    }
}

impl OpeningRequest<'_> {
    pub(crate) fn validate(&self) -> Result<CandidateGeometry, OpeningError> {
        let geometry = CandidateGeometry::new(
            self.geometry.packed_elements(),
            &self.limits.commitment.geometry,
        )?;
        let expected = geometry.packed_elements().ilog2() as usize;
        let actual = self.claim.point().num_variables();
        if expected != actual {
            return Err(OpeningError::PointLength { expected, actual });
        }
        check_layout(
            cfg!(target_endian = "little"),
            size_of::<BinaryElem128>(),
            align_of::<BinaryElem128>(),
        )?;
        Ok(geometry)
    }

    fn point(&self) -> Result<Vec<BinaryElem128>, OpeningError> {
        let mut point = Vec::new();
        point.try_reserve_exact(self.claim.point().num_variables())?;
        point.extend(
            self.claim
                .point()
                .into_slice()
                .iter()
                .rev()
                .copied()
                .map(|x| BinaryElem128::from(NativeValue::from(x))),
        );
        Ok(point)
    }

    fn value(&self) -> BinaryElem128 {
        NativeValue::from(self.claim.value()).into()
    }
}

impl OpeningProof {
    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/pcs/README.md."
    )]
    pub fn verify(
        &self,
        request: &OpeningRequest<'_>,
        transcript: &mut Transcript,
    ) -> Result<(), OpeningError> {
        request.profile.check_admission()?;
        self.verify_component(request, transcript)
    }

    fn verify_component(
        &self,
        request: &OpeningRequest<'_>,
        transcript: &mut Transcript,
    ) -> Result<(), OpeningError> {
        let mut budget = request.limits.budget();
        let mut transcript = PcsTranscript::new(
            transcript,
            &mut budget,
            &request.limits.transcript,
        )?;
        self.verify_inner(request, &mut transcript)
    }

    fn verify_inner(
        &self,
        request: &OpeningRequest<'_>,
        transcript: &mut PcsTranscript<'_>,
    ) -> Result<(), OpeningError> {
        let geometry = request.validate()?;
        self.validate_shape(&geometry)?;
        let resources =
            OpeningResources::new(&geometry, false, self.retained_bytes()?)?;
        resources.check(request.limits, transcript)?;
        transcript.context(request)?;
        let point = request.point()?;
        match self {
            Self::Direct(DirectOpening { table }) => {
                transcript.terminal(table)?;
                verify_direct(table, &point, request)
            }
            Self::Recursive(RecursiveOpening { levels, terminal }) => {
                verify_recursive(levels, terminal, &point, request, transcript)
            }
        }
    }

    fn validate_shape(
        &self,
        geometry: &CandidateGeometry,
    ) -> Result<(), OpeningError> {
        match (self, geometry.branch()) {
            (Self::Direct(DirectOpening { table }), PcsBranch::Direct) => {
                count(
                    OpeningPart::Terminal,
                    table.len(),
                    geometry.terminal_elements(),
                )
            }
            (
                Self::Recursive(RecursiveOpening { levels, terminal }),
                PcsBranch::SmallRecursive | PcsBranch::LargeRecursive,
            ) => {
                count(
                    OpeningPart::Levels,
                    levels.len(),
                    geometry.levels().len(),
                )?;
                count(
                    OpeningPart::Terminal,
                    terminal.len(),
                    geometry.terminal_elements(),
                )?;
                for (index, (proof, level)) in
                    levels.iter().zip(geometry.levels()).enumerate()
                {
                    count(
                        OpeningPart::Rounds,
                        proof.rounds.len(),
                        level.fold_variables as usize,
                    )?;
                    count(
                        OpeningPart::NextRoot,
                        usize::from(proof.next_root.is_some()),
                        usize::from(index + 1 < levels.len()),
                    )?;
                    count(OpeningPart::Rows, proof.rows.len(), level.queries)?;
                    for row in &proof.rows {
                        count(
                            OpeningPart::RowWidth,
                            row.len(),
                            level.row_width,
                        )?;
                    }
                    if proof.authentication.siblings.len()
                        > level.queries * level.tree_depth as usize
                    {
                        return Err(OpeningError::Count {
                            part: OpeningPart::Siblings,
                            expected: level.queries * level.tree_depth as usize,
                            actual: proof.authentication.siblings.len(),
                        });
                    }
                }
                Ok(())
            }
            (
                Self::Direct(_),
                PcsBranch::SmallRecursive | PcsBranch::LargeRecursive,
            )
            | (Self::Recursive(_), PcsBranch::Direct) => {
                Err(OpeningError::Branch)
            }
        }
    }

    fn retained_bytes(&self) -> Result<usize, OpeningError> {
        let bytes = match self {
            Self::Direct(DirectOpening { table }) => {
                table.capacity() as u128 * 16
            }
            Self::Recursive(RecursiveOpening { levels, terminal }) => {
                let mut bytes = levels.capacity() as u128
                    * size_of::<LevelOpening>() as u128
                    + terminal.capacity() as u128 * 16;
                for level in levels {
                    bytes += level.rounds.capacity() as u128 * 48
                        + level.rows.capacity() as u128
                            * size_of::<Vec<BinaryElem128>>() as u128
                        + level.authentication.siblings.capacity() as u128 * 32;
                    bytes += level
                        .rows
                        .iter()
                        .map(|row| row.capacity() as u128 * 16)
                        .sum::<u128>();
                }
                bytes
            }
        };
        Ok(bounded_size(bytes, CommitmentQuantity::RetainedBytes)?)
    }
}

fn count(
    part: OpeningPart,
    actual: usize,
    expected: usize,
) -> Result<(), OpeningError> {
    if actual != expected {
        return Err(OpeningError::Count {
            part,
            expected,
            actual,
        });
    }
    Ok(())
}

fn verify_direct(
    table: &[BinaryElem128],
    point: &[BinaryElem128],
    request: &OpeningRequest<'_>,
) -> Result<(), OpeningError> {
    if direct_root(table)? != request.root {
        return Err(OpeningError::DirectRoot);
    }
    if tensorized_dot_product(table, point) != request.value() {
        return Err(OpeningError::DirectValue);
    }
    Ok(())
}

fn direct_root(
    table: &[BinaryElem128],
) -> Result<CommitmentRoot, OpeningError> {
    let mut encoded = Vec::new();
    encoded.try_reserve_exact(4 * table.len())?;
    encoded.extend_from_slice(table);
    encoded.resize(4 * table.len(), BinaryElem128::zero());
    let parameters = ReedSolomon::new(table.len(), encoded.len());
    encode_non_systematic_with_parallel(&parameters, &mut encoded, false);
    let mut hashes = Vec::new();
    hashes.try_reserve_exact(encoded.len())?;
    hashes.extend(
        encoded
            .iter()
            .map(|value| hash_row(std::slice::from_ref(value))),
    );
    let root = build_merkle_tree(&hashes)
        .get_root()
        .root
        .ok_or(CommitmentError::MissingRoot)?;
    Ok(CommitmentRoot::from(root))
}

fn verify_recursive(
    levels: &[LevelOpening],
    terminal: &[BinaryElem128],
    point: &[BinaryElem128],
    request: &OpeningRequest<'_>,
    transcript: &mut PcsTranscript<'_>,
) -> Result<(), OpeningError> {
    let alpha = transcript.challenge()?;
    let mut functional = FactoredFunctional::equality(point, alpha)?;
    let mut claim = alpha.mul(&request.value());
    let mut root = request.root;
    for (index, (proof, level)) in
        levels.iter().zip(request.geometry.levels()).enumerate()
    {
        transcript.level(index, level)?;
        let challenges = verify_rounds(
            index,
            &proof.rounds,
            &mut claim,
            &mut functional,
            transcript,
        )?;
        bind_next(proof.next_root, terminal, transcript)?;
        let queries = transcript.queries(level)?;
        authenticate(index, root, proof, level, &queries)?;
        match proof.next_root {
            Some(next_root) => {
                glue(
                    &mut functional,
                    &mut claim,
                    RowClaims {
                        rows: &proof.rows,
                        queries: &queries,
                        challenges: &challenges,
                        variables: level.row_count.ilog2() as usize,
                    },
                    transcript,
                )?;
                root = next_root;
            }
            None => final_rows(&proof.rows, &queries, &challenges, terminal)?,
        }
    }
    verify_residual(&functional, terminal, claim)
}

fn verify_rounds(
    level: usize,
    rounds: &[(BinaryElem128, BinaryElem128, BinaryElem128)],
    claim: &mut BinaryElem128,
    functional: &mut FactoredFunctional,
    transcript: &mut PcsTranscript<'_>,
) -> Result<Vec<BinaryElem128>, OpeningError> {
    let mut challenges = Vec::new();
    challenges.try_reserve_exact(rounds.len())?;
    for (round, &coefficients) in rounds.iter().enumerate() {
        let challenge = advance_round(
            RoundPosition { level, round },
            coefficients,
            claim,
            functional,
            transcript,
        )?;
        challenges.push(challenge);
    }
    Ok(challenges)
}

#[derive(Clone, Copy)]
struct RoundPosition {
    level: usize,
    round: usize,
}

fn advance_round(
    position: RoundPosition,
    coefficients: (BinaryElem128, BinaryElem128, BinaryElem128),
    claim: &mut BinaryElem128,
    functional: &mut FactoredFunctional,
    transcript: &mut PcsTranscript<'_>,
) -> Result<BinaryElem128, OpeningError> {
    if coefficients.0.add(&coefficients.1) != *claim {
        return Err(OpeningError::Sumcheck {
            level: position.level,
            round: position.round,
        });
    }
    let challenge = observe_round(coefficients, transcript)?;
    *claim = eval_round_poly(coefficients, challenge);
    functional.restrict(challenge)?;
    Ok(challenge)
}

fn observe_round(
    coefficients: (BinaryElem128, BinaryElem128, BinaryElem128),
    transcript: &mut PcsTranscript<'_>,
) -> Result<BinaryElem128, OpeningError> {
    transcript.field(coefficients.0)?;
    transcript.field(coefficients.1)?;
    transcript.field(coefficients.2)?;
    Ok(transcript.challenge()?)
}

fn bind_next(
    root: Option<CommitmentRoot>,
    terminal: &[BinaryElem128],
    transcript: &mut PcsTranscript<'_>,
) -> Result<(), OpeningError> {
    match root {
        Some(root) => transcript.root(root)?,
        None => transcript.terminal(terminal)?,
    }
    Ok(())
}

fn authenticate(
    index: usize,
    root: CommitmentRoot,
    proof: &LevelOpening,
    level: &LevelGeometry,
    queries: &[usize],
) -> Result<(), OpeningError> {
    count(
        OpeningPart::Siblings,
        proof.authentication.siblings.len(),
        sibling_count(queries, level.tree_depth)?,
    )?;
    let mut hashes = Vec::new();
    hashes.try_reserve_exact(proof.rows.len())?;
    hashes.extend(proof.rows.iter().map(|row| hash_row(row)));
    if !ligerito_merkle::verify(
        &MerkleRoot {
            root: Some(root.into()),
        },
        &proof.authentication,
        level.tree_depth as usize,
        &hashes,
        queries,
    ) {
        return Err(OpeningError::Authentication { level: index });
    }
    Ok(())
}

fn sibling_count(queries: &[usize], depth: u32) -> Result<usize, OpeningError> {
    let mut layer = Vec::new();
    layer.try_reserve_exact(queries.len())?;
    layer.extend_from_slice(queries);
    let mut siblings = 0;
    for _ in 0..depth {
        let mut read = 0;
        let mut write = 0;
        while read < layer.len() {
            let query = layer[read];
            let paired =
                query & 1 == 0 && layer.get(read + 1) == Some(&(query + 1));
            siblings += usize::from(!paired);
            layer[write] = query >> 1;
            write += 1;
            read += 1 + usize::from(paired);
        }
        layer.truncate(write);
    }
    Ok(siblings)
}

#[derive(Clone, Copy)]
struct RowClaims<'a> {
    rows: &'a [Vec<BinaryElem128>],
    queries: &'a [usize],
    challenges: &'a [BinaryElem128],
    variables: usize,
}

fn batch_value(
    rows: &[Vec<BinaryElem128>],
    challenges: &[BinaryElem128],
    alpha: BinaryElem128,
) -> BinaryElem128 {
    let mut power = BinaryElem128::one();
    let mut sum = BinaryElem128::zero();
    for row in rows {
        sum = sum.add(&power.mul(&tensorized_dot_product(row, challenges)));
        power = power.mul(&alpha);
    }
    sum
}

fn glue(
    functional: &mut FactoredFunctional,
    claim: &mut BinaryElem128,
    rows: RowClaims<'_>,
    transcript: &mut PcsTranscript<'_>,
) -> Result<(), OpeningError> {
    let alpha = transcript.challenge()?;
    glue_with_alpha(functional, claim, rows, alpha, transcript)
}

fn glue_with_alpha(
    functional: &mut FactoredFunctional,
    claim: &mut BinaryElem128,
    rows: RowClaims<'_>,
    alpha: BinaryElem128,
    transcript: &mut PcsTranscript<'_>,
) -> Result<(), OpeningError> {
    let sum = batch_value(rows.rows, rows.challenges, alpha);
    transcript.field(sum)?;
    let beta = transcript.challenge()?;
    functional.add_queries(GeneratorBatch {
        queries: rows.queries,
        variables: rows.variables,
        alpha,
        beta,
    })?;
    *claim = claim.add(&beta.mul(&sum));
    Ok(())
}

fn final_rows(
    rows: &[Vec<BinaryElem128>],
    queries: &[usize],
    challenges: &[BinaryElem128],
    terminal: &[BinaryElem128],
) -> Result<(), OpeningError> {
    for (row, &query) in rows.iter().zip(queries) {
        let expected = FactoredFunctional::generator_inner(query, terminal)?;
        if tensorized_dot_product(row, challenges) != expected {
            return Err(OpeningError::FinalRow { query });
        }
    }
    Ok(())
}

fn verify_residual(
    functional: &FactoredFunctional,
    terminal: &[BinaryElem128],
    claim: BinaryElem128,
) -> Result<(), OpeningError> {
    if functional.inner(terminal)? != claim {
        return Err(OpeningError::Residual);
    }
    Ok(())
}

pub(crate) struct OpeningResources {
    peak: usize,
    retained: usize,
    allocation: usize,
    work: usize,
}

impl OpeningResources {
    pub(crate) fn new(
        geometry: &CandidateGeometry,
        proving: bool,
        retained: usize,
    ) -> Result<Self, OpeningError> {
        let variables = u128::from(geometry.packed_elements().ilog2());
        let terms = 1 + geometry
            .levels()
            .iter()
            .rev()
            .skip(1)
            .map(|level| level.queries as u128)
            .sum::<u128>();
        let factors = terms * (32 * variables + 128);
        let proof = geometry
            .levels()
            .iter()
            .map(|level| {
                level.queries as u128
                    * (16 * level.row_width as u128
                        + 32 * u128::from(level.tree_depth)
                        + 128)
                    + 48 * u128::from(level.fold_variables)
                    + 256
            })
            .sum::<u128>()
            + 16 * geometry.terminal_elements() as u128;
        let mut allocation = 8 * (factors + proof + 4096);
        let mut work = 1024 * (factors + proof + 4096);
        if proving || geometry.branch() == PcsBranch::Direct {
            for level in geometry.levels().iter().skip(usize::from(proving)) {
                let context = CommitmentContext {
                    profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
                    elements: level.input_elements,
                    rows: level.row_count,
                    columns: level.row_width,
                    encoded_rows: level.encoded_rows,
                };
                let native =
                    CommitmentResources::new(context, level.input_elements)?;
                allocation += native.peak_bytes as u128 * 4;
                work += native.work_units as u128;
            }
        }
        if proving {
            allocation += 64 * geometry.packed_elements() as u128;
            work += 16
                * geometry.packed_elements() as u128
                * (variables + 1)
                * (terms + 1);
        }
        let peak = retained as u128 + allocation;
        Ok(Self {
            peak: bounded_size(peak, CommitmentQuantity::PeakBytes)?,
            retained: bounded_size(
                retained as u128 + proof,
                CommitmentQuantity::RetainedBytes,
            )?,
            allocation: bounded_size(
                allocation,
                CommitmentQuantity::PeakBytes,
            )?,
            work: bounded_size(work, CommitmentQuantity::WorkUnits)?,
        })
    }

    pub(crate) fn check(
        &self,
        limits: &OpeningLimits,
        transcript: &mut PcsTranscript<'_>,
    ) -> Result<(), OpeningError> {
        let transcript_peak = transcript.buffer_bound(8192)?;
        let peak = bounded_size(
            self.peak as u128 + transcript_peak as u128 + 16384,
            CommitmentQuantity::PeakBytes,
        )?;
        check_limit(
            peak,
            limits.commitment.max_peak_bytes,
            CommitmentQuantity::PeakBytes,
        )?;
        check_limit(
            self.retained,
            limits.commitment.max_retained_bytes,
            CommitmentQuantity::RetainedBytes,
        )?;
        check_limit(
            self.work,
            limits.commitment.max_work_units,
            CommitmentQuantity::WorkUnits,
        )?;
        transcript.charge(CodecResource::Allocation, self.allocation)?;
        transcript.charge(CodecResource::Work, self.work)?;
        Ok(())
    }
}
