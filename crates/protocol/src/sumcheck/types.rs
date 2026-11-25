use b_spartan_core::{BinaryField128, TranscriptFrameLimits};
use b_spartan_pcs::CallerMemory;
use p3_sumcheck::generic_degree::GenericDegreeProof;

use crate::r1cs::{FrontendLimits, Statement};

use super::resources::{count, size};
use super::{SpartanError, SpartanPart};

pub(super) type RoundProof = GenericDegreeProof<BinaryField128, BinaryField128>;

/// Explicit component ceilings, separate from cumulative shared allowances.
pub struct SpartanLimits {
    pub frontend: FrontendLimits,
    pub max_peak_bytes: usize,
    pub max_retained_bytes: usize,
    pub max_work_units: usize,
    pub max_transcript_bytes: usize,
    pub frames: TranscriptFrameLimits,
}

/// Expected statement, current limits and other live storage for one reduction.
pub struct SpartanRequest<'a> {
    pub statement: &'a Statement<'a>,
    pub limits: &'a SpartanLimits,
    pub caller_memory: CallerMemory,
}

/// Opaque Spartan messages; successful verification still requires a witness opening.
#[cfg_attr(
    not(feature = "prover"),
    doc = "```compile_fail\nuse b_spartan::sumcheck::prove_reduction;\n```"
)]
#[cfg_attr(
    feature = "prover",
    doc = "```\nuse b_spartan::sumcheck::prove_reduction;\n```"
)]
pub struct SpartanProof {
    pub(super) outer: RoundProof,
    pub(super) triple: [BinaryField128; 3],
    pub(super) inner: RoundProof,
    pub(super) witness: BinaryField128,
}

/// The exact remaining MSB-order bit-table claim, without application acceptance.
pub struct WitnessClaim {
    pub(super) point: Vec<BinaryField128>,
    pub(super) value: BinaryField128,
}

impl WitnessClaim {
    pub fn point(&self) -> &[BinaryField128] {
        &self.point
    }

    pub const fn value(&self) -> BinaryField128 {
        self.value
    }
}

impl SpartanProof {
    pub(super) fn validate(
        &self,
        request: &SpartanRequest<'_>,
    ) -> Result<(), SpartanError> {
        let dimensions = request.statement.shape().dimensions();
        validate_rounds(
            &self.outer,
            dimensions.outer_rounds as usize,
            3,
            SpartanPart::OuterRounds,
        )?;
        validate_rounds(
            &self.inner,
            dimensions.d_y as usize,
            2,
            SpartanPart::InnerRounds,
        )
    }

    pub(super) fn storage(&self) -> Result<usize, SpartanError> {
        size(
            size_of::<Self>() as u128
                + round_storage(&self.outer)? as u128
                + round_storage(&self.inner)? as u128,
        )
    }
}

fn validate_rounds(
    proof: &RoundProof,
    rounds: usize,
    degree: usize,
    part: SpartanPart,
) -> Result<(), SpartanError> {
    count(proof.round_polys.len(), rounds, part)?;
    count(proof.pow_witnesses.len(), 0, SpartanPart::Grinding)?;
    for values in &proof.round_polys {
        count(values.len(), degree, SpartanPart::RoundWidth)?;
    }
    Ok(())
}

fn round_storage(proof: &RoundProof) -> Result<usize, SpartanError> {
    let mut bytes = proof.round_polys.capacity() as u128
        * size_of::<Vec<BinaryField128>>() as u128
        + proof.pow_witnesses.capacity() as u128 * 16;
    for round in &proof.round_polys {
        bytes += round.capacity() as u128 * 16;
    }
    size(bytes)
}
