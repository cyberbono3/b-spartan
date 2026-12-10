use b_spartan_core::{BinaryField128, TranscriptFrameLimits};
use b_spartan_pcs::CallerMemory;
#[cfg(test)]
use p3_multilinear_util::point::Point;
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

#[cfg(feature = "prover")]
pub(super) enum ReductionOutput {
    ProofOnly(SpartanProof),
    WithClaim(LiveReduction),
}

#[cfg(feature = "prover")]
impl ReductionOutput {
    pub(super) fn into_parts(self) -> (SpartanProof, Option<WitnessClaim>) {
        match self {
            Self::ProofOnly(proof) => (proof, None),
            Self::WithClaim(live) => {
                let (proof, claim) = live.into_parts();
                (proof, Some(claim))
            }
        }
    }
}

#[cfg(feature = "prover")]
pub(crate) struct LiveReduction {
    pub(super) proof: SpartanProof,
    pub(super) claim: WitnessClaim,
}

#[cfg(feature = "prover")]
impl LiveReduction {
    pub(crate) fn into_parts(self) -> (SpartanProof, WitnessClaim) {
        (self.proof, self.claim)
    }
}

/// The exact remaining MSB-order bit-table claim, without application acceptance.
pub struct WitnessClaim {
    pub(super) point: Vec<BinaryField128>,
    pub(super) value: BinaryField128,
    #[cfg(test)]
    pub(super) stages: Option<StagePoints>,
}

#[cfg(test)]
pub(crate) struct StagePoints {
    pub(super) outer: Point<BinaryField128>,
    pub(super) inner: Point<BinaryField128>,
}

#[cfg(test)]
impl StagePoints {
    pub(crate) fn outer(&self) -> &[BinaryField128] {
        self.outer.as_slice()
    }

    pub(crate) fn inner(&self) -> &[BinaryField128] {
        self.inner.as_slice()
    }

    pub(super) fn storage_bound(&self) -> Result<usize, SpartanError> {
        size(32 * (self.outer().len() as u128 + self.inner().len() as u128))
    }
}

impl WitnessClaim {
    pub fn point(&self) -> &[BinaryField128] {
        &self.point
    }

    pub const fn value(&self) -> BinaryField128 {
        self.value
    }

    #[cfg(test)]
    pub(crate) const fn component_stages(&self) -> Option<&StagePoints> {
        self.stages.as_ref()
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
