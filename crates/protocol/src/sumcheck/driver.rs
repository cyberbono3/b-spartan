use b_spartan_core::{BinaryField128 as F, CodecBudget, Transcript};
use p3_challenger::CanSample;
use p3_field::PrimeCharacteristicRing;
use p3_multilinear_util::point::Point;

#[cfg(feature = "prover")]
use p3_sumcheck::generic_degree::{RoundPolyInterpolator, RoundProver};

#[cfg(feature = "prover")]
use super::{LiveReduction, ReductionScratch};

use super::resources::{Operation, Output, buffer, prepare};
use super::tables::{EvaluationPoint, public_values};
use super::transcript::{Message, append, tau};
use super::{
    SpartanError, SpartanProof, SpartanRequest, SpartanStage, WitnessClaim,
};

#[expect(
    clippy::missing_errors_doc,
    reason = "Component contracts are in crates/protocol/README.md."
)]
#[tracing::instrument(skip_all)]
pub fn verify_reduction(
    proof: &SpartanProof,
    request: &SpartanRequest<'_>,
    transcript: &mut Transcript,
    budget: &mut CodecBudget,
) -> Result<WitnessClaim, SpartanError> {
    proof.validate(request)?;
    prepare(
        request,
        Operation::Verify {
            proof_bytes: proof.storage()?,
        },
        Output::None,
        transcript,
        budget,
    )?;
    initial(proof.outer.claimed_sum, F::ZERO, SpartanStage::Outer)?;
    let d = request.statement.shape().dimensions();
    append(Message::Tau, &[], request.limits, transcript, budget)?;
    let tau = tau(d.outer_rounds as usize, transcript)?;
    append(Message::Outer, &[], request.limits, transcript, budget)?;
    let (r, outer_terminal) = proof.outer.verify(
        &mut transcript.borrow_challenger(),
        d.outer_rounds as usize,
        3,
        0,
    )?;
    append(
        Message::Triple,
        &proof.triple,
        request.limits,
        transcript,
        budget,
    )?;
    check_outer(&tau, r.as_slice(), proof.triple, outer_terminal)?;
    append(Message::Rho, &[], request.limits, transcript, budget)?;
    let rho = transcript.sample();
    let expected = batch(proof.triple, rho);
    initial(proof.inner.claimed_sum, expected, SpartanStage::Inner)?;
    append(Message::Inner, &[], request.limits, transcript, budget)?;
    let (ry, inner_terminal) = proof.inner.verify(
        &mut transcript.borrow_challenger(),
        d.d_y as usize,
        2,
        0,
    )?;
    append(
        Message::Witness,
        &[proof.witness],
        request.limits,
        transcript,
        budget,
    )?;
    let (rt, rx) = r.as_slice().split_at(d.d_t as usize);
    let point = EvaluationPoint {
        batch: rt,
        rows: rx,
        wire: ry.as_slice(),
    };
    check_inner(request, point, rho, proof.witness, inner_terminal)?;
    let claim = outgoing(rt, &ry.as_slice()[1..], proof.witness, Vec::new())?;
    #[cfg(test)]
    let claim = WitnessClaim {
        stages: Some(super::types::StagePoints {
            outer: r,
            inner: ry,
        }),
        ..claim
    };
    Ok(claim)
}

#[cfg(feature = "prover")]
#[expect(
    clippy::missing_errors_doc,
    reason = "Component contracts are in crates/protocol/README.md."
)]
#[tracing::instrument(skip_all)]
pub fn prove_reduction(
    request: &SpartanRequest<'_>,
    witness: &crate::r1cs::WitnessBatch<'_>,
    transcript: &mut Transcript,
    budget: &mut CodecBudget,
) -> Result<SpartanProof, SpartanError> {
    let (proof, _) =
        prove_reduction_output(request, witness, transcript, budget, None)?
            .into_parts();
    Ok(proof)
}

#[cfg(feature = "prover")]
#[tracing::instrument(skip_all)]
fn prove_reduction_output(
    request: &SpartanRequest<'_>,
    witness: &crate::r1cs::WitnessBatch<'_>,
    transcript: &mut Transcript,
    budget: &mut CodecBudget,
    claim_point: Option<Vec<F>>,
) -> Result<super::types::ReductionOutput, SpartanError> {
    use super::types::ReductionOutput;

    match claim_point {
        None => Ok(ReductionOutput::ProofOnly(
            execute_reduction(
                request,
                witness,
                transcript,
                budget,
                Output::None,
                &mut ReductionScratch::default(),
            )?
            .proof,
        )),
        Some(point) => Ok(ReductionOutput::WithClaim(
            super::prove_reduction_with_claim(
                request, witness, transcript, budget, point,
            )?,
        )),
    }
}

#[cfg(feature = "prover")]
#[tracing::instrument(skip_all)]
pub(crate) fn prove_reduction_with_claim(
    request: &SpartanRequest<'_>,
    witness: &crate::r1cs::WitnessBatch<'_>,
    transcript: &mut Transcript,
    budget: &mut CodecBudget,
    claim_point: Vec<F>,
) -> Result<LiveReduction, SpartanError> {
    ReductionScratch::default().prove(
        request,
        witness,
        transcript,
        budget,
        claim_point,
    )
}

#[cfg(feature = "prover")]
#[tracing::instrument(skip_all)]
pub(super) fn prove_reduction_with_scratch(
    request: &SpartanRequest<'_>,
    witness: &crate::r1cs::WitnessBatch<'_>,
    transcript: &mut Transcript,
    budget: &mut CodecBudget,
    scratch: &mut ReductionScratch,
    claim_point: Vec<F>,
) -> Result<LiveReduction, SpartanError> {
    let completed = execute_reduction(
        request,
        witness,
        transcript,
        budget,
        Output::Claim {
            point_capacity: claim_point.capacity(),
        },
        scratch,
    )?;
    let batch_rounds = request.statement.shape().dimensions().d_t as usize;
    let claim = outgoing(
        &completed.outer.as_slice()[..batch_rounds],
        &completed.inner.as_slice()[1..],
        completed.proof.witness,
        claim_point,
    )?;
    #[cfg(test)]
    let claim = WitnessClaim {
        stages: Some(super::types::StagePoints {
            outer: completed.outer,
            inner: completed.inner,
        }),
        ..claim
    };
    Ok(LiveReduction {
        proof: completed.proof,
        claim,
    })
}

#[cfg(feature = "prover")]
struct CompletedReduction {
    proof: SpartanProof,
    outer: Point<F>,
    inner: Point<F>,
}

#[cfg(feature = "prover")]
#[tracing::instrument(skip_all)]
fn execute_reduction(
    request: &SpartanRequest<'_>,
    witness: &crate::r1cs::WitnessBatch<'_>,
    transcript: &mut Transcript,
    budget: &mut CodecBudget,
    output: Output,
    scratch: &mut ReductionScratch,
) -> Result<CompletedReduction, SpartanError> {
    use super::algebra::{InnerState, OuterState};

    if !std::ptr::eq(witness.statement(), request.statement) {
        return Err(crate::r1cs::FrontendError::WitnessMismatch.into());
    }
    prepare(
        request,
        Operation::Prove {
            witness_bytes: witness.packed().len(),
            scratch: scratch.plan(request.statement.shape())?,
        },
        output,
        transcript,
        budget,
    )?;
    let d = request.statement.shape().dimensions();
    scratch.reserve(request.statement.shape(), budget)?;
    let products = std::mem::take(&mut scratch.products)
        .fill(request.statement, witness)?;
    append(Message::Tau, &[], request.limits, transcript, budget)?;
    let tau = tau(d.outer_rounds as usize, transcript)?;
    let mut state = OuterState::new(products, &tau)?;
    initial(state.initial_sum(), F::ZERO, SpartanStage::Outer)?;
    append(Message::Outer, &[], request.limits, transcript, budget)?;
    let (outer, r) = state.prove::<F, _>(
        &mut transcript.borrow_challenger(),
        d.outer_rounds as usize,
        3,
        0,
        F::ZERO,
    );
    let triple = state.terminal();
    append(Message::Triple, &triple, request.limits, transcript, budget)?;
    check_outer(
        &tau,
        r.as_slice(),
        triple,
        running_claim(&outer, r.as_slice(), 3)?,
    )?;
    scratch.products = state.into_products();
    append(Message::Rho, &[], request.limits, transcript, budget)?;
    let rho = transcript.sample();
    let expected = batch(triple, rho);
    let (rt, rx) = r.as_slice().split_at(d.d_t as usize);
    let tables = std::mem::take(&mut scratch.inner).fill(
        request.statement,
        witness,
        rt,
        rx,
        rho,
    )?;
    let mut state = InnerState::new(tables)?;
    initial(state.initial_sum(), expected, SpartanStage::Inner)?;
    append(Message::Inner, &[], request.limits, transcript, budget)?;
    let (inner, ry) = state.prove::<F, _>(
        &mut transcript.borrow_challenger(),
        d.d_y as usize,
        2,
        0,
        expected,
    );
    let witness = state.witness_value(&ry.as_slice()[1..])?;
    append(
        Message::Witness,
        &[witness],
        request.limits,
        transcript,
        budget,
    )?;
    let point = EvaluationPoint {
        batch: rt,
        rows: rx,
        wire: ry.as_slice(),
    };
    check_inner(
        request,
        point,
        rho,
        witness,
        running_claim(&inner, ry.as_slice(), 2)?,
    )?;
    scratch.inner = state.into_tables();
    Ok(CompletedReduction {
        proof: SpartanProof {
            outer,
            triple,
            inner,
            witness,
        },
        outer: r,
        inner: ry,
    })
}

fn initial(
    actual: F,
    expected: F,
    stage: SpartanStage,
) -> Result<(), SpartanError> {
    if actual != expected {
        return Err(SpartanError::InitialClaim { stage });
    }
    Ok(())
}

#[cfg(feature = "prover")]
fn running_claim(
    proof: &super::types::RoundProof,
    point: &[F],
    degree: usize,
) -> Result<F, SpartanError> {
    super::resources::count(
        proof.num_rounds(),
        point.len(),
        super::SpartanPart::Point,
    )?;
    let interpolator = RoundPolyInterpolator::<F>::new(degree);
    let mut claim = proof.claimed_sum;
    for (polynomial, &challenge) in proof.round_polys.iter().zip(point) {
        super::resources::count(
            polynomial.len(),
            degree,
            super::SpartanPart::RoundWidth,
        )?;
        claim = interpolator.eval(polynomial, claim, challenge);
    }
    Ok(claim)
}

fn batch(triple: [F; 3], rho: F) -> F {
    triple[0] + rho * triple[1] + rho * rho * triple[2]
}

fn check_outer(
    tau: &[F],
    r: &[F],
    triple: [F; 3],
    claim: F,
) -> Result<(), SpartanError> {
    super::resources::count(r.len(), tau.len(), super::SpartanPart::Point)?;
    let expected = Point::eval_eq(tau, r) * (triple[0] * triple[1] + triple[2]);
    terminal(claim, expected, SpartanStage::Outer)
}

fn check_inner(
    request: &SpartanRequest<'_>,
    point: EvaluationPoint<'_>,
    rho: F,
    witness: F,
    claim: F,
) -> Result<(), SpartanError> {
    let (k, x) = public_values(request.statement, point, rho)?;
    let h = point.wire[0];
    terminal(
        claim,
        k * ((F::ONE - h) * x + h * witness),
        SpartanStage::Inner,
    )
}

fn terminal(
    actual: F,
    expected: F,
    stage: SpartanStage,
) -> Result<(), SpartanError> {
    if actual != expected {
        return Err(SpartanError::TerminalClaim { stage });
    }
    Ok(())
}

fn outgoing(
    batch: &[F],
    half: &[F],
    value: F,
    point: Vec<F>,
) -> Result<WitnessClaim, SpartanError> {
    let count =
        super::resources::size(batch.len() as u128 + half.len() as u128)?;
    let mut point = buffer(count, point)?;
    point.extend_from_slice(batch);
    point.extend_from_slice(half);
    Ok(WitnessClaim {
        point,
        value,
        #[cfg(test)]
        stages: None,
    })
}

#[cfg(test)]
#[path = "../../testing/sumcheck/driver.rs"]
mod tests;
