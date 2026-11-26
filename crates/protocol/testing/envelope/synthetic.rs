use b_spartan_core::{
    BinaryField128 as F, CodecBudget, CodecResource, Transcript, TranscriptWork,
};
use p3_challenger::CanSample;
use p3_field::PrimeCharacteristicRing;
use p3_sumcheck::generic_degree::RoundProver;

use super::resources::{count, limit, size};
use super::transcript::{Message, append};
use super::{
    SpartanError, SpartanPart, SpartanProof, SpartanQuantity, SpartanRequest,
    SpartanStage, WitnessClaim,
};

#[path = "oracle.rs"]
mod oracle;

pub(crate) struct Synthetic {
    pub(crate) proof: SpartanProof,
    pub(crate) claim: WitnessClaim,
    pub(crate) storage_bytes: usize,
}

struct ZeroPolynomial<const DEGREE: usize>;

impl<const DEGREE: usize> RoundProver<F> for ZeroPolynomial<DEGREE> {
    fn fold(&mut self, _: F) {
        // Every substitution preserves the zero polynomial.
    }

    fn round_poly(&self) -> Vec<F> {
        vec![F::ZERO; DEGREE]
    }
}

pub(crate) fn run(
    request: &SpartanRequest<'_>,
    bits: &[u8],
    transcript: &mut Transcript,
    budget: &mut CodecBudget,
) -> Result<Synthetic, SpartanError> {
    let dimensions = request.statement.shape().dimensions();
    assert_eq!(request.statement.circuit().nonzeros(), 0);
    assert_eq!(dimensions.d_x, 0);
    assert_eq!(dimensions.half_width, 128);
    assert_eq!(request.statement.shape().original().private_bits, 128);
    assert_eq!(request.statement.shape().original().public_bits, 1);
    let ceiling = preflight(request, bits, transcript, budget)?;
    append(Message::Tau, &[], request.limits, transcript, budget)?;
    for _ in 0..dimensions.outer_rounds {
        let _: F = transcript.sample();
    }
    append(Message::Outer, &[], request.limits, transcript, budget)?;
    let (outer, r) = ZeroPolynomial::<3>.prove::<F, _>(
        &mut transcript.borrow_challenger(),
        dimensions.outer_rounds as usize,
        3,
        0,
        F::ZERO,
    );
    check_zero(&outer, r.as_slice(), SpartanStage::Outer)?;
    let triple = [F::ZERO; 3];
    append(Message::Triple, &triple, request.limits, transcript, budget)?;
    append(Message::Rho, &[], request.limits, transcript, budget)?;
    let _: F = transcript.sample();
    append(Message::Inner, &[], request.limits, transcript, budget)?;
    let (inner, ry) = ZeroPolynomial::<2>.prove::<F, _>(
        &mut transcript.borrow_challenger(),
        dimensions.d_y as usize,
        2,
        0,
        F::ZERO,
    );
    check_zero(&inner, ry.as_slice(), SpartanStage::Inner)?;
    let count = u64::from(dimensions.n_p) + 7;
    let mut point = budget.allocate(count, count)?;
    limit(
        point.capacity(),
        size(2 * u128::from(count))?,
        SpartanQuantity::Capacity,
    )?;
    point.extend_from_slice(&r.as_slice()[..dimensions.d_t as usize]);
    point.extend_from_slice(&ry.as_slice()[1..]);
    let witness = oracle::bit_mle(bits, &point, budget)?;
    append(
        Message::Witness,
        &[witness],
        request.limits,
        transcript,
        budget,
    )?;
    let proof = SpartanProof {
        outer,
        triple,
        inner,
        witness,
    };
    proof.validate(request)?;
    let claim = WitnessClaim {
        point,
        value: witness,
        stages: Some(super::types::StagePoints {
            outer: r,
            inner: ry,
        }),
    };
    let storage_bytes = size(
        proof.storage()? as u128
            + claim.component_storage()? as u128
            + size_of::<usize>() as u128,
    )?;
    limit(storage_bytes, ceiling, SpartanQuantity::Capacity)?;
    Ok(Synthetic {
        proof,
        claim,
        storage_bytes,
    })
}

fn check_zero(
    proof: &super::types::RoundProof,
    point: &[F],
    stage: SpartanStage,
) -> Result<(), SpartanError> {
    count(proof.num_rounds(), point.len(), SpartanPart::Point)?;
    if proof.claimed_sum != F::ZERO {
        return Err(SpartanError::InitialClaim { stage });
    }
    if proof
        .round_polys
        .iter()
        .flatten()
        .any(|&value| value != F::ZERO)
    {
        return Err(SpartanError::TerminalClaim { stage });
    }
    Ok(())
}

fn preflight(
    request: &SpartanRequest<'_>,
    bits: &[u8],
    transcript: &Transcript,
    budget: &mut CodecBudget,
) -> Result<usize, SpartanError> {
    if request.caller_memory.retained_bytes > request.caller_memory.live_bytes {
        return Err(SpartanError::CallerMemory {
            live: request.caller_memory.live_bytes,
            retained: request.caller_memory.retained_bytes,
        });
    }
    let d = request.statement.shape().dimensions();
    count(
        bits.len(),
        size(d.packed_elements as u128 * 16)?,
        SpartanPart::Table,
    )?;
    let rounds = u128::from(d.outer_rounds) + u128::from(d.d_y);
    let storage = size(1024 + 256 * (rounds + 1))?;
    let transient = size(4096 * (rounds + 1))?;
    let observed =
        size(1024 + 48 * u128::from(d.outer_rounds) + 32 * u128::from(d.d_y))?;
    let engine = transcript.allocation_bound(observed)?;
    limit(
        engine,
        request.limits.max_transcript_bytes,
        SpartanQuantity::TranscriptBytes,
    )?;
    let peak = size(
        request.caller_memory.live_bytes as u128
            + storage as u128
            + transient as u128
            + 2 * bits.len() as u128
            + engine as u128,
    )?;
    limit(
        peak,
        request.limits.max_peak_bytes,
        SpartanQuantity::PeakBytes,
    )?;
    limit(
        size(
            request.caller_memory.retained_bytes as u128
                + storage as u128
                + engine as u128,
        )?,
        request.limits.max_retained_bytes,
        SpartanQuantity::RetainedBytes,
    )?;
    let draws = 2 * u128::from(d.outer_rounds) + u128::from(d.d_y) + 1;
    let work = size(
        transient as u128
            + TranscriptWork::observe(observed as u128)?
            + draws
                * TranscriptWork::draw(engine as u128 + observed as u128 + 32)?,
    )?;
    limit(
        size(
            work as u128
                + oracle::work_bound(d.packed_elements)? as u128
                + d.packed_elements as u128,
        )?,
        request.limits.max_work_units,
        SpartanQuantity::WorkUnits,
    )?;
    budget.charge(CodecResource::Work, work)?;
    budget.charge(
        CodecResource::Allocation,
        size(transient as u128 + storage as u128 + 2 * engine as u128)?,
    )?;
    Ok(storage)
}
