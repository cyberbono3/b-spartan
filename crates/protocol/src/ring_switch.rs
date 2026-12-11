#![doc = include_str!("../testing/ring_switch/features/setup.md")]
#![cfg_attr(
    not(feature = "prover"),
    doc = include_str!("../testing/ring_switch/features/absence.md")
)]
#![cfg_attr(
    feature = "prover",
    doc = include_str!("../testing/ring_switch/features/availability.md")
)]

mod context;
mod error;
mod frame;
#[cfg(feature = "prover")]
mod prover;
mod resource;
mod wire;

use b_spartan_core::{
    BinaryField128, CodecBudget, CodecResource, PackedClaim, Transcript,
    TranscriptAllocation, TranscriptWork,
};
use b_spartan_pcs::{
    CommitmentRoot, OpeningProof, OpeningRequest, OpeningWireVersion, component,
};
use p3_multilinear_util::point::{Point, PointView};
use p3_sumcheck::ring_switch::bits::{BitRingSwitch, BitRingSwitchProof};

#[cfg(feature = "prover")]
pub use context::RingCommitRequest;
pub use context::{RingClaim, RingContext, RingLimits, RingRequest};
pub use error::{RingCodecError, RingError, RingPart, RingQuantity};
pub use frame::bind_context;
#[cfg(feature = "prover")]
pub(crate) use prover::RingScratch;
#[cfg(feature = "prover")]
pub use prover::{RingCommitment, commit_packed, prove_ring_opening};
pub use resource::RingResourceError;
pub use wire::decode_and_verify;

use context::{ContextIdentity, check_count, check_limit, size, with_storage};
use resource::RingCosts;

/// A complete component opening with one genuine, non-wire outgoing claim.
pub struct RingOpening {
    ring: BitRingSwitchProof<BinaryField128>,
    pcs: OpeningProof,
    outgoing: Point<BinaryField128>,
    value: BinaryField128,
    identity: ContextIdentity,
    root: CommitmentRoot,
    pcs_ceiling: usize,
}

impl RingOpening {
    #[cfg(all(test, feature = "prover"))]
    pub(crate) fn component_storage(&self) -> Result<usize, RingError> {
        let costs = RingCosts::new(self.outgoing.as_slice().len(), 0)?;
        size(
            self.storage(&costs)? as u128
                + self.pcs_ceiling as u128
                + size_of::<Self>() as u128,
        )
    }

    pub fn outgoing_point(&self) -> PointView<'_, BinaryField128> {
        self.outgoing.as_view()
    }

    pub const fn outgoing_value(&self) -> BinaryField128 {
        self.value
    }

    fn storage(&self, costs: &RingCosts) -> Result<usize, RingError> {
        size(ring_storage(&self.ring)? as u128 + costs.outgoing_bytes as u128)
    }
}

#[expect(
    clippy::missing_errors_doc,
    reason = "Contracts are in crates/protocol/README.md."
)]
#[tracing::instrument(skip_all)]
pub fn verify_ring_opening(
    opening: &RingOpening,
    request: &RingRequest<'_>,
    transcript: &mut Transcript,
    budget: &mut CodecBudget,
) -> Result<(), RingError> {
    let costs = validate_opening(opening, request)?;
    let stored = opening.storage(&costs)?;
    let extra = size(stored as u128 + opening.pcs_ceiling as u128)?;
    let (point, value) =
        run_verify_ring(&opening.ring, request, extra, transcript, budget)?;
    let claim =
        PackedClaim::new(point.as_view(), value, request.context.shape)?;
    let pcs_extra = size(stored as u128 + costs.outgoing_bytes as u128)?;
    let pcs_request = pcs_request(request, &claim, pcs_extra)?;
    component::verify(&opening.pcs, &pcs_request, transcript, budget)?;
    check_current_memory(request, &transcript.allocation_snapshot(), extra, 0)
}

fn validate_opening(
    opening: &RingOpening,
    request: &RingRequest<'_>,
) -> Result<RingCosts, RingError> {
    request.validate()?;
    if opening.identity != request.context.identity()
        || opening.root != request.root
    {
        return Err(RingError::Context);
    }
    validate_ring(&opening.ring, request)?;
    PackedClaim::new(
        opening.outgoing.as_view(),
        opening.value,
        request.context.shape,
    )?;
    Ok(RingCosts::new(
        request.context.variables(),
        request.rounds(),
    )?)
}

fn validate_ring(
    proof: &BitRingSwitchProof<BinaryField128>,
    request: &RingRequest<'_>,
) -> Result<(), RingError> {
    check_count(proof.tensor.rows().len(), 128, RingPart::Tensor)?;
    check_count(
        proof.sumcheck.num_rounds(),
        request.rounds(),
        RingPart::Rounds,
    )?;
    check_count(
        usize::from(proof.successor.is_some()),
        0,
        RingPart::Successor,
    )?;
    check_count(proof.sumcheck.pow_witnesses.len(), 0, RingPart::Grinding)?;
    Ok(())
}

fn ring_storage(
    proof: &BitRingSwitchProof<BinaryField128>,
) -> Result<usize, RingError> {
    size(4096 + proof.sumcheck.polynomial_evaluations.capacity() as u128 * 32)
}

fn run_verify_ring(
    proof: &BitRingSwitchProof<BinaryField128>,
    request: &RingRequest<'_>,
    extra_storage: usize,
    transcript: &mut Transcript,
    budget: &mut CodecBudget,
) -> Result<(Point<BinaryField128>, BinaryField128), RingError> {
    request.validate()?;
    validate_ring(proof, request)?;
    let setup = prepare_ring(
        request,
        extra_storage,
        RingOperation::Verify,
        transcript,
        budget,
    )?;
    frame::append_entry(request, transcript, budget)?;
    let (point, value) = setup.verify(
        proof,
        request.claim.value,
        &mut transcript.borrow_challenger(),
    )?;
    PackedClaim::new(point.as_view(), value, request.context.shape)?;
    Ok((point, value))
}

#[derive(Clone, Copy)]
enum RingOperation {
    #[cfg(feature = "prover")]
    Prove,
    Verify,
}

fn prepare_ring(
    request: &RingRequest<'_>,
    extra_storage: usize,
    operation: RingOperation,
    transcript: &Transcript,
    budget: &mut CodecBudget,
) -> Result<BitRingSwitch<BinaryField128>, RingError> {
    request.validate()?;
    let costs = RingCosts::new(request.context.variables(), request.rounds())?;
    let observations = size(costs.ring_observed as u128 + 96)?;
    let engine = transcript.allocation_bound(observations)?;
    check_limit(
        engine,
        request.limits.max_transcript_bytes,
        RingQuantity::TranscriptBytes,
    )?;
    let (live, allocation, work, retained) = match operation {
        #[cfg(feature = "prover")]
        RingOperation::Prove => (
            costs.prove_live,
            costs.prove_alloc,
            costs.work_prove,
            size(
                costs.proof_bytes as u128 + 2048 + costs.outgoing_bytes as u128,
            )?,
        ),
        RingOperation::Verify => (
            costs.verify_live,
            costs.verify_alloc,
            costs.work_verify,
            costs.outgoing_bytes,
        ),
    };
    let entry = frame::frame_capacity(80, request.limits)?;
    let peak = size(
        request.caller_memory.live_bytes as u128
            + extra_storage as u128
            + engine as u128
            + live as u128
            + costs.point_bytes as u128
            + entry as u128,
    )?;
    let retained = size(
        request.caller_memory.retained_bytes as u128
            + extra_storage as u128
            + engine as u128
            + retained as u128,
    )?;
    check_limit(peak, request.limits.max_peak_bytes, RingQuantity::PeakBytes)?;
    check_limit(
        retained,
        request.limits.max_retained_bytes,
        RingQuantity::RetainedBytes,
    )?;
    let transcript_work = TranscriptWork::observe(observations as u128)?
        + (7 + request.rounds()) as u128
            * TranscriptWork::draw(engine as u128 + observations as u128 + 32)?;
    let work = size(
        work as u128
            + transcript_work
            + 256
            + 48
            + 80
            + request.claim.point.len() as u128,
    )?;
    check_limit(work, request.limits.max_work_units, RingQuantity::WorkUnits)?;
    budget.charge(CodecResource::Work, work)?;
    budget.charge(CodecResource::Bytes, costs.ring_bytes)?;
    budget.charge(
        CodecResource::Allocation,
        size(allocation as u128 + 2 * engine as u128)?,
    )?;
    let count = u64::try_from(request.claim.point.len())
        .map_err(|_| RingError::Overflow)?;
    let mut point = budget.allocate(count, count)?;
    check_limit(
        size(point.capacity() as u128 * 16)?,
        size(2 * costs.point_bytes as u128)?,
        RingQuantity::Capacity,
    )?;
    point.extend_from_slice(request.claim.point);
    Ok(BitRingSwitch::new(&Point::new(point))?)
}

fn pcs_request<'a>(
    request: &'a RingRequest<'_>,
    claim: &'a PackedClaim<'a>,
    extra_storage: usize,
) -> Result<OpeningRequest<'a>, RingError> {
    Ok(OpeningRequest {
        wire_version: OpeningWireVersion::V1,
        caller_memory: with_storage(request.caller_memory, extra_storage)?,
        profile: request.context.profile,
        geometry: &request.context.geometry,
        root: request.root,
        claim,
        limits: &request.limits.pcs,
    })
}

fn check_current_memory(
    request: &RingRequest<'_>,
    allocation: &TranscriptAllocation,
    extra_storage: usize,
    additional_storage: usize,
) -> Result<(), RingError> {
    let engine = allocation.allocation_bound(0)?;
    check_limit(
        engine,
        request.limits.max_transcript_bytes,
        RingQuantity::TranscriptBytes,
    )?;
    let extra =
        extra_storage as u128 + additional_storage as u128 + engine as u128;
    check_limit(
        size(request.caller_memory.live_bytes as u128 + extra)?,
        request.limits.max_peak_bytes,
        RingQuantity::PeakBytes,
    )?;
    check_limit(
        size(request.caller_memory.retained_bytes as u128 + extra)?,
        request.limits.max_retained_bytes,
        RingQuantity::RetainedBytes,
    )
}

fn finish_opening(
    ring: BitRingSwitchProof<BinaryField128>,
    pcs: OpeningProof,
    outgoing: Point<BinaryField128>,
    value: BinaryField128,
    request: &RingRequest<'_>,
    transcript: &Transcript,
) -> Result<RingOpening, RingError> {
    let costs = RingCosts::new(request.context.variables(), request.rounds())?;
    let extra = size(
        ring_storage(&ring)? as u128
            + costs.outgoing_bytes as u128
            + request.limits.pcs.commitment.max_retained_bytes as u128,
    )?;
    check_current_memory(request, &transcript.allocation_snapshot(), extra, 0)?;
    Ok(RingOpening {
        ring,
        pcs,
        outgoing,
        value,
        identity: request.context.identity(),
        root: request.root,
        pcs_ceiling: request.limits.pcs.commitment.max_retained_bytes,
    })
}

#[cfg(all(test, feature = "prover"))]
#[path = "../testing/ring_switch/opening.rs"]
mod tests;
