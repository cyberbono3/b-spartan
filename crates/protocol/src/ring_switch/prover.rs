use b_spartan_core::{CodecBudget, CodecResource, PackedClaim, Transcript};
use b_spartan_pcs::{
    CommitmentRequest, CommitmentRoot, CommitmentScratch, CommitmentState,
    component,
};
use p3_binary_field::Ghash128;
use p3_sumcheck::ring_switch::bits::{BitPacking, BitRingSwitchProofError};

use super::context::{ContextIdentity, check_memory};
use super::{
    BinaryField128, RingCommitRequest, RingError, RingOpening, RingOperation,
    RingPart, RingQuantity, RingRequest, check_count, check_limit,
    finish_opening, frame, pcs_request, prepare_ring, ring_storage, size,
    validate_ring, with_storage,
};

/// Associated tower packing and uniquely owned native commitment borrowing external scratch.
///
/// ```compile_fail
/// use b_spartan::ring_switch::{RingCommitment, RingRequest, prove_ring_opening};
/// use b_spartan_core::{CodecBudget, Transcript};
/// fn consume_twice(state: RingCommitment<'_>, request: &RingRequest<'_>,
///     transcript: &mut Transcript, budget: &mut CodecBudget) {
///     let first = prove_ring_opening(state, request, transcript, budget);
///     let second = prove_ring_opening(state, request, transcript, budget);
/// }
/// ```
pub struct RingCommitment<'scratch> {
    packing: BitPacking<BinaryField128>,
    native: CommitmentState<'scratch>,
    identity: ContextIdentity,
    pcs_ceiling: usize,
}

impl RingCommitment<'_> {
    #[must_use]
    pub fn root(&self) -> CommitmentRoot {
        self.native.root()
    }
}

#[expect(
    clippy::missing_errors_doc,
    reason = "Contracts are in crates/protocol/README.md."
)]
#[tracing::instrument(skip_all)]
pub fn commit_packed<'scratch>(
    request: &RingCommitRequest<'_>,
    scratch: &'scratch mut CommitmentScratch,
    budget: &mut CodecBudget,
) -> Result<RingCommitment<'scratch>, RingError> {
    request.context.validate(request.limits)?;
    request.limits.check_pcs_limits()?;
    let elements = request.context.geometry.packed_elements();
    let packing_bytes = size(elements as u128 * 16)?;
    let _bit_count = size(elements as u128 * 128)?;
    check_count(request.bits.len(), packing_bytes, RingPart::PackedBits)?;
    check_memory(request.caller_memory, request.bits.len())?;
    let retained = size(
        request.caller_memory.retained_bytes as u128
            + packing_bytes as u128
            + request.limits.pcs.commitment.max_retained_bytes as u128,
    )?;
    check_limit(
        retained,
        request.limits.max_retained_bytes,
        RingQuantity::RetainedBytes,
    )?;
    let peak =
        size(request.caller_memory.live_bytes as u128 + packing_bytes as u128)?;
    check_limit(peak, request.limits.max_peak_bytes, RingQuantity::PeakBytes)?;
    let work = size(32 * elements as u128 + 256)?;
    check_limit(work, request.limits.max_work_units, RingQuantity::WorkUnits)?;
    budget.charge(CodecResource::Work, work)?;
    budget.charge(CodecResource::Allocation, packing_bytes)?;
    let packing = BitPacking::new(request.bits)?;
    let native_request = CommitmentRequest {
        caller_memory: with_storage(request.caller_memory, packing_bytes)?,
        profile: request.context.profile,
        geometry: &request.context.geometry,
        table: packing.poly().as_slice(),
        limits: &request.limits.pcs.commitment,
    };
    let native = component::commit(scratch, native_request, budget)?;
    Ok(RingCommitment {
        packing,
        native,
        identity: request.context.identity(),
        pcs_ceiling: request.limits.pcs.commitment.max_retained_bytes,
    })
}

#[expect(
    clippy::missing_errors_doc,
    reason = "Contracts are in crates/protocol/README.md."
)]
#[tracing::instrument(skip_all)]
pub fn prove_ring_opening(
    state: RingCommitment<'_>,
    request: &RingRequest<'_>,
    transcript: &mut Transcript,
    budget: &mut CodecBudget,
) -> Result<RingOpening, RingError> {
    request.validate()?;
    if state.identity != request.context.identity()
        || state.root() != request.root
    {
        return Err(RingError::Context);
    }
    let packing_bytes = size(state.packing.len() as u128 * 16)?;
    let extra = size(packing_bytes as u128 + state.pcs_ceiling as u128)?;
    let setup =
        prepare_ring(request, extra, RingOperation::Prove, transcript, budget)?;
    frame::append_entry(request, transcript, budget)?;
    let (ring, outgoing, value) = setup.prove::<Ghash128, _, _>(
        &state.packing,
        &mut transcript.borrow_challenger(),
    );
    if setup.incoming_claim(&ring.tensor) != request.claim.value {
        return Err(BitRingSwitchProofError::ClaimMismatch.into());
    }
    validate_ring(&ring, request)?;
    let claim =
        PackedClaim::new(outgoing.as_view(), value, request.context.shape)?;
    let costs =
        super::RingCosts::new(request.context.variables(), request.rounds())?;
    drop(setup);
    drop(state.packing);
    let request_extra =
        size(ring_storage(&ring)? as u128 + costs.outgoing_bytes as u128)?;
    let pcs_request = pcs_request(request, &claim, request_extra)?;
    let pcs = component::open(state.native, &pcs_request, transcript, budget)?;
    finish_opening(ring, pcs, outgoing, value, request, transcript)
}
