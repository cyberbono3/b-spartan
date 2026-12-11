use std::borrow::Borrow;

use b_spartan_core::{
    CapacityRequest, CodecBudget, CodecResource, PackedClaim, Transcript,
};
use b_spartan_pcs::{
    CommitmentRequest, CommitmentRoot, CommitmentScratch, CommitmentState,
    component,
};
use p3_binary_field::{Ghash128, TowerLevel};
use p3_multilinear_util::poly::Poly;
use p3_sumcheck::ring_switch::bits::{BitPacking, BitRingSwitchProofError};

use super::context::{ContextIdentity, check_memory};
use super::{
    BinaryField128, RingCommitRequest, RingError, RingOpening, RingOperation,
    RingPart, RingQuantity, RingRequest, check_count, check_limit,
    finish_opening, frame, pcs_request, prepare_ring, ring_storage, size,
    validate_ring, with_storage,
};

#[derive(Default)]
pub(crate) struct RingScratch {
    tower: Vec<BinaryField128>,
}

impl RingScratch {
    #[tracing::instrument(skip_all)]
    pub(crate) fn commit<'tower, 'native>(
        &'tower mut self,
        request: &RingCommitRequest<'_>,
        native: &'native mut CommitmentScratch,
        budget: &mut CodecBudget,
    ) -> Result<BorrowedRingCommitment<'tower, 'native>, RingError> {
        commit_packed_with_scratch(request, self, native, budget)
    }

    pub(crate) fn storage_bytes(&self) -> Result<usize, RingError> {
        size(self.tower.capacity() as u128 * 16)
    }

    pub(crate) fn clear(&mut self) {
        self.tower.clear();
    }

    fn fill(
        &mut self,
        request: &RingCommitRequest<'_>,
        native_bytes: usize,
        budget: &mut CodecBudget,
    ) -> Result<(), RingError> {
        let result = self.fill_inner(request, native_bytes, budget);
        if result.is_err() {
            self.clear();
        }
        result
    }

    fn fill_inner(
        &mut self,
        request: &RingCommitRequest<'_>,
        native_bytes: usize,
        budget: &mut CodecBudget,
    ) -> Result<(), RingError> {
        let elements = validate_commit(request)?;
        let reservation = CapacityRequest::new(&mut self.tower, elements);
        let overlap = size(
            (reservation.retained_elements() as u128
                + reservation.replacement_elements() as u128)
                * 16,
        )?;
        check_packing_limits(request, overlap, native_bytes)?;
        let work = size(32 * elements as u128 + 256)?;
        check_limit(
            size(work as u128 + reservation.reservation_work() as u128)?,
            request.limits.max_work_units,
            RingQuantity::WorkUnits,
        )?;
        budget.charge(CodecResource::Work, work)?;
        let output = reservation.reserve(budget, elements)?;
        check_packing_limits(
            request,
            size(output.capacity() as u128 * 16)?,
            native_bytes,
        )?;
        output.clear();
        output.extend(request.bits.as_chunks::<16>().0.iter().map(|chunk| {
            BinaryField128::from_le_byte_iter(chunk.iter().copied())
        }));
        Ok(())
    }
}

fn validate_commit(
    request: &RingCommitRequest<'_>,
) -> Result<usize, RingError> {
    request.context.validate(request.limits)?;
    request.limits.check_pcs_limits()?;
    let elements = request.context.geometry.packed_elements();
    let packing_bytes = size(elements as u128 * 16)?;
    let _bit_count = size(elements as u128 * 128)?;
    check_count(request.bits.len(), packing_bytes, RingPart::PackedBits)?;
    check_memory(request.caller_memory, request.bits.len())?;
    Ok(elements)
}

fn check_packing_limits(
    request: &RingCommitRequest<'_>,
    packing_bytes: usize,
    native_bytes: usize,
) -> Result<(), RingError> {
    let retained = size(
        request.caller_memory.retained_bytes as u128
            + packing_bytes as u128
            + native_bytes.max(request.limits.pcs.commitment.max_retained_bytes)
                as u128,
    )?;
    check_limit(
        retained,
        request.limits.max_retained_bytes,
        RingQuantity::RetainedBytes,
    )?;
    let peak = size(
        request.caller_memory.live_bytes as u128
            + packing_bytes as u128
            + native_bytes as u128,
    )?;
    check_limit(peak, request.limits.max_peak_bytes, RingQuantity::PeakBytes)
}

pub(crate) struct PreparedCommitment<'native, S> {
    packing: BitPacking<BinaryField128, S>,
    native: CommitmentState<'native>,
    identity: ContextIdentity,
    pcs_ceiling: usize,
    packing_bytes: usize,
    retained_packing_bytes: usize,
}

pub(crate) type BorrowedRingCommitment<'tower, 'native> =
    PreparedCommitment<'native, &'tower [BinaryField128]>;

impl<S: Borrow<[BinaryField128]>> PreparedCommitment<'_, S> {
    pub(crate) const fn root(&self) -> CommitmentRoot {
        self.native.root()
    }

    pub(crate) const fn packing_storage_bytes(&self) -> usize {
        self.packing_bytes
    }

    #[tracing::instrument(skip_all)]
    pub(crate) fn open(
        self,
        request: &RingRequest<'_>,
        transcript: &mut Transcript,
        budget: &mut CodecBudget,
    ) -> Result<RingOpening, RingError> {
        prove_ring_opening_with_scratch(self, request, transcript, budget)
    }
}

/// Associated tower packing and uniquely owned native commitment borrowing external scratch.
#[doc = include_str!("../../testing/ring_switch/ownership.md")]
pub struct RingCommitment<'scratch> {
    state: PreparedCommitment<'scratch, Vec<BinaryField128>>,
}

impl RingCommitment<'_> {
    #[must_use]
    pub fn root(&self) -> CommitmentRoot {
        self.state.root()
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
    let mut tower = RingScratch::default();
    let state = tower.commit(request, scratch, budget)?;
    let PreparedCommitment {
        packing: _,
        native,
        identity,
        pcs_ceiling,
        packing_bytes,
        ..
    } = state;
    Ok(RingCommitment {
        state: PreparedCommitment {
            packing: BitPacking::from_packed(Poly::new(tower.tower))?,
            native,
            identity,
            pcs_ceiling,
            packing_bytes,
            retained_packing_bytes: 0,
        },
    })
}

#[tracing::instrument(skip_all)]
fn commit_packed_with_scratch<'tower, 'native>(
    request: &RingCommitRequest<'_>,
    tower: &'tower mut RingScratch,
    scratch: &'native mut CommitmentScratch,
    budget: &mut CodecBudget,
) -> Result<BorrowedRingCommitment<'tower, 'native>, RingError> {
    tower.fill(request, scratch.storage_bytes()?, budget)?;
    let packing_bytes = tower.storage_bytes()?;
    let native_request = CommitmentRequest {
        caller_memory: with_storage(request.caller_memory, packing_bytes)?,
        profile: request.context.profile,
        geometry: &request.context.geometry,
        table: &tower.tower,
        limits: &request.limits.pcs.commitment,
    };
    let native = component::commit(scratch, native_request, budget)
        .inspect_err(|_| tower.clear())?;
    Ok(PreparedCommitment {
        packing: BitPacking::from_packed(Poly::new(tower.tower.as_slice()))?,
        native,
        identity: request.context.identity(),
        pcs_ceiling: request.limits.pcs.commitment.max_retained_bytes,
        packing_bytes,
        retained_packing_bytes: packing_bytes,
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
    state.state.open(request, transcript, budget)
}

#[tracing::instrument(skip_all)]
fn prove_ring_opening_with_scratch<S: Borrow<[BinaryField128]>>(
    state: PreparedCommitment<'_, S>,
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
    let extra = size(
        state.packing_storage_bytes() as u128 + state.pcs_ceiling as u128,
    )?;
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
    let accounted = RingRequest {
        caller_memory: with_storage(
            request.caller_memory,
            state.retained_packing_bytes,
        )?,
        ..*request
    };
    let request_extra =
        size(ring_storage(&ring)? as u128 + costs.outgoing_bytes as u128)?;
    let pcs_request = pcs_request(&accounted, &claim, request_extra)?;
    let pcs = component::open(state.native, &pcs_request, transcript, budget)?;
    finish_opening(ring, pcs, outgoing, value, &accounted, transcript)
}

#[cfg(test)]
mod tests {
    use b_spartan_core::{
        CodecError, CodecLimits, OriginalDimensions, PackedShape,
    };
    use b_spartan_pcs::{CallerMemory, PcsProfile};
    use p3_field::PrimeCharacteristicRing;

    use super::*;
    use crate::ring_switch::{RingContext, tests::limits};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn shape(
        limits: &super::super::RingLimits,
    ) -> Result<PackedShape, RingError> {
        Ok(PackedShape::new(
            OriginalDimensions {
                batch_size: 2,
                rows: 1,
                public_bits: 0,
                private_bits: 0,
            },
            &limits.layout,
        )?)
    }

    fn request<'a>(
        context: &'a RingContext<'a>,
        limits: &'a super::super::RingLimits,
        bits: &'a [u8],
    ) -> RingCommitRequest<'a> {
        RingCommitRequest {
            context,
            bits,
            limits,
            caller_memory: CallerMemory {
                live_bytes: bits.len(),
                retained_bytes: bits.len(),
            },
        }
    }

    fn budget(allocation: usize, work: usize) -> CodecBudget {
        CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation,
            work,
        })
    }

    #[test]
    fn reusable_tower_matches_independent_basis_positions_and_reinitializes()
    -> TestResult {
        let limits = limits(2)?;
        let shape = shape(&limits)?;
        let context = RingContext::new(
            &shape,
            PcsProfile::LigeritoNativeGf128ExtensionV2,
            &limits,
        )?;
        let mut bits = [0; 32];
        bits[0] = 0x81;
        bits[1] = 1;
        bits[15] = 0x80;
        bits[16] = 1;
        let mut scratch = RingScratch::default();
        scratch.fill(
            &request(&context, &limits, &bits),
            0,
            &mut budget(1 << 20, 1 << 20),
        )?;
        let expected = [
            BinaryField128::from_repr((1_u128 << 127) | 0x181),
            BinaryField128::ONE,
        ];
        assert_eq!(scratch.tower.as_slice(), expected);
        assert_eq!(
            scratch.tower.as_slice(),
            BitPacking::new(&bits)?.poly().as_slice(),
        );
        let retained = scratch.storage_bytes()?;
        scratch.tower.truncate(1);
        bits.fill(0);
        bits[31] = 0x80;
        scratch.fill(
            &request(&context, &limits, &bits),
            0,
            &mut budget(0, 320),
        )?;
        assert_eq!(scratch.storage_bytes()?, retained);
        assert_eq!(
            scratch.tower.as_slice(),
            [
                BinaryField128::ZERO,
                BinaryField128::from_repr(1_u128 << 127)
            ],
        );
        Ok(())
    }

    #[test]
    fn reusable_tower_charges_growth_once_and_preserves_failure_latch()
    -> TestResult {
        let limits = limits(2)?;
        let shape = shape(&limits)?;
        let context = RingContext::new(
            &shape,
            PcsProfile::LigeritoNativeGf128ExtensionV2,
            &limits,
        )?;
        let bits = [0xa5; 32];
        let request = request(&context, &limits, &bits);
        let mut scratch = RingScratch::default();
        let mut first = budget(1 << 20, 322);
        scratch.fill(&request, 0, &mut first)?;
        assert!(matches!(
            first.charge(CodecResource::Work, 1),
            Err(CodecError::ResourceLimit {
                resource: CodecResource::Work,
                requested: 1,
                remaining: 0,
            })
        ));
        assert!(matches!(
            scratch.fill(&request, 0, &mut first),
            Err(RingError::Codec(CodecError::Failed))
        ));
        assert!(scratch.tower.is_empty());
        let retained = scratch.storage_bytes()?;
        let mut reuse = budget(0, 320);
        scratch.fill(&request, 0, &mut reuse)?;
        assert_eq!(scratch.storage_bytes()?, retained);
        assert_eq!(
            scratch.tower.as_slice(),
            BitPacking::new(&bits)?.poly().as_slice()
        );
        assert!(matches!(
            reuse.charge(CodecResource::Work, 1),
            Err(CodecError::ResourceLimit {
                resource: CodecResource::Work,
                requested: 1,
                remaining: 0,
            })
        ));
        Ok(())
    }

    #[test]
    fn tower_growth_overlap_is_admitted_before_reservation() -> TestResult {
        let mut limits = limits(2)?;
        let shape = shape(&limits)?;
        let bits = [0; 32];
        let mut scratch = RingScratch::default();
        scratch.tower.try_reserve_exact(1)?;
        let retained = scratch.storage_bytes()?;
        let required = bits.len() + retained + 32;
        limits.max_peak_bytes = required - 1;
        limits.pcs.commitment.max_peak_bytes = limits.max_peak_bytes;
        let context = RingContext::new(
            &shape,
            PcsProfile::LigeritoNativeGf128ExtensionV2,
            &limits,
        )?;
        let mut untouched = budget(0, 0);
        assert!(matches!(
            scratch.fill(&request(&context, &limits, &bits), 0, &mut untouched),
            Err(RingError::Limit {
                quantity: RingQuantity::PeakBytes,
                actual,
                limit,
            }) if actual == required && limit == required - 1
        ));
        untouched.charge(CodecResource::Work, 0)?;
        assert_eq!(scratch.storage_bytes()?, retained);
        assert!(scratch.tower.is_empty());
        let fresh_limits = super::super::tests::limits(2)?;
        let fresh_context = RingContext::new(
            &shape,
            PcsProfile::LigeritoNativeGf128ExtensionV2,
            &fresh_limits,
        )?;
        scratch.fill(
            &request(&fresh_context, &fresh_limits, &bits),
            0,
            &mut budget(1 << 20, 1 << 20),
        )?;
        assert_eq!(scratch.tower.len(), 2);
        Ok(())
    }
}
