mod context;
mod error;
mod frame;
#[cfg(feature = "prover")]
mod prover;
mod resource;
mod wire;

use b_spartan_core::{
    BinaryField128, CodecBudget, CodecResource, PackedClaim, Transcript,
    TranscriptWork,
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
    check_current_memory(request, transcript, extra, 0)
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
    transcript: &Transcript,
    extra_storage: usize,
    additional_storage: usize,
) -> Result<(), RingError> {
    let engine = transcript.allocation_bound(0)?;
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
    check_current_memory(request, transcript, extra, 0)?;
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
mod tests {
    use b_spartan_core::{
        CodecError, CodecLimits, LayoutLimits, OriginalDimensions, PackedShape,
        TowerBytes, TranscriptFrameLimits,
    };
    use b_spartan_pcs::{
        CallerMemory, CommitmentLimits, CommitmentScratch, GeometryLimits,
        OpeningCodecError, OpeningError, OpeningHeaderField, OpeningLimits,
        PcsProfile, PcsTranscriptError, TranscriptLimits,
    };
    use p3_challenger::{
        CanObserve, CanSample, CanSampleBits, FieldChallenger,
        GrindingChallenger,
    };
    use p3_field::PrimeCharacteristicRing;
    use p3_sumcheck::ring_switch::bits::{
        BitPacking, BitRingSwitch, BitRingSwitchProofError, BitTensor,
        SuccessorTensors,
    };

    use super::resource::RingCosts;
    use super::{
        BinaryField128, CodecBudget, CodecResource, CommitmentRoot, Point,
        RingClaim, RingCodecError, RingCommitRequest, RingContext, RingError,
        RingLimits, RingOpening, RingPart, RingQuantity, RingRequest,
        Transcript, bind_context, commit_packed, decode_and_verify,
        prove_ring_opening, ring_storage, run_verify_ring, verify_ring_opening,
    };

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    const CALLER_BYTES: usize = 4 << 20;
    const PCS_RETAINED: usize = 16 << 20;

    struct Case {
        n: usize,
        limits: RingLimits,
        shape: PackedShape,
        bits: Vec<u8>,
    }

    struct Proven {
        opening: RingOpening,
        root: CommitmentRoot,
        point: Vec<BinaryField128>,
        value: BinaryField128,
        transcript: Transcript,
    }

    fn budget() -> TestResult<CodecBudget> {
        Ok(CodecBudget::new(CodecLimits {
            bytes: 64 << 20,
            allocation: 512 << 20,
            work: usize::try_from(20_000_000_000_u64)?,
        }))
    }

    fn caller_memory() -> CallerMemory {
        CallerMemory {
            live_bytes: CALLER_BYTES,
            retained_bytes: CALLER_BYTES,
        }
    }

    fn limits(elements: usize) -> TestResult<RingLimits> {
        let work = usize::try_from(20_000_000_000_u64)?;
        Ok(RingLimits {
            layout: LayoutLimits {
                max_batch_size: elements,
                max_rows: 1,
                max_input_wires: 1,
                max_public_bits: 0,
                max_private_bits: 0,
                max_table_elements: elements
                    .checked_mul(256)
                    .ok_or(RingError::Overflow)?,
                max_table_bytes: elements
                    .checked_mul(4096)
                    .ok_or(RingError::Overflow)?,
            },
            pcs: OpeningLimits {
                commitment: CommitmentLimits {
                    geometry: GeometryLimits {
                        max_packed_elements: elements,
                        max_row_width: 256,
                        max_encoded_rows: elements
                            .checked_mul(4)
                            .ok_or(RingError::Overflow)?,
                        max_tree_depth: 16,
                        max_allocation_bytes: 64 << 20,
                        max_work_units: work,
                    },
                    max_peak_bytes: 64 << 20,
                    max_retained_bytes: PCS_RETAINED,
                    max_work_units: work,
                },
                transcript: TranscriptLimits {
                    max_frame_bytes: 1 << 20,
                    max_buffer_bytes: 2 << 20,
                    max_draws: 16_384,
                },
            },
            max_peak_bytes: 128 << 20,
            max_retained_bytes: 64 << 20,
            max_work_units: work,
            max_transcript_bytes: 2 << 20,
            frames: TranscriptFrameLimits {
                max_frame_bytes: 4096,
                max_frame_capacity_bytes: 8192,
            },
        })
    }

    impl Case {
        fn new(n: usize, seed: u8) -> TestResult<Self> {
            let elements = 1_usize
                .checked_shl(u32::try_from(n)?)
                .ok_or(RingError::Overflow)?;
            let limits = limits(elements)?;
            let shape = PackedShape::new(
                OriginalDimensions {
                    batch_size: elements,
                    rows: 1,
                    public_bits: 0,
                    private_bits: 0,
                },
                &limits.layout,
            )?;
            let length = elements.checked_mul(16).ok_or(RingError::Overflow)?;
            let mut bits = Vec::new();
            bits.try_reserve_exact(length)?;
            for index in 0..length {
                bits.push(
                    u8::try_from(index % 251)?
                        .wrapping_mul(29)
                        .wrapping_add(seed),
                );
            }
            Ok(Self {
                n,
                limits,
                shape,
                bits,
            })
        }

        fn context(&self) -> Result<RingContext<'_>, RingError> {
            RingContext::new(
                &self.shape,
                PcsProfile::LigeritoNativeGf128ExtensionV2,
                &self.limits,
            )
        }

        fn start(
            &self,
            context: &RingContext<'_>,
            root: CommitmentRoot,
        ) -> TestResult<Transcript> {
            self.start_with_budget(context, root, &mut budget()?)
        }

        fn start_with_budget(
            &self,
            context: &RingContext<'_>,
            root: CommitmentRoot,
            budget: &mut CodecBudget,
        ) -> TestResult<Transcript> {
            let mut transcript = Transcript::fresh();
            let live = CALLER_BYTES + PCS_RETAINED + (1 << 20);
            bind_context(
                context,
                root,
                &self.limits,
                CallerMemory {
                    live_bytes: live,
                    retained_bytes: live,
                },
                &mut transcript,
                budget,
            )?;
            Ok(transcript)
        }

        fn prove(
            &self,
            prefix: usize,
            scratch: &mut CommitmentScratch,
        ) -> TestResult<Proven> {
            let context = self.context()?;
            let mut budget = budget()?;
            let state = commit_packed(
                &RingCommitRequest {
                    context: &context,
                    bits: &self.bits,
                    limits: &self.limits,
                    caller_memory: caller_memory(),
                },
                scratch,
                &mut budget,
            )?;
            let root = state.root();
            let mut transcript =
                self.start_with_budget(&context, root, &mut budget)?;
            let point = incoming_point(self.n, prefix)?;
            let value = bit_mle(&self.bits, &point)?;
            let request = RingRequest {
                context: &context,
                root,
                claim: RingClaim::new(&point, value, &context)?,
                limits: &self.limits,
                caller_memory: caller_memory(),
            };
            let opening = prove_ring_opening(
                state,
                &request,
                &mut transcript,
                &mut budget,
            )?;
            Ok(Proven {
                opening,
                root,
                point,
                value,
                transcript,
            })
        }

        fn verify(&self, proven: &Proven) -> TestResult<Transcript> {
            let context = self.context()?;
            let request = proven.request(&context, &self.limits)?;
            let mut budget = budget()?;
            let mut transcript =
                self.start_with_budget(&context, proven.root, &mut budget)?;
            verify_ring_opening(
                &proven.opening,
                &request,
                &mut transcript,
                &mut budget,
            )?;
            Ok(transcript)
        }

        fn encode(
            &self,
            proven: &Proven,
            opening: &RingOpening,
            transcript: &Transcript,
        ) -> TestResult<Vec<u8>> {
            let context = self.context()?;
            let request = proven.request(&context, &self.limits)?;
            let mut budget = budget()?;
            let length =
                opening.encoded_len(&request, transcript, &mut budget)?;
            let count = u64::try_from(length)?;
            let mut output = budget.allocate::<u8>(count, count)?;
            assert!(
                output.capacity()
                    <= length.checked_mul(2).ok_or(RingError::Overflow)?
            );
            output.resize(length, 0);
            opening.encode_into(
                &request,
                transcript,
                &mut output,
                &mut budget,
            )?;
            Ok(output)
        }

        fn decode(
            &self,
            proven: &Proven,
            bytes: &[u8],
        ) -> TestResult<(RingOpening, Transcript)> {
            let context = self.context()?;
            let request = proven.request(&context, &self.limits)?;
            let mut budget = budget()?;
            let mut transcript =
                self.start_with_budget(&context, proven.root, &mut budget)?;
            let opening = decode_and_verify(
                bytes,
                &request,
                &mut transcript,
                &mut budget,
            )?;
            Ok((opening, transcript))
        }
    }

    impl Proven {
        fn request<'a>(
            &'a self,
            context: &'a RingContext<'a>,
            limits: &'a RingLimits,
        ) -> TestResult<RingRequest<'a>> {
            Ok(RingRequest {
                context,
                root: self.root,
                claim: RingClaim::new(&self.point, self.value, context)?,
                limits,
                caller_memory: caller_memory(),
            })
        }
    }

    fn incoming_point(
        n: usize,
        prefix: usize,
    ) -> TestResult<Vec<BinaryField128>> {
        assert!(prefix <= n);
        let length = n.checked_add(7).ok_or(RingError::Overflow)?;
        let mut point = Vec::new();
        point.try_reserve_exact(length)?;
        for index in 0..length {
            let value = 0xb120_2611_1700_0000_0000_0000_0000_0002_u128
                .checked_add(u128::try_from(index)?)
                .ok_or(RingError::Overflow)?;
            point.push(TowerBytes::from(value.to_le_bytes()).into());
        }
        for (index, coordinate) in point.iter_mut().take(prefix).enumerate() {
            *coordinate = if index % 2 == 0 {
                BinaryField128::ONE
            } else {
                BinaryField128::ZERO
            };
        }
        if n.saturating_sub(prefix) > 1 {
            point[n - 1] = BinaryField128::ZERO;
        }
        Ok(point)
    }

    fn bit_mle(
        bits: &[u8],
        point: &[BinaryField128],
    ) -> TestResult<BinaryField128> {
        let mut table = Vec::new();
        table.try_reserve_exact(
            bits.len().checked_mul(8).ok_or(RingError::Overflow)?,
        )?;
        for byte in bits {
            for bit in 0..8 {
                table.push(if byte >> bit & 1 == 0 {
                    BinaryField128::ZERO
                } else {
                    BinaryField128::ONE
                });
            }
        }
        mle(table, point)
    }

    fn packed_mle(
        bits: &[u8],
        point: &[BinaryField128],
    ) -> TestResult<BinaryField128> {
        let (chunks, remainder) = bits.as_chunks::<16>();
        assert!(remainder.is_empty());
        let mut table = Vec::new();
        table.try_reserve_exact(chunks.len())?;
        for chunk in chunks {
            table.push(TowerBytes::from(*chunk).into());
        }
        mle(table, point)
    }

    fn mle(
        mut table: Vec<BinaryField128>,
        point: &[BinaryField128],
    ) -> TestResult<BinaryField128> {
        let expected = 1_usize
            .checked_shl(u32::try_from(point.len())?)
            .ok_or(RingError::Overflow)?;
        assert_eq!(table.len(), expected);
        for &coordinate in point {
            let half = table.len() / 2;
            for index in 0..half {
                table[index] = (BinaryField128::ONE + coordinate)
                    * table[index]
                    + coordinate * table[index + half];
            }
            table.truncate(half);
        }
        table
            .first()
            .copied()
            .ok_or_else(|| RingError::Overflow.into())
    }

    fn checkpoint(transcript: &mut Transcript) -> BinaryField128 {
        transcript.sample()
    }

    #[test]
    fn real_scalar_direct_recursive_and_prefix_paths_match_independent_mles()
    -> TestResult {
        let mut accepted = 0;
        for (n, prefix) in [(0, 0), (1, 0), (8, 0), (9, 0), (9, 3), (9, 9)] {
            let case = Case::new(n, 0x51)?;
            let mut proven =
                case.prove(prefix, &mut CommitmentScratch::default())?;
            assert_eq!(proven.opening.root, proven.root);
            assert_eq!(proven.opening.ring.sumcheck.num_rounds(), n - prefix);
            assert!(proven.opening.ring.sumcheck.pow_witnesses.is_empty());
            let outgoing = proven.opening.outgoing_point();
            assert_eq!(outgoing.as_slice().len(), n);
            assert_eq!(&outgoing.as_slice()[..prefix], &proven.point[..prefix]);
            assert_eq!(
                proven.opening.outgoing_value(),
                packed_mle(&case.bits, outgoing.as_slice())?
            );
            let mut typed_transcript = case.verify(&proven)?;
            let bytes =
                case.encode(&proven, &proven.opening, &proven.transcript)?;
            let (decoded, mut decoded_transcript) =
                case.decode(&proven, &bytes)?;
            assert_eq!(
                decoded.outgoing_point().as_slice(),
                outgoing.as_slice()
            );
            assert_eq!(
                decoded.outgoing_value(),
                proven.opening.outgoing_value()
            );
            assert_eq!(
                case.encode(&proven, &decoded, &decoded_transcript)?,
                bytes
            );
            let expected = checkpoint(&mut proven.transcript);
            assert_eq!(checkpoint(&mut typed_transcript), expected);
            assert_eq!(checkpoint(&mut decoded_transcript), expected);
            accepted += 1;
        }
        assert_eq!(accepted, 6);
        Ok(())
    }

    #[test]
    fn cached_claim_is_not_typed_verification_authority() -> TestResult {
        let case = Case::new(1, 0x51)?;
        let mut proven = case.prove(0, &mut CommitmentScratch::default())?;
        let original = proven.opening.outgoing.as_slice().to_vec();
        let expected = proven.opening.value;
        proven.opening.outgoing = Point::new(vec![BinaryField128::ZERO]);
        proven.opening.value += BinaryField128::ONE;
        let mut replay = case.verify(&proven)?;
        assert_eq!(checkpoint(&mut replay), checkpoint(&mut proven.transcript));
        proven.opening.outgoing = Point::new(original);
        proven.opening.value = expected;
        Ok(())
    }

    enum ShapeFault {
        Rounds,
        Grinding,
        Successor,
    }

    #[test]
    fn typed_round_pow_and_successor_counts_reject_before_transcript_entry()
    -> TestResult {
        let case = Case::new(1, 0x51)?;
        let mut proven = case.prove(0, &mut CommitmentScratch::default())?;
        let original = proven.opening.ring.clone();
        for fault in [
            ShapeFault::Rounds,
            ShapeFault::Grinding,
            ShapeFault::Successor,
        ] {
            proven.opening.ring = original.clone();
            let part = match fault {
                ShapeFault::Rounds => {
                    assert!(
                        proven
                            .opening
                            .ring
                            .sumcheck
                            .polynomial_evaluations
                            .pop()
                            .is_some()
                    );
                    RingPart::Rounds
                }
                ShapeFault::Grinding => {
                    proven
                        .opening
                        .ring
                        .sumcheck
                        .pow_witnesses
                        .push(BinaryField128::ONE);
                    RingPart::Grinding
                }
                ShapeFault::Successor => {
                    proven.opening.ring.successor = Some(SuccessorTensors {
                        carry: BitTensor::zero(),
                        last: BitTensor::zero(),
                    });
                    RingPart::Successor
                }
            };
            let context = case.context()?;
            let request = proven.request(&context, &case.limits)?;
            let mut transcript = case.start(&context, proven.root)?;
            let mut untouched = case.start(&context, proven.root)?;
            assert!(
                matches!(verify_ring_opening(&proven.opening, &request, &mut transcript, &mut budget()?), Err(RingError::Count { part: actual, .. }) if actual == part)
            );
            assert_eq!(checkpoint(&mut transcript), checkpoint(&mut untouched));
        }
        Ok(())
    }

    fn assert_ring_rejection(
        case: &Case,
        proven: &Proven,
        expected: &BitRingSwitchProofError,
    ) -> TestResult {
        let context = case.context()?;
        let request = proven.request(&context, &case.limits)?;
        let mut transcript = case.start(&context, proven.root)?;
        assert!(
            matches!(verify_ring_opening(&proven.opening, &request, &mut transcript, &mut budget()?), Err(RingError::Reduction(actual)) if actual == *expected)
        );
        Ok(())
    }

    #[test]
    fn incoming_tensor_round_and_terminal_semantic_failures_are_distinct()
    -> TestResult {
        let mut case = Case::new(1, 0x51)?;
        case.bits.fill(0);
        case.bits[0] = 1;
        let mut proven = case.prove(0, &mut CommitmentScratch::default())?;
        assert_ne!(proven.value, BinaryField128::ZERO);
        let original = proven.opening.ring.clone();
        proven.value += BinaryField128::ONE;
        assert_ring_rejection(
            &case,
            &proven,
            &BitRingSwitchProofError::ClaimMismatch,
        )?;
        proven.value += BinaryField128::ONE;
        proven.opening.ring.tensor = BitTensor::zero();
        assert_ring_rejection(
            &case,
            &proven,
            &BitRingSwitchProofError::ClaimMismatch,
        )?;
        proven.opening.ring = original.clone();
        proven.opening.ring.sumcheck.polynomial_evaluations[0][0] +=
            BinaryField128::ONE;
        assert_ring_rejection(
            &case,
            &proven,
            &BitRingSwitchProofError::FinalCheck,
        )?;
        proven.opening.ring = original.clone();
        proven.opening.ring.final_eval += BinaryField128::ONE;
        assert_ring_rejection(
            &case,
            &proven,
            &BitRingSwitchProofError::FinalCheck,
        )?;
        proven.opening.ring = original;
        case.verify(&proven)?;
        Ok(())
    }

    fn boolean_weight(
        point: &[BinaryField128],
        index: usize,
    ) -> BinaryField128 {
        point.iter().rev().enumerate().fold(
            BinaryField128::ONE,
            |weight, (bit, &coordinate)| {
                weight
                    * if index >> bit & 1 == 0 {
                        BinaryField128::ONE + coordinate
                    } else {
                        coordinate
                    }
            },
        )
    }

    #[test]
    fn compensated_tensor_preserves_incoming_reading_but_fails_terminal_check()
    -> TestResult {
        let case = Case::new(1, 0x51)?;
        let mut proven = case.prove(0, &mut CommitmentScratch::default())?;
        let low = &proven.point[case.n..];
        let mut columns = proven.opening.ring.tensor.columns();
        let first = boolean_weight(low, 0);
        let second = boolean_weight(low, 1);
        assert_ne!(first, BinaryField128::ZERO);
        assert_ne!(second, BinaryField128::ZERO);
        columns[0] += second;
        columns[1] += first;
        let reading = columns.iter().enumerate().fold(
            BinaryField128::ZERO,
            |value, (index, &column)| {
                value + boolean_weight(low, index) * column
            },
        );
        assert_eq!(reading, proven.value);
        proven.opening.ring.tensor = BitTensor::from_columns(&columns);
        assert_ring_rejection(
            &case,
            &proven,
            &BitRingSwitchProofError::FinalCheck,
        )?;
        Ok(())
    }

    #[test]
    fn legitimate_zero_witness_and_terminal_value_verify() -> TestResult {
        let mut case = Case::new(1, 0)?;
        case.bits.fill(0);
        let proven = case.prove(0, &mut CommitmentScratch::default())?;
        assert_eq!(proven.value, BinaryField128::ZERO);
        assert_eq!(proven.opening.outgoing_value(), BinaryField128::ZERO);
        case.verify(&proven)?;
        Ok(())
    }

    #[test]
    fn original_root_and_tight_limits_reject_before_transcript_entry()
    -> TestResult {
        let case = Case::new(1, 0x51)?;
        let proven = case.prove(0, &mut CommitmentScratch::default())?;
        let context = case.context()?;
        let mut request = proven.request(&context, &case.limits)?;
        let mut root: [u8; 32] = proven.root.into();
        root[0] ^= 1;
        request.root = root.into();
        let mut transcript = case.start(&context, proven.root)?;
        let mut untouched = case.start(&context, proven.root)?;
        assert!(matches!(
            verify_ring_opening(
                &proven.opening,
                &request,
                &mut transcript,
                &mut budget()?
            ),
            Err(RingError::Context)
        ));
        assert_eq!(checkpoint(&mut transcript), checkpoint(&mut untouched));
        let mut tight = limits(2)?;
        tight.max_transcript_bytes = 0;
        request = proven.request(&context, &tight)?;
        let mut transcript = case.start(&context, proven.root)?;
        let mut untouched = case.start(&context, proven.root)?;
        assert!(matches!(
            verify_ring_opening(
                &proven.opening,
                &request,
                &mut transcript,
                &mut budget()?
            ),
            Err(RingError::Limit {
                quantity: RingQuantity::TranscriptBytes,
                limit: 0,
                ..
            })
        ));
        assert_eq!(checkpoint(&mut transcript), checkpoint(&mut untouched));
        Ok(())
    }

    #[test]
    fn shared_work_budget_failure_stays_failed_without_advancing_engine()
    -> TestResult {
        let case = Case::new(1, 0x51)?;
        let proven = case.prove(0, &mut CommitmentScratch::default())?;
        let context = case.context()?;
        let request = proven.request(&context, &case.limits)?;
        let mut transcript = case.start(&context, proven.root)?;
        let mut untouched = case.start(&context, proven.root)?;
        let mut exhausted = CodecBudget::new(CodecLimits {
            bytes: 64 << 20,
            allocation: 64 << 20,
            work: 0,
        });
        assert!(matches!(
            verify_ring_opening(
                &proven.opening,
                &request,
                &mut transcript,
                &mut exhausted
            ),
            Err(RingError::Codec(CodecError::ResourceLimit {
                resource: CodecResource::Work,
                remaining: 0,
                ..
            }))
        ));
        assert!(matches!(
            exhausted.charge(CodecResource::Work, 0),
            Err(CodecError::Failed)
        ));
        assert_eq!(checkpoint(&mut transcript), checkpoint(&mut untouched));
        case.verify(&proven)?;
        Ok(())
    }

    #[test]
    fn ring_phase_peak_and_work_limits_reject_before_shared_budget_debits()
    -> TestResult {
        let case = Case::new(1, 0x51)?;
        let proven = case.prove(0, &mut CommitmentScratch::default())?;
        case.verify(&proven)?;
        let context = case.context()?;
        let mut peak = limits(2)?;
        peak.max_peak_bytes = CALLER_BYTES + PCS_RETAINED;
        peak.pcs.commitment.max_peak_bytes = peak.max_peak_bytes;
        let mut work = limits(2)?;
        work.max_work_units = 0;
        work.pcs.commitment.max_work_units = 0;
        for (tight, expected, limit) in [
            (peak, RingQuantity::PeakBytes, CALLER_BYTES + PCS_RETAINED),
            (work, RingQuantity::WorkUnits, 0),
        ] {
            let request = proven.request(&context, &tight)?;
            request.validate()?;
            let mut transcript = case.start(&context, proven.root)?;
            let mut untouched = case.start(&context, proven.root)?;
            let mut empty = CodecBudget::new(CodecLimits {
                bytes: 0,
                allocation: 0,
                work: 0,
            });
            assert!(matches!(
                verify_ring_opening(
                    &proven.opening,
                    &request,
                    &mut transcript,
                    &mut empty,
                ),
                Err(RingError::Limit { quantity, actual, limit: rejected })
                    if quantity == expected && rejected == limit && actual > limit
            ));
            assert_eq!(checkpoint(&mut transcript), checkpoint(&mut untouched));
            for resource in [
                CodecResource::Bytes,
                CodecResource::Allocation,
                CodecResource::Work,
            ] {
                empty.charge(resource, 0)?;
            }
        }
        case.verify(&proven)?;
        Ok(())
    }

    #[test]
    fn ring_phase_byte_and_allocation_exhaustion_latch_before_observation()
    -> TestResult {
        let case = Case::new(1, 0x51)?;
        let proven = case.prove(0, &mut CommitmentScratch::default())?;
        case.verify(&proven)?;
        let context = case.context()?;
        let request = proven.request(&context, &case.limits)?;
        request.validate()?;
        for (bytes, allocation, expected) in [
            (0, 64 << 20, CodecResource::Bytes),
            (64 << 20, 0, CodecResource::Allocation),
        ] {
            let mut transcript = case.start(&context, proven.root)?;
            let mut untouched = case.start(&context, proven.root)?;
            let mut exhausted = CodecBudget::new(CodecLimits {
                bytes,
                allocation,
                work: usize::try_from(20_000_000_000_u64)?,
            });
            assert!(matches!(
                verify_ring_opening(
                    &proven.opening,
                    &request,
                    &mut transcript,
                    &mut exhausted,
                ),
                Err(RingError::Codec(CodecError::ResourceLimit {
                    resource,
                    requested,
                    remaining: 0,
                })) if resource == expected && requested > 0
            ));
            assert!(matches!(
                exhausted.charge(CodecResource::Work, 0),
                Err(CodecError::Failed)
            ));
            assert_eq!(checkpoint(&mut transcript), checkpoint(&mut untouched));
        }
        case.verify(&proven)?;
        Ok(())
    }

    #[test]
    fn consuming_false_claim_and_dropped_state_allow_fresh_changed_input()
    -> TestResult {
        let mut case = Case::new(1, 0x51)?;
        let mut scratch = CommitmentScratch::default();
        let first = case.prove(0, &mut scratch)?;
        case.verify(&first)?;
        {
            let context = case.context()?;
            let mut phase_budget = budget()?;
            let state = commit_packed(
                &RingCommitRequest {
                    context: &context,
                    bits: &case.bits,
                    limits: &case.limits,
                    caller_memory: caller_memory(),
                },
                &mut scratch,
                &mut phase_budget,
            )?;
            let root = state.root();
            let mut transcript = case.start(&context, root)?;
            let point = incoming_point(case.n, 0)?;
            let false_value =
                bit_mle(&case.bits, &point)? + BinaryField128::ONE;
            let request = RingRequest {
                context: &context,
                root,
                claim: RingClaim::new(&point, false_value, &context)?,
                limits: &case.limits,
                caller_memory: caller_memory(),
            };
            assert!(matches!(
                prove_ring_opening(
                    state,
                    &request,
                    &mut transcript,
                    &mut phase_budget
                ),
                Err(RingError::Reduction(
                    BitRingSwitchProofError::ClaimMismatch
                ))
            ));
            let state = commit_packed(
                &RingCommitRequest {
                    context: &context,
                    bits: &case.bits,
                    limits: &case.limits,
                    caller_memory: caller_memory(),
                },
                &mut scratch,
                &mut budget()?,
            )?;
            drop(state);
        }
        case.bits[0] ^= 1;
        let changed = case.prove(0, &mut scratch)?;
        assert_ne!(changed.root, first.root);
        case.verify(&changed)?;
        Ok(())
    }

    #[derive(Clone, Copy)]
    enum LateFailure {
        Header,
        Truncated,
        Trailing,
    }

    fn assert_late_failure(
        case: &Case,
        proven: &Proven,
        bytes: &[u8],
        kind: LateFailure,
    ) -> TestResult {
        let context = case.context()?;
        let request = proven.request(&context, &case.limits)?;
        let mut transcript = case.start(&context, proven.root)?;
        let mut expected = case.start(&context, proven.root)?;
        let mut phase_budget = budget()?;
        let result = decode_and_verify(
            bytes,
            &request,
            &mut transcript,
            &mut phase_budget,
        );
        let correct = match kind {
            LateFailure::Header => matches!(
                result,
                Err(RingCodecError::Pcs(OpeningCodecError::Header {
                    field: OpeningHeaderField::Revision,
                    expected: 1,
                    actual: 2
                }))
            ),
            LateFailure::Truncated => matches!(
                result,
                Err(RingCodecError::Pcs(OpeningCodecError::Codec(
                    CodecError::Truncated { .. }
                )))
            ),
            LateFailure::Trailing => matches!(
                result,
                Err(RingCodecError::Codec(CodecError::TrailingBytes {
                    remaining: 1
                }))
            ),
        };
        assert!(correct);
        let (point, value) = run_verify_ring(
            &proven.opening.ring,
            &request,
            ring_storage(&proven.opening.ring)?,
            &mut expected,
            &mut budget()?,
        )?;
        assert_eq!(point.as_slice(), proven.opening.outgoing.as_slice());
        assert_eq!(value, proven.opening.value);
        assert_eq!(checkpoint(&mut transcript), checkpoint(&mut expected));
        Ok(())
    }

    #[test]
    fn late_pcs_decode_and_eof_failures_replay_ring_once_then_recover()
    -> TestResult {
        let case = Case::new(9, 0x51)?;
        let proven = case.prove(0, &mut CommitmentScratch::default())?;
        let bytes =
            case.encode(&proven, &proven.opening, &proven.transcript)?;
        let costs = RingCosts::new(9, 9)?;
        let prefix = costs.prefix_span();
        let mut malformed = bytes.clone();
        malformed[prefix..prefix + 4].copy_from_slice(&2_u32.to_le_bytes());
        assert_late_failure(&case, &proven, &malformed, LateFailure::Header)?;
        assert_late_failure(
            &case,
            &proven,
            &bytes[..prefix + 4],
            LateFailure::Truncated,
        )?;
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(
            trailing.len() <= costs.envelope_max(&case.context()?.geometry)?
        );
        assert_late_failure(&case, &proven, &trailing, LateFailure::Trailing)?;
        case.decode(&proven, &bytes)?;
        Ok(())
    }

    #[test]
    fn late_header_failure_charges_ring_and_input_bytes_exactly_once()
    -> TestResult {
        let case = Case::new(1, 0x51)?;
        let proven = case.prove(0, &mut CommitmentScratch::default())?;
        let mut bytes =
            case.encode(&proven, &proven.opening, &proven.transcript)?;
        let costs = RingCosts::new(1, 1)?;
        let prefix = costs.prefix_span();
        bytes[prefix..prefix + 4].copy_from_slice(&2_u32.to_le_bytes());
        let context = case.context()?;
        let request = proven.request(&context, &case.limits)?;
        let mut transcript = case.start(&context, proven.root)?;
        let mut exact = CodecBudget::new(CodecLimits {
            bytes: prefix + costs.ring_bytes + 4,
            allocation: 64 << 20,
            work: usize::try_from(20_000_000_000_u64)?,
        });
        assert!(matches!(
            decode_and_verify(&bytes, &request, &mut transcript, &mut exact),
            Err(RingCodecError::Pcs(OpeningCodecError::Header {
                field: OpeningHeaderField::Revision,
                expected: 1,
                actual: 2
            }))
        ));
        assert!(matches!(
            exact.charge(CodecResource::Bytes, 1),
            Err(CodecError::ResourceLimit {
                resource: CodecResource::Bytes,
                requested: 1,
                remaining: 0
            })
        ));
        Ok(())
    }

    #[test]
    #[expect(
        clippy::unnecessary_wraps,
        reason = "Repository tests return Result."
    )]
    fn pcs_late_errors_keep_their_owned_mapping() -> TestResult {
        let row = RingError::from(OpeningError::FinalRow { query: 7 });
        assert!(matches!(
            row,
            RingError::Opening(OpeningError::FinalRow { query: 7 })
        ));
        let residual = RingError::from(OpeningError::Residual);
        assert!(matches!(
            residual,
            RingError::Opening(OpeningError::Residual)
        ));
        let sampler = RingError::from(OpeningError::from(
            PcsTranscriptError::QueryExhausted {
                requested: 160,
                found: 159,
                draws: 4096,
            },
        ));
        assert!(matches!(
            sampler,
            RingError::Opening(OpeningError::Transcript(
                PcsTranscriptError::QueryExhausted {
                    requested: 160,
                    found: 159,
                    draws: 4096
                }
            ))
        ));
        Ok(())
    }

    #[derive(Debug, Default, PartialEq, Eq)]
    struct RingEvents {
        fields: usize,
        bits: usize,
        grinds: usize,
        witnesses: usize,
    }

    struct CountingChallenger<C> {
        inner: C,
        events: RingEvents,
    }

    impl<C: CanObserve<BinaryField128>> CanObserve<BinaryField128>
        for CountingChallenger<C>
    {
        fn observe(&mut self, value: BinaryField128) {
            self.inner.observe(value);
        }
    }

    impl<C: CanSample<BinaryField128>> CanSample<BinaryField128>
        for CountingChallenger<C>
    {
        fn sample(&mut self) -> BinaryField128 {
            self.events.fields += 1;
            self.inner.sample()
        }
    }

    impl<C: CanSampleBits<usize>> CanSampleBits<usize> for CountingChallenger<C> {
        fn sample_bits(&mut self, bits: usize) -> usize {
            self.events.bits += 1;
            self.inner.sample_bits(bits)
        }
    }

    impl<C: FieldChallenger<BinaryField128>> FieldChallenger<BinaryField128>
        for CountingChallenger<C>
    {
    }

    impl<C: GrindingChallenger<Witness = BinaryField128>> GrindingChallenger
        for CountingChallenger<C>
    {
        type Witness = BinaryField128;

        fn grind(&mut self, bits: usize) -> Self::Witness {
            self.events.grinds += 1;
            self.inner.grind(bits)
        }

        fn supports_pow_bits(bits: usize) -> bool {
            C::supports_pow_bits(bits)
        }

        fn check_witness(
            &mut self,
            bits: usize,
            witness: Self::Witness,
        ) -> bool {
            self.events.witnesses += 1;
            self.inner.check_witness(bits, witness)
        }
    }

    #[test]
    fn plain_driver_draws_exact_full_fields_without_bits_or_grinding()
    -> TestResult {
        for (n, prefix) in [(0, 0), (9, 0), (9, 9)] {
            let case = Case::new(n, 0x51)?;
            let proven =
                case.prove(prefix, &mut CommitmentScratch::default())?;
            let context = case.context()?;
            let request = proven.request(&context, &case.limits)?;
            let mut expected_budget = budget()?;
            let mut expected = case.start_with_budget(
                &context,
                proven.root,
                &mut expected_budget,
            )?;
            let (expected_point, expected_value) = run_verify_ring(
                &proven.opening.ring,
                &request,
                ring_storage(&proven.opening.ring)?,
                &mut expected,
                &mut expected_budget,
            )?;
            let expected_checkpoint = checkpoint(&mut expected);
            let setup = BitRingSwitch::new(&Point::new(proven.point.clone()))?;
            for proving in [false, true] {
                let mut shared = budget()?;
                let mut transcript =
                    case.start_with_budget(&context, proven.root, &mut shared)?;
                super::frame::append_entry(
                    &request,
                    &mut transcript,
                    &mut shared,
                )?;
                let (point, value, events) = {
                    let mut challenger = CountingChallenger {
                        inner: transcript.borrow_challenger(),
                        events: RingEvents::default(),
                    };
                    let (point, value) = if proving {
                        let packing = BitPacking::new(&case.bits)?;
                        let (proof, point, value) = setup
                            .prove::<p3_binary_field::Ghash128, _, _>(
                            &packing,
                            &mut challenger,
                        );
                        assert_eq!(
                            proof.tensor.rows(),
                            proven.opening.ring.tensor.rows()
                        );
                        assert_eq!(
                            proof.sumcheck.polynomial_evaluations,
                            proven.opening.ring.sumcheck.polynomial_evaluations
                        );
                        (point, value)
                    } else {
                        setup.verify(
                            &proven.opening.ring,
                            proven.value,
                            &mut challenger,
                        )?
                    };
                    (point, value, challenger.events)
                };
                assert_eq!(
                    events,
                    RingEvents {
                        fields: 7 + n - prefix,
                        ..RingEvents::default()
                    }
                );
                assert_eq!(point.as_slice(), expected_point.as_slice());
                assert_eq!(value, expected_value);
                assert_eq!(checkpoint(&mut transcript), expected_checkpoint);
            }
        }
        Ok(())
    }

    #[test]
    fn decoded_pcs_semantic_failure_propagates_then_fresh_call_recovers()
    -> TestResult {
        let case = Case::new(1, 0x51)?;
        let proven = case.prove(0, &mut CommitmentScratch::default())?;
        let bytes =
            case.encode(&proven, &proven.opening, &proven.transcript)?;
        case.decode(&proven, &bytes)?;
        let mut changed = bytes.clone();
        let terminal = RingCosts::new(1, 1)?
            .prefix_span()
            .checked_add(16)
            .ok_or(RingError::Overflow)?;
        changed[terminal] ^= 1;
        let context = case.context()?;
        let request = proven.request(&context, &case.limits)?;
        let mut shared = budget()?;
        let mut transcript =
            case.start_with_budget(&context, proven.root, &mut shared)?;
        assert!(matches!(
            decode_and_verify(&changed, &request, &mut transcript, &mut shared),
            Err(RingCodecError::Ring(RingError::Opening(
                OpeningError::DirectRoot
            )))
        ));
        case.decode(&proven, &bytes)?;
        Ok(())
    }

    #[test]
    fn tightened_retained_limit_preserves_prior_proof_ceiling_then_recovers()
    -> TestResult {
        let case = Case::new(1, 0x51)?;
        let proven = case.prove(0, &mut CommitmentScratch::default())?;
        case.verify(&proven)?;
        let context = case.context()?;
        let mut tight = limits(2)?;
        tight.pcs.commitment.max_retained_bytes = 1 << 20;
        tight.max_retained_bytes = CALLER_BYTES + (2 << 20);
        tight.check_pcs_limits()?;
        assert_eq!(proven.opening.pcs_ceiling, PCS_RETAINED);
        assert!(
            tight.pcs.commitment.max_retained_bytes
                < proven.opening.pcs_ceiling
        );
        let request = proven.request(&context, &tight)?;
        let mut shared = budget()?;
        let mut transcript =
            case.start_with_budget(&context, proven.root, &mut shared)?;
        let mut untouched = case.start(&context, proven.root)?;
        assert!(matches!(
            verify_ring_opening(&proven.opening, &request, &mut transcript, &mut shared),
            Err(RingError::Limit { quantity: RingQuantity::RetainedBytes, actual, limit })
                if actual > CALLER_BYTES + PCS_RETAINED && limit == tight.max_retained_bytes
        ));
        assert_eq!(checkpoint(&mut transcript), checkpoint(&mut untouched));
        assert_eq!(proven.opening.pcs_ceiling, PCS_RETAINED);
        shared.charge(CodecResource::Work, 0)?;
        case.verify(&proven)?;
        Ok(())
    }

    #[test]
    fn wrong_point_and_packed_lengths_reject_before_budget_or_scratch_use()
    -> TestResult {
        let case = Case::new(1, 0x51)?;
        let context = case.context()?;
        let point = [BinaryField128::ZERO; 7];
        assert!(matches!(
            RingClaim::new(&point, BinaryField128::ZERO, &context),
            Err(RingError::Count {
                part: RingPart::InputPoint,
                expected: 8,
                actual: 7,
            })
        ));
        let mut scratch = CommitmentScratch::default();
        let mut empty = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 0,
            work: 0,
        });
        assert!(matches!(
            commit_packed(
                &RingCommitRequest {
                    context: &context,
                    bits: &case.bits[..31],
                    limits: &case.limits,
                    caller_memory: caller_memory(),
                },
                &mut scratch,
                &mut empty,
            ),
            Err(RingError::Count {
                part: RingPart::PackedBits,
                expected: 32,
                actual: 31,
            })
        ));
        empty.charge(CodecResource::Work, 0)?;
        let state = commit_packed(
            &RingCommitRequest {
                context: &context,
                bits: &case.bits,
                limits: &case.limits,
                caller_memory: caller_memory(),
            },
            &mut scratch,
            &mut budget()?,
        )?;
        drop(state);
        Ok(())
    }
}
