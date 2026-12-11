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
    CanObserve, CanSample, CanSampleBits, FieldChallenger, GrindingChallenger,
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
    RingLimits, RingOpening, RingPart, RingQuantity, RingRequest, Transcript,
    bind_context, commit_packed, decode_and_verify, prove_ring_opening,
    ring_storage, run_verify_ring, verify_ring_opening,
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

pub(super) fn limits(elements: usize) -> TestResult<RingLimits> {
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
        let live = super::size(
            CALLER_BYTES as u128
                + self.limits.pcs.commitment.max_retained_bytes as u128
                + self.bits.capacity() as u128
                + (1 << 20),
        )?;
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
        self.prove_point(scratch, || incoming_point(self.n, prefix))
    }

    fn prove_point(
        &self,
        scratch: &mut CommitmentScratch,
        point: impl FnOnce() -> TestResult<Vec<BinaryField128>>,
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
        let point = point()?;
        let value = bit_mle(&self.bits, &point)?;
        let request = RingRequest {
            context: &context,
            root,
            claim: RingClaim::new(&point, value, &context)?,
            limits: &self.limits,
            caller_memory: caller_memory(),
        };
        let opening =
            prove_ring_opening(state, &request, &mut transcript, &mut budget)?;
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
        self.encode_accounted(proven, opening, transcript, caller_memory())
    }

    fn encode_accounted(
        &self,
        proven: &Proven,
        opening: &RingOpening,
        transcript: &Transcript,
        memory: CallerMemory,
    ) -> TestResult<Vec<u8>> {
        let context = self.context()?;
        let mut request = proven.request(&context, &self.limits)?;
        request.caller_memory = memory;
        let mut budget = budget()?;
        let length = opening.encoded_len(
            &request,
            &transcript.allocation_snapshot(),
            &mut budget,
        )?;
        let count = u64::try_from(length)?;
        let mut output = budget.allocate::<u8>(count, count)?;
        assert!(
            output.capacity()
                <= length.checked_mul(2).ok_or(RingError::Overflow)?
        );
        output.resize(length, 0);
        request.caller_memory = super::with_storage(memory, output.capacity())?;
        opening.encode_into(
            &request,
            &transcript.allocation_snapshot(),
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
        let opening =
            decode_and_verify(bytes, &request, &mut transcript, &mut budget)?;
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

fn incoming_point(n: usize, prefix: usize) -> TestResult<Vec<BinaryField128>> {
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
    let kept = point.len().checked_sub(7).ok_or(RingError::Overflow)?;
    let (chunks, remainder) = bits.as_chunks::<16>();
    assert!(remainder.is_empty());
    let mut weights = [BinaryField128::ZERO; 128];
    for (index, weight) in weights.iter_mut().enumerate() {
        *weight = boolean_weight(&point[kept..], index);
    }
    let mut table = Vec::new();
    table.try_reserve_exact(chunks.len())?;
    for chunk in chunks {
        table.push(bit_block_mle(chunk, &weights));
    }
    mle(table, &point[..kept])
}

fn bit_block_mle(
    bits: &[u8; 16],
    weights: &[BinaryField128; 128],
) -> BinaryField128 {
    weights.iter().enumerate().fold(
        BinaryField128::ZERO,
        |value, (index, &weight)| {
            if bits[index / 8] >> (index % 8) & 1 == 0 {
                value
            } else {
                value + weight
            }
        },
    )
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
            table[index] = (BinaryField128::ONE + coordinate) * table[index]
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

struct EncodedControl {
    root: CommitmentRoot,
    point: Vec<BinaryField128>,
    value: BinaryField128,
    outgoing: Vec<BinaryField128>,
    packed_value: BinaryField128,
    checkpoint: BinaryField128,
    bytes: Vec<u8>,
}

fn encode_control(
    case: &Case,
    mut proven: Proven,
    prefix: usize,
) -> TestResult<EncodedControl> {
    assert_eq!(proven.opening.root, proven.root);
    assert_eq!(proven.opening.ring.sumcheck.num_rounds(), case.n - prefix);
    assert!(proven.opening.ring.sumcheck.pow_witnesses.is_empty());
    let outgoing = proven.opening.outgoing_point();
    assert_eq!(outgoing.as_slice().len(), case.n);
    assert_eq!(&outgoing.as_slice()[..prefix], &proven.point[..prefix]);
    assert_eq!(
        proven.opening.outgoing_value(),
        packed_mle(&case.bits, outgoing.as_slice())?
    );
    let context = case.context()?;
    let base = roundtrip_memory(case, proven.point.capacity())?;
    let external_transcript = super::size(
        size_of::<Transcript>() as u128
            + proven.transcript.allocation_bound(0)? as u128,
    )?;
    let retained = super::size(
        proven
            .opening
            .storage(&RingCosts::new(case.n, case.n - prefix)?)?
            as u128
            + proven.opening.pcs_ceiling as u128,
    )?;
    let mut request = proven.request(&context, &case.limits)?;
    request.caller_memory = super::with_storage(base, external_transcript)?;
    let typed_checkpoint = {
        let mut shared = budget()?;
        let mut transcript = roundtrip_transcript(
            case,
            proven.root,
            &context,
            super::with_storage(request.caller_memory, retained)?,
            &mut shared,
        )?;
        verify_ring_opening(
            &proven.opening,
            &request,
            &mut transcript,
            &mut shared,
        )?;
        checkpoint(&mut transcript)
    };
    let bytes = case.encode_accounted(
        &proven,
        &proven.opening,
        &proven.transcript,
        base,
    )?;
    let expected = checkpoint(&mut proven.transcript);
    assert_eq!(typed_checkpoint, expected);
    Ok(EncodedControl {
        root: proven.root,
        point: proven.point,
        value: proven.value,
        outgoing: proven.opening.outgoing_point().as_slice().to_vec(),
        packed_value: proven.opening.outgoing_value(),
        checkpoint: expected,
        bytes,
    })
}

fn assert_complete_roundtrip(
    case: &Case,
    proven: Proven,
    prefix: usize,
) -> TestResult {
    let control = encode_control(case, proven, prefix)?;
    let context = case.context()?;
    let base = roundtrip_memory(case, control.point.capacity())?;
    let extra = super::size(
        control.bytes.capacity() as u128
            + control.outgoing.capacity() as u128 * 16
            + size_of::<EncodedControl>() as u128,
    )?;
    let memory = super::with_storage(base, extra)?;
    let request = RingRequest {
        context: &context,
        root: control.root,
        claim: RingClaim::new(&control.point, control.value, &context)?,
        limits: &case.limits,
        caller_memory: memory,
    };
    let mut shared = budget()?;
    let mut decoded_transcript = roundtrip_transcript(
        case,
        control.root,
        &context,
        memory,
        &mut shared,
    )?;
    let opening = decode_and_verify(
        &control.bytes,
        &request,
        &mut decoded_transcript,
        &mut shared,
    )?;
    assert_eq!(opening.outgoing_point().as_slice(), control.outgoing);
    assert_eq!(opening.outgoing_value(), control.packed_value);
    let mut decoded = Proven {
        opening,
        root: control.root,
        point: control.point,
        value: control.value,
        transcript: decoded_transcript,
    };
    assert_eq!(
        case.encode_accounted(
            &decoded,
            &decoded.opening,
            &decoded.transcript,
            memory,
        )?,
        control.bytes
    );
    assert_eq!(checkpoint(&mut decoded.transcript), control.checkpoint);
    Ok(())
}

fn roundtrip_memory(
    case: &Case,
    point_capacity: usize,
) -> TestResult<CallerMemory> {
    let storage = super::size(
        case.bits.capacity() as u128
            + point_capacity as u128 * 16
            + size_of::<Case>() as u128
            + size_of::<Vec<BinaryField128>>() as u128
            + size_of::<CommitmentRoot>() as u128
            + size_of::<BinaryField128>() as u128,
    )?;
    Ok(CallerMemory {
        live_bytes: storage,
        retained_bytes: storage,
    })
}

fn roundtrip_transcript(
    case: &Case,
    root: CommitmentRoot,
    context: &RingContext<'_>,
    memory: CallerMemory,
    budget: &mut CodecBudget,
) -> TestResult<Transcript> {
    let mut transcript = Transcript::fresh();
    bind_context(context, root, &case.limits, memory, &mut transcript, budget)?;
    Ok(transcript)
}

#[test]
fn real_scalar_direct_recursive_and_prefix_paths_match_independent_mles()
-> TestResult {
    [(0, 0), (1, 0), (8, 0), (9, 0), (9, 3), (9, 9)]
        .into_iter()
        .try_for_each(|(n, prefix)| {
            let case = Case::new(n, 0x51)?;
            let proven =
                case.prove(prefix, &mut CommitmentScratch::default())?;
            assert_complete_roundtrip(&case, proven, prefix)
        })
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

fn boolean_weight(point: &[BinaryField128], index: usize) -> BinaryField128 {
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
    let reading = columns
        .iter()
        .enumerate()
        .fold(BinaryField128::ZERO, |value, (index, &column)| {
            value + boolean_weight(low, index) * column
        });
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
fn original_root_and_tight_limits_reject_before_transcript_entry() -> TestResult
{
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
        let false_value = bit_mle(&case.bits, &point)? + BinaryField128::ONE;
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
            Err(RingError::Reduction(BitRingSwitchProofError::ClaimMismatch))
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
    let result =
        decode_and_verify(bytes, &request, &mut transcript, &mut phase_budget);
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
fn late_pcs_decode_and_eof_failures_replay_ring_once_then_recover() -> TestResult
{
    let case = Case::new(9, 0x51)?;
    let proven = case.prove(0, &mut CommitmentScratch::default())?;
    let bytes = case.encode(&proven, &proven.opening, &proven.transcript)?;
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
    assert!(trailing.len() <= costs.envelope_max(&case.context()?.geometry)?);
    assert_late_failure(&case, &proven, &trailing, LateFailure::Trailing)?;
    case.decode(&proven, &bytes)?;
    Ok(())
}

#[test]
fn late_header_failure_charges_ring_and_input_bytes_exactly_once() -> TestResult
{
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
#[expect(clippy::unnecessary_wraps, reason = "Repository tests return Result.")]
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

    fn check_witness(&mut self, bits: usize, witness: Self::Witness) -> bool {
        self.events.witnesses += 1;
        self.inner.check_witness(bits, witness)
    }
}

#[test]
fn plain_driver_draws_exact_full_fields_without_bits_or_grinding() -> TestResult
{
    for (n, prefix) in [(0, 0), (9, 0), (9, 9)] {
        let case = Case::new(n, 0x51)?;
        let proven = case.prove(prefix, &mut CommitmentScratch::default())?;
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
            super::frame::append_entry(&request, &mut transcript, &mut shared)?;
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
    let bytes = case.encode(&proven, &proven.opening, &proven.transcript)?;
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
        tight.pcs.commitment.max_retained_bytes < proven.opening.pcs_ceiling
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

#[path = "qualification.rs"]
mod qualification;

#[path = "encoding_recovery.rs"]
mod encoding_recovery;

#[path = "scratch.rs"]
mod scratch;
