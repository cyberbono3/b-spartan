use std::mem::size_of;

use super::*;
use crate::ring_switch::RingScratch;
use crate::ring_switch::prover::BorrowedRingCommitment;

fn total(parts: &[usize]) -> Result<usize, RingError> {
    parts.iter().try_fold(0_usize, |sum, part| {
        sum.checked_add(*part).ok_or(RingError::Overflow)
    })
}

fn input_storage(case: &Case) -> Result<usize, RingError> {
    total(&[size_of::<Case>(), case.bits.capacity()])
}

fn point_storage(proven: &Proven) -> Result<usize, RingError> {
    super::super::size(proven.point.capacity() as u128 * 16)
}

fn proof_storage(proven: &Proven) -> TestResult<usize> {
    // Native proof storage is opaque; its owner supplies the retained ceiling.
    let handles = size_of::<Proven>()
        .checked_sub(size_of::<RingOpening>())
        .ok_or(RingError::Overflow)?;
    Ok(total(&[
        proven.opening.component_storage()?,
        handles,
        point_storage(proven)?,
        proven.transcript.allocation_bound(0)?,
    ])?)
}

fn bytes_storage(bytes: &Vec<u8>) -> Result<usize, RingError> {
    total(&[size_of::<Vec<u8>>(), bytes.capacity()])
}

fn idle_storage(
    tower: &RingScratch,
    native: &CommitmentScratch,
) -> TestResult<usize> {
    Ok(total(&[
        size_of::<RingScratch>(),
        size_of::<CommitmentScratch>(),
        tower.storage_bytes()?,
        native.storage_bytes()?,
    ])?)
}

fn memory(case: &Case, other_bytes: usize) -> Result<CallerMemory, RingError> {
    // Opaque owner bounds exclude some coexisting helper handles.
    let handles = size_of::<(
        RingContext<'_>,
        RingRequest<'_>,
        RingCommitRequest<'_>,
        RingLimits,
        CodecBudget,
        RingScratch,
        CommitmentScratch,
        BorrowedRingCommitment<'_, '_>,
        Proven,
        Transcript,
        Vec<u8>,
    )>();
    let bytes = total(&[input_storage(case)?, other_bytes, handles])?;
    Ok(CallerMemory {
        live_bytes: bytes,
        retained_bytes: bytes,
    })
}

fn prior_proof_limits(limits: &mut RingLimits) {
    // A retained earlier proof is external storage during the next native call.
    limits.pcs.commitment.max_peak_bytes = 256 << 20;
    limits.pcs.commitment.max_retained_bytes = 64 << 20;
    limits.max_peak_bytes = 256 << 20;
    limits.max_retained_bytes = 128 << 20;
}

fn start_accounted(
    case: &Case,
    context: &RingContext<'_>,
    root: CommitmentRoot,
    other_bytes: usize,
    shared: &mut CodecBudget,
) -> TestResult<Transcript> {
    let mut transcript = Transcript::fresh();
    bind_context(
        context,
        root,
        &case.limits,
        memory(case, other_bytes)?,
        &mut transcript,
        shared,
    )?;
    Ok(transcript)
}

fn prove_reused(
    case: &Case,
    tower: &mut RingScratch,
    native: &mut CommitmentScratch,
    other_bytes: usize,
) -> TestResult<Proven> {
    let context = case.context()?;
    let mut shared = budget()?;
    let state = tower.commit(
        &RingCommitRequest {
            context: &context,
            bits: &case.bits,
            limits: &case.limits,
            caller_memory: memory(case, other_bytes)?,
        },
        native,
        &mut shared,
    )?;
    let root = state.root();
    assert!(state.packing_storage_bytes() >= case.bits.len());
    let mut transcript = start_accounted(
        case,
        &context,
        root,
        total(&[
            other_bytes,
            state.packing_storage_bytes(),
            case.limits.pcs.commitment.max_retained_bytes,
        ])?,
        &mut shared,
    )?;
    let point = incoming_point(case.n, 0)?;
    let value = bit_mle(&case.bits, &point)?;
    let request = RingRequest {
        context: &context,
        root,
        claim: RingClaim::new(&point, value, &context)?,
        limits: &case.limits,
        caller_memory: memory(
            case,
            total(&[
                other_bytes,
                super::super::size(point.capacity() as u128 * 16)?,
            ])?,
        )?,
    };
    // Opening charges its live tower, native state and current transcript.
    let opening = state.open(&request, &mut transcript, &mut shared)?;
    Ok(Proven {
        opening,
        root,
        point,
        value,
        transcript,
    })
}

fn encode_accounted(
    case: &Case,
    proven: &Proven,
    other_bytes: usize,
) -> TestResult<Vec<u8>> {
    case.encode_accounted(
        proven,
        &proven.opening,
        &proven.transcript,
        memory(case, total(&[other_bytes, point_storage(proven)?])?)?,
    )
}

fn verify_accounted(
    case: &Case,
    proven: &Proven,
    other_bytes: usize,
) -> TestResult {
    let context = case.context()?;
    let mut shared = budget()?;
    let mut transcript = start_accounted(
        case,
        &context,
        proven.root,
        total(&[other_bytes, proof_storage(proven)?])?,
        &mut shared,
    )?;
    let mut request = proven.request(&context, &case.limits)?;
    // Verification owns a new transcript; the producer transcript stays live.
    request.caller_memory = memory(
        case,
        total(&[
            other_bytes,
            point_storage(proven)?,
            proven.transcript.allocation_bound(0)?,
        ])?,
    )?;
    verify_ring_opening(
        &proven.opening,
        &request,
        &mut transcript,
        &mut shared,
    )?;
    Ok(())
}

fn fresh_bytes(
    case: &Case,
    other_bytes: usize,
) -> TestResult<(CommitmentRoot, Vec<u8>)> {
    let mut tower = RingScratch::default();
    let mut native = CommitmentScratch::default();
    let proof = prove_reused(case, &mut tower, &mut native, other_bytes)?;
    let held = total(&[other_bytes, idle_storage(&tower, &native)?])?;
    verify_accounted(case, &proof, held)?;
    let bytes = encode_accounted(case, &proof, held)?;
    Ok((proof.root, bytes))
}

#[test]
fn borrowed_packing_matches_fresh_proofs_after_changed_input_reuse()
-> TestResult {
    for n in [0, 9] {
        let first = Case::new(n, 0x51)?;
        let mut second = Case::new(n, 0xa3)?;
        let (first_root, first_bytes) =
            fresh_bytes(&first, input_storage(&second)?)?;
        let mut tower = RingScratch::default();
        let mut native = CommitmentScratch::default();
        let prior = prove_reused(
            &first,
            &mut tower,
            &mut native,
            total(&[input_storage(&second)?, bytes_storage(&first_bytes)?])?,
        )?;
        let capacity = tower.storage_bytes()?;
        assert_eq!(prior.root, first_root);
        let actual = encode_accounted(
            &first,
            &prior,
            total(&[
                input_storage(&second)?,
                idle_storage(&tower, &native)?,
                bytes_storage(&first_bytes)?,
            ])?,
        )?;
        assert_eq!(actual, first_bytes);
        drop(actual);
        drop(first_bytes);
        prior_proof_limits(&mut second.limits);
        let prior_bytes = proof_storage(&prior)?;
        let (second_root, expected) = fresh_bytes(
            &second,
            total(&[
                prior_bytes,
                input_storage(&first)?,
                idle_storage(&tower, &native)?,
            ])?,
        )?;
        let current = prove_reused(
            &second,
            &mut tower,
            &mut native,
            total(&[
                prior_bytes,
                input_storage(&first)?,
                bytes_storage(&expected)?,
            ])?,
        )?;
        assert_eq!(tower.storage_bytes()?, capacity);
        assert_ne!(current.root, prior.root);
        assert_eq!(current.root, second_root);
        let held = total(&[
            prior_bytes,
            input_storage(&first)?,
            idle_storage(&tower, &native)?,
        ])?;
        let actual = encode_accounted(
            &second,
            &current,
            total(&[held, bytes_storage(&expected)?])?,
        )?;
        assert_eq!(actual, expected);
        drop(actual);
        drop(expected);
        verify_accounted(&second, &current, held)?;
        drop(current);
        verify_accounted(
            &first,
            &prior,
            total(&[input_storage(&second)?, idle_storage(&tower, &native)?])?,
        )?;
    }
    Ok(())
}

#[test]
fn borrowed_packing_keeps_oversized_capacity_charged_after_length_reset()
-> TestResult {
    let mut tower = RingScratch::default();
    let retained = {
        let larger = Case::new(4, 0x51)?;
        let mut native = CommitmentScratch::default();
        let large = prove_reused(&larger, &mut tower, &mut native, 0)?;
        verify_accounted(&larger, &large, idle_storage(&tower, &native)?)?;
        tower.storage_bytes()?
    };
    let smaller = Case::new(1, 0xa3)?;
    let context = smaller.context()?;
    let caller = memory(&smaller, 0)?;
    let mut tight = limits(2)?;
    tight.max_retained_bytes =
        total(&[caller.retained_bytes, PCS_RETAINED, smaller.bits.len()])?;
    let mut native = CommitmentScratch::default();
    assert!(matches!(
        tower.commit(&RingCommitRequest {
                context: &context,
                bits: &smaller.bits,
                limits: &tight,
                caller_memory: caller,
            }, &mut native, &mut budget()?),
        Err(RingError::Limit { quantity: RingQuantity::RetainedBytes, actual, limit })
            if actual == total(&[caller.retained_bytes, PCS_RETAINED, retained])?
                && limit == tight.max_retained_bytes
    ));
    assert_eq!(tower.storage_bytes()?, retained);
    let recovered = prove_reused(&smaller, &mut tower, &mut native, 0)?;
    assert_eq!(tower.storage_bytes()?, retained);
    verify_accounted(&smaller, &recovered, idle_storage(&tower, &native)?)?;
    Ok(())
}

#[test]
fn reused_packing_reaches_native_allocation_with_no_packing_allowance()
-> TestResult {
    let case = Case::new(1, 0x51)?;
    let mut tower = RingScratch::default();
    let mut native = CommitmentScratch::default();
    let initial_root = {
        let initial = prove_reused(&case, &mut tower, &mut native, 0)?;
        verify_accounted(&case, &initial, idle_storage(&tower, &native)?)?;
        initial.root
    };
    {
        let context = case.context()?;
        let request = RingCommitRequest {
            context: &context,
            bits: &case.bits,
            limits: &case.limits,
            caller_memory: memory(&case, 0)?,
        };
        let mut exhausted = CodecBudget::new(CodecLimits {
            bytes: usize::MAX,
            allocation: 0,
            work: usize::MAX,
        });
        assert!(matches!(
            tower.commit(&request, &mut native, &mut exhausted),
            Err(RingError::Commitment(
                b_spartan_pcs::CommitmentError::Codec(
                    CodecError::ResourceLimit {
                        resource: CodecResource::Allocation,
                        ..
                    }
                )
            ))
        ));
        assert!(matches!(
            tower.commit(&request, &mut native, &mut exhausted),
            Err(RingError::Codec(CodecError::Failed))
        ));
    }
    let recovered = prove_reused(&case, &mut tower, &mut native, 0)?;
    assert_eq!(recovered.root, initial_root);
    verify_accounted(&case, &recovered, idle_storage(&tower, &native)?)?;
    Ok(())
}

#[test]
fn borrowed_packing_failure_before_open_recovers_without_stale_claim()
-> TestResult {
    let case = Case::new(1, 0x51)?;
    let mut tower = RingScratch::default();
    let mut native = CommitmentScratch::default();
    let initial_root = {
        let initial = prove_reused(&case, &mut tower, &mut native, 0)?;
        verify_accounted(&case, &initial, idle_storage(&tower, &native)?)?;
        initial.root
    };
    {
        let context = case.context()?;
        let mut shared = budget()?;
        let state = tower.commit(
            &RingCommitRequest {
                context: &context,
                bits: &case.bits,
                limits: &case.limits,
                caller_memory: memory(&case, 0)?,
            },
            &mut native,
            &mut shared,
        )?;
        let root = state.root();
        let mut transcript = start_accounted(
            &case,
            &context,
            root,
            total(&[state.packing_storage_bytes(), PCS_RETAINED])?,
            &mut shared,
        )?;
        let point = incoming_point(case.n, 0)?;
        let request = RingRequest {
            context: &context,
            root: CommitmentRoot::from([0; 32]),
            claim: RingClaim::new(
                &point,
                bit_mle(&case.bits, &point)?,
                &context,
            )?,
            limits: &case.limits,
            caller_memory: memory(
                &case,
                super::super::size(point.capacity() as u128 * 16)?,
            )?,
        };
        assert!(matches!(
            state.open(&request, &mut transcript, &mut shared),
            Err(RingError::Context)
        ));
    }
    let recovered = prove_reused(&case, &mut tower, &mut native, 0)?;
    assert_eq!(initial_root, recovered.root);
    verify_accounted(&case, &recovered, idle_storage(&tower, &native)?)?;
    Ok(())
}

#[test]
fn borrowed_packing_recovers_after_consuming_native_draw_exhaustion()
-> TestResult {
    let mut case = Case::new(9, 0x51)?;
    let mut tower = RingScratch::default();
    let mut native = CommitmentScratch::default();
    let initial = prove_reused(&case, &mut tower, &mut native, 0)?;
    let prior_bytes = proof_storage(&initial)?;
    prior_proof_limits(&mut case.limits);
    {
        let context = case.context()?;
        let mut shared = budget()?;
        let state = tower.commit(
            &RingCommitRequest {
                context: &context,
                bits: &case.bits,
                limits: &case.limits,
                caller_memory: memory(&case, prior_bytes)?,
            },
            &mut native,
            &mut shared,
        )?;
        let root = state.root();
        let mut transcript = start_accounted(
            &case,
            &context,
            root,
            total(&[
                prior_bytes,
                state.packing_storage_bytes(),
                case.limits.pcs.commitment.max_retained_bytes,
            ])?,
            &mut shared,
        )?;
        let point = incoming_point(case.n, 0)?;
        let mut tight = limits(512)?;
        prior_proof_limits(&mut tight);
        tight.pcs.transcript.max_draws = 325;
        let request = RingRequest {
            context: &context,
            root,
            claim: RingClaim::new(
                &point,
                bit_mle(&case.bits, &point)?,
                &context,
            )?,
            limits: &tight,
            caller_memory: memory(
                &case,
                total(&[
                    prior_bytes,
                    super::super::size(point.capacity() as u128 * 16)?,
                ])?,
            )?,
        };
        assert!(matches!(
            state.open(&request, &mut transcript, &mut shared),
            Err(RingError::Opening(OpeningError::Transcript(
                PcsTranscriptError::DrawLimit {
                    requested: 326,
                    limit: 325
                }
            )))
        ));
    }
    assert!(native.storage_bytes()? > 0);
    let recovered = prove_reused(&case, &mut tower, &mut native, prior_bytes)?;
    assert_eq!(initial.root, recovered.root);
    verify_accounted(
        &case,
        &recovered,
        total(&[prior_bytes, idle_storage(&tower, &native)?])?,
    )?;
    drop(recovered);
    verify_accounted(&case, &initial, idle_storage(&tower, &native)?)?;
    Ok(())
}

#[test]
fn borrowed_reuse_preserves_direct_and_recursive_branch_boundaries()
-> TestResult {
    for n in [8, 16, 17] {
        let mut case = Case::new(n, 0x51)?;
        prior_proof_limits(&mut case.limits);
        let mut tower = RingScratch::default();
        let mut native = CommitmentScratch::default();
        let first = prove_reused(&case, &mut tower, &mut native, 0)?;
        let root = first.root;
        let tower_bytes = tower.storage_bytes()?;
        let native_bytes = native.storage_bytes()?;
        let held = idle_storage(&tower, &native)?;
        verify_accounted(&case, &first, held)?;
        let expected = encode_accounted(&case, &first, held)?;
        drop(first);
        let second = prove_reused(
            &case,
            &mut tower,
            &mut native,
            bytes_storage(&expected)?,
        )?;
        assert_eq!(root, second.root);
        assert_eq!(tower.storage_bytes()?, tower_bytes);
        assert_eq!(native.storage_bytes()?, native_bytes);
        let held = total(&[
            idle_storage(&tower, &native)?,
            bytes_storage(&expected)?,
        ])?;
        let actual = encode_accounted(&case, &second, held)?;
        assert_eq!(expected, actual);
        drop(actual);
        verify_accounted(&case, &second, held)?;
    }
    Ok(())
}
