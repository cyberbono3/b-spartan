use b_spartan_core::{
    CodecError, CodecLimits, CodecResource, LayoutLimits,
    TranscriptFrameLimits, TranscriptLabel,
};
use b_spartan_pcs::CallerMemory;
use p3_field::Field;

use super::*;
use crate::r1cs::{
    BatchIdentity, Circuit, CircuitDimensions, CircuitInput, FrontendLimits,
    SparseEntry, Statement, StatementInput,
};
use crate::sumcheck::types::RoundProof;
use crate::sumcheck::{SpartanLimits, SpartanPart, SpartanQuantity};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

pub(super) fn limits() -> SpartanLimits {
    SpartanLimits {
        frontend: FrontendLimits {
            layout: LayoutLimits {
                max_batch_size: 16,
                max_rows: 16,
                max_input_wires: 1024,
                max_public_bits: 4096,
                max_private_bits: 4096,
                max_table_elements: 16_384,
                max_table_bytes: 262_144,
            },
            max_raw_entries: 4096,
            max_nonzeros: 4096,
            max_circuit_bytes: 65_536,
            max_batch_identity_bytes: 64,
            max_live_bytes: 67_108_864,
            max_work_units: 1_073_741_824,
        },
        max_peak_bytes: 67_108_864,
        max_retained_bytes: 67_108_864,
        max_work_units: 1_073_741_824,
        max_transcript_bytes: 1_048_576,
        frames: TranscriptFrameLimits {
            max_frame_bytes: 65_536,
            max_frame_capacity_bytes: 131_072,
        },
    }
}

pub(super) fn budget() -> CodecBudget {
    CodecBudget::new(CodecLimits {
        bytes: 67_108_864,
        allocation: 67_108_864,
        work: 1_073_741_824,
    })
}

fn empty_circuit() -> TestResult<Circuit> {
    Ok(Circuit::new(
        CircuitInput {
            dimensions: CircuitDimensions {
                rows: 1,
                public_bits: 0,
                private_bits: 0,
            },
            matrices: [&[&[]], &[&[]], &[&[]]],
        },
        &limits().frontend,
        &mut budget(),
    )?)
}

fn statement(circuit: &Circuit) -> TestResult<Statement<'_>> {
    Ok(Statement::new(
        circuit,
        StatementInput {
            batch_size: 1,
            public_bits: &[],
            batch_identity: BatchIdentity::from(b"pr3-owner".as_slice()),
        },
        &limits().frontend,
        &mut budget(),
    )?)
}

fn request<'a>(
    statement: &'a Statement<'a>,
    limits: &'a SpartanLimits,
) -> SpartanRequest<'a> {
    SpartanRequest {
        statement,
        limits,
        caller_memory: CallerMemory {
            live_bytes: 0,
            retained_bytes: 0,
        },
    }
}

fn zero_proof() -> SpartanProof {
    SpartanProof {
        outer: RoundProof {
            claimed_sum: F::ZERO,
            round_polys: Vec::new(),
            pow_witnesses: Vec::new(),
        },
        triple: [F::ZERO; 3],
        inner: RoundProof {
            claimed_sum: F::ZERO,
            round_polys: vec![vec![F::ZERO; 2]; 8],
            pow_witnesses: Vec::new(),
        },
        witness: F::ZERO,
    }
}

fn transcript() -> TestResult<Transcript> {
    let mut transcript = Transcript::fresh();
    transcript.append_message(
        &TranscriptLabel::from(b"pr3/component-test".as_slice()),
        b"owner-zero-v1",
        128,
    )?;
    Ok(transcript)
}

#[test]
fn scalar_component_fixture_verifies_without_a_witness() -> TestResult {
    let circuit = empty_circuit()?;
    let statement = statement(&circuit)?;
    let limits = limits();
    let request = request(&statement, &limits);
    let proof = zero_proof();
    let mut first = transcript()?;
    let claim = verify_reduction(&proof, &request, &mut first, &mut budget())?;
    assert_eq!(claim.value(), F::ZERO);
    assert_eq!(claim.point().len(), 7);
    let mut second = transcript()?;
    let repeated =
        verify_reduction(&proof, &request, &mut second, &mut budget())?;
    assert_eq!(claim.point(), repeated.point());
    assert_eq!(
        CanSample::<F>::sample(&mut first),
        CanSample::<F>::sample(&mut second)
    );
    Ok(())
}

fn replay_zero_fixture(
    proof: &SpartanProof,
    outer_rounds: usize,
) -> TestResult<(Vec<F>, F)> {
    let mut trace = transcript()?;
    trace.append_message(
        &TranscriptLabel::from(b"outer/tau".as_slice()),
        &[],
        128,
    )?;
    for _ in 0..outer_rounds {
        let _: F = trace.sample();
    }
    trace.append_message(
        &TranscriptLabel::from(b"outer".as_slice()),
        &[],
        128,
    )?;
    let (outer_point, outer_value) = proof.outer.verify(
        &mut trace.borrow_challenger(),
        outer_rounds,
        3,
        0,
    )?;
    assert_eq!(outer_value, F::ZERO);
    trace.append_message(
        &TranscriptLabel::from(b"outer/abc".as_slice()),
        &[0; 48],
        128,
    )?;
    trace.append_message(
        &TranscriptLabel::from(b"inner/rho".as_slice()),
        &[],
        128,
    )?;
    let _: F = trace.sample();
    trace.append_message(
        &TranscriptLabel::from(b"inner".as_slice()),
        &[],
        128,
    )?;
    let (inner_point, inner_value) =
        proof
            .inner
            .verify(&mut trace.borrow_challenger(), 8, 2, 0)?;
    assert_eq!(inner_value, F::ZERO);
    trace.append_message(
        &TranscriptLabel::from(b"witness/eval".as_slice()),
        &[0; 16],
        128,
    )?;
    let mut point = outer_point.as_slice().to_vec();
    point.extend_from_slice(&inner_point.as_slice()[1..]);
    Ok((point, trace.sample()))
}

#[test]
fn zero_fixtures_match_the_explicit_stage_call_map() -> TestResult {
    let circuit = empty_circuit()?;
    let limits = limits();
    for (batch_size, outer_rounds) in [(1, 0), (3, 2)] {
        let statement = Statement::new(
            &circuit,
            StatementInput {
                batch_size,
                public_bits: &[],
                batch_identity: BatchIdentity::from(b"trace-v1".as_slice()),
            },
            &limits.frontend,
            &mut budget(),
        )?;
        let mut proof = zero_proof();
        proof.outer.round_polys = vec![vec![F::ZERO; 3]; outer_rounds];
        let (expected_point, expected_next) =
            replay_zero_fixture(&proof, outer_rounds)?;
        let mut actual = transcript()?;
        let claim = verify_reduction(
            &proof,
            &request(&statement, &limits),
            &mut actual,
            &mut budget(),
        )?;
        assert_eq!(claim.point(), expected_point);
        assert_eq!(CanSample::<F>::sample(&mut actual), expected_next);
    }
    Ok(())
}

#[test]
fn malformed_shapes_reject_before_transcript_observation() -> TestResult {
    let circuit = empty_circuit()?;
    let statement = statement(&circuit)?;
    let limits = limits();
    let request = request(&statement, &limits);
    for (index, part) in [
        SpartanPart::OuterRounds,
        SpartanPart::InnerRounds,
        SpartanPart::RoundWidth,
        SpartanPart::Grinding,
    ]
    .into_iter()
    .enumerate()
    {
        let mut proof = zero_proof();
        match index {
            0 => proof.outer.round_polys.push(vec![F::ZERO; 3]),
            1 => {
                proof.inner.round_polys.pop();
            }
            2 => proof.inner.round_polys[7].push(F::ZERO),
            3 => proof.inner.pow_witnesses.push(F::ZERO),
            _ => return Err("unexpected shape case".into()),
        }
        let mut actual = transcript()?;
        assert!(
            matches!(verify_reduction(&proof, &request, &mut actual, &mut budget()), Err(SpartanError::Count { part: actual, .. }) if actual == part)
        );
        assert_eq!(
            CanSample::<F>::sample(&mut actual),
            CanSample::<F>::sample(&mut transcript()?)
        );
    }
    Ok(())
}

#[test]
fn false_initial_claims_have_stage_specific_errors() -> TestResult {
    let circuit = empty_circuit()?;
    let statement = statement(&circuit)?;
    let limits = limits();
    let request = request(&statement, &limits);
    for stage in [SpartanStage::Outer, SpartanStage::Inner] {
        let mut proof = zero_proof();
        match stage {
            SpartanStage::Outer => proof.outer.claimed_sum = F::ONE,
            SpartanStage::Inner => proof.inner.claimed_sum = F::ONE,
        }
        proof.validate(&request)?;
        assert!(
            matches!(verify_reduction(&proof, &request, &mut transcript()?, &mut budget()), Err(SpartanError::InitialClaim { stage: actual }) if actual == stage)
        );
    }
    Ok(())
}

#[test]
fn scalar_outer_terminal_is_not_skipped() -> TestResult {
    let circuit = empty_circuit()?;
    let statement = statement(&circuit)?;
    let limits = limits();
    let request = request(&statement, &limits);
    let mut proof = zero_proof();
    proof.triple = [F::ONE, F::ONE, F::ZERO];
    proof.validate(&request)?;
    assert!(matches!(
        verify_reduction(&proof, &request, &mut transcript()?, &mut budget()),
        Err(SpartanError::TerminalClaim {
            stage: SpartanStage::Outer
        })
    ));
    Ok(())
}

#[test]
fn well_shaped_inner_polynomial_corruption_reaches_terminal_check() -> TestResult
{
    let circuit = empty_circuit()?;
    let statement = statement(&circuit)?;
    let limits = limits();
    let request = request(&statement, &limits);
    let mut proof = zero_proof();
    proof.inner.round_polys[7][1] = F::ONE;
    proof.validate(&request)?;
    assert!(matches!(
        verify_reduction(&proof, &request, &mut transcript()?, &mut budget()),
        Err(SpartanError::TerminalClaim {
            stage: SpartanStage::Inner
        })
    ));
    Ok(())
}

#[test]
fn zero_matrix_still_hands_off_the_exact_unverified_witness_claim() -> TestResult
{
    let circuit = empty_circuit()?;
    let statement = statement(&circuit)?;
    let limits = limits();
    let request = request(&statement, &limits);
    let mut proof = zero_proof();
    proof.witness = F::interpolation_node(11);
    let claim =
        verify_reduction(&proof, &request, &mut transcript()?, &mut budget())?;
    assert_eq!(claim.value(), proof.witness);
    assert_eq!(claim.point().len(), 7);
    Ok(())
}

#[test]
fn zero_equality_and_selector_factors_do_not_require_division() -> TestResult {
    check_outer(&[F::ZERO], &[F::ONE], [F::ONE, F::ONE, F::ZERO], F::ZERO)?;
    assert!(matches!(
        check_outer(&[F::ZERO], &[F::ONE], [F::ZERO; 3], F::ONE),
        Err(SpartanError::TerminalClaim {
            stage: SpartanStage::Outer
        })
    ));
    let private = [SparseEntry {
        column: 1,
        coefficient: 1,
    }];
    let constant = [SparseEntry {
        column: 0,
        coefficient: 1,
    }];
    let circuit = Circuit::new(
        CircuitInput {
            dimensions: CircuitDimensions {
                rows: 1,
                public_bits: 0,
                private_bits: 1,
            },
            matrices: [&[&private], &[&constant], &[&[]]],
        },
        &limits().frontend,
        &mut budget(),
    )?;
    let statement = statement(&circuit)?;
    let limits = limits();
    let request = request(&statement, &limits);
    let mut wire = [F::ZERO; 8];
    check_inner(
        &request,
        EvaluationPoint {
            batch: &[],
            rows: &[],
            wire: &wire,
        },
        F::ONE,
        F::interpolation_node(9),
        F::ONE,
    )?;
    wire[0] = F::ONE;
    check_inner(
        &request,
        EvaluationPoint {
            batch: &[],
            rows: &[],
            wire: &wire,
        },
        F::ONE,
        F::ZERO,
        F::ZERO,
    )?;
    assert!(matches!(
        check_inner(
            &request,
            EvaluationPoint {
                batch: &[],
                rows: &[],
                wire: &wire
            },
            F::ONE,
            F::ONE,
            F::ZERO
        ),
        Err(SpartanError::TerminalClaim {
            stage: SpartanStage::Inner
        })
    ));
    Ok(())
}

#[test]
fn premature_rho_compensation_does_not_change_the_actual_schedule() -> TestResult
{
    let rho = F::interpolation_node(13);
    let false_triple = [rho, F::ONE, F::ZERO];
    assert_eq!(batch(false_triple, rho), F::ZERO);
    assert!(matches!(
        check_outer(&[], &[], false_triple, F::ZERO),
        Err(SpartanError::TerminalClaim {
            stage: SpartanStage::Outer
        })
    ));
    let limits = limits();
    let mut premature = transcript()?;
    append(Message::Rho, &[], &limits, &mut premature, &mut budget())?;
    let early: F = premature.sample();
    let mut actual = transcript()?;
    append(
        Message::Triple,
        &[early, F::ONE, F::ZERO],
        &limits,
        &mut actual,
        &mut budget(),
    )?;
    append(Message::Rho, &[], &limits, &mut actual, &mut budget())?;
    let late: F = actual.sample();
    assert_ne!(early, late);
    assert_ne!(batch([early, F::ONE, F::ZERO], late), F::ZERO);
    Ok(())
}

#[test]
fn retained_proof_capacity_is_counted_even_when_lengths_are_unchanged()
-> TestResult {
    let circuit = empty_circuit()?;
    let statement = statement(&circuit)?;
    let mut proof = zero_proof();
    let mut limits = limits();
    limits.max_retained_bytes = 0;
    let Err(SpartanError::Limit {
        quantity: SpartanQuantity::RetainedBytes,
        actual: original,
        limit: 0,
    }) = verify_reduction(
        &proof,
        &request(&statement, &limits),
        &mut transcript()?,
        &mut budget(),
    )
    else {
        return Err("missing expected retained-memory bound".into());
    };
    limits.max_retained_bytes = original;
    verify_reduction(
        &proof,
        &request(&statement, &limits),
        &mut transcript()?,
        &mut budget(),
    )?;
    let old_storage = proof.storage()?;
    proof.inner.round_polys[0].reserve(4096);
    proof.validate(&request(&statement, &limits))?;
    let excess = proof.storage()? - old_storage;
    assert!(excess >= 4096 * size_of::<F>());
    let mut actual = transcript()?;
    assert!(matches!(
        verify_reduction(
            &proof,
            &request(&statement, &limits),
            &mut actual,
            &mut budget()
        ),
        Err(SpartanError::Limit {
            quantity: SpartanQuantity::RetainedBytes,
            actual: charged,
            limit,
        }) if charged == original + excess && limit == original
    ));
    assert_eq!(
        CanSample::<F>::sample(&mut actual),
        CanSample::<F>::sample(&mut transcript()?)
    );
    Ok(())
}

#[test]
fn allocation_budget_failure_stays_failed_without_advancing_transcript()
-> TestResult {
    let circuit = empty_circuit()?;
    let statement = statement(&circuit)?;
    let limits = limits();
    let request = request(&statement, &limits);
    let mut shared = CodecBudget::new(CodecLimits {
        bytes: 67_108_864,
        allocation: 0,
        work: 1_073_741_824,
    });
    let mut actual = transcript()?;
    assert!(matches!(
        verify_reduction(&zero_proof(), &request, &mut actual, &mut shared),
        Err(SpartanError::Budget(CodecError::ResourceLimit {
            resource: CodecResource::Allocation,
            ..
        }))
    ));
    assert!(matches!(
        shared.charge(CodecResource::Work, 0),
        Err(CodecError::Failed)
    ));
    assert_eq!(
        CanSample::<F>::sample(&mut actual),
        CanSample::<F>::sample(&mut transcript()?)
    );
    Ok(())
}

fn precharged_budget() -> TestResult<(CodecBudget, CodecLimits)> {
    let mut remaining = CodecLimits {
        bytes: 67_108_864,
        allocation: 134_217_728,
        work: 1_073_741_824,
    };
    let mut shared = CodecBudget::new(CodecLimits {
        bytes: remaining.bytes,
        allocation: remaining.allocation,
        work: remaining.work,
    });
    for (resource, available, used) in [
        (CodecResource::Bytes, &mut remaining.bytes, 3),
        (CodecResource::Allocation, &mut remaining.allocation, 5),
        (CodecResource::Work, &mut remaining.work, 7),
    ] {
        shared.charge(resource, used)?;
        *available = available.checked_sub(used).ok_or("invalid precharge")?;
    }
    Ok((shared, remaining))
}

fn assert_preserved_budget(
    shared: &mut CodecBudget,
    expected: &CodecLimits,
    resource: CodecResource,
) -> TestResult {
    let remaining = match resource {
        CodecResource::Bytes => expected.bytes,
        CodecResource::Allocation => expected.allocation,
        CodecResource::Work => expected.work,
    };
    let requested = remaining.checked_add(1).ok_or("probe overflow")?;
    assert!(matches!(
        shared.charge(resource, requested),
        Err(CodecError::ResourceLimit {
            resource: reported,
            requested: charged,
            remaining: available,
        }) if reported == resource && charged == requested && available == remaining
    ));
    Ok(())
}

fn assert_preserved_transcript(
    actual: &mut Transcript,
    control: &mut Transcript,
    before: usize,
) -> TestResult {
    assert_eq!(actual.allocation_bound(0)?, before);
    assert_eq!(control.allocation_bound(0)?, before);
    for _ in 0..4 {
        assert_eq!(
            CanSample::<F>::sample(actual),
            CanSample::<F>::sample(control)
        );
    }
    Ok(())
}

#[cfg(feature = "prover")]
#[test]
fn foreign_statement_witness_rejects_without_mutating_state() -> TestResult {
    use crate::r1cs::{FrontendError, WitnessBatch};

    let circuit = empty_circuit()?;
    let original = statement(&circuit)?;
    let limits = limits();
    let witness =
        WitnessBatch::new(&original, &[], &limits.frontend, &mut budget())?;
    let mut request = request(&original, &limits);
    let (mut proving_budget, _) = precharged_budget()?;
    let proof = prove_reduction(
        &request,
        &witness,
        &mut transcript()?,
        &mut proving_budget,
    )?;
    let (mut verifying_budget, _) = precharged_budget()?;
    let claim = verify_reduction(
        &proof,
        &request,
        &mut transcript()?,
        &mut verifying_budget,
    )?;
    assert_eq!(claim.value(), F::ZERO);
    assert_eq!(claim.point().len(), 7);

    let other = statement(&circuit)?;
    assert!(!std::ptr::eq(&raw const original, &raw const other));
    assert_eq!(original.shape().original(), other.shape().original());
    assert_eq!(original.shape().dimensions(), other.shape().dimensions());
    request.statement = &other;
    for resource in [
        CodecResource::Bytes,
        CodecResource::Allocation,
        CodecResource::Work,
    ] {
        let (mut shared, remaining) = precharged_budget()?;
        let mut actual = transcript()?;
        let mut control = transcript()?;
        let before = actual.allocation_bound(0)?;
        assert!(matches!(
            prove_reduction(&request, &witness, &mut actual, &mut shared),
            Err(SpartanError::Frontend(FrontendError::WitnessMismatch))
        ));
        assert_preserved_transcript(&mut actual, &mut control, before)?;
        assert_preserved_budget(&mut shared, &remaining, resource)?;
    }
    Ok(())
}

#[test]
fn inconsistent_caller_memory_rejects_without_mutating_state() -> TestResult {
    let circuit = empty_circuit()?;
    let statement = statement(&circuit)?;
    let limits = limits();
    let proof = zero_proof();
    let mut request = request(&statement, &limits);
    request.caller_memory = CallerMemory {
        live_bytes: 7,
        retained_bytes: 7,
    };
    let (mut accepted_budget, _) = precharged_budget()?;
    let claim = verify_reduction(
        &proof,
        &request,
        &mut transcript()?,
        &mut accepted_budget,
    )?;
    assert_eq!(claim.value(), F::ZERO);
    assert_eq!(claim.point().len(), 7);

    request.caller_memory.retained_bytes = 8;
    for resource in [
        CodecResource::Bytes,
        CodecResource::Allocation,
        CodecResource::Work,
    ] {
        let (mut shared, remaining) = precharged_budget()?;
        let mut actual = transcript()?;
        let mut control = transcript()?;
        let before = actual.allocation_bound(0)?;
        assert!(matches!(
            verify_reduction(&proof, &request, &mut actual, &mut shared),
            Err(SpartanError::CallerMemory {
                live: 7,
                retained: 8,
            })
        ));
        assert_preserved_transcript(&mut actual, &mut control, before)?;
        assert_preserved_budget(&mut shared, &remaining, resource)?;
    }
    Ok(())
}

#[cfg(feature = "prover")]
mod live {
    use b_spartan_core::CodecWriter;

    use super::*;
    use crate::r1cs::{FrontendError, WitnessBatch};
    use crate::sumcheck::prove_reduction_with_claim;

    fn copy_circuit() -> TestResult<Circuit> {
        let wires = core::array::from_fn::<_, 3, _>(|column| SparseEntry {
            column,
            coefficient: 1,
        });
        Ok(Circuit::new(
            CircuitInput {
                dimensions: CircuitDimensions {
                    rows: 1,
                    public_bits: 1,
                    private_bits: 1,
                },
                matrices: [&[&wires[2..3]], &[&wires[0..1]], &[&wires[1..2]]],
            },
            &limits().frontend,
            &mut budget(),
        )?)
    }

    fn public_statement<'a>(
        circuit: &'a Circuit,
        public: &'a [u8],
    ) -> TestResult<Statement<'a>> {
        Ok(Statement::new(
            circuit,
            StatementInput {
                batch_size: public.len(),
                public_bits: public,
                batch_identity: BatchIdentity::from(
                    b"live-claim-v1".as_slice(),
                ),
            },
            &limits().frontend,
            &mut budget(),
        )?)
    }

    fn encode(
        proof: &SpartanProof,
        request: &SpartanRequest<'_>,
    ) -> TestResult<Vec<u8>> {
        let mut shared = budget();
        let mut bytes = vec![0; proof.encoded_len(request, &mut shared)?];
        let mut writer = CodecWriter::new(&mut bytes, &mut shared);
        proof.encode_to(&mut writer, request)?;
        writer.finish()?;
        Ok(bytes)
    }

    fn remaining_allocation(shared: &mut CodecBudget) -> TestResult<usize> {
        let Err(CodecError::ResourceLimit {
            resource: CodecResource::Allocation,
            requested: usize::MAX,
            remaining,
        }) = shared.charge(CodecResource::Allocation, usize::MAX)
        else {
            return Err("missing allocation probe error".into());
        };
        Ok(remaining)
    }

    fn with_storage<'a>(
        request: &SpartanRequest<'a>,
        storage: &[usize],
    ) -> TestResult<SpartanRequest<'a>> {
        let additional = storage.iter().try_fold(0_u128, |total, bytes| {
            total
                .checked_add(*bytes as u128)
                .ok_or(SpartanError::Overflow)
        })?;
        let additional = crate::sumcheck::resources::size(additional)? as u128;
        Ok(SpartanRequest {
            statement: request.statement,
            limits: request.limits,
            caller_memory: CallerMemory {
                live_bytes: crate::sumcheck::resources::size(
                    request.caller_memory.live_bytes as u128 + additional,
                )?,
                retained_bytes: crate::sumcheck::resources::size(
                    request.caller_memory.retained_bytes as u128 + additional,
                )?,
            },
        })
    }

    fn live_storage(live: &LiveReduction) -> TestResult<usize> {
        Ok(crate::sumcheck::resources::size(
            live.proof.codec_storage()? as u128
                + live.claim.component_storage()? as u128,
        )?)
    }

    fn assert_same_reduction(
        reused: &LiveReduction,
        fresh: &LiveReduction,
        request: &SpartanRequest<'_>,
    ) -> TestResult {
        let claims = with_storage(
            request,
            &[
                reused.claim.component_storage()?,
                fresh.claim.component_storage()?,
            ],
        )?;
        let reused_request =
            with_storage(&claims, &[fresh.proof.codec_storage()?])?;
        let reused_bytes = encode(&reused.proof, &reused_request)?;
        let fresh_request = with_storage(
            &claims,
            &[reused.proof.codec_storage()?, reused_bytes.capacity()],
        )?;
        assert_eq!(reused_bytes, encode(&fresh.proof, &fresh_request)?);
        assert_eq!(reused.claim.point(), fresh.claim.point());
        assert_eq!(reused.claim.value(), fresh.claim.value());
        Ok(())
    }

    fn assert_scratch_matches_fresh(
        scratch: &mut crate::sumcheck::ReductionScratch,
        request: &SpartanRequest<'_>,
        witness: &WitnessBatch<'_>,
    ) -> TestResult {
        let mut reused_transcript = transcript()?;
        let mut fresh_transcript = transcript()?;
        let reused_request =
            with_storage(request, &[fresh_transcript.allocation_bound(0)?])?;
        let reused = scratch.prove(
            &reused_request,
            witness,
            &mut reused_transcript,
            &mut budget(),
            Vec::new(),
        )?;
        let retained = scratch.storage_bytes()?;
        let fresh_request = with_storage(
            request,
            &[
                live_storage(&reused)?,
                retained,
                reused_transcript.allocation_bound(0)?,
            ],
        )?;
        let fresh = prove_reduction_with_claim(
            &fresh_request,
            witness,
            &mut fresh_transcript,
            &mut budget(),
            Vec::new(),
        )?;
        assert_eq!(
            CanSample::<F>::sample(&mut reused_transcript),
            CanSample::<F>::sample(&mut fresh_transcript)
        );
        let comparisons = with_storage(
            request,
            &[
                retained,
                reused_transcript.allocation_bound(0)?,
                fresh_transcript.allocation_bound(0)?,
            ],
        )?;
        assert_same_reduction(&reused, &fresh, &comparisons)
    }

    fn inner_frame_budget(
        request: &SpartanRequest<'_>,
        witness: &WitnessBatch<'_>,
        scratch: &crate::sumcheck::ReductionScratch,
    ) -> TestResult<CodecBudget> {
        let mut preparation = budget();
        prepare(
            request,
            Operation::Prove {
                witness_bytes: witness.packed().len(),
                scratch: scratch.plan(request.statement.shape())?,
            },
            Output::Claim { point_capacity: 0 },
            &transcript()?,
            &mut preparation,
        )?;
        let charged = 67_108_864 - remaining_allocation(&mut preparation)?;
        Ok(CodecBudget::new(CodecLimits {
            bytes: 67_108_864,
            allocation: charged + 128,
            work: 1_073_741_824,
        }))
    }

    fn assert_live_case(public: &[u8]) -> TestResult {
        let circuit = copy_circuit()?;
        let statement = public_statement(&circuit, public)?;
        let limits = limits();
        let request = request(&statement, &limits);
        let witness = WitnessBatch::new(
            &statement,
            public,
            &limits.frontend,
            &mut budget(),
        )?;
        let mut live = transcript()?;
        let (proof, claim) = prove_reduction_output(
            &request,
            &witness,
            &mut live,
            &mut budget(),
            Some(Vec::new()),
        )?
        .into_parts();
        let claim = claim.ok_or("missing live witness claim")?;
        let mut proof_only = transcript()?;
        let original = prove_reduction(
            &request,
            &witness,
            &mut proof_only,
            &mut budget(),
        )?;
        assert_eq!(encode(&proof, &request)?, encode(&original, &request)?);
        let mut verifier = transcript()?;
        let checked =
            verify_reduction(&proof, &request, &mut verifier, &mut budget())?;
        assert_eq!(claim.point(), checked.point());
        assert_eq!(claim.value(), checked.value());
        let d = statement.shape().dimensions();
        assert_eq!(claim.point().len(), (d.d_t + d.d_y - 1) as usize);
        let (batch, half) = claim.point().split_at(d.d_t as usize);
        let batch_weight = match batch {
            [] => F::ONE,
            [_, second] => F::ONE - *second,
            _ => return Err("unexpected fixed oracle shape".into()),
        };
        let expected = half.iter().fold(batch_weight, |value, &coordinate| {
            value * (F::ONE - coordinate)
        });
        assert_eq!(claim.value(), expected);
        for _ in 0..4 {
            let next: F = live.sample();
            assert_eq!(CanSample::<F>::sample(&mut proof_only), next);
            assert_eq!(CanSample::<F>::sample(&mut verifier), next);
        }
        Ok(())
    }

    #[test]
    fn live_claim_matches_independent_scalar_and_padded_mles() -> TestResult {
        assert_live_case(&[1])?;
        assert_live_case(&[1, 0, 1])
    }

    #[test]
    fn live_zero_matrix_preserves_nonzero_scalar_witness_claim() -> TestResult {
        let limits = limits();
        let circuit = Circuit::new(
            CircuitInput {
                dimensions: CircuitDimensions {
                    rows: 1,
                    public_bits: 1,
                    private_bits: 3,
                },
                matrices: [&[&[]], &[&[]], &[&[]]],
            },
            &limits.frontend,
            &mut budget(),
        )?;
        let statement = public_statement(&circuit, &[1])?;
        let request = request(&statement, &limits);
        let witness = WitnessBatch::new(
            &statement,
            &[5],
            &limits.frontend,
            &mut budget(),
        )?;
        let mut live = transcript()?;
        let (proof, claim) = prove_reduction_with_claim(
            &request,
            &witness,
            &mut live,
            &mut budget(),
            Vec::new(),
        )?
        .into_parts();
        assert_eq!(statement.shape().dimensions().n_p, 0);
        assert!(proof.outer.round_polys.is_empty());
        assert_eq!(proof.triple, [F::ZERO; 3]);
        assert_eq!(proof.inner.claimed_sum, F::ZERO);
        assert_eq!(proof.inner.round_polys.len(), 8);
        assert!(
            proof
                .inner
                .round_polys
                .iter()
                .flatten()
                .all(|&x| x == F::ZERO)
        );
        assert_eq!(claim.point().len(), 7);
        let expected = claim.point()[..5]
            .iter()
            .fold(F::ONE - claim.point()[6], |value, &coordinate| {
                value * (F::ONE - coordinate)
            });
        assert_eq!(claim.value(), expected);
        assert_ne!(claim.value(), F::ZERO);
        let stages = claim.component_stages().ok_or("missing live stages")?;
        assert!(stages.outer().is_empty());
        assert_eq!(claim.point(), &stages.inner()[1..]);
        let mut proof_only = transcript()?;
        let original = prove_reduction(
            &request,
            &witness,
            &mut proof_only,
            &mut budget(),
        )?;
        assert_eq!(encode(&proof, &request)?, encode(&original, &request)?);
        let mut verifier = transcript()?;
        let checked =
            verify_reduction(&proof, &request, &mut verifier, &mut budget())?;
        assert_eq!(claim.point(), checked.point());
        assert_eq!(claim.value(), checked.value());
        let continuation = core::array::from_fn::<F, 4, _>(|_| live.sample());
        assert_eq!(
            core::array::from_fn::<F, 4, _>(|_| proof_only.sample()),
            continuation
        );
        assert_eq!(
            core::array::from_fn::<F, 4, _>(|_| verifier.sample()),
            continuation
        );
        Ok(())
    }

    #[test]
    fn live_claim_work_preflight_rejects_and_fresh_retry_succeeds() -> TestResult
    {
        let circuit = copy_circuit()?;
        let statement = public_statement(&circuit, &[1])?;
        let mut limits = limits();
        let witness = WitnessBatch::new(
            &statement,
            &[1],
            &limits.frontend,
            &mut budget(),
        )?;
        let operation = Operation::Prove {
            witness_bytes: witness.packed().len(),
            scratch: crate::sumcheck::scratch::scalar_fixture_plan(
                statement.shape(),
            ),
        };
        limits.max_work_units = 0;
        let Err(SpartanError::Limit {
            quantity: SpartanQuantity::WorkUnits,
            actual: proof_work,
            limit: 0,
        }) = prepare(
            &request(&statement, &limits),
            operation,
            Output::None,
            &transcript()?,
            &mut budget(),
        )
        else {
            return Err("missing proof-only work bound".into());
        };
        limits.max_work_units = proof_work;
        prepare(
            &request(&statement, &limits),
            operation,
            Output::None,
            &transcript()?,
            &mut budget(),
        )?;
        let mut observed = transcript()?;
        let mut control = transcript()?;
        let before = observed.allocation_bound(0)?;
        let Err(SpartanError::Limit {
            quantity: SpartanQuantity::WorkUnits,
            actual: claim_work,
            limit,
        }) = prove_reduction_with_claim(
            &request(&statement, &limits),
            &witness,
            &mut observed,
            &mut budget(),
            Vec::new(),
        )
        else {
            return Err("missing live-claim work bound".into());
        };
        assert_eq!(limit, proof_work);
        assert!(claim_work > proof_work);
        assert_preserved_transcript(&mut observed, &mut control, before)?;
        limits.max_work_units = claim_work;
        let request = request(&statement, &limits);
        let (proof, claim) = prove_reduction_with_claim(
            &request,
            &witness,
            &mut transcript()?,
            &mut budget(),
            Vec::new(),
        )?
        .into_parts();
        let checked = verify_reduction(
            &proof,
            &request,
            &mut transcript()?,
            &mut budget(),
        )?;
        assert_eq!(claim.point().len(), 7);
        assert_eq!(claim.point(), checked.point());
        assert_eq!(claim.value(), checked.value());
        Ok(())
    }

    #[test]
    fn live_claim_reuses_owned_point_capacity_and_initializes_it() -> TestResult
    {
        let circuit = copy_circuit()?;
        let statement = public_statement(&circuit, &[1, 0, 1])?;
        let limits = limits();
        let request = request(&statement, &limits);
        let witness = WitnessBatch::new(
            &statement,
            &[1, 0, 1],
            &limits.frontend,
            &mut budget(),
        )?;
        let mut fresh_budget = budget();
        let fresh = prove_reduction_with_claim(
            &request,
            &witness,
            &mut transcript()?,
            &mut fresh_budget,
            Vec::new(),
        )?;
        let (_, expected) = fresh.into_parts();
        let point = vec![F::ONE; 16];
        let capacity = point.capacity();
        let address = point.as_ptr();
        let mut reused_budget = budget();
        let reused = prove_reduction_with_claim(
            &request,
            &witness,
            &mut transcript()?,
            &mut reused_budget,
            point,
        )?;
        let (_, claim) = reused.into_parts();
        assert_eq!(claim.point(), expected.point());
        assert_eq!(claim.value(), expected.value());
        assert_eq!(claim.point.as_ptr(), address);
        assert_eq!(claim.point.capacity(), capacity);
        assert!(
            remaining_allocation(&mut reused_budget)?
                > remaining_allocation(&mut fresh_budget)?
        );
        Ok(())
    }

    #[test]
    fn live_claim_retained_capacity_rejects_before_observation() -> TestResult {
        let circuit = copy_circuit()?;
        let statement = public_statement(&circuit, &[1])?;
        let mut limits = limits();
        let witness = WitnessBatch::new(
            &statement,
            &[1],
            &limits.frontend,
            &mut budget(),
        )?;
        limits.max_retained_bytes = 0;
        let Err(SpartanError::Limit {
            quantity: SpartanQuantity::RetainedBytes,
            actual,
            limit: 0,
        }) = prove_reduction_with_claim(
            &request(&statement, &limits),
            &witness,
            &mut transcript()?,
            &mut budget(),
            vec![F::ZERO; 7],
        )
        else {
            return Err("missing retained bound".into());
        };
        limits.max_retained_bytes = actual;
        prove_reduction_with_claim(
            &request(&statement, &limits),
            &witness,
            &mut transcript()?,
            &mut budget(),
            vec![F::ZERO; 7],
        )?;
        let mut observed = transcript()?;
        assert!(matches!(
            prove_reduction_with_claim(
                &request(&statement, &limits),
                &witness,
                &mut observed,
                &mut budget(),
                Vec::with_capacity(14)
            ),
            Err(SpartanError::Limit {
                quantity: SpartanQuantity::RetainedBytes,
                ..
            })
        ));
        assert_eq!(
            CanSample::<F>::sample(&mut observed),
            CanSample::<F>::sample(&mut transcript()?)
        );
        Ok(())
    }

    #[test]
    fn live_claim_allocation_failure_latches_and_fresh_retry_succeeds()
    -> TestResult {
        let circuit = copy_circuit()?;
        let statement = public_statement(&circuit, &[1])?;
        let limits = limits();
        let request = request(&statement, &limits);
        let witness = WitnessBatch::new(
            &statement,
            &[1],
            &limits.frontend,
            &mut budget(),
        )?;
        let mut insufficient = CodecBudget::new(CodecLimits {
            bytes: 1 << 26,
            allocation: 0,
            work: 1 << 30,
        });
        let mut observed = transcript()?;
        assert!(matches!(
            prove_reduction_with_claim(
                &request,
                &witness,
                &mut observed,
                &mut insufficient,
                Vec::new()
            ),
            Err(SpartanError::Budget(CodecError::ResourceLimit {
                resource: CodecResource::Allocation,
                ..
            }))
        ));
        assert!(matches!(
            insufficient.charge(CodecResource::Work, 0),
            Err(CodecError::Failed)
        ));
        assert_eq!(
            CanSample::<F>::sample(&mut observed),
            CanSample::<F>::sample(&mut transcript()?)
        );
        let (_, claim) = prove_reduction_with_claim(
            &request,
            &witness,
            &mut transcript()?,
            &mut budget(),
            Vec::new(),
        )?
        .into_parts();
        assert_eq!(claim.point().len(), 7);
        Ok(())
    }

    #[test]
    fn live_claim_failure_returns_no_claim_and_valid_retry_matches()
    -> TestResult {
        let circuit = copy_circuit()?;
        let statement = public_statement(&circuit, &[1])?;
        let limits = limits();
        let request = request(&statement, &limits);
        let invalid = WitnessBatch::new(
            &statement,
            &[0],
            &limits.frontend,
            &mut budget(),
        )?;
        assert!(matches!(
            prove_reduction_with_claim(
                &request,
                &invalid,
                &mut transcript()?,
                &mut budget(),
                Vec::new()
            ),
            Err(SpartanError::InitialClaim {
                stage: SpartanStage::Outer
            })
        ));
        let other = public_statement(&circuit, &[1])?;
        let foreign =
            WitnessBatch::new(&other, &[1], &limits.frontend, &mut budget())?;
        let mut observed = transcript()?;
        assert!(matches!(
            prove_reduction_with_claim(
                &request,
                &foreign,
                &mut observed,
                &mut budget(),
                Vec::new()
            ),
            Err(SpartanError::Frontend(FrontendError::WitnessMismatch))
        ));
        assert_eq!(
            CanSample::<F>::sample(&mut observed),
            CanSample::<F>::sample(&mut transcript()?)
        );
        assert_live_case(&[1])
    }

    #[test]
    fn live_foreign_witness_precedes_capacity_and_budget_errors() -> TestResult
    {
        let circuit = copy_circuit()?;
        let expected = public_statement(&circuit, &[1])?;
        let other = public_statement(&circuit, &[1])?;
        let limits = limits();
        let request = request(&expected, &limits);
        let foreign =
            WitnessBatch::new(&other, &[1], &limits.frontend, &mut budget())?;
        for resource in [
            CodecResource::Bytes,
            CodecResource::Allocation,
            CodecResource::Work,
        ] {
            let remaining = CodecLimits {
                bytes: 0,
                allocation: 0,
                work: 0,
            };
            let mut shared = CodecBudget::new(CodecLimits {
                bytes: 0,
                allocation: 0,
                work: 0,
            });
            let mut actual = transcript()?;
            let mut control = transcript()?;
            let before = actual.allocation_bound(0)?;
            assert!(matches!(
                prove_reduction_with_claim(
                    &request,
                    &foreign,
                    &mut actual,
                    &mut shared,
                    vec![F::ZERO; 15],
                ),
                Err(SpartanError::Frontend(FrontendError::WitnessMismatch))
            ));
            assert_preserved_transcript(&mut actual, &mut control, before)?;
            assert_preserved_budget(&mut shared, &remaining, resource)?;
        }
        Ok(())
    }

    #[test]
    fn live_caller_memory_precedes_capacity_and_budget_errors() -> TestResult {
        let circuit = copy_circuit()?;
        let statement = public_statement(&circuit, &[1])?;
        let limits = limits();
        let mut request = request(&statement, &limits);
        request.caller_memory = CallerMemory {
            live_bytes: 7,
            retained_bytes: 8,
        };
        let witness = WitnessBatch::new(
            &statement,
            &[1],
            &limits.frontend,
            &mut budget(),
        )?;
        for resource in [
            CodecResource::Bytes,
            CodecResource::Allocation,
            CodecResource::Work,
        ] {
            let remaining = CodecLimits {
                bytes: 0,
                allocation: 0,
                work: 0,
            };
            let mut shared = CodecBudget::new(CodecLimits {
                bytes: 0,
                allocation: 0,
                work: 0,
            });
            let mut actual = transcript()?;
            let mut control = transcript()?;
            let before = actual.allocation_bound(0)?;
            assert!(matches!(
                prove_reduction_with_claim(
                    &request,
                    &witness,
                    &mut actual,
                    &mut shared,
                    vec![F::ZERO; 15],
                ),
                Err(SpartanError::CallerMemory {
                    live: 7,
                    retained: 8,
                })
            ));
            assert_preserved_transcript(&mut actual, &mut control, before)?;
            assert_preserved_budget(&mut shared, &remaining, resource)?;
        }
        Ok(())
    }

    #[test]
    fn scratch_reuse_matches_fresh_and_preserves_an_earlier_proof() -> TestResult
    {
        let circuit = copy_circuit()?;
        let first = public_statement(&circuit, &[1, 0, 1])?;
        let second = public_statement(&circuit, &[0, 1, 0])?;
        let limits = limits();
        let first_witness = WitnessBatch::new(
            &first,
            &[1, 0, 1],
            &limits.frontend,
            &mut budget(),
        )?;
        let second_witness = WitnessBatch::new(
            &second,
            &[0, 1, 0],
            &limits.frontend,
            &mut budget(),
        )?;
        let mut scratch = crate::sumcheck::ReductionScratch::default();
        let first_request = with_storage(
            &request(&first, &limits),
            &[
                size_of::<crate::sumcheck::ReductionScratch>(),
                size_of::<Statement<'_>>(),
                second.public_bits().len(),
                second_witness.packed().len(),
            ],
        )?;
        let second_request = with_storage(
            &request(&second, &limits),
            &[
                size_of::<crate::sumcheck::ReductionScratch>(),
                size_of::<Statement<'_>>(),
                first.public_bits().len(),
                first_witness.packed().len(),
            ],
        )?;
        let (earlier, earlier_claim) = scratch
            .prove(
                &first_request,
                &first_witness,
                &mut transcript()?,
                &mut budget(),
                Vec::new(),
            )?
            .into_parts();
        let retained = scratch.storage_bytes()?;
        assert!(retained >= 16 * (3 * 4 + 2 * 256 + 128));
        let encoding = with_storage(
            &first_request,
            &[retained, earlier_claim.component_storage()?],
        )?;
        let original_bytes = encode(&earlier, &encoding)?;
        let earlier_storage = [
            earlier.codec_storage()?,
            earlier_claim.component_storage()?,
            original_bytes.capacity(),
        ];
        let held = with_storage(&second_request, &earlier_storage)?;
        assert_scratch_matches_fresh(&mut scratch, &held, &second_witness)?;
        assert_eq!(scratch.storage_bytes()?, retained);
        let checking = with_storage(
            &first_request,
            &[
                retained,
                earlier_claim.component_storage()?,
                original_bytes.capacity(),
            ],
        )?;
        let checked = verify_reduction(
            &earlier,
            &checking,
            &mut transcript()?,
            &mut budget(),
        )?;
        assert_eq!(checked.point(), earlier_claim.point());
        assert_eq!(checked.value(), earlier_claim.value());
        let encoding =
            with_storage(&checking, &[checked.component_storage()?])?;
        assert_eq!(encode(&earlier, &encoding)?, original_bytes);
        Ok(())
    }

    #[test]
    fn scratch_outer_failure_recovers_with_a_fresh_attempt() -> TestResult {
        let circuit = copy_circuit()?;
        let statement = public_statement(&circuit, &[1])?;
        let limits = limits();
        let valid = WitnessBatch::new(
            &statement,
            &[1],
            &limits.frontend,
            &mut budget(),
        )?;
        let invalid = WitnessBatch::new(
            &statement,
            &[0],
            &limits.frontend,
            &mut budget(),
        )?;
        let request = with_storage(
            &request(&statement, &limits),
            &[
                size_of::<crate::sumcheck::ReductionScratch>(),
                invalid.packed().len(),
            ],
        )?;
        let mut scratch = crate::sumcheck::ReductionScratch::default();
        scratch.prove(
            &request,
            &valid,
            &mut transcript()?,
            &mut budget(),
            Vec::new(),
        )?;
        let retained = scratch.storage_bytes()?;
        assert!(matches!(
            scratch.prove(
                &request,
                &invalid,
                &mut transcript()?,
                &mut budget(),
                Vec::new()
            ),
            Err(SpartanError::InitialClaim {
                stage: SpartanStage::Outer
            })
        ));
        assert!(scratch.storage_bytes()? <= retained);
        assert_scratch_matches_fresh(&mut scratch, &request, &valid)?;
        assert_eq!(scratch.storage_bytes()?, retained);
        Ok(())
    }

    #[test]
    fn cleared_scratch_is_still_charged_against_current_retained_limits()
    -> TestResult {
        let circuit = copy_circuit()?;
        let statement = public_statement(&circuit, &[1])?;
        let mut limits = limits();
        let valid = WitnessBatch::new(
            &statement,
            &[1],
            &limits.frontend,
            &mut budget(),
        )?;
        let mut scratch = crate::sumcheck::ReductionScratch::default();
        scratch.prove(
            &with_storage(
                &request(&statement, &limits),
                &[size_of::<crate::sumcheck::ReductionScratch>()],
            )?,
            &valid,
            &mut transcript()?,
            &mut budget(),
            Vec::new(),
        )?;
        scratch.clear();
        let retained = scratch.storage_bytes()?;
        limits.max_retained_bytes = retained - 1;
        let mut actual = transcript()?;
        let mut control = transcript()?;
        let failure_request = with_storage(
            &request(&statement, &limits),
            &[
                size_of::<crate::sumcheck::ReductionScratch>(),
                control.allocation_bound(0)?,
            ],
        )?;
        assert!(matches!(
            scratch.prove(&failure_request, &valid, &mut actual, &mut budget(), Vec::new()),
            Err(SpartanError::Limit { quantity: SpartanQuantity::RetainedBytes, actual, .. })
                if actual >= retained
        ));
        assert_eq!(
            CanSample::<F>::sample(&mut actual),
            CanSample::<F>::sample(&mut control)
        );
        assert_eq!(scratch.storage_bytes()?, retained);
        limits.max_retained_bytes = 67_108_864;
        scratch.prove(
            &with_storage(
                &request(&statement, &limits),
                &[
                    size_of::<crate::sumcheck::ReductionScratch>(),
                    actual.allocation_bound(0)?,
                    control.allocation_bound(0)?,
                ],
            )?,
            &valid,
            &mut transcript()?,
            &mut budget(),
            Vec::new(),
        )?;
        Ok(())
    }

    #[test]
    fn scratch_inner_frame_failure_drops_active_tables_and_recovers()
    -> TestResult {
        let circuit = copy_circuit()?;
        let statement = public_statement(&circuit, &[1])?;
        let limits = limits();
        let request = with_storage(
            &request(&statement, &limits),
            &[size_of::<crate::sumcheck::ReductionScratch>()],
        )?;
        let witness = WitnessBatch::new(
            &statement,
            &[1],
            &limits.frontend,
            &mut budget(),
        )?;
        let mut scratch = crate::sumcheck::ReductionScratch::default();
        let (original, _) = scratch
            .prove(
                &request,
                &witness,
                &mut transcript()?,
                &mut budget(),
                Vec::new(),
            )?
            .into_parts();
        let retained = scratch.storage_bytes()?;
        let encoding = with_storage(&request, &[retained])?;
        let original_bytes = encode(&original, &encoding)?;
        let request = with_storage(
            &request,
            &[original.codec_storage()?, original_bytes.capacity()],
        )?;
        let mut limited = inner_frame_budget(&request, &witness, &scratch)?;
        assert!(matches!(
            scratch.prove(
                &request,
                &witness,
                &mut transcript()?,
                &mut limited,
                Vec::new()
            ),
            Err(SpartanError::Transcript(
                b_spartan_core::TranscriptError::Budget(
                    CodecError::ResourceLimit {
                        resource: CodecResource::Allocation,
                        requested: 17,
                        remaining: 0,
                    }
                )
            ))
        ));
        assert_eq!(scratch.storage_bytes()?, 48);
        assert!(matches!(
            limited.charge(CodecResource::Work, 0),
            Err(CodecError::Failed)
        ));
        let (recovered, _) = scratch
            .prove(
                &request,
                &witness,
                &mut transcript()?,
                &mut budget(),
                Vec::new(),
            )?
            .into_parts();
        let encoding = with_storage(&request, &[scratch.storage_bytes()?])?;
        assert_eq!(encode(&recovered, &encoding)?, original_bytes);
        assert_eq!(scratch.storage_bytes()?, retained);
        Ok(())
    }
}
