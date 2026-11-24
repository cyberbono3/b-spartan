use b_spartan_core::{BinaryField128 as F, CodecBudget, Transcript};
use p3_challenger::CanSample;
use p3_field::PrimeCharacteristicRing;
use p3_multilinear_util::point::Point;

#[cfg(feature = "prover")]
use p3_sumcheck::generic_degree::{RoundPolyInterpolator, RoundProver};

use super::resources::{Operation, buffer, prepare};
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
    outgoing(rt, &ry.as_slice()[1..], proof.witness)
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
    use super::algebra::{InnerState, OuterState};
    use super::tables::{InnerTables, MatrixProducts};

    if !std::ptr::eq(witness.statement(), request.statement) {
        return Err(crate::r1cs::FrontendError::WitnessMismatch.into());
    }
    prepare(
        request,
        Operation::Prove {
            witness_bytes: witness.packed().len(),
        },
        transcript,
        budget,
    )?;
    let d = request.statement.shape().dimensions();
    let products = MatrixProducts::new(request.statement, witness)?;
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
    drop(state);
    append(Message::Rho, &[], request.limits, transcript, budget)?;
    let rho = transcript.sample();
    let expected = batch(triple, rho);
    let (rt, rx) = r.as_slice().split_at(d.d_t as usize);
    let tables = InnerTables::new(request.statement, witness, rt, rx, rho)?;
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
    Ok(SpartanProof {
        outer,
        triple,
        inner,
        witness,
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
) -> Result<WitnessClaim, SpartanError> {
    let count =
        super::resources::size(batch.len() as u128 + half.len() as u128)?;
    let mut point = buffer(count)?;
    point.extend_from_slice(batch);
    point.extend_from_slice(half);
    Ok(WitnessClaim { point, value })
}

#[cfg(test)]
mod tests {
    use b_spartan_core::{
        CodecError, CodecLimits, CodecResource, LayoutLimits,
        TranscriptFrameLimits, TranscriptLabel,
    };
    use b_spartan_pcs::CallerMemory;
    use p3_field::Field;

    use super::*;
    use crate::r1cs::{
        BatchIdentity, Circuit, CircuitDimensions, CircuitInput,
        FrontendLimits, SparseEntry, Statement, StatementInput,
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
        let claim =
            verify_reduction(&proof, &request, &mut first, &mut budget())?;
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
            verify_reduction(
                &proof,
                &request,
                &mut transcript()?,
                &mut budget()
            ),
            Err(SpartanError::TerminalClaim {
                stage: SpartanStage::Outer
            })
        ));
        Ok(())
    }

    #[test]
    fn well_shaped_inner_polynomial_corruption_reaches_terminal_check()
    -> TestResult {
        let circuit = empty_circuit()?;
        let statement = statement(&circuit)?;
        let limits = limits();
        let request = request(&statement, &limits);
        let mut proof = zero_proof();
        proof.inner.round_polys[7][1] = F::ONE;
        proof.validate(&request)?;
        assert!(matches!(
            verify_reduction(
                &proof,
                &request,
                &mut transcript()?,
                &mut budget()
            ),
            Err(SpartanError::TerminalClaim {
                stage: SpartanStage::Inner
            })
        ));
        Ok(())
    }

    #[test]
    fn zero_matrix_still_hands_off_the_exact_unverified_witness_claim()
    -> TestResult {
        let circuit = empty_circuit()?;
        let statement = statement(&circuit)?;
        let limits = limits();
        let request = request(&statement, &limits);
        let mut proof = zero_proof();
        proof.witness = F::interpolation_node(11);
        let claim = verify_reduction(
            &proof,
            &request,
            &mut transcript()?,
            &mut budget(),
        )?;
        assert_eq!(claim.value(), proof.witness);
        assert_eq!(claim.point().len(), 7);
        Ok(())
    }

    #[test]
    fn zero_equality_and_selector_factors_do_not_require_division() -> TestResult
    {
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
    fn premature_rho_compensation_does_not_change_the_actual_schedule()
    -> TestResult {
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
}
