use b_spartan_core::{
    CodecError, CodecResource, PackedClaim, PackedShape, Transcript,
    TranscriptLabel,
};
use p3_multilinear_util::point::PointView;

use super::*;
use crate::opening::tests::continuation::exhaustion_script;
use crate::opening::tests::{
    assert_same_proof, callback_fault_cases, cumulative_cap,
    limits as opening_limits, shape, spent_budget,
};
use crate::transcript::{PcsTranscriptError, TranscriptCall, TranscriptProbe};

struct Control {
    table: Vec<BinaryField128>,
    point: Vec<BinaryField128>,
    shape: PackedShape,
    geometry: CandidateGeometry,
}

struct Attempt {
    root: CommitmentRoot,
    result: Result<OpeningProof, OpeningError>,
    probe: TranscriptProbe,
    spent: Option<usize>,
    continuation: Option<BinaryField128>,
}

impl Control {
    fn new(variables: u32, constant: u128) -> TestResult<Self> {
        let limits = opening_limits();
        let table = vec![BinaryField128::from_repr(constant); 1 << variables];
        Ok(Self {
            geometry: CandidateGeometry::new(
                table.len(),
                &limits.commitment.geometry,
            )?,
            table,
            point: vec![BinaryField128::from_repr(7); variables as usize],
            shape: shape(variables)?,
        })
    }

    fn claim(&self) -> TestResult<PackedClaim<'_>> {
        Ok(PackedClaim::new(
            PointView::new(self.point.as_slice()),
            self.table[0],
            &self.shape,
        )?)
    }

    fn open(
        &self,
        scratch: &mut CommitmentScratch,
        limits: &crate::OpeningLimits,
        failure: Option<(TranscriptCall, usize)>,
    ) -> TestResult<Attempt> {
        self.open_measured(
            scratch,
            limits,
            TranscriptProbe {
                failure,
                ..TranscriptProbe::default()
            },
            None,
        )
    }

    fn open_measured(
        &self,
        scratch: &mut CommitmentScratch,
        limits: &crate::OpeningLimits,
        probe: TranscriptProbe,
        resource: Option<CodecResource>,
    ) -> TestResult<Attempt> {
        let initial = opening_limits();
        let state = scratch.commit_component(request(
            &self.table,
            &self.geometry,
            &initial.commitment,
        ))?;
        let root = state.root();
        let claim = self.claim()?;
        let request = OpeningRequest {
            profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
            geometry: &self.geometry,
            root,
            claim: &claim,
            limits,
        };
        let mut engine = Transcript::fresh();
        let mut budget = limits.budget();
        let mut transcript =
            PcsTranscript::new(&mut engine, &mut budget, &limits.transcript)?;
        transcript.probe = probe;
        let result = state.open_inner(&request, &mut transcript);
        let probe = transcript.probe;
        let spent = resource
            .map(|resource| spent_budget(&mut budget, resource))
            .transpose()?;
        let continuation = result
            .is_ok()
            .then(|| p3_challenger::CanSample::sample(&mut engine));
        Ok(Attempt {
            root,
            result,
            probe,
            spent,
            continuation,
        })
    }

    fn verify(&self, proof: &OpeningProof, root: CommitmentRoot) -> TestResult {
        let limits = opening_limits();
        let claim = self.claim()?;
        let request = OpeningRequest {
            profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
            geometry: &self.geometry,
            root,
            claim: &claim,
            limits: &limits,
        };
        crate::opening::tests::verify_control(
            proof,
            &request,
            &mut Transcript::fresh(),
        )?;
        Ok(())
    }
}

#[test]
fn consuming_open_returns_only_released_unique_capacity_and_recovers()
-> TestResult {
    let limits = opening_limits();
    for variables in [0, 8, 9, 17] {
        let first = Control::new(variables, 3)?;
        let changed = Control::new(variables, 5)?;
        let mut scratch = CommitmentScratch::default();
        let accepted = first.open(&mut scratch, &limits, None)?;
        let proof = accepted.result?;
        first.verify(&proof, accepted.root)?;
        let capacity = input_capacity(&scratch);
        if variables <= 8 {
            assert_eq!(capacity, 0);
        } else {
            assert!(capacity >= first.table.len());
        }
        let invalid = changed.open(
            &mut scratch,
            &limits,
            Some((TranscriptCall::Terminal, 1)),
        )?;
        assert!(matches!(
            invalid.result,
            Err(OpeningError::Transcript(
                PcsTranscriptError::Injected { .. }
            ))
        ));
        assert!(scratch.input.is_empty());
        let recovered = changed.open(&mut scratch, &limits, None)?;
        let recovered_proof = recovered.result?;
        changed.verify(&recovered_proof, recovered.root)?;
        let fresh =
            changed.open(&mut CommitmentScratch::default(), &limits, None)?;
        let fresh_proof = fresh.result?;
        changed.verify(&fresh_proof, fresh.root)?;
        assert_same_proof(&recovered_proof, &fresh_proof)?;
        assert_eq!(recovered.root, fresh.root);
        assert_eq!(recovered.probe.calls, fresh.probe.calls);
        assert_eq!(recovered.continuation, fresh.continuation);
        first.verify(&proof, accepted.root)?;
    }
    Ok(())
}

#[test]
fn every_used_open_callback_family_aborts_at_first_and_last_calls() -> TestResult
{
    let control = Control::new(9, 5)?;
    let limits = opening_limits();
    let accepted =
        control.open(&mut CommitmentScratch::default(), &limits, None)?;
    control.verify(&accepted.result?, accepted.root)?;
    let mut attempts = 0;
    for fault in callback_fault_cases(&accepted.probe.calls)? {
        let attempt = control.open(
            &mut CommitmentScratch::default(),
            &limits,
            Some((fault.family, fault.occurrence)),
        )?;
        assert_eq!(attempt.probe.calls, accepted.probe.calls[..fault.ordinal]);
        assert!(
            matches!(attempt.result, Err(OpeningError::Transcript(PcsTranscriptError::Injected { ordinal })) if ordinal == fault.ordinal)
        );
        attempts += 1;
    }
    assert_eq!(attempts, 14);
    Ok(())
}

#[test]
fn open_checks_current_limits_before_transcript_or_proof_work() -> TestResult {
    let control = Control::new(9, 3)?;
    let accepted = control.open(
        &mut CommitmentScratch::default(),
        &opening_limits(),
        None,
    )?;
    control.verify(&accepted.result?, accepted.root)?;
    for quantity in [
        CommitmentQuantity::PeakBytes,
        CommitmentQuantity::RetainedBytes,
        CommitmentQuantity::WorkUnits,
    ] {
        let mut limits = opening_limits();
        match quantity {
            CommitmentQuantity::PeakBytes => {
                limits.commitment.max_peak_bytes = 0;
            }
            CommitmentQuantity::RetainedBytes => {
                limits.commitment.max_retained_bytes = 0;
            }
            CommitmentQuantity::WorkUnits => {
                limits.commitment.max_work_units = 0;
            }
        }
        let attempt =
            control.open(&mut CommitmentScratch::default(), &limits, None)?;
        assert!(attempt.probe.calls.is_empty());
        assert!(
            matches!(attempt.result, Err(OpeningError::Commitment(CommitmentError::LimitExceeded { quantity: actual, .. })) if actual == quantity)
        );
    }
    let mut limits = opening_limits();
    limits.cumulative.allocation = 0;
    let attempt =
        control.open(&mut CommitmentScratch::default(), &limits, None)?;
    assert!(attempt.probe.calls.is_empty());
    assert!(matches!(
        attempt.result,
        Err(OpeningError::Transcript(PcsTranscriptError::Budget(
            CodecError::ResourceLimit {
                resource: CodecResource::Allocation,
                ..
            }
        )))
    ));
    Ok(())
}

#[test]
fn retained_root_and_context_mismatch_consume_before_callbacks() -> TestResult {
    let first = Control::new(9, 3)?;
    let second = Control::new(9, 5)?;
    let other_shape = Control::new(10, 3)?;
    let limits = opening_limits();
    let second_control =
        second.open(&mut CommitmentScratch::default(), &limits, None)?;
    second.verify(&second_control.result?, second_control.root)?;
    let other_control =
        other_shape.open(&mut CommitmentScratch::default(), &limits, None)?;
    other_shape.verify(&other_control.result?, other_control.root)?;
    for mismatch in [false, true] {
        let mut scratch = CommitmentScratch::default();
        let state = scratch.commit_component(request(
            &first.table,
            &first.geometry,
            &limits.commitment,
        ))?;
        let root = if mismatch {
            state.root()
        } else {
            second_control.root
        };
        let selected = if mismatch { &other_shape } else { &first };
        let claim = selected.claim()?;
        let request = OpeningRequest {
            profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
            geometry: &selected.geometry,
            root,
            claim: &claim,
            limits: &limits,
        };
        let mut engine = Transcript::fresh();
        let mut budget = limits.budget();
        let mut transcript =
            PcsTranscript::new(&mut engine, &mut budget, &limits.transcript)?;
        let result = state.open_inner(&request, &mut transcript);
        if mismatch {
            assert!(matches!(
                result,
                Err(OpeningError::Commitment(CommitmentError::ContextMismatch))
            ));
        } else {
            assert!(matches!(result, Err(OpeningError::StateRoot)));
        }
        assert!(transcript.probe.calls.is_empty());
        assert_eq!(input_capacity(&scratch), 0);
    }
    Ok(())
}

#[test]
fn inherited_transcript_capacity_is_checked_before_opening_after_flush()
-> TestResult {
    let control = Control::new(9, 0)?;
    let mut limits = opening_limits();
    for flush in [false, true] {
        let mut engine = Transcript::fresh();
        engine.append_message(
            &TranscriptLabel::from(b"prior".as_slice()),
            &vec![7; 32768],
            65536,
        )?;
        if flush {
            let _: BinaryField128 =
                p3_challenger::CanSample::sample(&mut engine);
        }
        let inherited = engine.allocation_bound(0)?;
        limits.transcript.max_buffer_bytes = inherited - 1;
        let mut scratch = CommitmentScratch::default();
        let state = scratch.commit_component(request(
            &control.table,
            &control.geometry,
            &limits.commitment,
        ))?;
        let claim = control.claim()?;
        let request = OpeningRequest {
            profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
            geometry: &control.geometry,
            root: state.root(),
            claim: &claim,
            limits: &limits,
        };
        assert!(
            matches!(state.open_component(&request, &mut engine), Err(OpeningError::Transcript(PcsTranscriptError::BufferLimit { required, .. })) if required == inherited)
        );
        assert_eq!(input_capacity(&scratch), 0);
    }
    Ok(())
}

#[test]
fn consuming_open_revalidates_claim_dimension_and_public_admission()
-> TestResult {
    let control = Control::new(9, 3)?;
    let limits = opening_limits();
    for public in [false, true] {
        let mut scratch = CommitmentScratch::default();
        let state = scratch.commit_component(request(
            &control.table,
            &control.geometry,
            &limits.commitment,
        ))?;
        let selected = Control::new(if public { 9 } else { 10 }, 3)?;
        let claim = selected.claim()?;
        let request = OpeningRequest {
            profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
            geometry: &control.geometry,
            root: state.root(),
            claim: &claim,
            limits: &limits,
        };
        let mut engine = Transcript::fresh();
        if public {
            assert!(matches!(
                state.open(&request, &mut engine),
                Err(OpeningError::Admission(
                    AdmissionError::UnapprovedProfile { .. }
                ))
            ));
        } else {
            let mut budget = limits.budget();
            let mut transcript = PcsTranscript::new(
                &mut engine,
                &mut budget,
                &limits.transcript,
            )?;
            assert!(matches!(
                state.open_inner(&request, &mut transcript),
                Err(OpeningError::PointLength {
                    expected: 9,
                    actual: 10
                })
            ));
            assert!(transcript.probe.calls.is_empty());
        }
        assert_eq!(input_capacity(&scratch), 0);
    }
    Ok(())
}

fn cap(
    limits: &mut crate::OpeningLimits,
    quantity: CommitmentQuantity,
    value: usize,
) {
    match quantity {
        CommitmentQuantity::PeakBytes => {
            limits.commitment.max_peak_bytes = value;
        }
        CommitmentQuantity::RetainedBytes => {
            limits.commitment.max_retained_bytes = value;
        }
        CommitmentQuantity::WorkUnits => {
            limits.commitment.max_work_units = value;
        }
    }
}

fn rejected_cap(
    attempt: &Attempt,
    quantity: CommitmentQuantity,
) -> TestResult<usize> {
    assert!(attempt.probe.calls.is_empty());
    match &attempt.result {
        Err(OpeningError::Commitment(CommitmentError::LimitExceeded {
            quantity: actual,
            actual: required,
            ..
        })) if *actual == quantity => Ok(*required),
        _ => Err("expected the selected current resource cap".into()),
    }
}

#[test]
fn open_exact_caps_charge_retained_capacity_before_callbacks() -> TestResult {
    let control = Control::new(9, 3)?;
    for quantity in [
        CommitmentQuantity::PeakBytes,
        CommitmentQuantity::RetainedBytes,
        CommitmentQuantity::WorkUnits,
    ] {
        let mut limits = opening_limits();
        cap(&mut limits, quantity, 0);
        let mut scratch = CommitmentScratch::default();
        scratch.input.try_reserve_exact(4096)?;
        let first = control.open(&mut scratch, &limits, None)?;
        let mut required = rejected_cap(&first, quantity)?;
        if quantity == CommitmentQuantity::WorkUnits {
            cap(&mut limits, quantity, required);
            scratch.input.try_reserve_exact(4096)?;
            required = rejected_cap(
                &control.open(&mut scratch, &limits, None)?,
                quantity,
            )?;
        }
        cap(&mut limits, quantity, required);
        scratch.input.try_reserve_exact(4096)?;
        let accepted = control.open(&mut scratch, &limits, None)?;
        control.verify(&accepted.result?, accepted.root)?;
        assert!(input_capacity(&scratch) >= 4096);
        cap(&mut limits, quantity, required - 1);
        assert_eq!(
            rejected_cap(
                &control.open(&mut scratch, &limits, None)?,
                quantity
            )?,
            required
        );
        assert_eq!(input_capacity(&scratch), 0);
    }
    Ok(())
}

#[test]
fn consuming_open_enforces_exact_cumulative_budgets() -> TestResult {
    let control = Control::new(9, 3)?;
    for resource in [
        CodecResource::Bytes,
        CodecResource::Allocation,
        CodecResource::Work,
    ] {
        let mut limits = opening_limits();
        let measured = control.open_measured(
            &mut CommitmentScratch::default(),
            &limits,
            TranscriptProbe::default(),
            Some(resource),
        )?;
        control.verify(&measured.result?, measured.root)?;
        let spent = measured.spent.ok_or("missing budget measurement")?;
        *cumulative_cap(&mut limits, resource) = spent;
        let exact =
            control.open(&mut CommitmentScratch::default(), &limits, None)?;
        control.verify(&exact.result?, exact.root)?;
        assert_eq!(exact.continuation, measured.continuation);
        *cumulative_cap(&mut limits, resource) -= 1;
        let rejected =
            control.open(&mut CommitmentScratch::default(), &limits, None)?;
        assert!(
            matches!(rejected.result, Err(OpeningError::Transcript(PcsTranscriptError::Budget(CodecError::ResourceLimit { resource: actual, .. }))) if actual == resource)
        );
        assert_eq!(rejected.continuation, None);
        assert_eq!(
            rejected.probe.calls,
            exact.probe.calls[..rejected.probe.calls.len()]
        );
    }
    Ok(())
}

#[test]
fn s4_consuming_query_exhaustion_recovers() -> TestResult {
    let limits = opening_limits();
    let control = Control::new(9, 3)?;
    let changed = Control::new(9, 5)?;
    let mut scratch = CommitmentScratch::default();
    let accepted = control.open(&mut scratch, &limits, None)?;
    let accepted_proof = accepted.result?;
    control.verify(&accepted_proof, accepted.root)?;
    for occurrence in [1, control.geometry.levels().len()] {
        let fault = exhaustion_script(&accepted.probe, occurrence)?;
        let failed = control.open_measured(
            &mut scratch,
            &limits,
            TranscriptProbe {
                script: fault.script,
                ..TranscriptProbe::default()
            },
            None,
        )?;
        assert!(matches!(
            failed.result,
            Err(OpeningError::Transcript(
                PcsTranscriptError::QueryExhausted {
                    requested: 160,
                    found: 1,
                    draws: 4096,
                }
            ))
        ));
        assert_eq!(
            failed.probe.calls[..fault.prefix_calls],
            accepted.probe.calls[..fault.prefix_calls]
        );
        assert_eq!(failed.probe.calls.len(), fault.prefix_calls + 4096);
        assert!(
            failed.probe.calls[fault.prefix_calls..]
                .iter()
                .all(|&call| call == TranscriptCall::Challenge)
        );
        assert_eq!(
            failed.probe.samples[..fault.prefix_draws],
            accepted.probe.samples[..fault.prefix_draws]
        );
        assert_eq!(failed.probe.samples.len(), fault.prefix_draws + 4096);
        assert!(failed.probe.script.is_empty());
        assert_eq!(failed.continuation, None);
        assert!(scratch.input.is_empty());
        assert!(input_capacity(&scratch) >= control.table.len());
        let recovered = changed.open(&mut scratch, &limits, None)?;
        let recovered_proof = recovered.result?;
        changed.verify(&recovered_proof, recovered.root)?;
        let fresh =
            changed.open(&mut CommitmentScratch::default(), &limits, None)?;
        let fresh_proof = fresh.result?;
        changed.verify(&fresh_proof, fresh.root)?;
        assert_same_proof(&recovered_proof, &fresh_proof)?;
        assert_eq!(recovered.root, fresh.root);
        assert_eq!(recovered.probe.samples, fresh.probe.samples);
        assert_eq!(recovered.continuation, fresh.continuation);
        control.verify(&accepted_proof, accepted.root)?;
    }
    Ok(())
}
