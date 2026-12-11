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

mod capture {
    include!("recovery/capture.rs");
}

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
        let initial_script_len = probe.script.len();
        let initial_scratch_capacity = scratch.input.capacity();
        let initial = opening_limits();
        let state = scratch.commit_component(
            request(&self.table, &self.geometry, &initial.commitment),
            &mut crate::opening::tests::budget(),
        )?;
        let root = state.root();
        let claim = self.claim()?;
        let request = OpeningRequest {
            caller_memory: crate::CallerMemory {
                live_bytes: 0,
                retained_bytes: 0,
            },
            wire_version: crate::OpeningWireVersion::V1,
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
        let attempt = Attempt {
            root,
            result,
            probe,
            spent,
            continuation,
        };
        capture::record(&capture::Observation {
            control: self,
            limits,
            attempt: &attempt,
            allocation: engine.allocation_snapshot(),
            initial_script_len,
            initial_scratch_capacity,
            final_scratch_capacity: scratch.input.capacity(),
            resource,
            budget_limits: b_spartan_core::CodecLimits {
                bytes: limits.cumulative.bytes,
                allocation: limits.cumulative.allocation,
                work: limits.cumulative.work,
            },
        })?;
        Ok(attempt)
    }

    fn verify(&self, proof: &OpeningProof, root: CommitmentRoot) -> TestResult {
        let limits = opening_limits();
        let claim = self.claim()?;
        let request = OpeningRequest {
            caller_memory: crate::CallerMemory {
                live_bytes: 0,
                retained_bytes: 0,
            },
            wire_version: crate::OpeningWireVersion::V1,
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

    fn check_reuse(
        &self,
        scratch: &mut CommitmentScratch,
        limits: &crate::OpeningLimits,
    ) -> TestResult {
        let recovered = self.open(scratch, limits, None)?;
        let recovered_proof = recovered.result?;
        self.verify(&recovered_proof, recovered.root)?;
        let fresh =
            self.open(&mut CommitmentScratch::default(), limits, None)?;
        let fresh_proof = fresh.result?;
        self.verify(&fresh_proof, fresh.root)?;
        assert_same_proof(&recovered_proof, &fresh_proof)?;
        assert_eq!(recovered.root, fresh.root);
        assert_eq!(recovered.probe.calls, fresh.probe.calls);
        assert_eq!(recovered.probe.samples, fresh.probe.samples);
        assert_eq!(recovered.continuation, fresh.continuation);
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
        changed.check_reuse(&mut scratch, &limits)?;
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
    assert_eq!(attempts, 11);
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
        let state = scratch.commit_component(
            request(&first.table, &first.geometry, &limits.commitment),
            &mut crate::opening::tests::budget(),
        )?;
        let root = if mismatch {
            state.root()
        } else {
            second_control.root
        };
        let selected = if mismatch { &other_shape } else { &first };
        let claim = selected.claim()?;
        let request = OpeningRequest {
            caller_memory: crate::CallerMemory {
                live_bytes: 0,
                retained_bytes: 0,
            },
            wire_version: crate::OpeningWireVersion::V1,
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
        let state = scratch.commit_component(
            request(&control.table, &control.geometry, &limits.commitment),
            &mut crate::opening::tests::budget(),
        )?;
        let claim = control.claim()?;
        let request = OpeningRequest {
            caller_memory: crate::CallerMemory {
                live_bytes: 0,
                retained_bytes: 0,
            },
            wire_version: crate::OpeningWireVersion::V1,
            profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
            geometry: &control.geometry,
            root: state.root(),
            claim: &claim,
            limits: &limits,
        };
        assert!(
            matches!(crate::commitment::open_component(state, &request, &mut engine, &mut crate::opening::tests::budget()), Err(OpeningError::Transcript(PcsTranscriptError::BufferLimit { required, .. })) if required == inherited)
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
        let state = scratch.commit_component(
            request(&control.table, &control.geometry, &limits.commitment),
            &mut crate::opening::tests::budget(),
        )?;
        let selected = Control::new(if public { 9 } else { 10 }, 3)?;
        let claim = selected.claim()?;
        let request = OpeningRequest {
            caller_memory: crate::CallerMemory {
                live_bytes: 0,
                retained_bytes: 0,
            },
            wire_version: crate::OpeningWireVersion::V1,
            profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
            geometry: &control.geometry,
            root: state.root(),
            claim: &claim,
            limits: &limits,
        };
        let mut engine = Transcript::fresh();
        if public {
            assert!(matches!(
                state.open(
                    &request,
                    &mut engine,
                    &mut crate::opening::tests::budget()
                ),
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
fn post_driver_work_failure_drops_unreleased_capacity_and_recovers()
-> TestResult {
    let limits = opening_limits();
    for variables in [0, 9, 17] {
        let first = Control::new(variables, 3)?;
        let changed = Control::new(variables, 5)?;
        let mut scratch = CommitmentScratch::default();
        let accepted = first.open_measured(
            &mut scratch,
            &limits,
            TranscriptProbe::default(),
            Some(CodecResource::Work),
        )?;
        let proof = accepted.result?;
        first.verify(&proof, accepted.root)?;
        let spent = accepted.spent.ok_or("missing work measurement")?;
        let failed_initial_capacity = scratch.input.capacity();
        let state = scratch.commit_component(
            request(&first.table, &first.geometry, &limits.commitment),
            &mut crate::opening::tests::budget(),
        )?;
        let claim = first.claim()?;
        let request = OpeningRequest {
            caller_memory: crate::CallerMemory {
                live_bytes: 0,
                retained_bytes: 0,
            },
            wire_version: crate::OpeningWireVersion::V1,
            profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
            geometry: &first.geometry,
            root: state.root(),
            claim: &claim,
            limits: &limits,
        };
        let mut engine = Transcript::fresh();
        let work_limit = spent.checked_sub(1).ok_or("missing charged work")?;
        let mut budget = CodecBudget::new(b_spartan_core::CodecLimits {
            bytes: usize::MAX,
            allocation: usize::MAX,
            work: work_limit,
        });
        let final_work = crate::opening::resource::shape_work(&first.geometry);
        let (result, probe) = {
            let mut transcript = PcsTranscript::new(
                &mut engine,
                &mut budget,
                &limits.transcript,
            )?;
            let result = state.open_inner(&request, &mut transcript);
            assert!(matches!(
                &result,
                Err(OpeningError::Transcript(PcsTranscriptError::Budget(
                    CodecError::ResourceLimit {
                        resource: CodecResource::Work,
                        requested,
                        remaining,
                    }
                ))) if *requested == final_work && *remaining == final_work - 1
            ));
            assert_eq!(transcript.probe.calls, accepted.probe.calls);
            assert_eq!(transcript.probe.samples, accepted.probe.samples);
            (result, transcript.probe)
        };
        assert!(scratch.input.is_empty());
        assert_eq!(input_capacity(&scratch), 0);
        assert!(matches!(
            budget.charge(CodecResource::Work, 0),
            Err(CodecError::Failed)
        ));
        let continuation = p3_challenger::CanSample::sample(&mut engine);
        assert_eq!(
            continuation,
            accepted
                .continuation
                .ok_or("missing control continuation")?,
        );
        capture::record(&capture::Observation {
            control: &first,
            limits: &limits,
            attempt: &Attempt {
                root: request.root,
                result,
                probe,
                spent: None,
                continuation: Some(continuation),
            },
            allocation: engine.allocation_snapshot(),
            initial_script_len: 0,
            initial_scratch_capacity: failed_initial_capacity,
            final_scratch_capacity: scratch.input.capacity(),
            resource: Some(CodecResource::Work),
            budget_limits: b_spartan_core::CodecLimits {
                bytes: usize::MAX,
                allocation: usize::MAX,
                work: work_limit,
            },
        })?;
        changed.check_reuse(&mut scratch, &limits)?;
        first.verify(&proof, accepted.root)?;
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
        let mut fault = exhaustion_script(&accepted.probe, occurrence)?;
        let failed = control.open_measured(
            &mut scratch,
            &limits,
            TranscriptProbe {
                script: std::mem::take(&mut fault.script),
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
        fault.assert_exhausted(&failed.probe, &accepted.probe);
        assert_eq!(failed.continuation, None);
        assert!(scratch.input.is_empty());
        assert!(input_capacity(&scratch) >= control.table.len());
        changed.check_reuse(&mut scratch, &limits)?;
        control.verify(&accepted_proof, accepted.root)?;
    }
    Ok(())
}

#[test]
fn opening_tree_work_exhaustion_consumes_state_before_callbacks_and_recovers()
-> TestResult {
    let limits = opening_limits();
    let first = Control::new(0, 3)?;
    let changed = Control::new(0, 5)?;
    let mut scratch = CommitmentScratch::default();
    let accepted = first.open(&mut scratch, &limits, None)?;
    first.verify(&accepted.result?, accepted.root)?;
    let state = scratch.commit_component(
        request(&first.table, &first.geometry, &limits.commitment),
        &mut crate::opening::tests::budget(),
    )?;
    let claim = first.claim()?;
    let request = OpeningRequest {
        caller_memory: crate::CallerMemory {
            live_bytes: first.table.capacity() * 16,
            retained_bytes: 0,
        },
        wire_version: crate::OpeningWireVersion::V1,
        profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
        geometry: &first.geometry,
        root: state.root(),
        claim: &claim,
        limits: &limits,
    };
    let mut engine = Transcript::fresh();
    let mut budget = CodecBudget::new(b_spartan_core::CodecLimits {
        bytes: usize::MAX,
        allocation: usize::MAX,
        work: crate::opening::resource::REQUEST_WORK,
    });
    {
        let mut transcript =
            PcsTranscript::new(&mut engine, &mut budget, &limits.transcript)?;
        assert!(matches!(
            state.open_inner(&request, &mut transcript),
            Err(OpeningError::Codec(CodecError::ResourceLimit {
                resource: CodecResource::Work,
                requested: 512,
                remaining: 0,
            }))
        ));
        assert!(transcript.probe.calls.is_empty());
    }
    assert_eq!(input_capacity(&scratch), 0);
    assert!(matches!(
        budget.charge(CodecResource::Work, 0),
        Err(CodecError::Failed)
    ));
    assert_eq!(
        p3_challenger::CanSample::<BinaryField128>::sample(&mut engine),
        p3_challenger::CanSample::<BinaryField128>::sample(
            &mut Transcript::fresh()
        ),
    );
    changed.check_reuse(&mut scratch, &limits)?;
    Ok(())
}
