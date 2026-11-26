mod support;

use b_spartan_core::{
    CodecBudget, CodecError, CodecLimits, CodecResource, CodecWriter,
    Transcript,
};
use b_spartan_pcs::{
    AdmissionError, CallerMemory, CandidateGeometry, CommitmentError,
    CommitmentRequest, CommitmentRoot, CommitmentScratch, OpeningError,
    PcsProfile, component,
};
use p3_challenger::CanSample;
use support::{
    ONE_ROOT, TestResult, ZERO_ROOT, budget, claim, decode, field, limits,
    request, scalar_bytes, scalar_root,
};

#[test]
fn real_scalar_openings_roundtrip_and_preserve_transcript_continuation()
-> TestResult {
    let limits = limits();
    let geometry = CandidateGeometry::new(1, &limits.commitment.geometry)?;
    let mut scratch = CommitmentScratch::default();
    for (value, expected_root) in
        [(0_u128, ZERO_ROOT), (1, ONE_ROOT), (0, ZERO_ROOT)]
    {
        assert_eq!(scalar_root(value.to_le_bytes()), expected_root);
        let table = [field(value)];
        let mut prover_budget = budget();
        let state = component::commit(
            &mut scratch,
            CommitmentRequest {
                caller_memory: CallerMemory {
                    live_bytes: 32_768,
                    retained_bytes: 0,
                },
                profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
                geometry: &geometry,
                table: &table,
                limits: &limits.commitment,
            },
            &mut prover_budget,
        )?;
        assert_eq!(state.root(), CommitmentRoot::from(expected_root));
        let claim = claim(&[], value)?;
        let mut request = request(&geometry, &claim, &limits);
        request.root = state.root();
        let mut prover_transcript = Transcript::fresh();
        let proof = component::open(
            state,
            &request,
            &mut prover_transcript,
            &mut prover_budget,
        )?;
        request.caller_memory.retained_bytes = 16;
        let mut encoded = [0; 32];
        let mut writer = CodecWriter::new(&mut encoded, &mut prover_budget);
        component::encode_into(
            &proof,
            &request,
            &prover_transcript.allocation_snapshot(),
            &mut writer,
        )?;
        writer.finish()?;
        assert_eq!(encoded, scalar_bytes(value));
        drop(proof);
        request.caller_memory.retained_bytes = 16;
        let mut verifier_transcript = Transcript::fresh();
        let mut verifier_budget = budget();
        let decoded = decode(
            &encoded,
            &request,
            &verifier_transcript,
            &mut verifier_budget,
        )?;
        component::verify(
            &decoded,
            &request,
            &mut verifier_transcript,
            &mut verifier_budget,
        )?;
        let prover_next: b_spartan_core::BinaryField128 =
            prover_transcript.sample();
        let verifier_next: b_spartan_core::BinaryField128 =
            verifier_transcript.sample();
        assert_eq!(prover_next, verifier_next);
    }
    Ok(())
}

#[test]
fn shared_failed_attempt_does_not_restart_when_consuming_a_real_state()
-> TestResult {
    let limits = limits();
    let geometry = CandidateGeometry::new(1, &limits.commitment.geometry)?;
    let table = [field(0)];
    let mut scratch = CommitmentScratch::default();
    let mut shared = budget();
    let state = component::commit(
        &mut scratch,
        CommitmentRequest {
            caller_memory: CallerMemory {
                live_bytes: 32_768,
                retained_bytes: 0,
            },
            profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
            geometry: &geometry,
            table: &table,
            limits: &limits.commitment,
        },
        &mut shared,
    )?;
    assert!(matches!(
        shared.charge(CodecResource::Bytes, (1 << 20) + 1),
        Err(CodecError::ResourceLimit {
            resource: CodecResource::Bytes,
            ..
        })
    ));
    let claim = claim(&[], 0)?;
    let request = request(&geometry, &claim, &limits);
    let mut transcript = Transcript::fresh();
    assert!(matches!(
        component::open(state, &request, &mut transcript, &mut shared),
        Err(OpeningError::Codec(CodecError::Failed))
    ));
    let actual: b_spartan_core::BinaryField128 = transcript.sample();
    let expected: b_spartan_core::BinaryField128 = Transcript::fresh().sample();
    assert_eq!(actual, expected);
    let mut retry = budget();
    let state = component::commit(
        &mut scratch,
        CommitmentRequest {
            caller_memory: CallerMemory {
                live_bytes: 32_768,
                retained_bytes: 0,
            },
            profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
            geometry: &geometry,
            table: &table,
            limits: &limits.commitment,
        },
        &mut retry,
    )?;
    assert_eq!(state.root(), CommitmentRoot::from(ZERO_ROOT));
    state.release(&limits.commitment)?;
    Ok(())
}

#[test]
fn ordinary_commit_rejects_before_touching_a_zero_budget() -> TestResult {
    let limits = limits();
    let geometry = CandidateGeometry::new(1, &limits.commitment.geometry)?;
    let table = [field(0)];
    let mut scratch = CommitmentScratch::default();
    let mut zero = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 0,
        work: 0,
    });
    assert!(matches!(
        scratch.commit(
            CommitmentRequest {
                caller_memory: CallerMemory {
                    live_bytes: 16,
                    retained_bytes: 0
                },
                profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
                geometry: &geometry,
                table: &table,
                limits: &limits.commitment,
            },
            &mut zero
        ),
        Err(CommitmentError::Admission(
            AdmissionError::UnapprovedProfile { .. }
        ))
    ));
    zero.charge(CodecResource::Work, 0)?;
    Ok(())
}
