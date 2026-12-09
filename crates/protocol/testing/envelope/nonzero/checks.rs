use b_spartan_core::{CryptographicHasher, Keccak256Hash};
use p3_field::Field;

use super::super::*;
use super::evidence::{Evidence, Record};
use super::messages::{MutationTarget, Snapshot, Trace};
use super::oracle::{Oracle, evaluate, interpolate};

pub(super) struct Accepted {
    pub(super) bytes: Vec<u8>,
    pub(super) snapshot: Snapshot,
    pub(super) trace: Trace,
    pub(super) continuation: [F; 4],
}

pub(super) fn accept(
    mut proven: Proven,
    request: &EnvelopeRequest<'_>,
    evidence: &mut Evidence,
) -> TestResult<Accepted> {
    let bytes = proven.envelope.encode(request, &mut budget()?)?;
    let caller = with_external(
        request,
        size(
            bytes.capacity() as u128
                + proven.transcript.allocation_bound(0)? as u128,
        )?,
    )?;
    assert_eq!(proven.envelope.encode(&caller, &mut budget()?)?, bytes);
    let mut typed = proven.envelope.verify(&caller, &mut budget()?)?;
    let continuation = core::array::from_fn(|_| proven.transcript.sample());
    assert_eq!(
        core::array::from_fn::<F, 4, _>(|_| typed.sample()),
        continuation
    );
    let root = proven.envelope.root;
    let claim = proven.envelope.claim;
    drop((
        proven.envelope.spartan,
        proven.envelope.ring,
        proven.transcript,
        typed,
    ));
    verify_envelope_bytes(&bytes, request, &mut budget()?)?;
    let (decoded, mut verifier) =
        Envelope::decode_and_verify(&bytes, request, &mut budget()?)?;
    assert_eq!(decoded.encode(request, &mut budget()?)?, bytes);
    assert_eq!(decoded.root, root);
    assert_eq!(decoded.claim.point(), claim.point());
    assert_eq!(decoded.claim.value(), claim.value());
    compare_stages(&decoded.claim, &claim)?;
    let snapshot = Snapshot::read(&bytes, request)?;
    let trace = snapshot.trace(request)?;
    check_claims(&decoded, &snapshot, &trace, evidence)?;
    assert_eq!(
        core::array::from_fn::<F, 4, _>(|_| verifier.sample()),
        continuation
    );
    evidence.digest(Record::Root, &<[u8; 32]>::from(snapshot.root))?;
    evidence.digest(Record::ProofHash, &proof_hash(&bytes))?;
    evidence.fields(Record::Continuation, &continuation)?;
    Ok(Accepted {
        bytes,
        snapshot,
        trace,
        continuation,
    })
}

fn with_external<'a>(
    request: &EnvelopeRequest<'a>,
    extra: usize,
) -> TestResult<EnvelopeRequest<'a>> {
    Ok(EnvelopeRequest {
        version: request.version,
        statement: request.statement,
        spartan: request.spartan,
        ring: request.ring,
        profile: request.profile,
        caller: CallerMemory {
            live_bytes: size(
                request.caller.live_bytes as u128 + extra as u128,
            )?,
            retained_bytes: size(
                request.caller.retained_bytes as u128 + extra as u128,
            )?,
        },
    })
}

fn check_handoff_identity(
    envelope: &Envelope,
    snapshot: &Snapshot,
    trace: &Trace,
) -> TestResult {
    assert_eq!(snapshot.root, envelope.root);
    let stages = envelope
        .claim
        .component_stages()
        .ok_or(EnvelopeError::Claim)?;
    assert_eq!(trace.outer.point, stages.outer());
    assert_eq!(trace.inner, stages.inner());
    assert_eq!(envelope.claim.point().len(), 9);
    assert_eq!(envelope.claim.point()[..2], trace.outer.point[..2]);
    assert_eq!(envelope.claim.point()[2..], trace.inner[1..]);
    assert_eq!(envelope.claim.value(), snapshot.witness);
    Ok(())
}

fn check_claims(
    envelope: &Envelope,
    snapshot: &Snapshot,
    trace: &Trace,
    evidence: &mut Evidence,
) -> TestResult {
    check_handoff_identity(envelope, snapshot, trace)?;
    let oracle = Oracle::new();
    assert_eq!(oracle.witness(envelope.claim.point()), snapshot.witness);
    assert_eq!(envelope.ring.outgoing_point().into_slice().len(), 2);
    assert_eq!(
        Oracle::packed(envelope.ring.outgoing_point().into_slice()),
        envelope.ring.outgoing_value()
    );
    let prefix = trace.outer.point[..2]
        .iter()
        .take_while(|&&value| [F::ZERO, F::ONE].contains(&value))
        .count();
    evidence.counts(Record::Shape, &[prefix, 2 - prefix, 4, 16, 0])?;
    evidence.fields(Record::Handoff, envelope.claim.point())?;
    evidence
        .fields(Record::Handoff, envelope.ring.outgoing_point().into_slice())?;
    evidence.fields(
        Record::Handoff,
        &[envelope.claim.value(), envelope.ring.outgoing_value()],
    )?;
    Ok(())
}

pub(super) fn rounds(
    accepted: &Accepted,
    evidence: &mut Evidence,
) -> TestResult {
    let snapshot = &accepted.snapshot;
    let trace = &accepted.trace;
    let oracle = Oracle::new();
    evidence.fields(Record::Tau, &trace.outer.tau)?;
    evidence.fields(Record::OuterPoint, &trace.outer.point)?;
    evidence.fields(Record::Rho, &[trace.rho])?;
    evidence.fields(Record::InnerPoint, &trace.inner)?;
    check_outer(&oracle, snapshot, trace, evidence)?;
    check_inner(&oracle, snapshot, trace, evidence)?;
    Ok(())
}

fn check_outer(
    oracle: &Oracle,
    proof: &Snapshot,
    trace: &Trace,
    evidence: &mut Evidence,
) -> TestResult {
    assert_eq!(proof.outer.claimed_sum, F::ZERO);
    let mut running = F::ZERO;
    let mut cubic = None;
    for (round, samples) in proof.outer.round_polys.iter().enumerate() {
        let prefix = &trace.outer.point[..round];
        let coefficients = oracle.outer_coefficients(&trace.outer.tau, prefix);
        if cubic.is_none() && coefficients[3] != F::ZERO {
            cubic = Some((round, coefficients[3]));
        }
        let challenge = trace.outer.point[round];
        check_samples(samples, &coefficients, running, challenge, |x| {
            oracle.outer_partial(&trace.outer.tau, prefix, x)
        });
        running = interpolate(samples, running, challenge);
        evidence.counts(Record::OuterRound, &[round])?;
        evidence.fields(Record::OuterRound, &coefficients)?;
        evidence.fields(
            Record::OuterRound,
            &[samples[0], samples[1], samples[2], challenge, running],
        )?;
    }
    let (round, coefficient) = cubic.ok_or(EnvelopeError::Claim)?;
    let (location, sample) = proof.nonzero_sample()?;
    let index = MutationTarget::Outer(location).field_index();
    evidence.counts(Record::Nonvacuity, &[round, index])?;
    evidence.fields(Record::Nonvacuity, &[coefficient, sample])?;
    let tau = trace.outer.tau;
    let first = oracle.outer_coefficients(&tau, &[]);
    assert_eq!(
        first[3],
        tau[2] * (F::ONE + tau[3]) + tau[1] * (F::ONE + tau[2]) * tau[3]
    );
    assert_eq!(proof.triple, oracle.triple(&trace.outer.point));
    assert_eq!(running, oracle.outer(&tau, &trace.outer.point));
    assert_eq!(running, trace.outer.terminal);
    evidence.fields(Record::Triple, &proof.triple)?;
    Ok(())
}

fn check_inner(
    oracle: &Oracle,
    proof: &Snapshot,
    trace: &Trace,
    evidence: &mut Evidence,
) -> TestResult {
    let inner = oracle.inner(
        &trace.outer.point[..2],
        &trace.outer.point[2..],
        trace.rho,
    );
    let expected = proof.triple[0]
        + trace.rho * proof.triple[1]
        + trace.rho.square() * proof.triple[2];
    assert_eq!(inner.initial(), expected);
    assert_eq!(proof.inner.claimed_sum, expected);
    let mut running = expected;
    for (round, samples) in proof.inner.round_polys.iter().enumerate() {
        let prefix = &trace.inner[..round];
        let coefficients = inner.coefficients(prefix);
        let challenge = trace.inner[round];
        check_samples(samples, &coefficients, running, challenge, |x| {
            inner.partial(prefix, x)
        });
        running = interpolate(samples, running, challenge);
        evidence.counts(Record::InnerRound, &[round])?;
        evidence.fields(Record::InnerRound, &coefficients)?;
        evidence.fields(
            Record::InnerRound,
            &[samples[0], samples[1], challenge, running],
        )?;
    }
    assert_eq!(running, inner.at(&trace.inner));
    assert_eq!(running, trace.terminal);
    let [k, public, private] = inner.factors(&trace.inner);
    assert_eq!(private, proof.witness);
    assert_eq!(
        running,
        k * ((F::ONE + trace.inner[0]) * public + trace.inner[0] * private)
    );
    evidence.fields(Record::Handoff, &[k, public, private, running])?;
    Ok(())
}

fn check_samples(
    samples: &[F],
    coefficients: &[F],
    running: F,
    challenge: F,
    partial: impl Fn(F) -> F,
) {
    assert_eq!(partial(F::ZERO) + partial(F::ONE), running);
    for (slot, &sample) in samples.iter().enumerate() {
        let node = F::interpolation_node(if slot == 0 { 0 } else { slot + 1 });
        assert_eq!(sample, partial(node));
        assert_eq!(sample, evaluate(coefficients, node));
    }
    assert_eq!(evaluate(coefficients, F::ONE), partial(F::ONE));
    assert_eq!(evaluate(coefficients, challenge), partial(challenge));
    assert_eq!(interpolate(samples, running, challenge), partial(challenge));
}

pub(super) fn recover(
    accepted: &Accepted,
    request: &EnvelopeRequest<'_>,
    evidence: &mut Evidence,
) -> TestResult {
    verify_envelope_bytes(&accepted.bytes, request, &mut budget()?)?;
    let (decoded, mut transcript) =
        Envelope::decode_and_verify(&accepted.bytes, request, &mut budget()?)?;
    check_handoff_identity(&decoded, &accepted.snapshot, &accepted.trace)?;
    assert_eq!(
        core::array::from_fn::<F, 4, _>(|_| transcript.sample()),
        accepted.continuation
    );
    evidence.fields(Record::Recovery, &accepted.continuation)?;
    evidence.digest(Record::ProofHash, &proof_hash(&accepted.bytes))?;
    Ok(())
}

pub(super) fn proof_hash(bytes: &[u8]) -> [u8; 32] {
    Keccak256Hash.hash_iter(bytes.iter().copied())
}
