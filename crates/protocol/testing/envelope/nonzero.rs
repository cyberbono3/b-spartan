#[path = "nonzero/case.rs"]
mod case;
#[path = "nonzero/checks.rs"]
mod checks;
#[path = "nonzero/evidence.rs"]
mod evidence;
#[path = "nonzero/messages.rs"]
mod messages;
#[path = "nonzero/oracle.rs"]
mod oracle;

use super::*;
use case::FixedCase;
use evidence::{Case as DiagnosticCase, Evidence, Record};
use messages::{MutationTarget, OuterSample};
use oracle::{Oracle, equality, interpolate};
use p3_field::Field;

fn diagnostics(case: DiagnosticCase) -> TestResult<Evidence> {
    let directory = std::env::var_os("B_SPARTAN_SPAI_DIAGNOSTICS_DIR")
        .map(std::path::PathBuf::from);
    Ok(Evidence::new(directory.as_deref(), case)?)
}

#[test]
fn spai_001_input_and_oracle() -> TestResult {
    let mut evidence = diagnostics(DiagnosticCase::Input)?;
    let mut shared = budget()?;
    let case = FixedCase::new(&mut shared)?;
    let statement = case.statement(&mut shared)?;
    let dimensions = statement.shape().dimensions();
    assert_eq!(statement.shape().original().batch_size, 3);
    assert_eq!(
        (
            dimensions.batch_size,
            dimensions.rows,
            dimensions.half_width
        ),
        (4, 4, 128)
    );
    assert_eq!((dimensions.columns, dimensions.packed_elements), (256, 4));
    assert_eq!(
        (dimensions.outer_rounds, dimensions.d_y, dimensions.n_p),
        (4, 8, 2)
    );
    let witness = case.witness(&statement, &mut shared)?;
    assert_eq!(witness.packed(), case::PRIVATE);
    assert_eq!(case.packed(&witness, &mut shared)?.len(), 64);
    Oracle::new().verify_input();
    evidence.counts(Record::Input, &[3, 3, 2, 3, 11])?;
    evidence.counts(Record::Shape, &[4, 4, 128, 256, 4, 4, 8, 2])?;
    evidence.digest(Record::Context, &checks::proof_hash(case::IDENTITY))?;
    evidence.finish()?;
    Ok(())
}

#[test]
fn spai_001_nonzero_continuous() -> TestResult {
    let mut evidence = diagnostics(DiagnosticCase::Control)?;
    let mut shared = budget()?;
    let case = FixedCase::new(&mut shared)?;
    let statement = case.statement(&mut shared)?;
    let produced = case.prove(&statement, &mut shared)?;
    let request = case.request(&statement, 0)?;
    let accepted = checks::accept(produced, &request, &mut evidence)?;
    checks::rounds(&accepted, &mut evidence)?;
    evidence.finish()?;
    Ok(())
}

#[test]
fn spai_001_outer_mutation_and_recovery() -> TestResult {
    let mut evidence = diagnostics(DiagnosticCase::OuterMutation)?;
    let mut shared = budget()?;
    let case = FixedCase::new(&mut shared)?;
    let statement = case.statement(&mut shared)?;
    let produced = case.prove(&statement, &mut shared)?;
    let request = case.request(&statement, 0)?;
    let accepted = checks::accept(produced, &request, &mut evidence)?;
    checks::rounds(&accepted, &mut evidence)?;
    let (sample, value) = accepted.snapshot.nonzero_sample()?;
    let changed = accepted.snapshot.mutate(
        &accepted.bytes,
        MutationTarget::Outer(sample),
        value + F::ONE,
    )?;
    let snapshot = messages::Snapshot::read(&changed, &request)?;
    predict_outer_rejection(&snapshot, &request, sample, &mut evidence)?;
    assert!(matches!(
        verify_envelope_bytes(&changed, &request, &mut budget()?),
        Err(EnvelopeError::Spartan(SpartanError::TerminalClaim {
            stage: SpartanStage::Outer
        }))
    ));
    evidence.fields(Record::Mutation, &[value, value + F::ONE, F::ONE])?;
    evidence.terminal_rejection(SpartanStage::Outer)?;
    checks::recover(&accepted, &request, &mut evidence)?;
    evidence.finish()?;
    Ok(())
}

fn predict_outer_rejection(
    snapshot: &messages::Snapshot,
    request: &EnvelopeRequest<'_>,
    sample: OuterSample,
    evidence: &mut Evidence,
) -> TestResult {
    let trace = snapshot.outer_trace(request)?;
    assert_eq!(snapshot.outer.claimed_sum, F::ZERO);
    let mut running = F::ZERO;
    for (samples, &challenge) in
        snapshot.outer.round_polys.iter().zip(&trace.point)
    {
        running = interpolate(samples, running, challenge);
    }
    let [a, b, c] = snapshot.triple;
    let expected = equality(&trace.tau, &trace.point) * (a * b + c);
    assert_ne!(running, expected);
    assert_eq!(trace.terminal, running);
    let round = sample.round();
    let slot = sample.slot();
    let node = F::interpolation_node(if slot == 0 { 0 } else { slot + 1 });
    let honest =
        Oracle::new().outer_partial(&trace.tau, &trace.point[..round], node);
    assert_ne!(snapshot.outer.round_polys[round][slot], honest);
    evidence.counts(
        Record::Mutation,
        &[MutationTarget::Outer(sample).field_index(), round, slot],
    )?;
    evidence.fields(Record::OuterPoint, &trace.point)?;
    evidence.fields(Record::Prediction, &[running, expected, honest])?;
    Ok(())
}

#[test]
fn spai_001_witness_mutation_and_recovery() -> TestResult {
    let mut evidence = diagnostics(DiagnosticCase::WitnessMutation)?;
    let mut shared = budget()?;
    let case = FixedCase::new(&mut shared)?;
    let statement = case.statement(&mut shared)?;
    let produced = case.prove(&statement, &mut shared)?;
    let request = case.request(&statement, 0)?;
    let accepted = checks::accept(produced, &request, &mut evidence)?;
    checks::rounds(&accepted, &mut evidence)?;
    let value = accepted.snapshot.witness;
    let changed = accepted.snapshot.mutate(
        &accepted.bytes,
        MutationTarget::Witness,
        value + F::ONE,
    )?;
    let snapshot = messages::Snapshot::read(&changed, &request)?;
    let trace = snapshot.trace(&request)?;
    assert_eq!(trace.outer.tau, accepted.trace.outer.tau);
    assert_eq!(trace.outer.point, accepted.trace.outer.point);
    assert_eq!(trace.rho, accepted.trace.rho);
    assert_eq!(trace.inner, accepted.trace.inner);
    let inner = Oracle::new().inner(
        &trace.outer.point[..2],
        &trace.outer.point[2..],
        trace.rho,
    );
    let [k, public, _] = inner.factors(&trace.inner);
    let delta = k * trace.inner[0];
    assert_ne!(delta, F::ZERO);
    let wrong = k
        * ((F::ONE + trace.inner[0]) * public
            + trace.inner[0] * snapshot.witness);
    assert_eq!(wrong + trace.terminal, delta);
    assert_ne!(wrong, trace.terminal);
    evidence.fields(Record::Prediction, &[trace.terminal, wrong, delta])?;
    assert!(matches!(
        verify_envelope_bytes(&changed, &request, &mut budget()?),
        Err(EnvelopeError::Spartan(SpartanError::TerminalClaim {
            stage: SpartanStage::Inner
        }))
    ));
    evidence
        .counts(Record::Mutation, &[MutationTarget::Witness.field_index()])?;
    evidence.fields(Record::Mutation, &[value, value + F::ONE, F::ONE])?;
    evidence.terminal_rejection(SpartanStage::Inner)?;
    checks::recover(&accepted, &request, &mut evidence)?;
    evidence.finish()?;
    Ok(())
}
