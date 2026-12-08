use std::io;
use std::time::Instant;

use b_spartan_core::{PackedClaim, Transcript};
use b_spartan_pcs::{CommitmentScratch, component};
use p3_multilinear_util::point::PointView;

#[path = "ligerito/src/command.rs"]
mod command;
#[path = "ligerito/src/error.rs"]
mod error;
#[path = "ligerito/src/report.rs"]
mod report;
#[path = "ligerito/src/setup.rs"]
mod setup;

#[cfg(test)]
#[path = "ligerito/tests/support.rs"]
mod test_support;

use command::{Command, write_help};
use error::DemoError;
use report::VerifiedReport;
use setup::{Demo, attempt_budget, capacity_bytes, evaluate};

fn main() -> Result<(), DemoError> {
    let command = Command::parse(std::env::args_os().skip(1))?;
    let Command::Component(dimension) = command else {
        return write_help(&mut io::stdout().lock());
    };
    let demo = Demo::new(dimension)?;
    let mut prover_budget = attempt_budget()?;
    let table = demo.table(&mut prover_budget)?;
    let table_bytes = capacity_bytes(&table)?;
    let polynomial = demo.polynomial(table)?;
    let mut scratch = CommitmentScratch::default();
    let commitment_request =
        demo.commitment_request(polynomial.as_slice(), table_bytes)?;
    let start = Instant::now();
    let state = component::commit(
        &mut scratch,
        commitment_request,
        &mut prover_budget,
    )?;
    let commitment = start.elapsed();
    let root = state.root();

    let point = demo.point(table_bytes, &mut prover_budget)?;
    let point_bytes = capacity_bytes(&point)?;
    let value = evaluate(polynomial, &point, &mut prover_budget)?;
    let claim = PackedClaim::new(PointView::new(&point), value, demo.shape())?;
    let mut request = demo.request(root, &claim, point_bytes)?;
    let mut prover_transcript = Transcript::fresh();
    let start = Instant::now();
    let proof = component::open(
        state,
        &request,
        &mut prover_transcript,
        &mut prover_budget,
    )?;
    let opening = start.elapsed();
    drop(scratch);
    let proof_bytes = {
        let allocation = prover_transcript.allocation_snapshot();
        drop(prover_transcript);
        request.caller_memory = demo.memory(0, point_bytes)?;
        component::encoded_len(
            &proof,
            &request,
            &allocation,
            &mut prover_budget,
        )?
    };

    let mut verifier_transcript = Transcript::fresh();
    let mut verifier_budget = attempt_budget()?;
    request.caller_memory = demo.memory(0, point_bytes)?;
    let start = Instant::now();
    component::verify(
        &proof,
        &request,
        &mut verifier_transcript,
        &mut verifier_budget,
    )?;
    let verification = start.elapsed();
    VerifiedReport {
        demo: &demo,
        commitment,
        opening,
        verification,
        proof_bytes,
        caller_bytes: request.caller_memory.live_bytes,
    }
    .write(&mut io::stdout().lock())
}
