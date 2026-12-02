#[path = "support/aggregate/mod.rs"]
mod aggregate;

use aggregate::{Case, TestResult, budget, load, terminal_offset};
use b_spartan::component::verify_envelope_bytes;

#[test]
fn portable_aggregate_controls_verify_through_the_dependency() -> TestResult {
    let fixtures = load()?;
    let mut calls = 0;
    for fixture in fixtures {
        let case = Case::new(fixture.variables, fixture.variant)?;
        terminal_offset(&fixture, &case, &fixture.bytes)?;
        let statement = case.statement()?;
        verify_envelope_bytes(
            &fixture.bytes,
            &case.request(&statement),
            &mut budget(),
        )?;
        calls += 1;
    }
    assert_eq!(calls, 10);
    Ok(())
}
