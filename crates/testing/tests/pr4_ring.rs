#[path = "support/ring/config.rs"]
mod config;
#[path = "support/ring/data.rs"]
mod data;
#[path = "support/ring/error.rs"]
mod error;
#[path = "../../pcs/tests/support/fixture_format.rs"]
mod fixture_format;
#[path = "support/ring/loader.rs"]
mod loader;
#[path = "support/ring/prover.rs"]
mod prover;
#[path = "support/ring/record.rs"]
mod record;
#[path = "support/ring/verify.rs"]
mod verify;

#[test]
fn public_ring_consumers_match_independently_frozen_components()
-> Result<(), error::FixtureError> {
    let corpus = loader::Corpus::load()?;
    for (index, case) in config::CASES.into_iter().enumerate() {
        let (actual, proof) = prover::prove(case, index)?;
        let expected = &corpus.records[index];
        assert_eq!(actual.line()?, expected.line()?, "{}", case.id());
        assert_eq!(proof, corpus.proof(expected)?, "{}", case.id());
    }
    Ok(())
}
