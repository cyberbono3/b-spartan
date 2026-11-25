#[path = "support/ring/mod.rs"]
mod ring;

#[test]
fn immutable_negatives_reach_the_recorded_ring_and_pcs_checks()
-> Result<(), ring::FixtureError> {
    let corpus = ring::Corpus::load()?;
    let mut rejected = 0;
    for record in &corpus.records {
        if record.mutation != ring::Mutation::Accept {
            let parent = corpus
                .records
                .iter()
                .find(|parent| {
                    parent.case == record.case
                        && parent.mutation == ring::Mutation::Accept
                })
                .ok_or(ring::FixtureError::Integrity(
                    ring::error::FixtureCheckpoint::Metadata,
                ))?;
            ring::verify(parent, &corpus.proof(parent)?)?;
            ring::verify(record, &corpus.proof(record)?)?;
            rejected += 1;
        }
    }
    assert_eq!(rejected, 18);
    Ok(())
}

#[path = "support/ring/bounded.rs"]
mod bounded;
use ring::{config, error, record, verify};

#[test]
fn bounded_envelope_cuts_trailing_bytes_and_failed_budgets_reject()
-> Result<(), ring::FixtureError> {
    let corpus = ring::Corpus::load()?;
    for record in corpus.records.iter().filter(|record| {
        record.mutation == ring::Mutation::Accept && record.case.mode == 0
    }) {
        bounded::check(record, &corpus.proof(record)?)?;
    }
    Ok(())
}
