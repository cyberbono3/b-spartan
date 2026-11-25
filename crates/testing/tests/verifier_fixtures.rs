#[path = "support/ring/mod.rs"]
mod ring;

#[test]
fn immutable_ring_openings_verify_without_witnesses()
-> Result<(), ring::FixtureError> {
    let corpus = ring::Corpus::load()?;
    let mut accepted = 0;
    for record in &corpus.records {
        if record.mutation == ring::Mutation::Accept {
            ring::verify(record, &corpus.proof(record)?)?;
            accepted += 1;
        }
    }
    assert_eq!(accepted, 14);
    Ok(())
}
