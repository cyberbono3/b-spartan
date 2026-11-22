#[path = "support/fixtures/mod.rs"]
mod fixtures;

#[test]
fn all_41_semantic_mutations_decode_then_reach_the_expected_owner_failure()
-> Result<(), Box<dyn std::error::Error>> {
    fixtures::run(false, false)
}
