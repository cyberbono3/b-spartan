#[path = "support/fixtures/mod.rs"]
mod fixtures;

#[test]
fn all_41_semantic_mutations_decode_then_reach_the_expected_owner_failure()
-> Result<(), Box<dyn std::error::Error>> {
    fixtures::run(false, false)
}

#[test]
#[ignore = "B1 parser stress: 100,000 byte mutations and 37,500 policy variations"]
fn slow_parser_stress() -> Result<(), Box<dyn std::error::Error>> {
    fixtures::run_stress(12_500)
}
