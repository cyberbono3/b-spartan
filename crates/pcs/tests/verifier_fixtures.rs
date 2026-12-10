#[path = "support/fixtures/mod.rs"]
mod fixtures;

#[test]
fn all_18_accepted_contexts_roundtrip_verify_and_reject_mandatory_prefixes()
-> Result<(), Box<dyn std::error::Error>> {
    fixtures::run(true, true)
}

#[test]
fn accepted_contexts_without_prefix_sweep()
-> Result<(), Box<dyn std::error::Error>> {
    fixtures::run(true, false)
}
