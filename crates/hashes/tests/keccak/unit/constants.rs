use super::*;
use crate::keccak::test_support::TestResult;
use crate::keccak::test_support::fixtures::{
    official_constants, official_rotations,
};

#[test]
fn algorithm_tables_match_frozen_xkcp_values() -> TestResult {
    assert_eq!(ROUND_CONSTANTS, official_constants()?);
    assert_eq!(ROTATIONS, official_rotations()?);
    assert_eq!(
        ROUND_CONSTANTS
            .iter()
            .map(|word| word.count_ones())
            .sum::<u32>(),
        86
    );
    Ok(())
}
