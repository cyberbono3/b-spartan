use super::*;
use crate::component::input::{
    ExpectedState, IncomingState, PermutationCase, default_inputs,
};
use crate::component::resources::{component_budget, component_limits};
use crate::test_support::TestResult;
use crate::test_support::fixtures::{official_cases, reference_cases};
use crate::test_support::oracle::permute;
use b_spartan_core::{CodecError, CodecLimits};

fn work_budget(work: usize) -> CodecBudget {
    CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 0,
        work,
    })
}

#[test]
fn word_rounds_replay_every_frozen_official_checkpoint() -> TestResult {
    for case in official_cases()? {
        let mut state = case.input;
        for (constant, stages) in ROUND_CONSTANTS.into_iter().zip(case.stages) {
            let mut after_theta = state;
            theta(&mut after_theta);
            assert_eq!(after_theta, stages[0]);
            assert_eq!(rho_pi(&after_theta), stages[2]);
            round(&mut state, constant);
            assert_eq!(state, stages[4]);
        }
        assert_eq!(state, case.expected);
        assert_eq!(permute(case.input), case.expected);
    }
    Ok(())
}

#[test]
fn packed_trace_contains_each_complete_post_round_state() -> TestResult {
    let limits = component_limits();
    let mut memory = LiveInventory::new(&limits, 0)?;
    let mut budget = component_budget();
    let mut assignment = Assignment::new(&mut memory, &mut budget)?;
    for case in official_cases()? {
        let input = PackedTriple(
            [PermutationCase {
                incoming: IncomingState(case.input),
                expected: ExpectedState(case.expected),
            }; 3],
        );
        assignment.generate(&input, &mut budget)?;
        let mut packed = Vec::with_capacity(PRIVATE_BYTES);
        assignment.pack_into(&mut packed, &mut budget)?;
        assert_eq!(packed.len(), PRIVATE_BYTES);
        for slot in 0..3 {
            for (round_index, stages) in case.stages[..23].iter().enumerate() {
                for (lane, expected) in stages[4].iter().enumerate() {
                    let start = slot * 4600 + round_index * 200 + lane * 8;
                    let bytes = <[u8; 8]>::try_from(&packed[start..start + 8])?;
                    assert_eq!(u64::from_le_bytes(bytes), *expected);
                }
            }
        }
    }
    Ok(())
}

#[test]
fn all_arbitrary_state_vectors_generate_without_reading_expected_states()
-> TestResult {
    let limits = component_limits();
    let mut memory = LiveInventory::new(&limits, 0)?;
    let mut assignment = Assignment::new(&mut memory, &mut component_budget())?;
    for case in reference_cases()? {
        let input = PackedTriple(
            [PermutationCase {
                incoming: case.input.into(),
                expected: case.expected.into(),
            }; 3],
        );
        assignment.generate(&input, &mut component_budget())?;
        let correct_bits = assignment.bits.clone();
        let mut invalid = input;
        invalid.0[2].expected.0[24] ^= 1;
        assert!(matches!(
            assignment.generate(&invalid, &mut component_budget()),
            Err(KeccakError::OutputMismatch {
                permutation: 2,
                lane: 24,
                ..
            })
        ));
        assert_eq!(assignment.bits, correct_bits);
        assert_eq!(input.0[2].expected, ExpectedState::from(case.expected));
    }
    Ok(())
}

#[test]
fn private_reads_and_writes_enforce_initialization_and_boolean_values()
-> TestResult {
    let limits = component_limits();
    let mut memory = LiveInventory::new(&limits, 0)?;
    let mut assignment = Assignment::new(&mut memory, &mut component_budget())?;
    assert!(matches!(
        assignment.read(0),
        Err(KeccakError::Uninitialized { slot: 0 })
    ));
    assert!(matches!(
        assignment.write(0, 2),
        Err(KeccakError::NonBit { value: 2 })
    ));
    assignment.write(0, 1)?;
    assert_eq!(assignment.read(0)?, 1);
    assert!(matches!(
        assignment.write(0, 0),
        Err(KeccakError::DuplicateWrite { slot: 0 })
    ));
    assert!(matches!(
        assignment.check_complete(),
        Err(KeccakError::MissingAssignment { slot: 1 })
    ));
    assert!(matches!(
        assignment.read(PRIVATE_BITS),
        Err(KeccakError::Wire { .. })
    ));
    assert!(matches!(
        assignment.write(PRIVATE_BITS, 0),
        Err(KeccakError::Wire { .. })
    ));
    assert!(matches!(
        assignment.read(usize::MAX),
        Err(KeccakError::Overflow)
    ));
    assert!(matches!(
        assignment.write_state(usize::MAX, 0, &[0; 25]),
        Err(KeccakError::Overflow)
    ));
    Ok(())
}

#[test]
fn pack_prevalidates_capacity_initialization_and_values_without_partial_output()
-> TestResult {
    let limits = component_limits();
    let mut memory = LiveInventory::new(&limits, 0)?;
    let mut assignment = Assignment::new(&mut memory, &mut component_budget())?;
    let mut packed = Vec::with_capacity(PRIVATE_BYTES);
    assert!(matches!(
        assignment.pack_into(&mut packed, &mut component_budget()),
        Err(KeccakError::WitnessUnavailable)
    ));
    assignment.generate(&default_inputs()[0], &mut component_budget())?;
    let mut short = Vec::new();
    assert!(matches!(
        assignment.pack_into(&mut short, &mut component_budget()),
        Err(KeccakError::Capacity {
            required: PRIVATE_BYTES,
            capacity: 0
        })
    ));
    assignment.initialized[PRIVATE_BYTES - 1] &= 0x7f;
    assert!(
        matches!(assignment.pack_into(&mut packed, &mut component_budget()), Err(KeccakError::MissingAssignment { slot }) if slot == PRIVATE_BITS - 1)
    );
    assert!(packed.is_empty());
    assignment.initialized[PRIVATE_BYTES - 1] = 255;
    assignment.bits[PRIVATE_BITS - 1] = 2;
    assert!(matches!(
        assignment.pack_into(&mut packed, &mut component_budget()),
        Err(KeccakError::NonBit { value: 2 })
    ));
    assert!(packed.is_empty());
    Ok(())
}

#[test]
fn packing_appends_literal_lsb_first_bytes_without_reallocating() -> TestResult
{
    let limits = component_limits();
    let mut memory = LiveInventory::new(&limits, 0)?;
    let mut assignment = Assignment::new(&mut memory, &mut component_budget())?;
    assignment.generate(&default_inputs()[0], &mut component_budget())?;
    let patterns = [
        [1, 0, 0, 1, 0, 1, 0, 1],
        [0, 1, 1, 0, 1, 0, 1, 0],
        [1, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 1],
    ];
    for (bits, pattern) in assignment
        .bits
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(patterns.iter().cycle())
    {
        bits.copy_from_slice(pattern);
    }
    let prefix = [0xe7, 0x3c, 0x82];
    let required = prefix.len() + PRIVATE_BYTES;
    let mut packed = vec![0; required].into_boxed_slice().into_vec();
    packed.truncate(prefix.len());
    packed.copy_from_slice(&prefix);
    let pointer = packed.as_ptr();
    assert_eq!(packed.capacity(), required);
    assignment.pack_into(&mut packed, &mut component_budget())?;
    let expected: Vec<u8> = prefix
        .into_iter()
        .chain(
            [0xa9, 0x56, 0x01, 0x80]
                .into_iter()
                .cycle()
                .take(PRIVATE_BYTES),
        )
        .collect();
    assert_eq!(packed, expected);
    assert_eq!(packed.capacity(), required);
    assert_eq!(packed.as_ptr(), pointer);
    Ok(())
}

#[test]
fn late_pack_failures_preserve_a_nonempty_destination() -> TestResult {
    let limits = component_limits();
    let mut memory = LiveInventory::new(&limits, 0)?;
    let mut assignment = Assignment::new(&mut memory, &mut component_budget())?;
    assignment.generate(&default_inputs()[0], &mut component_budget())?;
    let prefix = [0xe7, 0x3c, 0x82];
    let required = prefix.len() + PRIVATE_BYTES;
    let mut packed = vec![0; required].into_boxed_slice().into_vec();
    packed.truncate(prefix.len());
    packed.copy_from_slice(&prefix);
    let pointer = packed.as_ptr();
    assignment.initialized[PRIVATE_BYTES - 1] &= 0x7f;
    assignment.bits[PRIVATE_BITS - 1] = 2;
    assert!(
        matches!(assignment.pack_into(&mut packed, &mut component_budget()), Err(KeccakError::MissingAssignment { slot }) if slot == PRIVATE_BITS - 1)
    );
    assert_eq!(packed.as_slice(), &prefix);
    assert_eq!(packed.capacity(), required);
    assert_eq!(packed.as_ptr(), pointer);
    assignment.initialized[PRIVATE_BYTES - 1] = 255;
    assert!(matches!(
        assignment.pack_into(&mut packed, &mut component_budget()),
        Err(KeccakError::NonBit { value: 2 })
    ));
    assert_eq!(packed.as_slice(), &prefix);
    assert_eq!(packed.capacity(), required);
    assert_eq!(packed.as_ptr(), pointer);
    Ok(())
}

#[test]
fn valid_invalid_valid_recovery_reuses_capacity_and_clears_old_trace()
-> TestResult {
    let limits = component_limits();
    let mut memory = LiveInventory::new(&limits, 0)?;
    let mut assignment = Assignment::new(&mut memory, &mut component_budget())?;
    let capacities = (
        assignment.bits.capacity(),
        assignment.initialized.capacity(),
    );
    let original = default_inputs()[0];
    assignment.generate(&original, &mut component_budget())?;
    let old = assignment.bits.clone();
    let mut invalid = original;
    invalid.0[0].expected.0[0] ^= 1;
    assert!(matches!(
        assignment.generate(&invalid, &mut component_budget()),
        Err(KeccakError::OutputMismatch {
            permutation: 0,
            lane: 0,
            ..
        })
    ));
    let mut packed = Vec::with_capacity(PRIVATE_BYTES);
    assert!(matches!(
        assignment.pack_into(&mut packed, &mut component_budget()),
        Err(KeccakError::WitnessUnavailable)
    ));
    let mut changed = original;
    changed.0.rotate_left(1);
    assignment.generate(&changed, &mut component_budget())?;
    assert_ne!(assignment.bits, old);
    assignment.pack_into(&mut packed, &mut component_budget())?;
    let mut fresh = Assignment::new(&mut memory, &mut component_budget())?;
    fresh.generate(&changed, &mut component_budget())?;
    assert_eq!(assignment.bits, fresh.bits);
    assert_eq!(assignment.initialized, fresh.initialized);
    assert_eq!(
        (
            assignment.bits.capacity(),
            assignment.initialized.capacity()
        ),
        capacities
    );
    Ok(())
}

#[test]
fn generation_work_is_precharged_and_failure_invalidates_previous_state()
-> TestResult {
    let limits = component_limits();
    let mut memory = LiveInventory::new(&limits, 0)?;
    let mut assignment = Assignment::new(&mut memory, &mut component_budget())?;
    assignment
        .generate(&default_inputs()[0], &mut work_budget(GENERATION_WORK))?;
    let old_bits = assignment.bits.clone();
    let mut too_small = work_budget(GENERATION_WORK - 1);
    assert!(matches!(
        assignment.generate(&default_inputs()[0], &mut too_small),
        Err(KeccakError::Codec(CodecError::ResourceLimit {
            resource: CodecResource::Work,
            ..
        }))
    ));
    assert_eq!(assignment.bits, old_bits);
    assert!(matches!(
        assignment.generate(&default_inputs()[0], &mut too_small),
        Err(KeccakError::Codec(CodecError::Failed))
    ));
    let mut packed = Vec::with_capacity(PRIVATE_BYTES);
    assert!(matches!(
        assignment.pack_into(&mut packed, &mut component_budget()),
        Err(KeccakError::WitnessUnavailable)
    ));
    assignment
        .generate(&default_inputs()[0], &mut work_budget(GENERATION_WORK))?;
    Ok(())
}

#[test]
fn every_pack_call_consumes_its_own_work_allowance() -> TestResult {
    let limits = component_limits();
    let mut memory = LiveInventory::new(&limits, 0)?;
    let mut assignment = Assignment::new(&mut memory, &mut component_budget())?;
    assignment.generate(&default_inputs()[0], &mut component_budget())?;
    let mut packed = Vec::with_capacity(2 * PRIVATE_BYTES);
    assert!(matches!(
        assignment.pack_into(&mut packed, &mut work_budget(PACK_WORK - 1)),
        Err(KeccakError::Codec(CodecError::ResourceLimit {
            resource: CodecResource::Work,
            ..
        }))
    ));
    assert!(packed.is_empty());
    let mut budget = work_budget(PACK_WORK);
    assignment.pack_into(&mut packed, &mut budget)?;
    assert!(matches!(
        assignment.pack_into(&mut packed, &mut budget),
        Err(KeccakError::Codec(CodecError::ResourceLimit {
            resource: CodecResource::Work,
            ..
        }))
    ));
    assert_eq!(packed.len(), PRIVATE_BYTES);
    assignment.pack_into(&mut packed, &mut work_budget(PACK_WORK))?;
    assert_eq!(packed[..PRIVATE_BYTES], packed[PRIVATE_BYTES..]);
    Ok(())
}

#[test]
fn assignment_allocation_and_reset_are_fully_budgeted() -> TestResult {
    let limits = component_limits();
    let mut memory = LiveInventory::new(&limits, 0)?;
    let allocation = PRIVATE_BITS + PRIVATE_BYTES;
    let mut budget = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation,
        work: 2 * allocation,
    });
    let assignment = Assignment::new(&mut memory, &mut budget)?;
    assert_eq!(memory.live, allocation);
    assert_eq!(assignment.bits.len(), PRIVATE_BITS);
    assert_eq!(assignment.initialized.len(), PRIVATE_BYTES);
    assert!(assignment.bits.iter().all(|bit| *bit == 0));
    assert!(assignment.initialized.iter().all(|byte| *byte == 0));
    Ok(())
}
