use crate::resource::ResourceError;
use b_spartan_core::{CodecError, CodecResource};

use super::super::PermutationProgram;
use super::*;
use crate::keccak::test_support::TestResult;

#[test]
fn overflow_capacity_and_failed_budget_are_structured() -> TestResult {
    assert!(matches!(
        checked(None).map_err(KeccakError::from),
        Err(KeccakError::Overflow)
    ));
    assert!(matches!(
        bytes::<u64>(usize::MAX).map_err(KeccakError::from),
        Err(KeccakError::Overflow)
    ));
    assert!(matches!(
        total(&[usize::MAX, 1]).map_err(KeccakError::from),
        Err(KeccakError::Overflow)
    ));
    assert!(matches!(
        push(&mut Vec::<u8>::new(), 0).map_err(KeccakError::from),
        Err(KeccakError::Capacity {
            required: 1,
            capacity: 0
        })
    ));
    let mut shared = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 0,
        work: 4_000_000_000,
    });
    assert!(matches!(
        PermutationProgram::build(&component_limits(), &mut shared),
        Err(KeccakError::Codec(CodecError::ResourceLimit {
            resource: CodecResource::Allocation,
            ..
        }))
    ));
    assert!(matches!(
        PermutationProgram::build(&component_limits(), &mut shared),
        Err(KeccakError::Codec(CodecError::Failed))
    ));
    PermutationProgram::build(&component_limits(), &mut component_budget())?;
    let mut caps = component_limits();
    caps.external_live_bytes = usize::MAX;
    assert!(matches!(
        LiveInventory::new(&caps, 1).map_err(KeccakError::from),
        Err(KeccakError::Overflow)
    ));
    Ok(())
}

#[test]
fn construction_preflight_rejects_each_limit_before_allocation() -> TestResult {
    type Change = fn(&mut ComponentLimits);
    let cases: [(Change, FrontendQuantity); 4] = [
        (
            |caps| caps.frontend.max_work_units = 3_189_973_476,
            FrontendQuantity::WorkUnits,
        ),
        (
            |caps| caps.frontend.max_raw_entries -= 1,
            FrontendQuantity::RawEntries,
        ),
        (
            |caps| caps.frontend.max_nonzeros -= 1,
            FrontendQuantity::Nonzeros,
        ),
        (
            |caps| caps.frontend.max_circuit_bytes -= 1,
            FrontendQuantity::CircuitBytes,
        ),
    ];
    for (change, expected) in cases {
        let mut caps = component_limits();
        change(&mut caps);
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 0,
            work: 4_000_000_000,
        });
        assert!(matches!(
            PermutationProgram::build(&caps, &mut budget),
            Err(KeccakError::Frontend(FrontendError::Limit { quantity, .. }))
                if quantity == expected
        ));
    }
    check_construction(&component_limits())?;
    Ok(())
}

#[test]
fn live_inventory_and_allocation_boundaries_are_exact() -> TestResult {
    let mut caps = component_limits();
    caps.max_live_bytes = 32;
    caps.external_live_bytes = 8;
    let mut memory = LiveInventory::new(&caps, 8)?;
    let mut exact = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 16,
        work: 1024,
    });
    let allocation = memory.allocate::<u8>(16, &mut exact)?;
    assert_eq!(allocation.capacity(), 16);
    assert_eq!(memory.peak(), 32);
    memory.include(0)?;
    assert!(matches!(
        memory.include(1).map_err(KeccakError::from),
        Err(KeccakError::LiveLimit {
            actual: 33,
            limit: 32
        })
    ));
    let mut memory = LiveInventory::new(&caps, 8)?;
    let mut short = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 15,
        work: 1024,
    });
    assert!(matches!(
        memory
            .allocate::<u8>(16, &mut short)
            .map_err(KeccakError::from),
        Err(KeccakError::Codec(CodecError::ResourceLimit {
            resource: CodecResource::Allocation,
            ..
        }))
    ));
    assert!(matches!(
        caps.with_external(33).map_err(KeccakError::from),
        Err(KeccakError::LiveLimit {
            actual: 33,
            limit: 32
        })
    ));
    assert!(matches!(
        caps.frontend(33).map_err(KeccakError::from),
        Err(KeccakError::LiveLimit {
            actual: 33,
            limit: 32
        })
    ));
    Ok(())
}

#[test]
fn padded_batch_limits_are_independent_of_original_count() -> TestResult {
    let mut caps = component_limits();
    caps.frontend.layout.max_batch_size = 5;
    assert!(matches!(
        check_shape(&caps, 5),
        Err(KeccakError::Frontend(FrontendError::Layout(
            b_spartan_core::LayoutError::LimitExceeded {
                quantity: b_spartan_core::LayoutQuantity::PaddedBatchSize,
                ..
            }
        )))
    ));
    caps.frontend.layout.max_batch_size = 8;
    check_shape(&caps, 5)?;
    Ok(())
}

#[test]
fn shared_resource_errors_preserve_public_variants() -> TestResult {
    assert_eq!(checked(Some(7))?, 7);
    assert!(matches!(
        KeccakError::from(ResourceError::Overflow),
        KeccakError::Overflow
    ));
    assert!(matches!(
        KeccakError::from(ResourceError::LiveLimit {
            actual: 2,
            limit: 1
        }),
        KeccakError::LiveLimit {
            actual: 2,
            limit: 1
        }
    ));
    assert!(matches!(
        KeccakError::from(ResourceError::Capacity {
            required: 2,
            capacity: 1
        }),
        KeccakError::Capacity {
            required: 2,
            capacity: 1
        }
    ));
    assert!(matches!(
        KeccakError::from(ResourceError::Wire { column: 7 }),
        KeccakError::Wire { column: 7 }
    ));
    assert!(matches!(
        KeccakError::from(ResourceError::Frontend(
            b_spartan::r1cs::FrontendError::Overflow
        )),
        KeccakError::Frontend(b_spartan::r1cs::FrontendError::Overflow)
    ));
    assert!(matches!(
        KeccakError::from(ResourceError::Codec(CodecError::Failed)),
        KeccakError::Codec(CodecError::Failed)
    ));
    Ok(())
}
