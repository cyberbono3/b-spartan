use b_spartan_core::{CodecError, CodecResource};

use super::super::PermutationProgram;
type TestResult = Result<(), Box<dyn std::error::Error>>;
fn budget() -> CodecBudget {
    component_budget()
}
fn limits() -> ComponentLimits {
    component_limits()
}
use super::*;

#[test]
fn overflow_capacity_and_failed_budget_are_structured() -> TestResult {
    assert!(matches!(checked(None), Err(KeccakError::Overflow)));
    assert!(matches!(
        bytes::<u64>(usize::MAX),
        Err(KeccakError::Overflow)
    ));
    assert!(matches!(
        total(&[usize::MAX, 1]),
        Err(KeccakError::Overflow)
    ));
    assert!(matches!(
        push(&mut Vec::<u8>::new(), 0),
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
        PermutationProgram::build(&limits(), &mut shared),
        Err(KeccakError::Codec(CodecError::ResourceLimit {
            resource: CodecResource::Allocation,
            ..
        }))
    ));
    assert!(matches!(
        PermutationProgram::build(&limits(), &mut shared),
        Err(KeccakError::Codec(CodecError::Failed))
    ));
    PermutationProgram::build(&limits(), &mut budget())?;
    let mut caps = limits();
    caps.external_live_bytes = usize::MAX;
    assert!(matches!(
        LiveInventory::new(&caps, 1),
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
        let mut caps = limits();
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
    limits().check_construction()?;
    Ok(())
}

#[test]
fn live_inventory_and_allocation_boundaries_are_exact() -> TestResult {
    let mut caps = limits();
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
    assert_eq!(memory.peak, 32);
    memory.include(0)?;
    assert!(matches!(
        memory.include(1),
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
        memory.allocate::<u8>(16, &mut short),
        Err(KeccakError::Codec(CodecError::ResourceLimit {
            resource: CodecResource::Allocation,
            ..
        }))
    ));
    assert!(matches!(
        caps.with_external(33),
        Err(KeccakError::LiveLimit {
            actual: 33,
            limit: 32
        })
    ));
    assert!(matches!(
        caps.frontend(33),
        Err(KeccakError::LiveLimit {
            actual: 33,
            limit: 32
        })
    ));
    Ok(())
}

#[test]
fn padded_batch_limits_are_independent_of_original_count() -> TestResult {
    let mut caps = limits();
    caps.frontend.layout.max_batch_size = 5;
    assert!(matches!(
        caps.check_shape(5),
        Err(KeccakError::Frontend(FrontendError::Layout(
            b_spartan_core::LayoutError::LimitExceeded {
                quantity: b_spartan_core::LayoutQuantity::PaddedBatchSize,
                ..
            }
        )))
    ));
    caps.frontend.layout.max_batch_size = 8;
    caps.check_shape(5)?;
    Ok(())
}
