use b_spartan_core::{CodecError, CodecResource};

use super::super::CompressionProgram;
use super::super::input::fixtures::{TestResult, budget, limits};
use super::*;

#[test]
fn overflow_capacity_and_failed_budget_are_structured() -> TestResult {
    assert!(matches!(checked(None), Err(Blake3Error::Overflow)));
    assert!(matches!(
        bytes::<u64>(usize::MAX),
        Err(Blake3Error::Overflow)
    ));
    assert!(matches!(
        total(&[usize::MAX, 1]),
        Err(Blake3Error::Overflow)
    ));
    assert!(matches!(
        push(&mut Vec::<u8>::new(), 0),
        Err(Blake3Error::Capacity {
            required: 1,
            capacity: 0
        })
    ));
    let mut shared = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 0,
        work: 2_000_000_000,
    });
    assert!(matches!(
        CompressionProgram::build(&limits(), &mut shared),
        Err(Blake3Error::Codec(CodecError::ResourceLimit {
            resource: CodecResource::Allocation,
            ..
        }))
    ));
    assert!(matches!(
        CompressionProgram::build(&limits(), &mut shared),
        Err(Blake3Error::Codec(CodecError::Failed))
    ));
    CompressionProgram::build(&limits(), &mut budget())?;
    let mut caps = limits();
    caps.external_live_bytes = usize::MAX;
    assert!(matches!(
        LiveInventory::new(&caps, 1),
        Err(Blake3Error::Overflow)
    ));
    Ok(())
}
