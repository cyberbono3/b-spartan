use crate::resource::ResourceError;
use b_spartan_core::{CodecError, CodecResource};

use super::super::CompressionProgram;
type TestResult = Result<(), Box<dyn std::error::Error>>;
fn budget() -> CodecBudget {
    component_budget()
}
fn limits() -> ExampleLimits {
    component_limits()
}
use super::*;

#[test]
fn overflow_capacity_and_failed_budget_are_structured() -> TestResult {
    assert!(matches!(
        checked(None).map_err(Sha256Error::from),
        Err(Sha256Error::Overflow)
    ));
    assert!(matches!(
        bytes::<u64>(usize::MAX).map_err(Sha256Error::from),
        Err(Sha256Error::Overflow)
    ));
    assert!(matches!(
        total(&[usize::MAX, 1]).map_err(Sha256Error::from),
        Err(Sha256Error::Overflow)
    ));
    assert!(matches!(
        push(&mut Vec::<u8>::new(), 0).map_err(Sha256Error::from),
        Err(Sha256Error::Capacity {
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
        Err(Sha256Error::Codec(CodecError::ResourceLimit {
            resource: CodecResource::Allocation,
            ..
        }))
    ));
    assert!(matches!(
        CompressionProgram::build(&limits(), &mut shared),
        Err(Sha256Error::Codec(CodecError::Failed))
    ));
    CompressionProgram::build(&limits(), &mut budget())?;
    let mut caps = limits();
    caps.external_live_bytes = usize::MAX;
    assert!(matches!(
        LiveInventory::new(&caps, 1).map_err(Sha256Error::from),
        Err(Sha256Error::Overflow)
    ));
    Ok(())
}

#[test]
fn shared_resource_errors_preserve_public_variants() -> TestResult {
    assert_eq!(checked(Some(7))?, 7);
    assert!(matches!(
        Sha256Error::from(ResourceError::Overflow),
        Sha256Error::Overflow
    ));
    assert!(matches!(
        Sha256Error::from(ResourceError::LiveLimit {
            actual: 2,
            limit: 1
        }),
        Sha256Error::LiveLimit {
            actual: 2,
            limit: 1
        }
    ));
    assert!(matches!(
        Sha256Error::from(ResourceError::Capacity {
            required: 2,
            capacity: 1
        }),
        Sha256Error::Capacity {
            required: 2,
            capacity: 1
        }
    ));
    assert!(matches!(
        Sha256Error::from(ResourceError::Wire { column: 7 }),
        Sha256Error::Wire { column: 7 }
    ));
    assert!(matches!(
        Sha256Error::from(ResourceError::Frontend(
            b_spartan::r1cs::FrontendError::Overflow
        )),
        Sha256Error::Frontend(b_spartan::r1cs::FrontendError::Overflow)
    ));
    assert!(matches!(
        Sha256Error::from(ResourceError::Codec(CodecError::Failed)),
        Sha256Error::Codec(CodecError::Failed)
    ));
    Ok(())
}
