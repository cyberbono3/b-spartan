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
fn builder_preserves_failed_budget_and_recovers_with_fresh_budget() -> TestResult
{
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
    Ok(())
}

#[test]
#[expect(clippy::unnecessary_wraps, reason = "Repository tests return Result.")]
fn shared_resource_errors_preserve_public_variants() -> TestResult {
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
