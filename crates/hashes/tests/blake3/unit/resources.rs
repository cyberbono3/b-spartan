use crate::resource::ResourceError;
use b_spartan_core::{CodecError, CodecResource};

use super::super::CompressionProgram;
use super::super::input::fixtures::{TestResult, budget, limits};
use super::*;

#[test]
fn overflow_capacity_and_failed_budget_are_structured() -> TestResult {
    assert!(matches!(
        checked(None).map_err(Blake3Error::from),
        Err(Blake3Error::Overflow)
    ));
    assert!(matches!(
        bytes::<u64>(usize::MAX).map_err(Blake3Error::from),
        Err(Blake3Error::Overflow)
    ));
    assert!(matches!(
        total(&[usize::MAX, 1]).map_err(Blake3Error::from),
        Err(Blake3Error::Overflow)
    ));
    assert!(matches!(
        push(&mut Vec::<u8>::new(), 0).map_err(Blake3Error::from),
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
        LiveInventory::new(&caps, 1).map_err(Blake3Error::from),
        Err(Blake3Error::Overflow)
    ));
    Ok(())
}

#[test]
fn shared_resource_errors_preserve_public_variants() -> TestResult {
    assert_eq!(checked(Some(7))?, 7);
    assert!(matches!(
        Blake3Error::from(ResourceError::Overflow),
        Blake3Error::Overflow
    ));
    assert!(matches!(
        Blake3Error::from(ResourceError::LiveLimit {
            actual: 2,
            limit: 1
        }),
        Blake3Error::LiveLimit {
            actual: 2,
            limit: 1
        }
    ));
    assert!(matches!(
        Blake3Error::from(ResourceError::Capacity {
            required: 2,
            capacity: 1
        }),
        Blake3Error::Capacity {
            required: 2,
            capacity: 1
        }
    ));
    assert!(matches!(
        Blake3Error::from(ResourceError::Wire { column: 7 }),
        Blake3Error::Wire { column: 7 }
    ));
    assert!(matches!(
        Blake3Error::from(ResourceError::Frontend(
            b_spartan::r1cs::FrontendError::Overflow
        )),
        Blake3Error::Frontend(b_spartan::r1cs::FrontendError::Overflow)
    ));
    assert!(matches!(
        Blake3Error::from(ResourceError::Codec(CodecError::Failed)),
        Blake3Error::Codec(CodecError::Failed)
    ));
    Ok(())
}

#[test]
fn raw_entry_preflight_uses_emitted_terms_not_reserved_capacity() -> TestResult
{
    use b_spartan::r1cs::{FrontendError, FrontendQuantity};

    let reserved = super::super::RAW_ENTRIES.iter().sum::<usize>();
    assert_eq!(reserved, 145_632);
    assert!(reserved > CANONICAL_NONZEROS);
    let mut caps = limits();
    caps.frontend.max_raw_entries = CANONICAL_NONZEROS;
    check_construction(&caps)?;
    let program = CompressionProgram::build(&caps, &mut budget())?;
    assert_eq!(program.circuit.nonzeros(), CANONICAL_NONZEROS);
    let mut exhausted = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 0,
        work: 2_000_000_000,
    });
    caps.frontend.max_raw_entries -= 1;
    assert!(matches!(
        CompressionProgram::build(&caps, &mut exhausted),
        Err(Blake3Error::Frontend(FrontendError::Limit {
            quantity: FrontendQuantity::RawEntries,
            actual: CANONICAL_NONZEROS,
            limit,
        })) if limit == CANONICAL_NONZEROS - 1
    ));
    exhausted.charge(CodecResource::Work, 0)?;
    caps.frontend.max_raw_entries += 1;
    assert!(matches!(
        CompressionProgram::build(&caps, &mut exhausted),
        Err(Blake3Error::Codec(CodecError::ResourceLimit {
            resource: CodecResource::Allocation,
            ..
        }))
    ));
    Ok(())
}
