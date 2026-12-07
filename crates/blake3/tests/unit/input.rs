use b_spartan_core::{CodecError, CodecLimits};

use super::fixtures::{
    NONSTANDARD_CV, REFERENCE_HEX, REFERENCE_IV, TestResult, ascending, budget,
    limits, reference_case,
};
use super::*;

#[test]
fn frozen_reference_vectors_check_all_output_words() -> TestResult {
    for index in 0..REFERENCE_HEX.len() {
        let input = reference_case(index)?;
        let actual =
            input
                .context
                .oracle(&input.block, &limits(), &mut budget())?;
        assert_eq!(actual.0, input.expected.0, "reference case {index}");
    }
    Ok(())
}

#[test]
fn oracle_bounds_include_dependency_scratch_and_charge_work() -> TestResult {
    let input = reference_case(5)?;
    let mut limits = limits();
    limits.external_live_bytes = 37;
    limits.max_live_bytes = ORACLE_SCRATCH_BYTES
        + size_of::<CompressionContext>()
        + size_of::<MessageBlock>()
        + 37;
    assert_eq!(
        input.context.oracle(&input.block, &limits, &mut budget())?,
        input.expected
    );
    limits.max_live_bytes -= 1;
    assert!(matches!(
        input.context.oracle(&input.block, &limits, &mut budget()),
        Err(Blake3Error::LiveLimit { .. })
    ));
    limits.max_live_bytes += 1;
    let mut shared = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 0,
        work: 4095,
    });
    assert!(matches!(
        input.context.oracle(&input.block, &limits, &mut shared),
        Err(Blake3Error::Codec(CodecError::ResourceLimit {
            resource: CodecResource::Work,
            ..
        }))
    ));
    assert!(matches!(
        input.context.oracle(&input.block, &limits, &mut shared),
        Err(Blake3Error::Codec(CodecError::Failed))
    ));
    assert_eq!(
        input.context.oracle(&input.block, &limits, &mut budget())?,
        input.expected
    );
    Ok(())
}

#[test]
fn context_rejects_unsupported_length_and_flag_bits() -> TestResult {
    let words = MessageBlock(ascending()).words();
    assert_eq!(words[0], 0x0302_0100);
    assert_eq!(words[15], 0x3f3e_3d3c);
    assert_eq!(
        reference_case(5)?.context.parameters(),
        [0x89ab_cdef, 0x0123_4567, 63, 127]
    );
    CompressionContext::new(NONSTANDARD_CV, u64::MAX, 64, 127)?;
    assert!(matches!(
        CompressionContext::new(REFERENCE_IV, 0, 65, 0),
        Err(Blake3Error::BlockLength { actual: 65 })
    ));
    assert!(matches!(
        CompressionContext::new(REFERENCE_IV, 0, 0, 128),
        Err(Blake3Error::Flags { actual: 128 })
    ));
    assert!(matches!(
        CompressionContext::new(REFERENCE_IV, 0, u32::MAX, 0),
        Err(Blake3Error::BlockLength { actual: u32::MAX })
    ));
    Ok(())
}
