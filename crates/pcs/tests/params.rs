use std::{error::Error, slice};

use super::{
    GeometryLimits, GeometryQuantity, GeometryResources, LevelGeometry,
    ParameterError, PcsEventCounts,
};

type TestResult = Result<(), Box<dyn Error>>;

const LIMITS: GeometryLimits = GeometryLimits {
    max_packed_elements: usize::MAX,
    max_row_width: usize::MAX,
    max_encoded_rows: usize::MAX,
    max_tree_depth: usize::MAX,
    max_allocation_bytes: usize::MAX,
    max_work_units: usize::MAX,
};

#[test]
fn recursive_folds_reject_zero_scalar_and_invalid_shifts() -> TestResult {
    LevelGeometry::new(512, 1, 160, &LIMITS)?;
    for (fold_variables, queries) in
        [(0, 160), (9, 160), (10, 160), (usize::BITS, 160), (1, 0)]
    {
        assert_eq!(
            LevelGeometry::new(512, fold_variables, queries, &LIMITS),
            Err(ParameterError::InvalidFold {
                input_elements: 512,
                fold_variables
            }),
        );
    }
    Ok(())
}

#[test]
fn query_checks_reject_changed_counts_and_too_small_domains() -> TestResult {
    LevelGeometry::new(256, 1, 160, &LIMITS)?;
    for (fold_variables, queries, encoded_rows) in
        [(1, 159, 512), (1, 161, 512), (3, 160, 128)]
    {
        assert_eq!(
            LevelGeometry::new(256, fold_variables, queries, &LIMITS),
            Err(ParameterError::InvalidQueryDomain {
                queries,
                encoded_rows
            }),
        );
    }
    Ok(())
}

#[test]
fn encoded_domain_overflow_rejects_before_tree_depth() -> TestResult {
    LevelGeometry::new(1, 0, 0, &LIMITS)?;
    assert_eq!(
        LevelGeometry::new(usize::MAX / 2 + 1, 0, 0, &LIMITS),
        Err(ParameterError::Overflow {
            quantity: GeometryQuantity::EncodedRows
        }),
    );
    Ok(())
}

#[test]
fn commitment_payload_overflow_rejects_after_valid_level_geometry() -> TestResult
{
    let scalar = LevelGeometry::new(1, 0, 0, &LIMITS)?;
    let scalar_levels = slice::from_ref(&scalar);
    let scalar_events = PcsEventCounts::new(scalar_levels);
    GeometryResources::new(scalar_levels, 1, &scalar_events)?;

    let packed = 1_usize << (usize::BITS - 6);
    let large = LevelGeometry::new(packed, 0, 0, &LIMITS)?;
    let levels = slice::from_ref(&large);
    let events = PcsEventCounts::new(levels);
    assert_eq!(
        GeometryResources::new(levels, packed, &events),
        Err(ParameterError::Overflow {
            quantity: GeometryQuantity::AllocationBytes
        }),
    );
    Ok(())
}

#[cfg(target_pointer_width = "64")]
#[test]
fn native_row_prefix_rejects_width_beyond_u32() -> TestResult {
    LevelGeometry::new(512, 1, 160, &LIMITS)?;
    assert_eq!(
        LevelGeometry::new(1_usize << 33, 32, 160, &LIMITS),
        Err(ParameterError::RowWidthOverflow {
            width: 1_usize << 32
        }),
    );
    Ok(())
}
