use std::error::Error;

use b_spartan_core::{
    BinaryField128, ClaimError, LayoutLimits, OriginalDimensions, PackedClaim,
    PackedShape,
};
use p3_binary_field::TowerLevel;
use p3_field::PrimeCharacteristicRing;
use p3_multilinear_util::point::PointView;

type TestResult = Result<(), Box<dyn Error>>;

const LIMITS: LayoutLimits = LayoutLimits {
    max_batch_size: 8,
    max_rows: 8,
    max_input_wires: 257,
    max_public_bits: 381,
    max_private_bits: 387,
    max_table_elements: 2048,
    max_table_bytes: 32768,
};
const ORIGINAL: OriginalDimensions = OriginalDimensions {
    batch_size: 3,
    rows: 5,
    public_bits: 127,
    private_bits: 129,
};

#[test]
fn scalar_claim_accepts_only_the_empty_point() -> TestResult {
    let shape = PackedShape::new(
        OriginalDimensions {
            batch_size: 1,
            rows: 3,
            public_bits: 0,
            private_bits: 0,
        },
        &LIMITS,
    )?;
    let value = BinaryField128::from_repr(u128::MAX);
    let claim = PackedClaim::new(PointView::new(&[]), value, &shape)?;
    assert_eq!(claim.point().num_variables(), 0);
    assert_eq!(claim.value(), value);
    let coordinates = [BinaryField128::ZERO];
    assert_eq!(
        PackedClaim::new(PointView::new(coordinates.as_slice()), value, &shape)
            .err(),
        Some(ClaimError::PointLength {
            expected: 0,
            actual: 1
        })
    );
    Ok(())
}

#[test]
fn full_field_claim_borrows_coordinates_without_reordering() -> TestResult {
    let shape = PackedShape::new(ORIGINAL, &LIMITS)?;
    let coordinates = [
        BinaryField128::ZERO,
        BinaryField128::ONE,
        BinaryField128::from_repr(0x8001_0203_0405_0607_0809_0a0b_0c0d_0e0f),
    ];
    let value =
        BinaryField128::from_repr(0x0123_4567_89ab_cdef_fedc_ba98_7654_3210);
    let claim = PackedClaim::new(
        PointView::new(coordinates.as_slice()),
        value,
        &shape,
    )?;
    assert_eq!(claim.point().into_slice(), coordinates);
    assert_eq!(claim.point().into_slice().as_ptr(), coordinates.as_ptr());
    assert_eq!(claim.value(), value);
    Ok(())
}

#[test]
fn incorrect_point_lengths_reject_against_the_supplied_shape() -> TestResult {
    let shape = PackedShape::new(ORIGINAL, &LIMITS)?;
    let coordinates = [BinaryField128::ONE; 4];
    PackedClaim::new(
        PointView::new(&coordinates[..3]),
        BinaryField128::ONE,
        &shape,
    )?;
    for actual in [0, 1, 2, 4] {
        assert_eq!(
            PackedClaim::new(
                PointView::new(&coordinates[..actual]),
                BinaryField128::ONE,
                &shape
            )
            .err(),
            Some(ClaimError::PointLength {
                expected: 3,
                actual
            })
        );
    }
    let smaller = PackedShape::new(
        OriginalDimensions {
            private_bits: 128,
            ..ORIGINAL
        },
        &LIMITS,
    )?;
    PackedClaim::new(
        PointView::new(&coordinates[..2]),
        BinaryField128::ONE,
        &smaller,
    )?;
    assert_eq!(
        PackedClaim::new(
            PointView::new(&coordinates[..3]),
            BinaryField128::ONE,
            &smaller
        )
        .err(),
        Some(ClaimError::PointLength {
            expected: 2,
            actual: 3
        })
    );
    Ok(())
}
