use std::error::Error;

use b_spartan_core::{
    BinaryField128, LayoutDimensions, LayoutError, LayoutLimits,
    LayoutQuantity as Q, OriginalDimensions, PackedShape,
};
use p3_binary_field::TowerLevel;
use p3_field::PrimeCharacteristicRing;
use p3_multilinear_util::point::PointView;

type TestResult = Result<(), Box<dyn Error>>;

const SINGLETON: OriginalDimensions = OriginalDimensions {
    batch_size: 1,
    rows: 1,
    public_bits: 0,
    private_bits: 0,
};
const NONPOWER: OriginalDimensions = OriginalDimensions {
    batch_size: 3,
    rows: 5,
    public_bits: 127,
    private_bits: 129,
};
const EXACT: LayoutLimits = LayoutLimits {
    max_batch_size: 4,
    max_rows: 8,
    max_input_wires: 257,
    max_public_bits: 381,
    max_private_bits: 387,
    max_table_elements: 2048,
    max_table_bytes: 32768,
};
const ARITHMETIC_LIMITS: LayoutLimits = LayoutLimits {
    max_batch_size: usize::MAX,
    max_rows: usize::MAX,
    max_input_wires: usize::MAX,
    max_public_bits: usize::MAX,
    max_private_bits: usize::MAX,
    max_table_elements: usize::MAX,
    max_table_bytes: usize::MAX,
};

#[test]
fn singleton_geometry_includes_zero_lengths_and_rounds() -> TestResult {
    let shape = PackedShape::new(SINGLETON, &EXACT)?;
    assert_eq!(shape.original(), &SINGLETON);
    assert_eq!(
        shape.dimensions(),
        &LayoutDimensions {
            input_wires: 1,
            public_bits: 0,
            private_bits: 0,
            batch_size: 1,
            rows: 1,
            half_width: 128,
            columns: 256,
            witness_bits: 128,
            row_elements: 1,
            assignment_elements: 256,
            packed_elements: 1,
            d_t: 0,
            d_x: 0,
            d_h: 7,
            d_y: 8,
            ell: 7,
            n_p: 0,
            outer_rounds: 0,
        }
    );
    let with_rows = PackedShape::new(
        OriginalDimensions {
            rows: 3,
            ..SINGLETON
        },
        &EXACT,
    )?;
    assert_eq!(with_rows.dimensions().packed_elements, 1);
    assert_eq!(with_rows.dimensions().outer_rounds, 2);
    Ok(())
}

#[test]
fn nonpower_geometry_matches_independent_counts() -> TestResult {
    let shape = PackedShape::new(NONPOWER, &EXACT)?;
    assert_eq!(shape.original(), &NONPOWER);
    assert_eq!(
        shape.dimensions(),
        &LayoutDimensions {
            input_wires: 257,
            public_bits: 381,
            private_bits: 387,
            batch_size: 4,
            rows: 8,
            half_width: 256,
            columns: 512,
            witness_bits: 1024,
            row_elements: 32,
            assignment_elements: 2048,
            packed_elements: 8,
            d_t: 2,
            d_x: 3,
            d_h: 8,
            d_y: 9,
            ell: 10,
            n_p: 3,
            outer_rounds: 5,
        }
    );
    Ok(())
}

#[test]
fn power_boundaries_match_independent_shapes() -> TestResult {
    let cases = [
        ((2, 4, 0, 0), (2, 4, 128, 2, 1)),
        ((3, 5, 0, 0), (4, 8, 128, 4, 2)),
        ((1, 1, 127, 0), (1, 1, 128, 1, 0)),
        ((1, 1, 128, 0), (1, 1, 256, 2, 1)),
        ((1, 1, 0, 128), (1, 1, 128, 1, 0)),
        ((1, 1, 0, 129), (1, 1, 256, 2, 1)),
        ((256, 1, 0, 0), (256, 1, 128, 256, 8)),
        ((257, 1, 0, 0), (512, 1, 128, 512, 9)),
        ((65536, 1, 0, 0), (65536, 1, 128, 65536, 16)),
        ((65537, 1, 0, 0), (131_072, 1, 128, 131_072, 17)),
    ];
    for ((batch_size, rows, public_bits, private_bits), expected) in cases {
        let shape = PackedShape::new(
            OriginalDimensions {
                batch_size,
                rows,
                public_bits,
                private_bits,
            },
            &ARITHMETIC_LIMITS,
        )?;
        let d = shape.dimensions();
        assert_eq!(
            (d.batch_size, d.rows, d.half_width, d.packed_elements, d.n_p),
            expected
        );
    }
    Ok(())
}

#[test]
#[expect(clippy::unnecessary_wraps, reason = "Repository tests return Result.")]
fn empty_dimensions_reject_structurally() -> TestResult {
    for (original, quantity) in [
        (
            OriginalDimensions {
                batch_size: 0,
                ..SINGLETON
            },
            Q::BatchSize,
        ),
        (
            OriginalDimensions {
                rows: 0,
                ..SINGLETON
            },
            Q::Rows,
        ),
    ] {
        assert_eq!(
            PackedShape::new(original, &EXACT).err(),
            Some(LayoutError::Empty { quantity })
        );
    }
    Ok(())
}

#[test]
fn original_and_padded_caps_are_enforced() -> TestResult {
    PackedShape::new(NONPOWER, &EXACT)?;
    let cases = [
        (
            LayoutLimits {
                max_batch_size: 2,
                ..EXACT
            },
            Q::BatchSize,
            3,
            2,
        ),
        (
            LayoutLimits {
                max_batch_size: 3,
                ..EXACT
            },
            Q::PaddedBatchSize,
            4,
            3,
        ),
        (
            LayoutLimits {
                max_rows: 4,
                ..EXACT
            },
            Q::Rows,
            5,
            4,
        ),
        (
            LayoutLimits {
                max_rows: 7,
                ..EXACT
            },
            Q::PaddedRows,
            8,
            7,
        ),
        (
            LayoutLimits {
                max_input_wires: 256,
                ..EXACT
            },
            Q::InputWires,
            257,
            256,
        ),
        (
            LayoutLimits {
                max_public_bits: 380,
                ..EXACT
            },
            Q::PublicBits,
            381,
            380,
        ),
        (
            LayoutLimits {
                max_private_bits: 386,
                ..EXACT
            },
            Q::PrivateBits,
            387,
            386,
        ),
    ];
    for (limits, quantity, actual, limit) in cases {
        assert_eq!(
            PackedShape::new(NONPOWER, &limits).err(),
            Some(LayoutError::LimitExceeded {
                quantity,
                actual,
                limit,
            })
        );
    }
    Ok(())
}

#[test]
fn table_element_caps_are_enforced() -> TestResult {
    PackedShape::new(NONPOWER, &EXACT)?;
    let cases = [
        (
            LayoutLimits {
                max_table_elements: 255,
                ..EXACT
            },
            Q::HalfWidth,
            256,
            255,
        ),
        (
            LayoutLimits {
                max_table_elements: 511,
                ..EXACT
            },
            Q::Columns,
            512,
            511,
        ),
        (
            LayoutLimits {
                max_table_elements: 1023,
                ..EXACT
            },
            Q::WitnessTable,
            1024,
            1023,
        ),
        (
            LayoutLimits {
                max_table_elements: 2047,
                ..EXACT
            },
            Q::AssignmentTable,
            2048,
            2047,
        ),
    ];
    for (limits, quantity, actual, limit) in cases {
        assert_eq!(
            PackedShape::new(NONPOWER, &limits).err(),
            Some(LayoutError::LimitExceeded {
                quantity,
                actual,
                limit,
            })
        );
    }
    Ok(())
}

#[test]
fn zero_input_caps_accept_empty_and_reject_one_bit() -> TestResult {
    let zero = LayoutLimits {
        max_public_bits: 0,
        max_private_bits: 0,
        ..EXACT
    };
    PackedShape::new(SINGLETON, &zero)?;
    for (original, quantity) in [
        (
            OriginalDimensions {
                public_bits: 1,
                ..SINGLETON
            },
            Q::PublicBits,
        ),
        (
            OriginalDimensions {
                private_bits: 1,
                ..SINGLETON
            },
            Q::PrivateBits,
        ),
    ] {
        assert_eq!(
            PackedShape::new(original, &zero).err(),
            Some(LayoutError::LimitExceeded {
                quantity,
                actual: 1,
                limit: 0,
            })
        );
    }
    Ok(())
}

#[test]
fn row_and_field_byte_caps_have_independent_controls() -> TestResult {
    let row_shape = OriginalDimensions {
        rows: 1024,
        ..SINGLETON
    };
    let row_limits = LayoutLimits {
        max_rows: 1024,
        max_table_elements: 1024,
        max_table_bytes: 16384,
        ..EXACT
    };
    PackedShape::new(row_shape, &row_limits)?;
    assert_eq!(
        PackedShape::new(
            row_shape,
            &LayoutLimits {
                max_table_elements: 1023,
                ..row_limits
            }
        )
        .err(),
        Some(LayoutError::LimitExceeded {
            quantity: Q::RowTable,
            actual: 1024,
            limit: 1023,
        })
    );
    for (original, limits, quantity, actual, limit) in [
        (
            NONPOWER,
            LayoutLimits {
                max_table_bytes: 16383,
                ..EXACT
            },
            Q::WitnessTable,
            16384,
            16383,
        ),
        (
            row_shape,
            LayoutLimits {
                max_table_bytes: 16383,
                ..row_limits
            },
            Q::RowTable,
            16384,
            16383,
        ),
        (
            NONPOWER,
            LayoutLimits {
                max_table_bytes: 32767,
                ..EXACT
            },
            Q::AssignmentTable,
            32768,
            32767,
        ),
    ] {
        assert_eq!(
            PackedShape::new(original, &limits).err(),
            Some(LayoutError::TableBytesExceeded {
                quantity,
                actual,
                limit,
            })
        );
    }
    Ok(())
}

#[test]
#[expect(clippy::unnecessary_wraps, reason = "Repository tests return Result.")]
fn early_limits_precede_padding_overflow() -> TestResult {
    for (original, quantity, limit) in [
        (
            OriginalDimensions {
                batch_size: usize::MAX,
                ..SINGLETON
            },
            Q::BatchSize,
            4,
        ),
        (
            OriginalDimensions {
                rows: usize::MAX,
                ..SINGLETON
            },
            Q::Rows,
            8,
        ),
    ] {
        assert_eq!(
            PackedShape::new(original, &EXACT).err(),
            Some(LayoutError::LimitExceeded {
                quantity,
                actual: usize::MAX,
                limit,
            })
        );
    }
    Ok(())
}

#[test]
#[expect(clippy::unnecessary_wraps, reason = "Repository tests return Result.")]
fn original_and_padding_overflow_reject_without_allocating() -> TestResult {
    let high = usize::MAX / 2 + 1;
    let cases = [
        (
            OriginalDimensions {
                public_bits: usize::MAX,
                ..SINGLETON
            },
            Q::InputWires,
        ),
        (
            OriginalDimensions {
                public_bits: usize::MAX - 1,
                private_bits: 1,
                ..SINGLETON
            },
            Q::InputWires,
        ),
        (
            OriginalDimensions {
                batch_size: 2,
                public_bits: high,
                ..SINGLETON
            },
            Q::PublicBits,
        ),
        (
            OriginalDimensions {
                batch_size: 2,
                private_bits: high,
                ..SINGLETON
            },
            Q::PrivateBits,
        ),
        (
            OriginalDimensions {
                batch_size: usize::MAX,
                ..SINGLETON
            },
            Q::PaddedBatchSize,
        ),
        (
            OriginalDimensions {
                rows: usize::MAX,
                ..SINGLETON
            },
            Q::PaddedRows,
        ),
        (
            OriginalDimensions {
                private_bits: high + 1,
                ..SINGLETON
            },
            Q::HalfWidth,
        ),
        (
            OriginalDimensions {
                private_bits: high,
                ..SINGLETON
            },
            Q::Columns,
        ),
    ];
    for (original, quantity) in cases {
        assert_eq!(
            PackedShape::new(original, &ARITHMETIC_LIMITS).err(),
            Some(LayoutError::Overflow { quantity })
        );
    }
    Ok(())
}

#[test]
#[expect(clippy::unnecessary_wraps, reason = "Repository tests return Result.")]
fn table_element_and_byte_overflow_reject_without_allocating() -> TestResult {
    let high = usize::MAX / 2 + 1;
    let cases = [
        (
            OriginalDimensions {
                batch_size: high,
                ..SINGLETON
            },
            Q::WitnessTable,
        ),
        (
            OriginalDimensions {
                batch_size: 2,
                rows: high,
                ..SINGLETON
            },
            Q::RowTable,
        ),
        (
            OriginalDimensions {
                batch_size: high / 128,
                ..SINGLETON
            },
            Q::WitnessTable,
        ),
        (
            OriginalDimensions {
                rows: high,
                ..SINGLETON
            },
            Q::RowTable,
        ),
        (
            OriginalDimensions {
                private_bits: high / 16,
                ..SINGLETON
            },
            Q::AssignmentTable,
        ),
    ];
    for (original, quantity) in cases {
        assert_eq!(
            PackedShape::new(original, &ARITHMETIC_LIMITS).err(),
            Some(LayoutError::Overflow { quantity })
        );
    }
    Ok(())
}

#[test]
fn witness_addresses_cover_boundaries_and_padded_instances() -> TestResult {
    let shape = PackedShape::new(NONPOWER, &EXACT)?;
    for ((instance, column), expected) in [
        ((0, 0), 0),
        ((0, 127), 127),
        ((0, 128), 128),
        ((1, 0), 256),
        ((2, 129), 641),
        ((3, 255), 1023),
    ] {
        assert_eq!(shape.witness_index(instance, column)?, expected);
    }
    for (instance, column, quantity, index, bound) in [
        (4, 0, Q::PaddedBatchSize, 4, 4),
        (usize::MAX, 0, Q::PaddedBatchSize, usize::MAX, 4),
        (0, 256, Q::HalfWidth, 256, 256),
        (0, usize::MAX, Q::HalfWidth, usize::MAX, 256),
    ] {
        assert_eq!(
            shape.witness_index(instance, column),
            Err(LayoutError::IndexOutOfBounds {
                quantity,
                index,
                bound,
            })
        );
    }
    Ok(())
}

#[test]
fn packing_vectors_preserve_lsb_bytes_and_msb_coordinates() -> TestResult {
    let shape = PackedShape::new(NONPOWER, &EXACT)?;
    let mut bytes = [0_u8; 128];
    for (offset, byte) in [
        (0, 0x81),
        (1, 0x01),
        (7, 0x80),
        (8, 0x01),
        (15, 0x80),
        (16, 0x01),
        (32, 0xa5),
        (48, 0x02),
        (64, 0x80),
        (80, 0x02),
        (96, 0x40),
        (127, 0x80),
    ] {
        bytes[offset] = byte;
    }
    assert_eq!(bytes.len() / 16, shape.dimensions().packed_elements);
    assert_eq!(shape.dimensions().n_p, 3);
    let expected = [
        0x8000_0000_0000_0001_8000_0000_0000_0181_u128,
        1,
        0xa5,
        2,
        0x80,
        2,
        0x40,
        1 << 127,
    ];
    for (block, expected) in bytes.as_chunks::<16>().0.iter().zip(expected) {
        let value = BinaryField128::from_le_byte_iter(block.iter().copied());
        assert_eq!(value.to_repr(), expected);
    }
    let address = shape.witness_index(2, 129)?;
    assert_eq!(
        (address / 8, address % 8, address / 128, address % 128),
        (80, 1, 5, 1)
    );
    assert_eq!(bytes[80] & 2, 2);
    assert_eq!(bytes[80] & 1, 0);
    let one = BinaryField128::ONE;
    let zero = BinaryField128::ZERO;
    let coordinates = [one, zero, zero, zero, zero, zero, zero, one, one, one];
    assert_eq!(shape.witness_index(2, 7)?, 519);
    let mut full_weights = [zero; 1024];
    full_weights[519] = one;
    assert_eq!(
        PointView::new(coordinates.as_slice()).equality_weights_msb(),
        full_weights
    );
    let mut high_weights = [zero; 8];
    high_weights[4] = one;
    assert_eq!(
        PointView::new(&coordinates[..3]).equality_weights_msb(),
        high_weights
    );
    let mut low_weights = [zero; 128];
    low_weights[7] = one;
    assert_eq!(
        PointView::new(&coordinates[3..]).equality_weights_msb(),
        low_weights
    );
    assert_eq!(bytes[64] & 0x80, 0x80);
    let scalar = BinaryField128::from_le_bytes([0x81; 16]);
    assert_eq!(scalar.to_repr(), 0x8181_8181_8181_8181_8181_8181_8181_8181);
    Ok(())
}
