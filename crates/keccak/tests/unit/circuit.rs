use super::*;
use crate::component::resources::{component_budget, component_limits};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const REFERENCE_ROTATIONS: [[u32; 5]; 5] = [
    [0, 1, 62, 28, 27],
    [36, 44, 6, 55, 20],
    [3, 10, 43, 25, 39],
    [41, 45, 15, 21, 8],
    [18, 2, 61, 56, 14],
];

fn reference_affine(state: &[u64; 25]) -> [u64; 25] {
    let parity: [u64; 5] = std::array::from_fn(|x| {
        (0..5).fold(0, |column, y| column ^ state[x + 5 * y])
    });
    let mut output = [0; 25];
    for y in 0..5 {
        for x in 0..5 {
            let mixed = state[x + 5 * y]
                ^ parity[(x + 4) % 5]
                ^ parity[(x + 1) % 5].rotate_left(1);
            output[y + 5 * ((2 * x + 3 * y) % 5)] =
                mixed.rotate_left(REFERENCE_ROTATIONS[y][x]);
        }
    }
    output
}

#[test]
fn coordinate_mapping_covers_public_endpoints_and_private_layers() -> TestResult
{
    for slot in 0..3 {
        for bit in [0, 63, 64, 1599] {
            assert_eq!(
                Coordinate::new(slot, 0, bit)?.column()?,
                1 + slot * 3200 + bit
            );
            assert_eq!(
                Coordinate::new(slot, 24, bit)?.column()?,
                1601 + slot * 3200 + bit
            );
            for round in 1..24 {
                assert_eq!(
                    Coordinate::new(slot, round, bit)?.column()?,
                    9601 + slot * 36_800 + (round - 1) * 1600 + bit,
                );
            }
        }
    }
    for (slot, round, bit) in [(3, 0, 0), (0, 25, 0), (0, 0, 1600)] {
        assert!(matches!(
            Coordinate::new(slot, round, bit),
            Err(KeccakError::CircuitCoordinate { .. })
        ));
    }
    assert!(matches!(
        RowTerms::new(Coordinate::new(0, 24, 0)?),
        Err(KeccakError::CircuitCoordinate { round: 24, .. })
    ));
    Ok(())
}

fn affine_supports() -> TestResult<Vec<[usize; 11]>> {
    let mut supports = Vec::with_capacity(1600);
    for bit in 0..1600 {
        let columns = Coordinate::new(0, 0, bit)?.affine()?;
        let mut sorted = columns;
        sorted.sort_unstable();
        assert!(sorted.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(sorted.iter().all(|&column| (1..=1600).contains(&column)));
        supports.push(columns);
    }
    Ok(supports)
}

#[test]
fn all_unit_inputs_match_an_independent_forward_word_affine_map() -> TestResult
{
    let supports = affine_supports()?;
    assert_eq!(reference_affine(&[0; 25]), [0; 25]);
    for input in 0..1600 {
        let mut state = [0_u64; 25];
        state[input / 64] = 1 << (input % 64);
        let expected = reference_affine(&state);
        for (output, columns) in supports.iter().enumerate() {
            let actual = columns
                .iter()
                .fold(false, |sum, &column| sum ^ (column == input + 1));
            assert_eq!(
                actual,
                expected[output / 64] & (1 << (output % 64)) != 0
            );
        }
    }
    Ok(())
}

fn row_value(columns: &[usize], assignment: &[u8]) -> TestResult<u8> {
    columns.iter().try_fold(0, |value, &column| {
        Ok(value
            ^ assignment
                .get(column)
                .copied()
                .ok_or(KeccakError::Wire { column })?)
    })
}

fn chi_pivots(position: Coordinate) -> TestResult<[usize; 3]> {
    let supports = [
        position.affine()?,
        position.neighbor(1)?.affine()?,
        position.neighbor(2)?.affine()?,
    ];
    let mut pivots = [0; 3];
    for (index, support) in supports.iter().enumerate() {
        pivots[index] = support
            .iter()
            .copied()
            .find(|column| {
                supports.iter().enumerate().all(|(other, columns)| {
                    other == index || !columns.contains(column)
                })
            })
            .ok_or(KeccakError::Wire {
                column: INPUT_COLUMNS,
            })?;
    }
    Ok(pivots)
}

fn check_chi_position(position: Coordinate, iota: u8) -> TestResult {
    let terms = RowTerms::new(position)?;
    let pivots = chi_pivots(position)?;
    let output =
        Coordinate::new(position.slot, position.round + 1, position.bit)?
            .column()?;
    for input in 0..8_u8 {
        let bits = [input & 1, (input >> 1) & 1, (input >> 2) & 1];
        let mut assignment = vec![0; INPUT_COLUMNS];
        assignment[0] = 1;
        for (column, value) in pivots.into_iter().zip(bits) {
            assignment[column] = value;
        }
        let expected = bits[0] ^ ((1 ^ bits[1]) & bits[2]) ^ iota;
        for candidate in 0..2 {
            assignment[output] = candidate;
            let [a, b, c] = terms.matrices();
            let residual = (row_value(a, &assignment)?
                & row_value(b, &assignment)?)
                ^ row_value(c, &assignment)?;
            assert_eq!(residual == 0, candidate == expected);
        }
    }
    Ok(())
}

#[test]
fn chi_rows_bind_output_and_iota_for_every_boolean_input() -> TestResult {
    for slot in 0..3 {
        check_chi_position(Coordinate::new(slot, 0, 0)?, 1)?;
        check_chi_position(Coordinate::new(slot, 0, 1)?, 0)?;
        check_chi_position(Coordinate::new(slot, 23, 63)?, 1)?;
        check_chi_position(Coordinate::new(slot, 23, 1599)?, 0)?;
    }
    Ok(())
}

fn check_matrix(
    circuit: &Circuit,
    matrix: MatrixId,
    expected: usize,
) -> TestResult {
    let mut entries = 0;
    for row in 0..ROWS {
        let columns = circuit.row(matrix, row)?;
        entries += columns.len();
        assert!(columns.windows(2).all(|pair| pair[0] < pair[1]));
        for &column in columns {
            if column != 0 {
                let slot = if column < PRIVATE_START {
                    (column - 1) / 3200
                } else {
                    (column - PRIVATE_START) / 36_800
                };
                assert_eq!(slot, row / 38_400);
            }
        }
    }
    assert_eq!(entries, expected);
    Ok(())
}

#[test]
fn complete_emission_has_canonical_counts_and_disjoint_slots() -> TestResult {
    let limits = component_limits();
    let mut budget = component_budget();
    let built = build(&limits, &mut budget)?;
    assert_eq!(built.circuit.dimensions().rows, ROWS);
    assert_eq!(built.circuit.dimensions().public_bits, PUBLIC_BITS);
    assert_eq!(built.circuit.dimensions().private_bits, PRIVATE_BITS);
    assert_eq!(built.circuit.nonzeros(), CANONICAL_NONZEROS);
    assert_eq!(built.circuit.encoded_len(&limits.frontend)?, 35_022_900);
    assert!(built.peak_bytes >= 107_833_440);
    for (matrix, expected) in [MatrixId::A, MatrixId::B, MatrixId::C]
        .into_iter()
        .zip(RAW_ENTRIES)
    {
        check_matrix(&built.circuit, matrix, expected)?;
    }
    Ok(())
}

#[test]
fn builder_rejects_incomplete_counts_and_overfull_rows() -> TestResult {
    let limits = component_limits();
    let mut budget = component_budget();
    let mut builder = Builder::new(&limits, &mut budget)?;
    assert!(matches!(
        builder.check_counts(),
        Err(KeccakError::CircuitShape { rows: 0, .. })
    ));
    builder.rows = ROWS;
    assert!(matches!(
        builder.check_counts(),
        Err(KeccakError::MatrixCount {
            matrix: MatrixId::A,
            actual: 0,
            ..
        })
    ));
    let terms = RowTerms::new(Coordinate::new(0, 0, 0)?)?;
    assert!(matches!(
        builder.append(&terms),
        Err(KeccakError::Capacity { capacity: ROWS, .. })
    ));
    builder.rows = usize::MAX;
    assert!(matches!(builder.append(&terms), Err(KeccakError::Overflow)));
    Ok(())
}

#[test]
fn builder_transitions_reject_unemitted_and_overfull_rows() -> TestResult {
    let limits = component_limits();
    let mut budget = component_budget();
    let incomplete = Builder::new(&limits, &mut budget)?;
    assert!(matches!(
        incomplete.finish(),
        Err(KeccakError::CircuitShape {
            rows: 0,
            private_bits: PRIVATE_BITS,
        })
    ));
    let mut overfull = Builder::new(&limits, &mut budget)?;
    overfull.rows = ROWS;
    assert!(matches!(
        overfull.emit(),
        Err(KeccakError::Capacity { required, capacity: ROWS })
            if required == ROWS + 1
    ));
    Ok(())
}

#[test]
fn raw_rows_reject_invalid_columns_capacity_and_offsets() -> TestResult {
    let mut matrix = RawMatrix {
        entries: Vec::with_capacity(1),
        offsets: vec![0],
    };
    assert!(matches!(
        matrix.append(&[INPUT_COLUMNS]),
        Err(KeccakError::Wire {
            column: INPUT_COLUMNS
        })
    ));
    assert!(matches!(
        matrix.append(&[0, 1]),
        Err(KeccakError::Capacity { capacity: 1, .. })
    ));
    matrix.offsets.push(2);
    let limits = component_limits();
    let mut memory = LiveInventory::new(&limits, 0)?;
    let mut budget = component_budget();
    assert!(matches!(
        matrix.views(&mut memory, &mut budget),
        Err(KeccakError::Capacity {
            required: 2,
            capacity: 1
        })
    ));
    Ok(())
}
