use std::error::Error;

use b_spartan::r1cs::{
    BatchIdentity, Circuit, CircuitDimensions, CircuitInput, FrontendError,
    FrontendLimits, MatrixId, MatrixPoint, SparseEntry, Statement,
    StatementInput, WitnessBatch,
};
use b_spartan_core::{BinaryField128, CodecBudget, CodecLimits, LayoutLimits};
use p3_binary_field::TowerLevel;
use p3_field::PrimeCharacteristicRing;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
type Field = BinaryField128;

const AND_BYTES: [u8; 84] = [
    1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0,
    0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0,
    0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0,
    0, 1, 0, 0, 0, 1, 0, 0, 0,
];

const AND_DIGEST: [u8; 32] = [
    0xd9, 0xc3, 0x7b, 0xc7, 0x61, 0xb3, 0xa3, 0x89, 0xeb, 0x2d, 0x9e, 0x8a,
    0xc8, 0xa0, 0xe9, 0xcf, 0x36, 0x6c, 0xec, 0x55, 0xa3, 0x7d, 0x92, 0xe8,
    0x71, 0x87, 0xd2, 0xb2, 0x36, 0x53, 0xed, 0xca,
];

fn limits() -> FrontendLimits {
    FrontendLimits {
        layout: LayoutLimits {
            max_batch_size: 16,
            max_rows: 16,
            max_input_wires: 1024,
            max_public_bits: 4096,
            max_private_bits: 4096,
            max_table_elements: 16_384,
            max_table_bytes: 262_144,
        },
        max_raw_entries: 4096,
        max_nonzeros: 4096,
        max_circuit_bytes: 65_536,
        max_batch_identity_bytes: 64,
        max_live_bytes: 16_777_216,
        max_work_units: 16_777_216,
    }
}

fn budget() -> CodecBudget {
    CodecBudget::new(CodecLimits {
        bytes: 16_777_216,
        allocation: 16_777_216,
        work: 67_108_864,
    })
}

fn term(column: usize) -> SparseEntry {
    SparseEntry {
        column,
        coefficient: 1,
    }
}

fn and_circuit() -> TestResult<Circuit> {
    let a = [term(2)];
    let b = [term(3)];
    let c = [term(1)];
    Ok(Circuit::new(
        CircuitInput {
            dimensions: CircuitDimensions {
                rows: 1,
                public_bits: 1,
                private_bits: 2,
            },
            matrices: [&[&a], &[&b], &[&c]],
        },
        &limits(),
        &mut budget(),
    )?)
}

fn assert_truth(
    circuit: &Circuit,
    x: u8,
    y: u8,
    output: u8,
    satisfied: bool,
) -> TestResult {
    let public = [output];
    let private = [x | (y << 1)];
    let statement = Statement::new(
        circuit,
        StatementInput {
            batch_size: 1,
            public_bits: &public,
            batch_identity: BatchIdentity::from(b"truth".as_slice()),
        },
        &limits(),
        &mut budget(),
    )?;
    let witness =
        WitnessBatch::new(&statement, &private, &limits(), &mut budget())?;
    let result = statement.check_relation(&witness, &limits(), &mut budget());
    if satisfied {
        result?;
    } else {
        assert!(matches!(
            result,
            Err(FrontendError::Unsatisfied {
                instance: 0,
                row: 0
            })
        ));
    }
    Ok(())
}

#[test]
fn frontend_and_matches_the_boolean_truth_table() -> TestResult {
    let circuit = and_circuit()?;
    for x in 0..=1 {
        for y in 0..=1 {
            for output in 0..=1 {
                assert_truth(&circuit, x, y, output, output == (x & y))?;
            }
        }
    }
    Ok(())
}

#[test]
fn frontend_xor_matches_the_boolean_truth_table() -> TestResult {
    let a = [term(2), term(3), term(1)];
    let b = [term(0)];
    let circuit = Circuit::new(
        CircuitInput {
            dimensions: CircuitDimensions {
                rows: 1,
                public_bits: 1,
                private_bits: 2,
            },
            matrices: [&[&a], &[&b], &[&[]]],
        },
        &limits(),
        &mut budget(),
    )?;
    for x in 0..=1 {
        for y in 0..=1 {
            for output in 0..=1 {
                assert_truth(&circuit, x, y, output, output == (x ^ y))?;
            }
        }
    }
    Ok(())
}

#[test]
fn frontend_characteristic_two_accepts_two_ones() -> TestResult {
    let a = [term(1), term(2)];
    let b = [term(0)];
    let circuit = Circuit::new(
        CircuitInput {
            dimensions: CircuitDimensions {
                rows: 1,
                public_bits: 0,
                private_bits: 2,
            },
            matrices: [&[&a], &[&b], &[&[]]],
        },
        &limits(),
        &mut budget(),
    )?;
    let statement = Statement::new(
        &circuit,
        StatementInput {
            batch_size: 1,
            public_bits: &[],
            batch_identity: BatchIdentity::from(b"gf2".as_slice()),
        },
        &limits(),
        &mut budget(),
    )?;
    let witness =
        WitnessBatch::new(&statement, &[3], &limits(), &mut budget())?;
    statement.check_relation(&witness, &limits(), &mut budget())?;
    Ok(())
}

#[test]
fn frontend_two_failed_rows_cannot_cancel() -> TestResult {
    let a = [term(1)];
    let b = [term(0)];
    let circuit = Circuit::new(
        CircuitInput {
            dimensions: CircuitDimensions {
                rows: 2,
                public_bits: 0,
                private_bits: 1,
            },
            matrices: [&[&a, &a], &[&b, &b], &[&[], &[]]],
        },
        &limits(),
        &mut budget(),
    )?;
    let statement = Statement::new(
        &circuit,
        StatementInput {
            batch_size: 1,
            public_bits: &[],
            batch_identity: BatchIdentity::from(b"rows".as_slice()),
        },
        &limits(),
        &mut budget(),
    )?;
    let witness =
        WitnessBatch::new(&statement, &[1], &limits(), &mut budget())?;
    assert!(matches!(
        statement.check_relation(&witness, &limits(), &mut budget()),
        Err(FrontendError::Unsatisfied {
            instance: 0,
            row: 0
        })
    ));
    Ok(())
}

fn vertex_weight(point: &[Field], vertex: usize) -> Field {
    point
        .iter()
        .enumerate()
        .fold(Field::ONE, |weight, (coordinate, &value)| {
            let bit = (vertex >> (point.len() - coordinate - 1)) & 1;
            weight * if bit == 0 { Field::ONE + value } else { value }
        })
}

fn dense_mle(table: &[u8], point: &[Field]) -> Field {
    table
        .iter()
        .enumerate()
        .fold(Field::ZERO, |sum, (vertex, &coefficient)| {
            if coefficient == 0 {
                sum
            } else {
                sum + vertex_weight(point, vertex)
            }
        })
}

fn dense_matrix(rows: &[&[SparseEntry]]) -> Vec<u8> {
    let mut table = vec![0; 1024];
    for (row, entries) in rows.iter().enumerate() {
        for entry in *entries {
            let column = if entry.column <= 2 {
                entry.column
            } else {
                128 + entry.column - 3
            };
            table[row * 256 + column] ^= entry.coefficient;
        }
    }
    table
}

fn assert_matrix_mle(
    statement: &Statement<'_>,
    matrix: MatrixId,
    raw_rows: &[&[SparseEntry]],
) -> TestResult {
    let dense = dense_matrix(raw_rows);
    let points = [[0; 10], [1; 10], [2, 3, 5, 7, 0, 1, 9, 11, u128::MAX, 13]];
    for point in points {
        let point = point.map(Field::from_repr);
        let actual = statement.matrix_mle(
            matrix,
            MatrixPoint {
                rows: &point[..2],
                columns: &point[2..],
            },
            &limits(),
            &mut budget(),
        )?;
        assert_eq!(actual, dense_mle(&dense, &point));
    }
    Ok(())
}

fn dense_failure(
    matrices: [&[u8]; 3],
    public: [u8; 2],
    private: u8,
) -> Option<usize> {
    let mut assignment = [0; 256];
    assignment[0] = 1;
    assignment[1..3].copy_from_slice(&public);
    for (bit, value) in assignment[128..131].iter_mut().enumerate() {
        *value = (private >> bit) & 1;
    }
    (0..3).find(|&row| {
        let products = matrices.map(|table| {
            table[row * 256..(row + 1) * 256]
                .iter()
                .zip(assignment)
                .fold(0, |sum, (&coefficient, bit)| sum ^ (coefficient & bit))
        });
        (products[0] & products[1]) ^ products[2] != 0
    })
}

fn assert_dense_relation(
    statement: &Statement<'_>,
    matrices: [&[&[SparseEntry]]; 3],
) -> TestResult {
    let dense = matrices.map(dense_matrix);
    let expected = [[1, 0], [0, 1], [1, 1]]
        .into_iter()
        .zip([5, 2, 7])
        .enumerate()
        .find_map(|(instance, (public, private))| {
            dense_failure([&dense[0], &dense[1], &dense[2]], public, private)
                .map(|row| (instance, row))
        });
    let witness =
        WitnessBatch::new(statement, &[5, 2, 7], &limits(), &mut budget())?;
    let result = statement.check_relation(&witness, &limits(), &mut budget());
    match expected {
        Some((instance, row)) => assert!(matches!(
            result,
            Err(FrontendError::Unsatisfied { instance: actual_instance, row: actual_row })
                if actual_instance == instance && actual_row == row
        )),
        None => result?,
    }
    Ok(())
}

#[test]
fn frontend_sparse_mles_match_independent_dense_raw_matrices() -> TestResult {
    let a0 = [term(2), term(5), term(2), term(1)];
    let a1 = [term(3), term(0)];
    let a2 = [term(4)];
    let b0 = [term(0)];
    let b1 = [term(1), term(4)];
    let b2 = [term(5)];
    let c0 = [term(1), term(5)];
    let c1 = [term(2)];
    let c2 = [term(0), term(3)];
    let a: [&[SparseEntry]; 3] = [&a0, &a1, &a2];
    let b: [&[SparseEntry]; 3] = [&b0, &b1, &b2];
    let c: [&[SparseEntry]; 3] = [&c0, &c1, &c2];
    let circuit = Circuit::new(
        CircuitInput {
            dimensions: CircuitDimensions {
                rows: 3,
                public_bits: 2,
                private_bits: 3,
            },
            matrices: [&a, &b, &c],
        },
        &limits(),
        &mut budget(),
    )?;
    let statement = Statement::new(
        &circuit,
        StatementInput {
            batch_size: 3,
            public_bits: &[1, 0, 0, 1, 1, 1],
            batch_identity: BatchIdentity::from(b"mle".as_slice()),
        },
        &limits(),
        &mut budget(),
    )?;
    assert_eq!(circuit.row(MatrixId::A, 0)?, &[1, 5]);
    assert_matrix_mle(&statement, MatrixId::A, &a)?;
    assert_matrix_mle(&statement, MatrixId::B, &b)?;
    assert_matrix_mle(&statement, MatrixId::C, &c)?;
    assert_dense_relation(&statement, [&a, &b, &c])?;
    Ok(())
}

fn empty_circuit(
    public_bits: usize,
    private_bits: usize,
) -> TestResult<Circuit> {
    Ok(Circuit::new(
        CircuitInput {
            dimensions: CircuitDimensions {
                rows: 1,
                public_bits,
                private_bits,
            },
            matrices: [&[&[]], &[&[]], &[&[]]],
        },
        &limits(),
        &mut budget(),
    )?)
}

#[test]
fn frontend_public_private_mles_match_literal_padded_tables() -> TestResult {
    let circuit = empty_circuit(2, 3)?;
    let statement = Statement::new(
        &circuit,
        StatementInput {
            batch_size: 3,
            public_bits: &[1, 0, 0, 1, 1, 1],
            batch_identity: BatchIdentity::from(b"tables".as_slice()),
        },
        &limits(),
        &mut budget(),
    )?;
    let witness =
        WitnessBatch::new(&statement, &[5, 2, 7], &limits(), &mut budget())?;
    let mut public = vec![0; 512];
    let mut private = vec![0; 512];
    for index in [0, 1, 128, 130, 256, 257, 258] {
        public[index] = 1;
    }
    for index in [0, 2, 129, 256, 257, 258] {
        private[index] = 1;
    }
    let points = [[0; 9], [1; 9], [2, 0, 1, 3, 5, 7, 9, u128::MAX, 11]];
    for point in points {
        let point = point.map(Field::from_repr);
        assert_eq!(
            statement.public_mle(&point, &limits(), &mut budget())?,
            dense_mle(&public, &point)
        );
        assert_eq!(
            statement.private_mle(
                &witness,
                &point,
                &limits(),
                &mut budget()
            )?,
            dense_mle(&private, &point)
        );
    }
    Ok(())
}

fn assert_packing_boundary(
    public_bits: usize,
    private_bits: usize,
) -> TestResult {
    let circuit = empty_circuit(public_bits, private_bits)?;
    let public = vec![0; public_bits * 3];
    let statement = Statement::new(
        &circuit,
        StatementInput {
            batch_size: 3,
            public_bits: &public,
            batch_identity: BatchIdentity::from(b"packing".as_slice()),
        },
        &limits(),
        &mut budget(),
    )?;
    let row_bytes = private_bits.div_ceil(8);
    let mut packed = vec![0; 3 * row_bytes];
    if private_bits != 0 {
        for instance in 0..3 {
            packed[instance * row_bytes] |= 1;
            let last = private_bits - 1;
            packed[instance * row_bytes + last / 8] |= 1 << (last % 8);
        }
    }
    let witness =
        WitnessBatch::new(&statement, &packed, &limits(), &mut budget())?;
    let output = witness.pack_private_table(&limits(), &mut budget())?;
    let half_width = if public_bits >= 128 || private_bits > 128 {
        256
    } else {
        128
    };
    assert_eq!(statement.shape().dimensions().half_width, half_width);
    assert_eq!(output.len(), 4 * half_width / 8);
    for instance in 0..4 {
        for column in 0..half_width {
            let bit = (output[(instance * half_width + column) / 8]
                >> (column % 8))
                & 1;
            let expected = instance < 3
                && private_bits != 0
                && (column == 0 || column == private_bits - 1);
            assert_eq!(bit, u8::from(expected));
        }
    }
    assert_eq!(witness.packed().as_ptr(), packed.as_ptr());
    Ok(())
}

#[test]
fn frontend_packing_handles_byte_block_and_half_width_boundaries() -> TestResult
{
    for private_bits in [0, 1, 7, 8, 9, 127, 128, 129] {
        assert_packing_boundary(0, private_bits)?;
    }
    assert_packing_boundary(127, 0)?;
    assert_packing_boundary(128, 0)?;
    Ok(())
}

#[test]
fn frontend_circuit_bytes_match_the_hand_derived_and_vector() -> TestResult {
    let circuit = and_circuit()?;
    assert_eq!(circuit.digest().as_bytes(), &AND_DIGEST);
    let mut bytes = [0; 84];
    assert_eq!(circuit.encoded_len(&limits())?, bytes.len());
    circuit.encode_into(&mut bytes, &limits(), &mut budget())?;
    assert_eq!(bytes, AND_BYTES);
    let decoded = Circuit::decode(&AND_BYTES, &limits(), &mut budget())?;
    assert_eq!(decoded.digest(), circuit.digest());
    assert_eq!(decoded.row(MatrixId::A, 0)?, &[2]);
    assert_eq!(decoded.row(MatrixId::B, 0)?, &[3]);
    assert_eq!(decoded.row(MatrixId::C, 0)?, &[1]);
    Ok(())
}

#[test]
fn frontend_valid_circuit_changes_bind_distinct_identities() -> TestResult {
    let control = Circuit::decode(&AND_BYTES, &limits(), &mut budget())?;
    for (offset, value) in [(12, 2), (36, 0)] {
        let mut changed = AND_BYTES;
        changed[offset] = value;
        let circuit = Circuit::decode(&changed, &limits(), &mut budget())?;
        let mut roundtrip = [0; 84];
        circuit.encode_into(&mut roundtrip, &limits(), &mut budget())?;
        assert_eq!(roundtrip, changed);
        assert_ne!(roundtrip, AND_BYTES);
        assert_ne!(circuit.digest(), control.digest());
    }
    Ok(())
}

#[test]
fn frontend_parity_normalization_preserves_canonical_identity() -> TestResult {
    let a = [
        term(3),
        term(2),
        term(3),
        SparseEntry {
            column: 0,
            coefficient: 0,
        },
    ];
    let b = [term(3)];
    let c = [term(1)];
    let normalized = Circuit::new(
        CircuitInput {
            dimensions: CircuitDimensions {
                rows: 1,
                public_bits: 1,
                private_bits: 2,
            },
            matrices: [&[&a], &[&b], &[&c]],
        },
        &limits(),
        &mut budget(),
    )?;
    assert_eq!(normalized.digest(), and_circuit()?.digest());
    assert_eq!(normalized.nonzeros(), 3);
    let mut output = [0; 84];
    normalized.encode_into(&mut output, &limits(), &mut budget())?;
    assert_eq!(output, AND_BYTES);
    Ok(())
}

#[test]
fn frontend_canonical_decoder_rejects_equivalent_duplicate_bytes() -> TestResult
{
    let control = Circuit::decode(&AND_BYTES, &limits(), &mut budget())?;
    assert_eq!(control.row(MatrixId::A, 0)?, &[2]);
    let mut duplicate = AND_BYTES.to_vec();
    duplicate[28..36].copy_from_slice(&3_u64.to_le_bytes());
    duplicate
        .splice(44..44, [2_u64.to_le_bytes(), 2_u64.to_le_bytes()].concat());
    assert!(matches!(
        Circuit::decode(&duplicate, &limits(), &mut budget()),
        Err(FrontendError::NonCanonical {
            matrix: MatrixId::A,
            row: 0,
            previous: 2,
            column: 2
        })
    ));
    Ok(())
}

fn statement_binding(
    circuit: &Circuit,
    public: &[u8],
    identity: &[u8],
) -> TestResult<Vec<u8>> {
    let statement = Statement::new(
        circuit,
        StatementInput {
            batch_size: 3,
            public_bits: public,
            batch_identity: BatchIdentity::from(identity),
        },
        &limits(),
        &mut budget(),
    )?;
    let mut bytes = vec![0; statement.binding_len(&limits())?];
    statement.encode_binding_into(&mut bytes, &limits(), &mut budget())?;
    Ok(bytes)
}

#[test]
fn frontend_ordered_context_is_separate_from_circuit_identity() -> TestResult {
    let circuit = and_circuit()?;
    let digest = circuit.digest();
    let control = statement_binding(&circuit, &[0, 1, 0], b"ab")?;
    assert_ne!(control, statement_binding(&circuit, &[1, 0, 0], b"ab")?);
    assert_ne!(control, statement_binding(&circuit, &[0, 1, 0], b"ba")?);
    assert_eq!(circuit.digest(), digest);
    assert_eq!(&control[4..12], &3_u64.to_le_bytes());
    assert_eq!(&control[12..20], &2_u64.to_le_bytes());
    assert_eq!(&control[20..22], b"ab");
    assert_eq!(&control[22..30], &3_u64.to_le_bytes());
    assert_eq!(&control[30..], &[0, 1, 0]);
    Ok(())
}

#[test]
fn frontend_statements_share_the_original_matrix_storage() -> TestResult {
    let circuit = and_circuit()?;
    let first = Statement::new(
        &circuit,
        StatementInput {
            batch_size: 1,
            public_bits: &[1],
            batch_identity: BatchIdentity::from(b"first".as_slice()),
        },
        &limits(),
        &mut budget(),
    )?;
    let second = Statement::new(
        &circuit,
        StatementInput {
            batch_size: 3,
            public_bits: &[0, 1, 0],
            batch_identity: BatchIdentity::from(b"second".as_slice()),
        },
        &limits(),
        &mut budget(),
    )?;
    for matrix in [MatrixId::A, MatrixId::B, MatrixId::C] {
        assert_eq!(
            first.circuit().row(matrix, 0)?.as_ptr(),
            circuit.row(matrix, 0)?.as_ptr()
        );
        assert_eq!(
            second.circuit().row(matrix, 0)?.as_ptr(),
            circuit.row(matrix, 0)?.as_ptr()
        );
    }
    Ok(())
}
