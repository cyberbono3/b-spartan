use b_spartan::r1cs::{Circuit, FrontendError, MatrixId};

use super::TestResult;

pub(in crate::keccak) fn assert_canonical_circuit(
    circuit: &Circuit,
) -> TestResult {
    let dimensions = circuit.dimensions();
    assert_eq!(
        (
            dimensions.rows,
            dimensions.public_bits,
            dimensions.private_bits,
        ),
        (115_200, 9_600, 110_400)
    );
    for (matrix, expected) in [
        (MatrixId::A, 1_382_400),
        (MatrixId::B, 1_267_200),
        (MatrixId::C, 1_382_658),
    ] {
        check_matrix(circuit, matrix, expected)?;
    }
    assert_eq!(circuit.nonzeros(), 4_032_258);
    Ok(())
}

fn check_matrix(
    circuit: &Circuit,
    matrix: MatrixId,
    expected: usize,
) -> TestResult {
    let mut entries = 0_usize;
    for row in 0..115_200 {
        let columns = circuit.row(matrix, row)?;
        entries = entries
            .checked_add(columns.len())
            .ok_or(FrontendError::Overflow)?;
        assert!(columns.windows(2).all(|pair| pair[0] < pair[1]));
        for &column in columns {
            assert!(column < 120_001);
            if column == 0 {
                continue;
            }
            let slot = if column < 9_601 {
                (column - 1) / 3_200
            } else {
                (column - 9_601) / 36_800
            };
            assert_eq!(slot, row / 38_400);
        }
    }
    assert_eq!(entries, expected);
    Ok(())
}
