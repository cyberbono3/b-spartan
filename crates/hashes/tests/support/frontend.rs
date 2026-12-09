use b_spartan::r1cs::{Circuit, CircuitDimensions, FrontendError, MatrixId};
use thiserror::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum InputPart {
    Public,
    PrivateBytes,
    Assignment,
}

#[derive(Debug, Error)]
pub(crate) enum CheckError {
    #[error("test assignment size overflow")]
    Overflow,
    #[error("{part:?} has length {actual}, expected {expected}")]
    Length {
        part: InputPart,
        actual: usize,
        expected: usize,
    },
    #[error("{part:?} has non-bit value {value} at {index}")]
    NonBit {
        part: InputPart,
        index: usize,
        value: u8,
    },
    #[error("assignment constant is {value}, expected one")]
    Constant { value: u8 },
    #[error("no rows selected for the independent check")]
    EmptySelection,
    #[error("instance {instance} does not satisfy row {row}")]
    Unsatisfied { instance: usize, row: usize },
    #[error(transparent)]
    Frontend(#[from] FrontendError),
}

pub(crate) struct AssignmentBits<'a> {
    public: &'a [u8],
    private: &'a [u8],
    columns: usize,
}

impl<'a> AssignmentBits<'a> {
    pub(crate) fn new(
        dimensions: CircuitDimensions,
        public: &'a [u8],
        private: &'a [u8],
    ) -> Result<Self, CheckError> {
        let columns = columns(dimensions)?;
        check_length(InputPart::Public, public.len(), dimensions.public_bits)?;
        check_length(
            InputPart::PrivateBytes,
            private.len(),
            dimensions.private_bits.div_ceil(8),
        )?;
        check_bits(InputPart::Public, public)?;
        Ok(Self {
            public,
            private,
            columns,
        })
    }

    pub(crate) fn expanded(&self) -> Vec<u8> {
        let mut assignment = vec![0; self.columns];
        assignment[0] = 1;
        let private_start = 1 + self.public.len();
        assignment[1..private_start].copy_from_slice(self.public);
        for (slot, target) in assignment[private_start..].iter_mut().enumerate()
        {
            *target = (self.private[slot / 8] >> (slot % 8)) & 1;
        }
        assignment
    }
}

fn columns(dimensions: CircuitDimensions) -> Result<usize, CheckError> {
    dimensions
        .public_bits
        .checked_add(dimensions.private_bits)
        .and_then(|bits| bits.checked_add(1))
        .ok_or(CheckError::Overflow)
}

fn check_length(
    part: InputPart,
    actual: usize,
    expected: usize,
) -> Result<(), CheckError> {
    if actual != expected {
        return Err(CheckError::Length {
            part,
            actual,
            expected,
        });
    }
    Ok(())
}

fn check_bits(part: InputPart, values: &[u8]) -> Result<(), CheckError> {
    if let Some(index) = values.iter().position(|&value| value > 1) {
        return Err(CheckError::NonBit {
            part,
            index,
            value: values[index],
        });
    }
    Ok(())
}

fn check_assignment(
    dimensions: CircuitDimensions,
    assignment: &[u8],
) -> Result<(), CheckError> {
    check_length(
        InputPart::Assignment,
        assignment.len(),
        columns(dimensions)?,
    )?;
    check_bits(InputPart::Assignment, assignment)?;
    if assignment[0] != 1 {
        return Err(CheckError::Constant {
            value: assignment[0],
        });
    }
    Ok(())
}

pub(crate) fn check_rows(
    circuit: &Circuit,
    assignment: &[u8],
    instance: usize,
    rows: impl Iterator<Item = usize>,
) -> Result<(), CheckError> {
    check_assignment(circuit.dimensions(), assignment)?;
    let mut rows = rows.peekable();
    rows.peek().ok_or(CheckError::EmptySelection)?;
    let mut dense = vec![0; assignment.len()];
    for row in rows {
        let [a, b, c] = row_products(circuit, assignment, row, &mut dense)?;
        if (a & b) ^ c != 0 {
            return Err(CheckError::Unsatisfied { instance, row });
        }
    }
    Ok(())
}

fn row_products(
    circuit: &Circuit,
    assignment: &[u8],
    row: usize,
    dense: &mut [u8],
) -> Result<[u8; 3], CheckError> {
    let mut products = [0; 3];
    for (value, matrix) in
        products
            .iter_mut()
            .zip([MatrixId::A, MatrixId::B, MatrixId::C])
    {
        dense.fill(0);
        let columns = circuit.row(matrix, row)?;
        for &column in columns {
            dense[column] ^= 1;
        }
        *value = dense
            .iter()
            .zip(assignment)
            .fold(0, |sum, (coefficient, bit)| sum ^ (coefficient & bit));
        let sparse = columns
            .iter()
            .fold(0, |sum, &column| sum ^ assignment[column]);
        assert_eq!(*value, sparse, "row {row}, matrix {matrix:?}");
    }
    Ok(products)
}

pub(crate) fn same_circuit_rows(
    first: &Circuit,
    second: &Circuit,
) -> Result<[usize; 3], FrontendError> {
    assert_eq!(first.dimensions(), second.dimensions());
    let mut counts = [0; 3];
    for (count, matrix) in
        counts
            .iter_mut()
            .zip([MatrixId::A, MatrixId::B, MatrixId::C])
    {
        *count = same_matrix_rows(first, second, matrix)?;
    }
    Ok(counts)
}

fn same_matrix_rows(
    first: &Circuit,
    second: &Circuit,
    matrix: MatrixId,
) -> Result<usize, FrontendError> {
    let mut entries = 0_usize;
    for row in 0..first.dimensions().rows {
        let columns = first.row(matrix, row)?;
        assert_eq!(
            columns,
            second.row(matrix, row)?,
            "row {row}, matrix {matrix:?}"
        );
        assert!(columns.windows(2).all(|pair| pair[0] < pair[1]));
        entries = entries
            .checked_add(columns.len())
            .ok_or(FrontendError::Overflow)?;
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use b_spartan::r1cs::{
        CircuitInput, FrontendLimits, FrontendQuantity, SparseEntry,
    };
    use b_spartan_core::{CodecBudget, CodecLimits, LayoutLimits};

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn dimensions(
        public_bits: usize,
        private_bits: usize,
    ) -> CircuitDimensions {
        CircuitDimensions {
            rows: 2,
            public_bits,
            private_bits,
        }
    }

    fn circuit() -> Result<Circuit, FrontendError> {
        let limits = FrontendLimits {
            layout: LayoutLimits {
                max_batch_size: 1,
                max_rows: 2,
                max_input_wires: 4,
                max_public_bits: 1,
                max_private_bits: 1,
                max_table_elements: 256,
                max_table_bytes: 4096,
            },
            max_raw_entries: 16,
            max_nonzeros: 16,
            max_circuit_bytes: 1024,
            max_batch_identity_bytes: 8,
            max_live_bytes: 65_536,
            max_work_units: 1_000_000,
        };
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 65_536,
            work: 1_000_000,
        });
        let a = [SparseEntry {
            column: 1,
            coefficient: 1,
        }];
        let b = [SparseEntry {
            column: 0,
            coefficient: 1,
        }];
        let c = [SparseEntry {
            column: 2,
            coefficient: 1,
        }];
        Circuit::new(
            CircuitInput {
                dimensions: dimensions(1, 1),
                matrices: [&[&a, &a], &[&b, &b], &[&c, &c]],
            },
            &limits,
            &mut budget,
        )
    }

    #[test]
    fn expansion_preserves_constant_public_and_lsb_private_boundaries()
    -> TestResult {
        let bits = AssignmentBits::new(dimensions(2, 9), &[0, 1], &[0x81, 1])?;
        assert_eq!(bits.expanded(), [1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 1, 1]);
        assert_eq!(
            AssignmentBits::new(dimensions(0, 0), &[], &[])?.expanded(),
            [1]
        );
        Ok(())
    }

    #[test]
    #[expect(
        clippy::unnecessary_wraps,
        reason = "Repository tests return Result."
    )]
    fn expansion_rejects_overflow_lengths_and_non_bits() -> TestResult {
        assert!(matches!(
            AssignmentBits::new(dimensions(usize::MAX, 1), &[], &[]),
            Err(CheckError::Overflow)
        ));
        assert!(matches!(
            AssignmentBits::new(dimensions(usize::MAX, 0), &[], &[]),
            Err(CheckError::Overflow)
        ));
        assert!(matches!(
            AssignmentBits::new(dimensions(1, 1), &[], &[0]),
            Err(CheckError::Length {
                part: InputPart::Public,
                actual: 0,
                expected: 1
            })
        ));
        assert!(matches!(
            AssignmentBits::new(dimensions(1, 9), &[1], &[0]),
            Err(CheckError::Length {
                part: InputPart::PrivateBytes,
                actual: 1,
                expected: 2
            })
        ));
        assert!(matches!(
            AssignmentBits::new(dimensions(1, 1), &[2], &[0]),
            Err(CheckError::NonBit {
                part: InputPart::Public,
                index: 0,
                value: 2
            })
        ));
        Ok(())
    }

    #[test]
    fn independent_rows_accept_equal_bits_and_reject_cancelling_failures()
    -> TestResult {
        let circuit = circuit()?;
        check_rows(&circuit, &[1, 0, 0], 0, 0..2)?;
        check_rows(&circuit, &[1, 1, 1], 1, 0..2)?;
        assert!(matches!(
            check_rows(&circuit, &[1, 1, 0], 7, 0..2),
            Err(CheckError::Unsatisfied {
                instance: 7,
                row: 0
            })
        ));
        assert!(matches!(
            check_rows(&circuit, &[1, 1, 0], 7, 1..2),
            Err(CheckError::Unsatisfied {
                instance: 7,
                row: 1
            })
        ));
        assert!(matches!(
            check_rows(&circuit, &[1, 0, 1], 3, 0..2),
            Err(CheckError::Unsatisfied {
                instance: 3,
                row: 0
            })
        ));
        assert_eq!(same_circuit_rows(&circuit, &self::circuit()?)?, [2, 2, 2]);
        Ok(())
    }

    #[test]
    fn rows_reject_empty_selections_bad_assignments_and_out_of_range_rows()
    -> TestResult {
        let circuit = circuit()?;
        assert!(matches!(
            check_rows(&circuit, &[1, 0, 0], 0, 0..0),
            Err(CheckError::EmptySelection)
        ));
        assert!(matches!(
            check_rows(&circuit, &[1, 0], 0, 0..2),
            Err(CheckError::Length {
                part: InputPart::Assignment,
                actual: 2,
                expected: 3
            })
        ));
        assert!(matches!(
            check_rows(&circuit, &[1, 2, 0], 0, 0..2),
            Err(CheckError::NonBit {
                part: InputPart::Assignment,
                index: 1,
                value: 2
            })
        ));
        assert!(matches!(
            check_rows(&circuit, &[0, 0, 0], 0, 0..2),
            Err(CheckError::Constant { value: 0 })
        ));
        assert!(matches!(
            check_rows(&circuit, &[1, 0, 0], 0, 2..3),
            Err(CheckError::Frontend(FrontendError::Index {
                quantity: FrontendQuantity::Row,
                index: 2,
                bound: 2
            }))
        ));
        Ok(())
    }
}
