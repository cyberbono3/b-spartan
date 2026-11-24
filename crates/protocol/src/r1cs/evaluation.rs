use b_spartan_core::{BinaryField128, CodecBudget};
use p3_field::PrimeCharacteristicRing;
use p3_multilinear_util::point::PointView;

use super::resources::{bound, checked, count, work};
use super::{
    FrontendError, FrontendLimits, FrontendQuantity, MatrixId, Statement,
    WitnessBatch,
};

/// MSB-order row and wire coordinates for a shared sparse matrix MLE.
#[derive(Clone, Copy)]
pub struct MatrixPoint<'a> {
    pub rows: &'a [BinaryField128],
    pub columns: &'a [BinaryField128],
}

impl Statement<'_> {
    #[expect(
        clippy::missing_errors_doc,
        reason = "Frontend error contracts are in crates/protocol/README.md."
    )]
    #[tracing::instrument(skip_all)]
    pub fn check_relation(
        &self,
        witness: &WitnessBatch<'_>,
        limits: &FrontendLimits,
        budget: &mut CodecBudget,
    ) -> Result<(), FrontendError> {
        witness.check_limits(self, limits)?;
        let original = self.shape.original();
        let rows = checked(original.rows.checked_mul(3))?;
        let per_instance = checked(self.circuit.nonzeros().checked_add(rows))?;
        work(
            checked(original.batch_size.checked_mul(per_instance))?,
            limits,
            budget,
        )?;
        for instance in 0..original.batch_size {
            for row in 0..original.rows {
                let a = self.row_value(witness, instance, row, MatrixId::A)?;
                let b = self.row_value(witness, instance, row, MatrixId::B)?;
                let c = self.row_value(witness, instance, row, MatrixId::C)?;
                if (a & b) ^ c != 0 {
                    return Err(FrontendError::Unsatisfied { instance, row });
                }
            }
        }
        Ok(())
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Frontend error contracts are in crates/protocol/README.md."
    )]
    #[tracing::instrument(skip_all)]
    pub fn matrix_mle(
        &self,
        matrix: MatrixId,
        point: MatrixPoint<'_>,
        limits: &FrontendLimits,
        budget: &mut CodecBudget,
    ) -> Result<BinaryField128, FrontendError> {
        self.check_limits(limits)?;
        let dimensions = self.shape.dimensions();
        point_length(point.rows, dimensions.d_x, FrontendQuantity::RowPoint)?;
        point_length(
            point.columns,
            dimensions.d_y,
            FrontendQuantity::WirePoint,
        )?;
        let coordinates =
            checked(point.rows.len().checked_add(point.columns.len()))?;
        self.check_point_memory(coordinates, 0, limits)?;
        let row_work =
            equality_work(self.shape.original().rows, point.rows.len())?;
        let wire_work =
            equality_work(self.circuit.nonzeros(), point.columns.len())?;
        work(checked(row_work.checked_add(wire_work))?, limits, budget)?;
        let mut result = BinaryField128::ZERO;
        for row in 0..self.shape.original().rows {
            let row_weight = equality_weight(point.rows, row)?;
            let mut row_value = BinaryField128::ZERO;
            for &column in self.circuit.row(matrix, row)? {
                row_value += equality_weight(
                    point.columns,
                    self.padded_column(column)?,
                )?;
            }
            result += row_weight * row_value;
        }
        Ok(result)
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Frontend error contracts are in crates/protocol/README.md."
    )]
    #[tracing::instrument(skip_all)]
    pub fn public_mle(
        &self,
        point: &[BinaryField128],
        limits: &FrontendLimits,
        budget: &mut CodecBudget,
    ) -> Result<BinaryField128, FrontendError> {
        self.check_limits(limits)?;
        let original = self.shape.original();
        let width = checked(original.public_bits.checked_add(1))?;
        self.table_preflight(point, width, 0, limits, budget)?;
        let (batch, half) =
            point.split_at(self.shape.dimensions().d_t as usize);
        let mut result = BinaryField128::ZERO;
        for instance in 0..original.batch_size {
            let value = self.public_row_mle(instance, half)?;
            result += equality_weight(batch, instance)? * value;
        }
        Ok(result)
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Frontend error contracts are in crates/protocol/README.md."
    )]
    #[tracing::instrument(skip_all)]
    pub fn private_mle(
        &self,
        witness: &WitnessBatch<'_>,
        point: &[BinaryField128],
        limits: &FrontendLimits,
        budget: &mut CodecBudget,
    ) -> Result<BinaryField128, FrontendError> {
        witness.check_limits(self, limits)?;
        let original = self.shape.original();
        self.table_preflight(
            point,
            original.private_bits,
            witness.packed.len(),
            limits,
            budget,
        )?;
        let (batch, half) =
            point.split_at(self.shape.dimensions().d_t as usize);
        let mut result = BinaryField128::ZERO;
        for instance in 0..original.batch_size {
            let value = private_row_mle(witness, instance, half)?;
            result += equality_weight(batch, instance)? * value;
        }
        Ok(result)
    }

    fn table_preflight(
        &self,
        point: &[BinaryField128],
        width: usize,
        extra: usize,
        limits: &FrontendLimits,
        budget: &mut CodecBudget,
    ) -> Result<(), FrontendError> {
        let dimensions = self.shape.dimensions();
        point_length(point, dimensions.ell, FrontendQuantity::TablePoint)?;
        self.check_point_memory(point.len(), extra, limits)?;
        let batch_size = self.shape.original().batch_size;
        let batch_work = equality_work(batch_size, dimensions.d_t as usize)?;
        let values = checked(batch_size.checked_mul(width))?;
        let half_work = equality_work(values, dimensions.d_h as usize)?;
        work(checked(batch_work.checked_add(half_work))?, limits, budget)
    }

    fn check_point_memory(
        &self,
        coordinates: usize,
        extra: usize,
        limits: &FrontendLimits,
    ) -> Result<(), FrontendError> {
        let bytes =
            checked(coordinates.checked_mul(size_of::<BinaryField128>()))?;
        bound(
            self.live_bytes(checked(bytes.checked_add(extra))?)?,
            limits.max_live_bytes,
            FrontendQuantity::LiveBytes,
        )
    }

    fn public_row_mle(
        &self,
        instance: usize,
        point: &[BinaryField128],
    ) -> Result<BinaryField128, FrontendError> {
        let width = self.shape.original().public_bits;
        let offset = checked(instance.checked_mul(width))?;
        let mut result = equality_weight(point, 0)?;
        for column in 0..width {
            let value = self.public_bits[offset + column];
            result += BinaryField128::from_bool(value != 0)
                * equality_weight(point, column + 1)?;
        }
        Ok(result)
    }

    fn padded_column(&self, column: usize) -> Result<usize, FrontendError> {
        let public_bits = self.shape.original().public_bits;
        if column <= public_bits {
            return Ok(column);
        }
        let private_column = column - public_bits - 1;
        checked(
            self.shape
                .dimensions()
                .half_width
                .checked_add(private_column),
        )
    }

    fn row_value(
        &self,
        witness: &WitnessBatch<'_>,
        instance: usize,
        row: usize,
        matrix: MatrixId,
    ) -> Result<u8, FrontendError> {
        let mut value = 0;
        for &column in self.circuit.row(matrix, row)? {
            value ^= self.assignment_bit(witness, instance, column)?;
        }
        Ok(value)
    }

    fn assignment_bit(
        &self,
        witness: &WitnessBatch<'_>,
        instance: usize,
        column: usize,
    ) -> Result<u8, FrontendError> {
        if column == 0 {
            return Ok(1);
        }
        let public_bits = self.shape.original().public_bits;
        if column <= public_bits {
            let index = checked(
                instance
                    .checked_mul(public_bits)
                    .and_then(|offset| offset.checked_add(column - 1)),
            )?;
            return Ok(self.public_bits[index]);
        }
        witness.bit(instance, column - public_bits - 1)
    }
}

fn private_row_mle(
    witness: &WitnessBatch<'_>,
    instance: usize,
    point: &[BinaryField128],
) -> Result<BinaryField128, FrontendError> {
    let mut result = BinaryField128::ZERO;
    for column in 0..witness.statement.shape.original().private_bits {
        result +=
            BinaryField128::from_bool(witness.bit(instance, column)? != 0)
                * equality_weight(point, column)?;
    }
    Ok(result)
}

fn point_length(
    point: &[BinaryField128],
    variables: u32,
    quantity: FrontendQuantity,
) -> Result<(), FrontendError> {
    count(point.len(), variables as usize, quantity)
}

fn equality_work(
    elements: usize,
    variables: usize,
) -> Result<usize, FrontendError> {
    let per_element =
        checked(variables.checked_mul(2).and_then(|n| n.checked_add(3)))?;
    checked(elements.checked_mul(per_element))
}

fn equality_weight(
    point: &[BinaryField128],
    vertex: usize,
) -> Result<BinaryField128, FrontendError> {
    PointView::new(point).equality_at_vertex(vertex).ok_or(
        FrontendError::Index {
            quantity: FrontendQuantity::Column,
            index: vertex,
            bound: checked(
                1_usize.checked_shl(
                    u32::try_from(point.len())
                        .map_err(|_| FrontendError::Overflow)?,
                ),
            )?,
        },
    )
}

#[cfg(test)]
mod tests {
    use b_spartan_core::{CodecError, CodecLimits, CodecResource};

    use super::*;
    use crate::r1cs::statement::tests::{budget, empty_circuit, input, limits};
    use crate::r1cs::{Circuit, CircuitDimensions, CircuitInput, SparseEntry};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn xor_circuit() -> Result<Circuit, FrontendError> {
        let a = [
            SparseEntry {
                column: 1,
                coefficient: 1,
            },
            SparseEntry {
                column: 2,
                coefficient: 1,
            },
        ];
        let b = [SparseEntry {
            column: 0,
            coefficient: 1,
        }];
        Circuit::new(
            CircuitInput {
                dimensions: CircuitDimensions {
                    rows: 1,
                    public_bits: 2,
                    private_bits: 0,
                },
                matrices: [&[a.as_slice()], &[b.as_slice()], &[&[]]],
            },
            &limits(),
            &mut budget(),
        )
    }

    #[test]
    fn direct_boolean_relation_uses_characteristic_two() -> TestResult {
        let circuit = xor_circuit()?;
        let valid = Statement::new(
            &circuit,
            input(&[1, 1], 1),
            &limits(),
            &mut budget(),
        )?;
        let witness = WitnessBatch::new(&valid, &[], &limits(), &mut budget())?;
        valid.check_relation(&witness, &limits(), &mut budget())?;
        let invalid = Statement::new(
            &circuit,
            input(&[1, 0], 1),
            &limits(),
            &mut budget(),
        )?;
        let witness =
            WitnessBatch::new(&invalid, &[], &limits(), &mut budget())?;
        assert!(matches!(
            invalid.check_relation(&witness, &limits(), &mut budget()),
            Err(FrontendError::Unsatisfied {
                instance: 0,
                row: 0
            })
        ));
        Ok(())
    }

    #[test]
    fn two_failed_rows_cannot_cancel() -> TestResult {
        let one = [SparseEntry {
            column: 0,
            coefficient: 1,
        }];
        let rows = [one.as_slice(), one.as_slice()];
        let circuit = Circuit::new(
            CircuitInput {
                dimensions: CircuitDimensions {
                    rows: 2,
                    public_bits: 0,
                    private_bits: 0,
                },
                matrices: [&rows, &rows, &[&[], &[]]],
            },
            &limits(),
            &mut budget(),
        )?;
        let statement =
            Statement::new(&circuit, input(&[], 1), &limits(), &mut budget())?;
        let witness =
            WitnessBatch::new(&statement, &[], &limits(), &mut budget())?;
        assert!(matches!(
            statement.check_relation(&witness, &limits(), &mut budget()),
            Err(FrontendError::Unsatisfied {
                instance: 0,
                row: 0
            })
        ));
        Ok(())
    }

    #[test]
    fn witness_cannot_be_rebound_to_another_statement() -> TestResult {
        let circuit = empty_circuit(0, 0)?;
        let original =
            Statement::new(&circuit, input(&[], 1), &limits(), &mut budget())?;
        let other =
            Statement::new(&circuit, input(&[], 1), &limits(), &mut budget())?;
        let witness =
            WitnessBatch::new(&original, &[], &limits(), &mut budget())?;
        assert!(matches!(
            other.check_relation(&witness, &limits(), &mut budget()),
            Err(FrontendError::WitnessMismatch)
        ));
        assert!(matches!(
            other.private_mle(
                &witness,
                &[BinaryField128::ZERO; 7],
                &limits(),
                &mut budget()
            ),
            Err(FrontendError::WitnessMismatch)
        ));
        Ok(())
    }

    #[test]
    fn scalar_row_points_and_zero_width_tables_are_supported() -> TestResult {
        let circuit = empty_circuit(0, 0)?;
        let statement =
            Statement::new(&circuit, input(&[], 1), &limits(), &mut budget())?;
        let witness =
            WitnessBatch::new(&statement, &[], &limits(), &mut budget())?;
        let point = [BinaryField128::ZERO; 7];
        assert_eq!(
            statement.public_mle(&point, &limits(), &mut budget())?,
            BinaryField128::ONE
        );
        assert_eq!(
            statement.private_mle(
                &witness,
                &point,
                &limits(),
                &mut budget()
            )?,
            BinaryField128::ZERO
        );
        assert_eq!(
            statement.matrix_mle(
                MatrixId::A,
                MatrixPoint {
                    rows: &[],
                    columns: &[BinaryField128::ZERO; 8]
                },
                &limits(),
                &mut budget(),
            )?,
            BinaryField128::ZERO
        );
        Ok(())
    }

    #[test]
    fn matrix_point_lengths_fail_before_evaluation() -> TestResult {
        let circuit = empty_circuit(0, 0)?;
        let statement =
            Statement::new(&circuit, input(&[], 1), &limits(), &mut budget())?;
        let row = [BinaryField128::ZERO];
        let wire = [BinaryField128::ZERO; 8];
        for (rows, columns, quantity) in [
            (row.as_slice(), wire.as_slice(), FrontendQuantity::RowPoint),
            (&[], &wire[..7], FrontendQuantity::WirePoint),
        ] {
            assert!(matches!(
                statement.matrix_mle(MatrixId::A, MatrixPoint { rows, columns }, &limits(), &mut budget()),
                Err(FrontendError::Count { quantity: actual, .. }) if actual == quantity
            ));
        }
        Ok(())
    }

    #[test]
    fn public_and_private_table_point_lengths_reject() -> TestResult {
        let circuit = empty_circuit(0, 0)?;
        let statement =
            Statement::new(&circuit, input(&[], 1), &limits(), &mut budget())?;
        let witness =
            WitnessBatch::new(&statement, &[], &limits(), &mut budget())?;
        assert!(matches!(
            statement.public_mle(&[], &limits(), &mut budget()),
            Err(FrontendError::Count {
                quantity: FrontendQuantity::TablePoint,
                expected: 7,
                actual: 0
            })
        ));
        assert!(matches!(
            statement.private_mle(&witness, &[], &limits(), &mut budget()),
            Err(FrontendError::Count {
                quantity: FrontendQuantity::TablePoint,
                expected: 7,
                actual: 0
            })
        ));
        Ok(())
    }

    #[test]
    fn evaluation_work_caps_include_coordinate_factors() -> TestResult {
        let circuit = empty_circuit(0, 1)?;
        let statement =
            Statement::new(&circuit, input(&[], 1), &limits(), &mut budget())?;
        let witness =
            WitnessBatch::new(&statement, &[1], &limits(), &mut budget())?;
        let limited = FrontendLimits {
            max_work_units: 2,
            ..limits()
        };
        assert!(matches!(
            statement.check_relation(&witness, &limited, &mut budget()),
            Err(FrontendError::Limit {
                quantity: FrontendQuantity::WorkUnits,
                ..
            })
        ));
        assert!(matches!(
            statement.public_mle(
                &[BinaryField128::ZERO; 7],
                &limited,
                &mut budget()
            ),
            Err(FrontendError::Limit {
                quantity: FrontendQuantity::WorkUnits,
                ..
            })
        ));
        assert!(matches!(
            statement.private_mle(
                &witness,
                &[BinaryField128::ZERO; 7],
                &limited,
                &mut budget()
            ),
            Err(FrontendError::Limit {
                quantity: FrontendQuantity::WorkUnits,
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn matrix_evaluation_exhausts_shared_work_before_loops() -> TestResult {
        let circuit = empty_circuit(0, 0)?;
        let statement =
            Statement::new(&circuit, input(&[], 1), &limits(), &mut budget())?;
        let mut shared = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 0,
            work: 0,
        });
        assert!(matches!(
            statement.matrix_mle(
                MatrixId::A,
                MatrixPoint {
                    rows: &[],
                    columns: &[BinaryField128::ZERO; 8]
                },
                &limits(),
                &mut shared,
            ),
            Err(FrontendError::Budget(CodecError::ResourceLimit {
                resource: CodecResource::Work,
                ..
            }))
        ));
        assert!(matches!(
            shared.charge(CodecResource::Work, 0),
            Err(CodecError::Failed)
        ));
        Ok(())
    }

    #[test]
    fn table_evaluation_live_caps_include_points_and_private_bytes()
    -> TestResult {
        let circuit = empty_circuit(0, 1)?;
        let statement =
            Statement::new(&circuit, input(&[], 1), &limits(), &mut budget())?;
        let witness =
            WitnessBatch::new(&statement, &[1], &limits(), &mut budget())?;
        let point = [BinaryField128::ZERO; 7];
        let exact = FrontendLimits {
            max_live_bytes: statement.live_bytes(112)?,
            ..limits()
        };
        assert_eq!(
            statement.public_mle(&point, &exact, &mut budget())?,
            BinaryField128::ONE
        );
        assert!(matches!(
            statement.private_mle(&witness, &point, &exact, &mut budget()),
            Err(FrontendError::Limit {
                quantity: FrontendQuantity::LiveBytes,
                ..
            })
        ));
        let exact = FrontendLimits {
            max_live_bytes: statement.live_bytes(113)?,
            ..limits()
        };
        assert_eq!(
            statement.private_mle(&witness, &point, &exact, &mut budget())?,
            BinaryField128::ONE
        );
        Ok(())
    }

    #[test]
    fn matrix_point_bytes_count_toward_current_live_limits() -> TestResult {
        let circuit = empty_circuit(0, 0)?;
        let statement =
            Statement::new(&circuit, input(&[], 1), &limits(), &mut budget())?;
        let exact = FrontendLimits {
            max_live_bytes: statement.live_bytes(128)?,
            ..limits()
        };
        let point = [BinaryField128::ZERO; 8];
        assert_eq!(
            statement.matrix_mle(
                MatrixId::A,
                MatrixPoint {
                    rows: &[],
                    columns: &point,
                },
                &exact,
                &mut budget(),
            )?,
            BinaryField128::ZERO
        );
        let limited = FrontendLimits {
            max_live_bytes: statement.live_bytes(127)?,
            ..limits()
        };
        assert!(matches!(
            statement.matrix_mle(
                MatrixId::A,
                MatrixPoint {
                    rows: &[],
                    columns: &point
                },
                &limited,
                &mut budget()
            ),
            Err(FrontendError::Limit {
                quantity: FrontendQuantity::LiveBytes,
                ..
            })
        ));
        Ok(())
    }
}
