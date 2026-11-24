use b_spartan_core::BinaryField128 as F;
use p3_field::PrimeCharacteristicRing;
use p3_multilinear_util::point::PointView;

#[cfg(feature = "prover")]
use crate::r1cs::{FrontendError, WitnessBatch};
use crate::r1cs::{MatrixId, Statement};

use super::{SpartanError, SpartanPart};

#[derive(Clone, Copy)]
pub(super) struct EvaluationPoint<'a> {
    pub batch: &'a [F],
    pub rows: &'a [F],
    pub wire: &'a [F],
}

#[cfg(feature = "prover")]
pub(super) struct MatrixProducts {
    pub a: Vec<F>,
    pub b: Vec<F>,
    pub c: Vec<F>,
}

#[cfg(feature = "prover")]
impl MatrixProducts {
    pub fn new(
        statement: &Statement<'_>,
        witness: &WitnessBatch<'_>,
    ) -> Result<Self, SpartanError> {
        check_witness(statement, witness)?;
        Ok(Self {
            a: matrix_products(statement, witness, MatrixId::A)?,
            b: matrix_products(statement, witness, MatrixId::B)?,
            c: matrix_products(statement, witness, MatrixId::C)?,
        })
    }
}

#[cfg(feature = "prover")]
pub(super) struct InnerTables {
    pub k: Vec<F>,
    pub z: Vec<F>,
    pub w: Vec<F>,
}

#[cfg(feature = "prover")]
impl InnerTables {
    pub fn new(
        statement: &Statement<'_>,
        witness: &WitnessBatch<'_>,
        batch: &[F],
        rows: &[F],
        rho: F,
    ) -> Result<Self, SpartanError> {
        check_witness(statement, witness)?;
        let dimensions = statement.shape().dimensions();
        let row_weights = equality_weights(rows, dimensions.rows)?;
        let batch_weights = equality_weights(batch, dimensions.batch_size)?;
        let k = matrix_columns(statement, &row_weights, rho)?;
        let mut z = fields(dimensions.columns)?;
        let mut w = fields(dimensions.half_width)?;
        contract_assignments(
            statement,
            witness,
            &batch_weights,
            &mut z,
            &mut w,
        )?;
        z[dimensions.half_width..].copy_from_slice(&w);
        Ok(Self { k, z, w })
    }
}

pub(super) fn public_values(
    statement: &Statement<'_>,
    point: EvaluationPoint<'_>,
    rho: F,
) -> Result<(F, F), SpartanError> {
    let dimensions = statement.shape().dimensions();
    let row_weights = equality_weights(point.rows, dimensions.rows)?;
    let wire_weights = equality_weights(point.wire, dimensions.columns)?;
    let batch_weights = equality_weights(point.batch, dimensions.batch_size)?;
    let half_point = point.wire.get(1..).ok_or(SpartanError::Count {
        part: SpartanPart::Point,
        expected: dimensions.d_y as usize,
        actual: point.wire.len(),
    })?;
    let half_weights = equality_weights(half_point, dimensions.half_width)?;
    let a = matrix_value(statement, MatrixId::A, &row_weights, &wire_weights)?;
    let b = matrix_value(statement, MatrixId::B, &row_weights, &wire_weights)?;
    let c = matrix_value(statement, MatrixId::C, &row_weights, &wire_weights)?;
    let x = public_value(statement, &batch_weights, &half_weights)?;
    Ok((a + rho * b + rho.square() * c, x))
}

pub(super) fn equality_weights(
    point: &[F],
    expected: usize,
) -> Result<Vec<F>, SpartanError> {
    let shift =
        u32::try_from(point.len()).map_err(|_| SpartanError::Overflow)?;
    let length = 1_usize.checked_shl(shift).ok_or(SpartanError::Overflow)?;
    table_count(length, expected)?;
    field_bytes(length)?;
    let values = PointView::new(point).equality_weights_msb();
    check_capacity(&values, length)?;
    Ok(values)
}

pub(super) fn table_count(
    actual: usize,
    expected: usize,
) -> Result<(), SpartanError> {
    if actual != expected || !expected.is_power_of_two() {
        return Err(SpartanError::Count {
            part: SpartanPart::Table,
            expected,
            actual,
        });
    }
    Ok(())
}

#[cfg(feature = "prover")]
fn fields(length: usize) -> Result<Vec<F>, SpartanError> {
    let mut values = super::resources::buffer(length)?;
    values.resize(length, F::ZERO);
    Ok(values)
}

fn field_bytes(length: usize) -> Result<usize, SpartanError> {
    let bytes = length
        .checked_mul(size_of::<F>())
        .ok_or(SpartanError::Overflow)?;
    isize::try_from(bytes).map_err(|_| SpartanError::Overflow)?;
    Ok(bytes)
}

fn check_capacity(values: &Vec<F>, length: usize) -> Result<(), SpartanError> {
    let actual = field_bytes(values.capacity())?;
    let limit = field_bytes(length)?
        .checked_mul(2)
        .ok_or(SpartanError::Overflow)?;
    if actual > limit {
        return Err(SpartanError::Capacity { actual, limit });
    }
    Ok(())
}

#[cfg(feature = "prover")]
fn check_witness(
    statement: &Statement<'_>,
    witness: &WitnessBatch<'_>,
) -> Result<(), SpartanError> {
    if !std::ptr::eq(statement, witness.statement()) {
        return Err(FrontendError::WitnessMismatch.into());
    }
    Ok(())
}

fn offset(
    row: usize,
    stride: usize,
    column: usize,
) -> Result<usize, SpartanError> {
    row.checked_mul(stride)
        .and_then(|start| start.checked_add(column))
        .ok_or(SpartanError::Overflow)
}

#[cfg(feature = "prover")]
fn private_bit(
    witness: &WitnessBatch<'_>,
    instance: usize,
    column: usize,
) -> Result<u8, SpartanError> {
    let width = witness.statement().shape().original().private_bits;
    let index = offset(instance, width.div_ceil(8), column / 8)?;
    Ok((witness.packed()[index] >> (column % 8)) & 1)
}

#[cfg(feature = "prover")]
fn assignment_bit(
    statement: &Statement<'_>,
    witness: &WitnessBatch<'_>,
    instance: usize,
    column: usize,
) -> Result<u8, SpartanError> {
    if column == 0 {
        return Ok(1);
    }
    let width = statement.shape().original().public_bits;
    if column <= width {
        return Ok(
            statement.public_bits()[offset(instance, width, column - 1)?]
        );
    }
    private_bit(witness, instance, column - width - 1)
}

#[cfg(feature = "prover")]
fn matrix_products(
    statement: &Statement<'_>,
    witness: &WitnessBatch<'_>,
    matrix: MatrixId,
) -> Result<Vec<F>, SpartanError> {
    let dimensions = statement.shape().dimensions();
    let original = statement.shape().original();
    let mut values = fields(dimensions.row_elements)?;
    for instance in 0..original.batch_size {
        for row in 0..original.rows {
            let value = row_product(statement, witness, matrix, instance, row)?;
            values[offset(instance, dimensions.rows, row)?] =
                F::from_bool(value != 0);
        }
    }
    Ok(values)
}

#[cfg(feature = "prover")]
fn row_product(
    statement: &Statement<'_>,
    witness: &WitnessBatch<'_>,
    matrix: MatrixId,
    instance: usize,
    row: usize,
) -> Result<u8, SpartanError> {
    let mut value = 0;
    for &column in statement.circuit().row(matrix, row)? {
        value ^= assignment_bit(statement, witness, instance, column)?;
    }
    Ok(value)
}

fn padded_column(
    statement: &Statement<'_>,
    column: usize,
) -> Result<usize, SpartanError> {
    let width = statement.shape().original().public_bits;
    if column <= width {
        return Ok(column);
    }
    statement
        .shape()
        .dimensions()
        .half_width
        .checked_add(column - width - 1)
        .ok_or(SpartanError::Overflow)
}

#[cfg(feature = "prover")]
fn matrix_columns(
    statement: &Statement<'_>,
    rows: &[F],
    rho: F,
) -> Result<Vec<F>, SpartanError> {
    let mut values = fields(statement.shape().dimensions().columns)?;
    for (matrix, coefficient) in [
        (MatrixId::A, F::ONE),
        (MatrixId::B, rho),
        (MatrixId::C, rho.square()),
    ] {
        accumulate_columns(statement, rows, matrix, coefficient, &mut values)?;
    }
    Ok(values)
}

#[cfg(feature = "prover")]
fn accumulate_columns(
    statement: &Statement<'_>,
    rows: &[F],
    matrix: MatrixId,
    coefficient: F,
    values: &mut [F],
) -> Result<(), SpartanError> {
    for (row, &weight) in rows
        .iter()
        .take(statement.shape().original().rows)
        .enumerate()
    {
        let weight = weight * coefficient;
        for &column in statement.circuit().row(matrix, row)? {
            values[padded_column(statement, column)?] += weight;
        }
    }
    Ok(())
}

#[cfg(feature = "prover")]
fn contract_assignments(
    statement: &Statement<'_>,
    witness: &WitnessBatch<'_>,
    batch: &[F],
    z: &mut [F],
    private: &mut [F],
) -> Result<(), SpartanError> {
    let original = statement.shape().original();
    for (instance, &weight) in
        batch.iter().take(original.batch_size).enumerate()
    {
        z[0] += weight;
        contract_public(statement, instance, weight, z)?;
        for (column, value) in
            private.iter_mut().take(original.private_bits).enumerate()
        {
            *value += weight
                * F::from_bool(private_bit(witness, instance, column)? != 0);
        }
    }
    Ok(())
}

#[cfg(feature = "prover")]
fn contract_public(
    statement: &Statement<'_>,
    instance: usize,
    weight: F,
    values: &mut [F],
) -> Result<(), SpartanError> {
    let width = statement.shape().original().public_bits;
    for column in 0..width {
        let bit = statement.public_bits()[offset(instance, width, column)?];
        values[column + 1] += weight * F::from_bool(bit != 0);
    }
    Ok(())
}

fn matrix_value(
    statement: &Statement<'_>,
    matrix: MatrixId,
    rows: &[F],
    wires: &[F],
) -> Result<F, SpartanError> {
    let mut result = F::ZERO;
    for (row, &weight) in rows
        .iter()
        .take(statement.shape().original().rows)
        .enumerate()
    {
        let mut value = F::ZERO;
        for &column in statement.circuit().row(matrix, row)? {
            value += wires[padded_column(statement, column)?];
        }
        result += weight * value;
    }
    Ok(result)
}

fn public_value(
    statement: &Statement<'_>,
    batch: &[F],
    half: &[F],
) -> Result<F, SpartanError> {
    let original = statement.shape().original();
    let mut result = F::ZERO;
    for (instance, &weight) in
        batch.iter().take(original.batch_size).enumerate()
    {
        let mut value = half[0];
        for column in 0..original.public_bits {
            let bit = statement.public_bits()
                [offset(instance, original.public_bits, column)?];
            value += F::from_bool(bit != 0) * half[column + 1];
        }
        result += weight * value;
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use b_spartan_core::{CodecBudget, CodecLimits, LayoutLimits};
    use p3_field::Field;

    use crate::r1cs::{
        BatchIdentity, Circuit, CircuitDimensions, CircuitInput,
        FrontendLimits, SparseEntry, StatementInput,
    };

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn limits() -> FrontendLimits {
        FrontendLimits {
            layout: LayoutLimits {
                max_batch_size: 8,
                max_rows: 8,
                max_input_wires: 512,
                max_public_bits: 64,
                max_private_bits: 64,
                max_table_elements: 4096,
                max_table_bytes: 65_536,
            },
            max_raw_entries: 64,
            max_nonzeros: 64,
            max_circuit_bytes: 4096,
            max_batch_identity_bytes: 32,
            max_live_bytes: 1_048_576,
            max_work_units: 1_048_576,
        }
    }

    fn budget() -> CodecBudget {
        CodecBudget::new(CodecLimits {
            bytes: 1_048_576,
            allocation: 1_048_576,
            work: 1_048_576,
        })
    }

    fn circuit() -> Result<Circuit, Box<dyn std::error::Error>> {
        let constant = [SparseEntry {
            column: 0,
            coefficient: 1,
        }];
        let public = [SparseEntry {
            column: 1,
            coefficient: 1,
        }];
        let private = [SparseEntry {
            column: 2,
            coefficient: 1,
        }];
        Ok(Circuit::new(
            CircuitInput {
                dimensions: CircuitDimensions {
                    rows: 3,
                    public_bits: 1,
                    private_bits: 1,
                },
                matrices: [
                    &[&private, &constant, &private],
                    &[&constant, &public, &private],
                    &[&public, &private, &private],
                ],
            },
            &limits(),
            &mut budget(),
        )?)
    }

    fn weight(point: &[F], vertex: usize) -> F {
        point
            .iter()
            .rev()
            .fold((F::ONE, vertex), |(value, bits), &coordinate| {
                let factor = if bits & 1 == 0 {
                    F::ONE - coordinate
                } else {
                    coordinate
                };
                (value * factor, bits >> 1)
            })
            .0
    }

    #[test]
    fn direct_public_values_match_literal_sparse_matrix_functionals()
    -> TestResult {
        let circuit = circuit()?;
        let statement = Statement::new(
            &circuit,
            StatementInput {
                batch_size: 3,
                public_bits: &[1, 0, 1],
                batch_identity: BatchIdentity::from(b"literal".as_slice()),
            },
            &limits(),
            &mut budget(),
        )?;
        let batch = [F::interpolation_node(3), F::interpolation_node(7)];
        let rows = [F::interpolation_node(5), F::interpolation_node(11)];
        let wire = [F::interpolation_node(9); 8];
        let rho = F::interpolation_node(13);
        let (matrix_value, public_value) = public_values(
            &statement,
            EvaluationPoint {
                batch: &batch,
                rows: &rows,
                wire: &wire,
            },
            rho,
        )?;
        let [e0, e1, e2] =
            [weight(&rows, 0), weight(&rows, 1), weight(&rows, 2)];
        let [constant, public, private] =
            [weight(&wire, 0), weight(&wire, 1), weight(&wire, 128)];
        let a = (e0 + e2) * private + e1 * constant;
        let b = e0 * constant + e1 * public + e2 * private;
        let c = e0 * public + (e1 + e2) * private;
        assert_eq!(matrix_value, a + rho * b + rho.square() * c);
        let active = weight(&batch, 0) + weight(&batch, 1) + weight(&batch, 2);
        let ones = weight(&batch, 0) + weight(&batch, 2);
        assert_eq!(
            public_value,
            active * weight(&wire[1..], 0) + ones * weight(&wire[1..], 1)
        );
        Ok(())
    }

    #[cfg(feature = "prover")]
    #[test]
    fn padded_products_and_inner_contractions_match_literal_tables()
    -> TestResult {
        let circuit = circuit()?;
        let statement = Statement::new(
            &circuit,
            StatementInput {
                batch_size: 3,
                public_bits: &[1, 0, 1],
                batch_identity: BatchIdentity::from(b"products".as_slice()),
            },
            &limits(),
            &mut budget(),
        )?;
        let witness = WitnessBatch::new(
            &statement,
            &[1, 0, 1],
            &limits(),
            &mut budget(),
        )?;
        let products = MatrixProducts::new(&statement, &witness)?;
        let a = [1, 1, 1, 0, 0, 1, 0, 0, 1, 1, 1, 0, 0, 0, 0, 0]
            .map(|bit| F::from_bool(bit != 0));
        let b = [1, 1, 1, 0, 1, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0, 0]
            .map(|bit| F::from_bool(bit != 0));
        let c = [1, 1, 1, 0, 0, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0, 0]
            .map(|bit| F::from_bool(bit != 0));
        assert_eq!(products.a, a);
        assert_eq!(products.b, b);
        assert_eq!(products.c, c);
        let batch = [F::interpolation_node(3), F::interpolation_node(7)];
        let rows = [F::interpolation_node(5), F::interpolation_node(11)];
        let rho = F::interpolation_node(13);
        let inner = InnerTables::new(&statement, &witness, &batch, &rows, rho)?;
        let ones = weight(&batch, 0) + weight(&batch, 2);
        let mut expected_z = vec![F::ZERO; 256];
        expected_z[0] = ones + weight(&batch, 1);
        expected_z[1] = ones;
        expected_z[128] = ones;
        assert_eq!(inner.z, expected_z);
        let mut expected_w = vec![F::ZERO; 128];
        expected_w[0] = ones;
        assert_eq!(inner.w, expected_w);
        let [e0, e1, e2] =
            [weight(&rows, 0), weight(&rows, 1), weight(&rows, 2)];
        let mut expected_k = vec![F::ZERO; 256];
        expected_k[0] = e1 + rho * e0;
        expected_k[1] = rho * e1 + rho.square() * e0;
        expected_k[128] = e0 + e2 + rho * e2 + rho.square() * (e1 + e2);
        assert_eq!(inner.k, expected_k);
        Ok(())
    }

    #[test]
    fn malformed_points_and_sizes_fail_before_dependency_entry() -> TestResult {
        assert!(matches!(
            equality_weights(&[], 2),
            Err(SpartanError::Count {
                part: SpartanPart::Table,
                ..
            })
        ));
        assert!(matches!(
            table_count(0, 0),
            Err(SpartanError::Count {
                part: SpartanPart::Table,
                ..
            })
        ));
        assert!(matches!(
            field_bytes(usize::MAX),
            Err(SpartanError::Overflow)
        ));
        let oversized = Vec::<F>::with_capacity(5);
        assert!(matches!(
            check_capacity(&oversized, 2),
            Err(SpartanError::Capacity { .. })
        ));
        let circuit = circuit()?;
        let statement = Statement::new(
            &circuit,
            StatementInput {
                batch_size: 1,
                public_bits: &[0],
                batch_identity: BatchIdentity::from(b"points".as_slice()),
            },
            &limits(),
            &mut budget(),
        )?;
        assert!(matches!(
            public_values(
                &statement,
                EvaluationPoint {
                    batch: &[],
                    rows: &[F::ZERO; 2],
                    wire: &[]
                },
                F::ONE
            ),
            Err(SpartanError::Count {
                part: SpartanPart::Table,
                ..
            })
        ));
        Ok(())
    }
}
