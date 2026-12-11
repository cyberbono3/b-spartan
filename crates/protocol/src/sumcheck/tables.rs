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
#[derive(Default)]
pub(super) struct MatrixProducts {
    pub a: Vec<F>,
    pub b: Vec<F>,
    pub c: Vec<F>,
}

#[cfg(feature = "prover")]
impl MatrixProducts {
    #[cfg(test)]
    pub fn new(
        statement: &Statement<'_>,
        witness: &WitnessBatch<'_>,
    ) -> Result<Self, SpartanError> {
        let length = statement.shape().dimensions().row_elements;
        Self {
            a: fields(length)?,
            b: fields(length)?,
            c: fields(length)?,
        }
        .fill(statement, witness)
    }

    pub fn fill(
        mut self,
        statement: &Statement<'_>,
        witness: &WitnessBatch<'_>,
    ) -> Result<Self, SpartanError> {
        check_witness(statement, witness)?;
        matrix_products(statement, witness, MatrixId::A, &mut self.a)?;
        matrix_products(statement, witness, MatrixId::B, &mut self.b)?;
        matrix_products(statement, witness, MatrixId::C, &mut self.c)?;
        Ok(self)
    }
}

#[cfg(feature = "prover")]
#[derive(Default)]
pub(super) struct InnerTables {
    pub k: Vec<F>,
    pub z: Vec<F>,
    pub w: Vec<F>,
}

#[cfg(feature = "prover")]
impl InnerTables {
    #[cfg(test)]
    pub fn new(
        statement: &Statement<'_>,
        witness: &WitnessBatch<'_>,
        batch: &[F],
        rows: &[F],
        rho: F,
    ) -> Result<Self, SpartanError> {
        let dimensions = statement.shape().dimensions();
        Self {
            k: fields(dimensions.columns)?,
            z: fields(dimensions.columns)?,
            w: fields(dimensions.half_width)?,
        }
        .fill(statement, witness, batch, rows, rho)
    }

    pub fn fill(
        mut self,
        statement: &Statement<'_>,
        witness: &WitnessBatch<'_>,
        batch: &[F],
        rows: &[F],
        rho: F,
    ) -> Result<Self, SpartanError> {
        check_witness(statement, witness)?;
        let dimensions = statement.shape().dimensions();
        table_count(self.k.len(), dimensions.columns)?;
        table_count(self.z.len(), dimensions.columns)?;
        table_count(self.w.len(), dimensions.half_width)?;
        self.z.fill(F::ZERO);
        self.w.fill(F::ZERO);
        let row_weights = equality_weights(rows, dimensions.rows)?;
        let batch_weights = equality_weights(batch, dimensions.batch_size)?;
        matrix_columns(statement, &row_weights, rho, &mut self.k)?;
        contract_assignments(
            statement,
            witness,
            &batch_weights,
            &mut self.z,
            &mut self.w,
        )?;
        self.z[dimensions.half_width..].copy_from_slice(&self.w);
        Ok(self)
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

#[cfg(all(test, feature = "prover"))]
fn fields(length: usize) -> Result<Vec<F>, SpartanError> {
    let mut values = super::resources::buffer(length, Vec::new())?;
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
    values: &mut [F],
) -> Result<(), SpartanError> {
    let dimensions = statement.shape().dimensions();
    let original = statement.shape().original();
    table_count(values.len(), dimensions.row_elements)?;
    values.fill(F::ZERO);
    for instance in 0..original.batch_size {
        for row in 0..original.rows {
            let value = row_product(statement, witness, matrix, instance, row)?;
            values[offset(instance, dimensions.rows, row)?] =
                F::from_bool(value != 0);
        }
    }
    Ok(())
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
    values: &mut [F],
) -> Result<(), SpartanError> {
    table_count(values.len(), statement.shape().dimensions().columns)?;
    values.fill(F::ZERO);
    for (matrix, coefficient) in [
        (MatrixId::A, F::ONE),
        (MatrixId::B, rho),
        (MatrixId::C, rho.square()),
    ] {
        accumulate_columns(statement, rows, matrix, coefficient, values)?;
    }
    Ok(())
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
#[path = "../../testing/sumcheck/tables.rs"]
mod tests;
