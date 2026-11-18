use thiserror::Error;

/// Caller-supplied unpadded numeric dimensions, independent of circuit validation.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct OriginalDimensions {
    pub batch_size: usize,
    pub rows: usize,
    pub public_bits: usize,
    pub private_bits: usize,
}

/// Explicit caller caps; table limits apply separately to each table.
pub struct LayoutLimits {
    pub max_batch_size: usize,
    pub max_rows: usize,
    pub max_input_wires: usize,
    pub max_public_bits: usize,
    pub max_private_bits: usize,
    pub max_table_elements: usize,
    pub max_table_bytes: usize,
}

/// Numeric results; only a checked `PackedShape` establishes their validity.
#[derive(Debug, PartialEq)]
pub struct LayoutDimensions {
    pub input_wires: usize,
    pub public_bits: usize,
    pub private_bits: usize,
    pub batch_size: usize,
    pub rows: usize,
    pub half_width: usize,
    pub columns: usize,
    pub witness_bits: usize,
    pub row_elements: usize,
    pub assignment_elements: usize,
    pub packed_elements: usize,
    pub d_t: u32,
    pub d_x: u32,
    pub d_h: u32,
    pub d_y: u32,
    pub ell: u32,
    pub n_p: u32,
    pub outer_rounds: u32,
}

/// The dimension or table involved in a layout failure.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum LayoutQuantity {
    BatchSize,
    Rows,
    InputWires,
    PublicBits,
    PrivateBits,
    PaddedBatchSize,
    PaddedRows,
    HalfWidth,
    Columns,
    WitnessTable,
    RowTable,
    AssignmentTable,
}

/// Invalid numeric input, arithmetic overflow, or a caller resource limit.
#[derive(Debug, Error, PartialEq)]
pub enum LayoutError {
    #[error("{quantity:?} must be nonzero")]
    Empty { quantity: LayoutQuantity },
    #[error("{quantity:?} overflows the platform size")]
    Overflow { quantity: LayoutQuantity },
    #[error("{quantity:?} size {actual} exceeds limit {limit}")]
    LimitExceeded {
        quantity: LayoutQuantity,
        actual: usize,
        limit: usize,
    },
    #[error(
        "{quantity:?} requires {actual} field-table bytes, exceeding limit {limit}"
    )]
    TableBytesExceeded {
        quantity: LayoutQuantity,
        actual: usize,
        limit: usize,
    },
    #[error("{quantity:?} index {index} is outside bound {bound}")]
    IndexOutOfBounds {
        quantity: LayoutQuantity,
        index: usize,
        bound: usize,
    },
}

/// Checked geometry without witness storage or PCS branch approval.
pub struct PackedShape {
    original: OriginalDimensions,
    dimensions: LayoutDimensions,
}

impl PackedShape {
    #[expect(
        clippy::missing_errors_doc,
        reason = "Error contracts are in crates/core/README.md per the comment policy."
    )]
    pub fn new(
        original: OriginalDimensions,
        limits: &LayoutLimits,
    ) -> Result<Self, LayoutError> {
        use LayoutQuantity as Q;

        for (value, quantity) in [
            (original.batch_size, Q::BatchSize),
            (original.rows, Q::Rows),
        ] {
            if value == 0 {
                return Err(LayoutError::Empty { quantity });
            }
        }
        bounded(original.batch_size, limits.max_batch_size, Q::BatchSize)?;
        bounded(original.rows, limits.max_rows, Q::Rows)?;
        let public_width =
            checked(original.public_bits.checked_add(1), Q::InputWires)?;
        let input_wires = checked(
            public_width.checked_add(original.private_bits),
            Q::InputWires,
        )?;
        bounded(input_wires, limits.max_input_wires, Q::InputWires)?;
        let public_bits = checked(
            original.batch_size.checked_mul(original.public_bits),
            Q::PublicBits,
        )?;
        bounded(public_bits, limits.max_public_bits, Q::PublicBits)?;
        let private_bits = checked(
            original.batch_size.checked_mul(original.private_bits),
            Q::PrivateBits,
        )?;
        bounded(private_bits, limits.max_private_bits, Q::PrivateBits)?;
        let batch_size = checked(
            original.batch_size.checked_next_power_of_two(),
            Q::PaddedBatchSize,
        )?;
        bounded(batch_size, limits.max_batch_size, Q::PaddedBatchSize)?;
        let rows =
            checked(original.rows.checked_next_power_of_two(), Q::PaddedRows)?;
        bounded(rows, limits.max_rows, Q::PaddedRows)?;
        let half_width = checked(
            128.max(public_width)
                .max(original.private_bits)
                .checked_next_power_of_two(),
            Q::HalfWidth,
        )?;
        bounded(half_width, limits.max_table_elements, Q::HalfWidth)?;
        let columns = checked(half_width.checked_mul(2), Q::Columns)?;
        bounded(columns, limits.max_table_elements, Q::Columns)?;
        let witness_bits =
            table_size(batch_size, half_width, Q::WitnessTable, limits)?;
        let row_elements = table_size(batch_size, rows, Q::RowTable, limits)?;
        let assignment_elements =
            table_size(batch_size, columns, Q::AssignmentTable, limits)?;
        let packed_elements = witness_bits / 128;
        Ok(Self {
            original,
            dimensions: LayoutDimensions {
                input_wires,
                public_bits,
                private_bits,
                batch_size,
                rows,
                half_width,
                columns,
                witness_bits,
                row_elements,
                assignment_elements,
                packed_elements,
                d_t: batch_size.ilog2(),
                d_x: rows.ilog2(),
                d_h: half_width.ilog2(),
                d_y: columns.ilog2(),
                ell: witness_bits.ilog2(),
                n_p: packed_elements.ilog2(),
                outer_rounds: row_elements.ilog2(),
            },
        })
    }

    #[must_use]
    pub const fn original(&self) -> &OriginalDimensions {
        &self.original
    }

    #[must_use]
    pub const fn dimensions(&self) -> &LayoutDimensions {
        &self.dimensions
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Error contracts are in crates/core/README.md per the comment policy."
    )]
    pub fn witness_index(
        &self,
        instance: usize,
        column: usize,
    ) -> Result<usize, LayoutError> {
        for (index, bound, quantity) in [
            (
                instance,
                self.dimensions.batch_size,
                LayoutQuantity::PaddedBatchSize,
            ),
            (
                column,
                self.dimensions.half_width,
                LayoutQuantity::HalfWidth,
            ),
        ] {
            if index >= bound {
                return Err(LayoutError::IndexOutOfBounds {
                    quantity,
                    index,
                    bound,
                });
            }
        }
        checked(
            instance
                .checked_mul(self.dimensions.half_width)
                .and_then(|base| base.checked_add(column)),
            LayoutQuantity::WitnessTable,
        )
    }
}

fn checked(
    value: Option<usize>,
    quantity: LayoutQuantity,
) -> Result<usize, LayoutError> {
    value.ok_or(LayoutError::Overflow { quantity })
}

fn bounded(
    value: usize,
    limit: usize,
    quantity: LayoutQuantity,
) -> Result<(), LayoutError> {
    if value > limit {
        return Err(LayoutError::LimitExceeded {
            quantity,
            actual: value,
            limit,
        });
    }
    Ok(())
}

fn table_size(
    a: usize,
    b: usize,
    quantity: LayoutQuantity,
    limits: &LayoutLimits,
) -> Result<usize, LayoutError> {
    let elements = checked(a.checked_mul(b), quantity)?;
    bounded(elements, limits.max_table_elements, quantity)?;
    let bytes = checked(elements.checked_mul(16), quantity)?;
    if bytes > limits.max_table_bytes {
        return Err(LayoutError::TableBytesExceeded {
            quantity,
            actual: bytes,
            limit: limits.max_table_bytes,
        });
    }
    Ok(elements)
}
