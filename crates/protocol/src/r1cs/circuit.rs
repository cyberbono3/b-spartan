use std::mem::size_of;

use b_spartan_core::{CodecBudget, OriginalDimensions, PackedShape};

use super::resources::{bound, checked, count, work};
use super::wire::{circuit_length, hash_work};
use super::{CircuitDigest, FrontendError, FrontendLimits, FrontendQuantity};

/// Original circuit dimensions independent of batch size.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CircuitDimensions {
    pub rows: usize,
    pub public_bits: usize,
    pub private_bits: usize,
}

impl CircuitDimensions {
    pub(super) const fn original(
        self,
        batch_size: usize,
    ) -> OriginalDimensions {
        OriginalDimensions {
            batch_size,
            rows: self.rows,
            public_bits: self.public_bits,
            private_bits: self.private_bits,
        }
    }
}

/// The ordered matrix role in a Boolean R1CS row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MatrixId {
    A,
    B,
    C,
}

impl MatrixId {
    pub(super) const ALL: [Self; 3] = [Self::A, Self::B, Self::C];

    pub(super) const fn index(self) -> usize {
        match self {
            Self::A => 0,
            Self::B => 1,
            Self::C => 2,
        }
    }
}

/// A raw original-column coefficient, checked and normalized during construction.
#[derive(Clone, Copy, Debug)]
pub struct SparseEntry {
    pub column: usize,
    pub coefficient: u8,
}

/// Borrowed raw rows in A, B, C order before parity normalization.
#[derive(Clone, Copy)]
pub struct CircuitInput<'a> {
    pub dimensions: CircuitDimensions,
    pub matrices: [&'a [&'a [SparseEntry]]; 3],
}

/// One immutable canonical shared matrix set and its candidate circuit identity.
pub struct Circuit {
    pub(super) data: CircuitData,
    pub(super) digest: CircuitDigest,
}

pub(super) struct CircuitData {
    pub(super) dimensions: CircuitDimensions,
    pub(super) matrices: [SparseMatrix; 3],
}

pub(super) struct SparseMatrix {
    pub(super) offsets: Vec<usize>,
    pub(super) indices: Vec<usize>,
}

struct InputSizes {
    entries: [usize; 3],
    normalization_work: usize,
    borrowed_bytes: usize,
}

impl Circuit {
    #[tracing::instrument(skip_all)]
    #[expect(
        clippy::missing_errors_doc,
        reason = "Frontend contracts are in crates/protocol/README.md."
    )]
    pub fn new(
        input: CircuitInput<'_>,
        limits: &FrontendLimits,
        budget: &mut CodecBudget,
    ) -> Result<Self, FrontendError> {
        let shape =
            PackedShape::new(input.dimensions.original(1), &limits.layout)?;
        let sizes = input.measure(limits, budget)?;
        work(sizes.normalization_work, limits, budget)?;
        let mut matrices = [
            SparseMatrix::empty(),
            SparseMatrix::empty(),
            SparseMatrix::empty(),
        ];
        let mut live =
            checked(sizes.borrowed_bytes.checked_add(size_of::<Self>()))?;
        for id in MatrixId::ALL {
            matrices[id.index()] = SparseMatrix::normalize(
                input.matrices[id.index()],
                sizes.entries[id.index()],
                id,
                shape.dimensions().input_wires,
                checked(limits.max_live_bytes.checked_sub(live))?,
                budget,
            )?;
            live = checked(
                live.checked_add(matrices[id.index()].storage_bytes()?),
            )?;
            bound(live, limits.max_live_bytes, FrontendQuantity::LiveBytes)?;
        }
        let data = CircuitData {
            dimensions: input.dimensions,
            matrices,
        };
        bound(
            data.nonzeros(),
            limits.max_nonzeros,
            FrontendQuantity::Nonzeros,
        )?;
        let digest = CircuitDigest::compute(&data, limits, budget)?;
        Ok(Self { data, digest })
    }

    #[must_use]
    pub const fn dimensions(&self) -> CircuitDimensions {
        self.data.dimensions
    }

    #[must_use]
    pub const fn digest(&self) -> CircuitDigest {
        self.digest
    }

    #[must_use]
    pub fn nonzeros(&self) -> usize {
        self.data.nonzeros()
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Frontend contracts are in crates/protocol/README.md."
    )]
    pub fn row(
        &self,
        matrix: MatrixId,
        row: usize,
    ) -> Result<&[usize], FrontendError> {
        if row >= self.data.dimensions.rows {
            return Err(FrontendError::Index {
                quantity: FrontendQuantity::Row,
                index: row,
                bound: self.data.dimensions.rows,
            });
        }
        let matrix = &self.data.matrices[matrix.index()];
        Ok(&matrix.indices[matrix.offsets[row]..matrix.offsets[row + 1]])
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Frontend contracts are in crates/protocol/README.md."
    )]
    pub fn storage_bytes(&self) -> Result<usize, FrontendError> {
        self.data.storage_bytes()
    }

    pub(super) fn check_limits(
        &self,
        limits: &FrontendLimits,
    ) -> Result<usize, FrontendError> {
        PackedShape::new(self.dimensions().original(1), &limits.layout)?;
        let nonzeros = self.nonzeros();
        bound(nonzeros, limits.max_nonzeros, FrontendQuantity::Nonzeros)?;
        let length = circuit_length(self.dimensions().rows, nonzeros)?;
        bound(
            length,
            limits.max_circuit_bytes,
            FrontendQuantity::CircuitBytes,
        )?;
        bound(
            self.storage_bytes()?,
            limits.max_live_bytes,
            FrontendQuantity::LiveBytes,
        )?;
        Ok(length)
    }
}

impl CircuitData {
    pub(super) fn nonzeros(&self) -> usize {
        self.matrices
            .iter()
            .map(|matrix| matrix.indices.len())
            .sum()
    }

    pub(super) fn storage_bytes(&self) -> Result<usize, FrontendError> {
        self.matrices
            .iter()
            .try_fold(size_of::<Circuit>(), |bytes, matrix| {
                checked(bytes.checked_add(matrix.storage_bytes()?))
            })
    }
}

impl CircuitInput<'_> {
    fn measure(
        &self,
        limits: &FrontendLimits,
        budget: &mut CodecBudget,
    ) -> Result<InputSizes, FrontendError> {
        let rows = checked(self.dimensions.rows.checked_mul(3))?;
        work(rows, limits, budget)?;
        let mut entries = [0_usize; 3];
        let mut normalization_work = 0_usize;
        for (id, matrix) in self.matrices.iter().enumerate() {
            count(matrix.len(), self.dimensions.rows, FrontendQuantity::Rows)?;
            for row in *matrix {
                entries[id] = checked(entries[id].checked_add(row.len()))?;
                let factor = checked(
                    ((row.len().max(1).ilog2() as usize) + 5).checked_mul(64),
                )?;
                normalization_work = checked(
                    normalization_work
                        .checked_add(checked(row.len().checked_mul(factor))?),
                )?;
            }
        }
        let total = entries
            .iter()
            .try_fold(0_usize, |total, &n| checked(total.checked_add(n)))?;
        bound(total, limits.max_raw_entries, FrontendQuantity::RawEntries)?;
        let offsets = checked(rows.checked_add(3))?;
        let index_work = entries.iter().try_fold(0_usize, |total, &n| {
            checked(total.checked_add(n.max(1)))
        })?;
        let total_work = checked(
            checked(rows.checked_add(normalization_work))?.checked_add(
                checked(
                    checked(offsets.checked_add(index_work))?.checked_add(
                        hash_work(circuit_length(
                            self.dimensions.rows,
                            total,
                        )?)?,
                    ),
                )?,
            ),
        )?;
        bound(
            total_work,
            limits.max_work_units,
            FrontendQuantity::WorkUnits,
        )?;
        let borrowed_bytes = checked(
            checked(total.checked_mul(size_of::<SparseEntry>()))?.checked_add(
                checked(rows.checked_mul(size_of::<&[SparseEntry]>()))?,
            ),
        )?;
        let output_bytes = checked(
            checked(total.checked_mul(size_of::<usize>()))?.checked_add(
                checked(
                    checked(rows.checked_add(3))?
                        .checked_mul(size_of::<usize>()),
                )?,
            ),
        )?;
        let live = checked(
            checked(borrowed_bytes.checked_add(output_bytes))?
                .checked_add(size_of::<Circuit>()),
        )?;
        bound(live, limits.max_live_bytes, FrontendQuantity::LiveBytes)?;
        Ok(InputSizes {
            entries,
            normalization_work,
            borrowed_bytes,
        })
    }
}

impl SparseMatrix {
    const fn empty() -> Self {
        Self {
            offsets: Vec::new(),
            indices: Vec::new(),
        }
    }

    fn normalize(
        rows: &[&[SparseEntry]],
        entries: usize,
        matrix: MatrixId,
        wires: usize,
        live_available: usize,
        budget: &mut CodecBudget,
    ) -> Result<Self, FrontendError> {
        let offset_count = checked(rows.len().checked_add(1))?;
        let requested = checked(
            checked(offset_count.checked_add(entries))?
                .checked_mul(size_of::<usize>()),
        )?;
        bound(requested, live_available, FrontendQuantity::LiveBytes)?;
        let offsets = budget.allocate::<usize>(
            u64::try_from(offset_count).map_err(|_| FrontendError::Overflow)?,
            u64::MAX,
        )?;
        let next_bytes = checked(
            checked(offsets.capacity().checked_add(entries))?
                .checked_mul(size_of::<usize>()),
        )?;
        bound(next_bytes, live_available, FrontendQuantity::LiveBytes)?;
        let indices = budget.allocate(
            u64::try_from(entries).map_err(|_| FrontendError::Overflow)?,
            u64::MAX,
        )?;
        let mut output = Self { offsets, indices };
        bound(
            output.storage_bytes()?,
            live_available,
            FrontendQuantity::LiveBytes,
        )?;
        output.offsets.push(0);
        for (row, entries) in rows.iter().enumerate() {
            output.append_row(entries, matrix, row, wires)?;
            output.offsets.push(output.indices.len());
        }
        Ok(output)
    }

    fn append_row(
        &mut self,
        entries: &[SparseEntry],
        matrix: MatrixId,
        row: usize,
        wires: usize,
    ) -> Result<(), FrontendError> {
        let start = self.indices.len();
        for (index, entry) in entries.iter().enumerate() {
            if entry.coefficient > 1 {
                return Err(FrontendError::NonBit {
                    quantity: FrontendQuantity::RawEntries,
                    index,
                    value: entry.coefficient,
                });
            }
            if entry.column >= wires {
                return Err(FrontendError::InputIndex {
                    matrix,
                    row,
                    column: entry.column,
                    bound: wires,
                });
            }
            if entry.coefficient == 1 {
                self.indices.push(entry.column);
            }
        }
        self.indices[start..].sort_unstable();
        self.cancel_pairs(start);
        Ok(())
    }

    fn cancel_pairs(&mut self, start: usize) {
        let mut read = start;
        let mut write = start;
        while read < self.indices.len() {
            let column = self.indices[read];
            let mut end = read + 1;
            while end < self.indices.len() && self.indices[end] == column {
                end += 1;
            }
            if (end - read) % 2 == 1 {
                self.indices[write] = column;
                write += 1;
            }
            read = end;
        }
        self.indices.truncate(write);
    }

    pub(super) fn storage_bytes(&self) -> Result<usize, FrontendError> {
        checked(
            checked(
                self.offsets.capacity().checked_add(self.indices.capacity()),
            )?
            .checked_mul(size_of::<usize>()),
        )
    }
}
