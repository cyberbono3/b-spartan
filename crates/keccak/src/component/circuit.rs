pub(super) mod witness;

use std::mem::size_of;

use b_spartan::r1cs::{
    Circuit, CircuitDimensions, CircuitInput, FrontendLimits, MatrixId,
    SparseEntry,
};
use b_spartan_core::{CodecBudget, CodecResource};

use super::constants::{ROTATIONS, ROUND_CONSTANTS};
use super::resources::{
    ComponentLimits, LiveInventory, bytes, checked, push, total,
};
use super::{
    CANONICAL_NONZEROS, INPUT_COLUMNS, PRIVATE_BITS, PRIVATE_START,
    PUBLIC_BITS, RAW_ENTRIES, ROWS,
};
use crate::error::KeccakError;

const MATRIX_IDS: [MatrixId; 3] = [MatrixId::A, MatrixId::B, MatrixId::C];

#[derive(Clone, Copy, Debug)]
struct Coordinate {
    slot: usize,
    round: usize,
    bit: usize,
}

impl Coordinate {
    fn new(slot: usize, round: usize, bit: usize) -> Result<Self, KeccakError> {
        if slot >= 3 || round > 24 || bit >= 1600 {
            return Err(KeccakError::CircuitCoordinate { slot, round, bit });
        }
        Ok(Self { slot, round, bit })
    }

    fn column(self) -> Result<usize, KeccakError> {
        let base = match self.round {
            0 => total(&[1, checked(self.slot.checked_mul(3200))?])?,
            24 => total(&[1601, checked(self.slot.checked_mul(3200))?])?,
            round => total(&[
                PRIVATE_START,
                checked(self.slot.checked_mul(36_800))?,
                checked((round - 1).checked_mul(1600))?,
            ])?,
        };
        let column = checked(base.checked_add(self.bit))?;
        if column >= INPUT_COLUMNS {
            return Err(KeccakError::Wire { column });
        }
        Ok(column)
    }

    fn at(self, x: usize, y: usize, z: usize) -> Result<Self, KeccakError> {
        let lane = checked(checked(y.checked_mul(5))?.checked_add(x))?;
        let bit = checked(checked(lane.checked_mul(64))?.checked_add(z))?;
        Self::new(self.slot, self.round, bit)
    }

    fn neighbor(self, offset: usize) -> Result<Self, KeccakError> {
        let lane = self.bit / 64;
        self.at((lane % 5 + offset % 5) % 5, lane / 5, self.bit % 64)
    }

    fn affine(self) -> Result<[usize; 11], KeccakError> {
        let lane = self.bit / 64;
        let x = (lane % 5 + 3 * (lane / 5)) % 5;
        let y = lane % 5;
        let rotation = usize::try_from(ROTATIONS[x + 5 * y])
            .map_err(|_| KeccakError::Overflow)?;
        let z = (self.bit % 64 + 64 - rotation % 64) % 64;
        let mut columns = [0; 11];
        columns[0] = self.at(x, y, z)?.column()?;
        for row in 0..5 {
            columns[1 + row] = self.at((x + 4) % 5, row, z)?.column()?;
            columns[6 + row] =
                self.at((x + 1) % 5, row, (z + 63) % 64)?.column()?;
        }
        Ok(columns)
    }
}

struct RowTerms {
    a: [usize; 12],
    b: [usize; 11],
    c: [usize; 13],
    c_len: usize,
}

impl RowTerms {
    fn new(position: Coordinate) -> Result<Self, KeccakError> {
        if position.round == 24 {
            return Err(KeccakError::CircuitCoordinate {
                slot: position.slot,
                round: position.round,
                bit: position.bit,
            });
        }
        let first = position.neighbor(1)?.affine()?;
        let b = position.neighbor(2)?.affine()?;
        let third = position.affine()?;
        let mut a = [0; 12];
        a[1..].copy_from_slice(&first);
        let mut c = [0; 13];
        c[..11].copy_from_slice(&third);
        c[11] = Coordinate::new(
            position.slot,
            checked(position.round.checked_add(1))?,
            position.bit,
        )?
        .column()?;
        let iota = position.bit < 64
            && ROUND_CONSTANTS[position.round] & (1_u64 << position.bit) != 0;
        Ok(Self {
            a,
            b,
            c,
            c_len: 12 + usize::from(iota),
        })
    }

    fn matrices(&self) -> [&[usize]; MATRIX_IDS.len()] {
        [&self.a, &self.b, &self.c[..self.c_len]]
    }
}

struct RawMatrix {
    entries: Vec<SparseEntry>,
    offsets: Vec<usize>,
}

impl RawMatrix {
    fn new(
        entries: usize,
        memory: &mut LiveInventory<'_>,
        budget: &mut CodecBudget,
    ) -> Result<Self, KeccakError> {
        let entries = memory.allocate(entries, budget)?;
        let mut offsets =
            memory.allocate(checked(ROWS.checked_add(1))?, budget)?;
        push(&mut offsets, 0)?;
        Ok(Self { entries, offsets })
    }

    fn append(&mut self, columns: &[usize]) -> Result<(), KeccakError> {
        for &column in columns {
            if column >= INPUT_COLUMNS {
                return Err(KeccakError::Wire { column });
            }
            push(
                &mut self.entries,
                SparseEntry {
                    column,
                    coefficient: 1,
                },
            )?;
        }
        push(&mut self.offsets, self.entries.len())
    }

    fn views<'a>(
        &'a self,
        memory: &mut LiveInventory<'_>,
        budget: &mut CodecBudget,
    ) -> Result<Vec<&'a [SparseEntry]>, KeccakError> {
        let mut output = memory.allocate(ROWS, budget)?;
        for offsets in self.offsets.windows(2) {
            let row = self.entries.get(offsets[0]..offsets[1]).ok_or(
                KeccakError::Capacity {
                    required: offsets[1],
                    capacity: self.entries.len(),
                },
            )?;
            push(&mut output, row)?;
        }
        Ok(output)
    }
}

pub(super) struct BuiltCircuit {
    pub(super) circuit: Circuit,
    pub(super) peak_bytes: usize,
}

struct Builder<'a> {
    matrices: [RawMatrix; MATRIX_IDS.len()],
    rows: usize,
    memory: LiveInventory<'a>,
    budget: &'a mut CodecBudget,
}

impl<'a> Builder<'a> {
    fn new(
        limits: &'a ComponentLimits,
        budget: &'a mut CodecBudget,
    ) -> Result<Self, KeccakError> {
        budget.charge(CodecResource::Work, 0)?;
        limits.check_construction()?;
        let work = checked(
            total(&[
                CANONICAL_NONZEROS,
                checked(ROWS.checked_mul(MATRIX_IDS.len()))?,
            ])?
            .checked_mul(64),
        )?;
        budget.charge(CodecResource::Work, work)?;
        let mut memory = LiveInventory::new(
            limits,
            total(&[
                size_of::<Self>(),
                size_of::<RowTerms>(),
                bytes::<usize>(128)?,
                size_of::<[Vec<&[SparseEntry]>; MATRIX_IDS.len()]>(),
                size_of::<CircuitInput<'_>>(),
                size_of::<FrontendLimits>(),
            ])?,
        )?;
        let matrices = [
            RawMatrix::new(RAW_ENTRIES[0], &mut memory, budget)?,
            RawMatrix::new(RAW_ENTRIES[1], &mut memory, budget)?,
            RawMatrix::new(RAW_ENTRIES[2], &mut memory, budget)?,
        ];
        Ok(Self {
            matrices,
            rows: 0,
            memory,
            budget,
        })
    }

    fn append(&mut self, terms: &RowTerms) -> Result<(), KeccakError> {
        let next = checked(self.rows.checked_add(1))?;
        if next > ROWS {
            return Err(KeccakError::Capacity {
                required: next,
                capacity: ROWS,
            });
        }
        for (matrix, columns) in self.matrices.iter_mut().zip(terms.matrices())
        {
            matrix.append(columns)?;
        }
        self.rows = next;
        Ok(())
    }

    fn emit(mut self) -> Result<Self, KeccakError> {
        for slot in 0..3 {
            for round in 0..24 {
                for bit in 0..1600 {
                    self.append(&RowTerms::new(Coordinate::new(
                        slot, round, bit,
                    )?)?)?;
                }
            }
        }
        Ok(self)
    }

    fn check_counts(&self) -> Result<(), KeccakError> {
        if self.rows != ROWS {
            return Err(KeccakError::CircuitShape {
                rows: self.rows,
                private_bits: PRIVATE_BITS,
            });
        }
        for ((matrix, id), expected) in
            self.matrices.iter().zip(MATRIX_IDS).zip(RAW_ENTRIES)
        {
            check_matrix_count(id, matrix.entries.len(), expected)?;
        }
        Ok(())
    }

    fn finish(mut self) -> Result<BuiltCircuit, KeccakError> {
        self.check_counts()?;
        let views = [
            self.matrices[0].views(&mut self.memory, self.budget)?,
            self.matrices[1].views(&mut self.memory, self.budget)?,
            self.matrices[2].views(&mut self.memory, self.budget)?,
        ];
        let borrowed = total(&[
            bytes::<SparseEntry>(CANONICAL_NONZEROS)?,
            bytes::<&[SparseEntry]>(checked(
                ROWS.checked_mul(MATRIX_IDS.len()),
            )?)?,
        ])?;
        let external = checked(self.memory.live.checked_sub(borrowed))?;
        let limits = self.memory.limits.frontend(external)?;
        let circuit = Circuit::new(
            CircuitInput {
                dimensions: CircuitDimensions {
                    rows: ROWS,
                    public_bits: PUBLIC_BITS,
                    private_bits: PRIVATE_BITS,
                },
                matrices: [&views[0], &views[1], &views[2]],
            },
            &limits,
            self.budget,
        )?;
        check_normalized_counts(&circuit, self.budget)?;
        self.memory.include(circuit.storage_bytes()?)?;
        Ok(BuiltCircuit {
            circuit,
            peak_bytes: self.memory.peak,
        })
    }
}

fn check_matrix_count(
    matrix: MatrixId,
    actual: usize,
    expected: usize,
) -> Result<(), KeccakError> {
    if actual != expected {
        return Err(KeccakError::MatrixCount {
            matrix,
            actual,
            expected,
        });
    }
    Ok(())
}

fn check_normalized_counts(
    circuit: &Circuit,
    budget: &mut CodecBudget,
) -> Result<(), KeccakError> {
    budget.charge(
        CodecResource::Work,
        checked(ROWS.checked_mul(MATRIX_IDS.len()))?,
    )?;
    for (matrix, expected) in MATRIX_IDS.into_iter().zip(RAW_ENTRIES) {
        let actual = (0..ROWS).try_fold(0_usize, |count, row| {
            checked(count.checked_add(circuit.row(matrix, row)?.len()))
        })?;
        check_matrix_count(matrix, actual, expected)?;
    }
    Ok(())
}

#[tracing::instrument(skip_all)]
pub(super) fn build(
    limits: &ComponentLimits,
    budget: &mut CodecBudget,
) -> Result<BuiltCircuit, KeccakError> {
    Builder::new(limits, budget)?.emit()?.finish()
}

#[cfg(test)]
#[path = "../../tests/unit/circuit.rs"]
mod tests;
