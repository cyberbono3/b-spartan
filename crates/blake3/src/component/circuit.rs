pub(super) mod witness;

use std::mem::size_of;

use b_spartan::r1cs::{
    Circuit, CircuitDimensions, CircuitInput, FrontendLimits, SparseEntry,
};
use b_spartan_core::{CodecBudget, CodecResource};

use super::resources::{
    ExampleLimits, LiveInventory, bytes, checked, push, total,
};
use super::{
    CompressionProgram, INPUT_COLUMNS, IV, PRIVATE_BITS, PRIVATE_START,
    PUBLIC_BITS, RAW_ENTRIES, RECIPES, ROWS,
};
use crate::error::Blake3Error;

const MESSAGE_PERMUTATION: [usize; 16] =
    [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const G_INDICES: [[usize; 4]; 8] = [
    [0, 4, 8, 12],
    [1, 5, 9, 13],
    [2, 6, 10, 14],
    [3, 7, 11, 15],
    [0, 5, 10, 15],
    [1, 6, 11, 12],
    [2, 7, 8, 13],
    [3, 4, 9, 14],
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct WireId(u32);

impl WireId {
    const ZERO: Self = Self(u32::MAX);
    const ONE: Self = Self(0);

    fn column(self) -> Result<Option<usize>, Blake3Error> {
        if self == Self::ZERO {
            return Ok(None);
        }
        let column =
            usize::try_from(self.0).map_err(|_| Blake3Error::Overflow)?;
        if column >= INPUT_COLUMNS {
            return Err(Blake3Error::Wire { column });
        }
        Ok(Some(column))
    }
}

impl TryFrom<usize> for WireId {
    type Error = Blake3Error;

    fn try_from(column: usize) -> Result<Self, Self::Error> {
        if column >= INPUT_COLUMNS {
            return Err(Blake3Error::Wire { column });
        }
        Ok(Self(
            u32::try_from(column).map_err(|_| Blake3Error::Overflow)?,
        ))
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct WordWires([WireId; 32]);

impl WordWires {
    const ZERO: Self = Self([WireId::ZERO; 32]);

    fn starting_at(column: usize) -> Result<Self, Blake3Error> {
        let mut output = Self::ZERO;
        for (bit, wire) in output.0.iter_mut().enumerate() {
            *wire = WireId::try_from(checked(column.checked_add(bit))?)?;
        }
        Ok(output)
    }

    pub(super) fn public(offset: usize) -> Result<Self, Blake3Error> {
        let end = checked(offset.checked_add(32))?;
        if end > PUBLIC_BITS {
            return Err(Blake3Error::Wire { column: end });
        }
        Self::starting_at(checked(offset.checked_add(1))?)
    }

    fn private(slot: usize) -> Result<Self, Blake3Error> {
        Self::starting_at(checked(PRIVATE_START.checked_add(slot))?)
    }

    fn constant(value: u32) -> Self {
        Self(std::array::from_fn(|bit| {
            if value & (1 << bit) == 0 {
                WireId::ZERO
            } else {
                WireId::ONE
            }
        }))
    }

    fn rotate_right(self, count: usize) -> Self {
        Self(std::array::from_fn(|bit| self.0[(bit + count % 32) % 32]))
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Recipe {
    Add32 {
        left: WordWires,
        right: WordWires,
        destination: usize,
    },
    Xor32 {
        left: WordWires,
        right: WordWires,
        destination: usize,
    },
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
    ) -> Result<Self, Blake3Error> {
        let entries = memory.allocate(entries, budget)?;
        let mut offsets = memory.allocate(ROWS + 1, budget)?;
        push(&mut offsets, 0)?;
        Ok(Self { entries, offsets })
    }

    fn append(&mut self, wires: &[WireId]) -> Result<(), Blake3Error> {
        for wire in wires {
            if let Some(column) = wire.column()? {
                push(
                    &mut self.entries,
                    SparseEntry {
                        column,
                        coefficient: 1,
                    },
                )?;
            }
        }
        push(&mut self.offsets, self.entries.len())
    }

    fn views<'a>(
        &'a self,
        memory: &mut LiveInventory<'_>,
        budget: &mut CodecBudget,
    ) -> Result<Vec<&'a [SparseEntry]>, Blake3Error> {
        let mut output = memory.allocate(ROWS, budget)?;
        for offsets in self.offsets.windows(2) {
            push(&mut output, &self.entries[offsets[0]..offsets[1]])?;
        }
        Ok(output)
    }
}

pub(super) struct Builder<'a> {
    matrices: [RawMatrix; 3],
    recipes: Vec<Recipe>,
    next_private: usize,
    rows: usize,
    memory: LiveInventory<'a>,
    budget: &'a mut CodecBudget,
}

impl<'a> Builder<'a> {
    pub(super) fn new(
        limits: &'a ExampleLimits,
        budget: &'a mut CodecBudget,
    ) -> Result<Self, Blake3Error> {
        budget.charge(CodecResource::Work, 0)?;
        limits.check_construction()?;
        let scratch = bytes::<WordWires>(64)?;
        let mut memory = LiveInventory::new(
            limits,
            total(&[
                size_of::<Self>(),
                scratch,
                size_of::<[Vec<&[SparseEntry]>; 3]>(),
                size_of::<CircuitInput<'_>>(),
                size_of::<FrontendLimits>(),
            ])?,
        )?;
        let matrices = [
            RawMatrix::new(RAW_ENTRIES[0], &mut memory, budget)?,
            RawMatrix::new(RAW_ENTRIES[1], &mut memory, budget)?,
            RawMatrix::new(RAW_ENTRIES[2], &mut memory, budget)?,
        ];
        let recipes = memory.allocate(RECIPES, budget)?;
        Ok(Self {
            matrices,
            recipes,
            next_private: 512,
            rows: 0,
            memory,
            budget,
        })
    }

    fn allocate(&mut self, count: usize) -> Result<usize, Blake3Error> {
        let start = self.next_private;
        let end = checked(start.checked_add(count))?;
        if end > PRIVATE_BITS {
            return Err(Blake3Error::Capacity {
                required: end,
                capacity: PRIVATE_BITS,
            });
        }
        self.next_private = end;
        Ok(start)
    }

    fn row(&mut self, terms: [&[WireId]; 3]) -> Result<(), Blake3Error> {
        let next = checked(self.rows.checked_add(1))?;
        if next > ROWS {
            return Err(Blake3Error::Capacity {
                required: next,
                capacity: ROWS,
            });
        }
        let work = total(&[terms[0].len(), terms[1].len(), terms[2].len(), 3])?;
        self.budget.charge(CodecResource::Work, work)?;
        for (matrix, wires) in self.matrices.iter_mut().zip(terms) {
            matrix.append(wires)?;
        }
        self.rows = next;
        Ok(())
    }

    fn add(
        &mut self,
        left: &WordWires,
        right: &WordWires,
    ) -> Result<WordWires, Blake3Error> {
        let destination = self.allocate(63)?;
        let sum = WordWires::private(destination)?;
        let mut carry = WireId::ZERO;
        for bit in 0..32 {
            self.row([
                &[left.0[bit], right.0[bit], carry, sum.0[bit]],
                &[WireId::ONE],
                &[],
            ])?;
            if bit < 31 {
                let slot = checked(destination.checked_add(32 + bit))?;
                let next = WireId::try_from(checked(
                    PRIVATE_START.checked_add(slot),
                )?)?;
                self.row([
                    &[left.0[bit], carry],
                    &[right.0[bit], carry],
                    &[carry, next],
                ])?;
                carry = next;
            }
        }
        push(
            &mut self.recipes,
            Recipe::Add32 {
                left: *left,
                right: *right,
                destination,
            },
        )?;
        Ok(sum)
    }

    fn xor(
        &mut self,
        left: &WordWires,
        right: &WordWires,
    ) -> Result<WordWires, Blake3Error> {
        let destination = self.allocate(32)?;
        let output = WordWires::private(destination)?;
        self.output_xor(left, right, &output)?;
        push(
            &mut self.recipes,
            Recipe::Xor32 {
                left: *left,
                right: *right,
                destination,
            },
        )?;
        Ok(output)
    }

    fn output_xor(
        &mut self,
        left: &WordWires,
        right: &WordWires,
        output: &WordWires,
    ) -> Result<(), Blake3Error> {
        for bit in 0..32 {
            self.row([
                &[left.0[bit], right.0[bit], output.0[bit]],
                &[WireId::ONE],
                &[],
            ])?;
        }
        Ok(())
    }

    fn mix(
        &mut self,
        state: &mut [WordWires; 16],
        indices: [usize; 4],
        message: [&WordWires; 2],
    ) -> Result<(), Blake3Error> {
        let [a, b, c, d] = indices;
        let sum = self.add(&state[a], &state[b])?;
        state[a] = self.add(&sum, message[0])?;
        state[d] = self.xor(&state[d], &state[a])?.rotate_right(16);
        state[c] = self.add(&state[c], &state[d])?;
        state[b] = self.xor(&state[b], &state[c])?.rotate_right(12);
        let sum = self.add(&state[a], &state[b])?;
        state[a] = self.add(&sum, message[1])?;
        state[d] = self.xor(&state[d], &state[a])?.rotate_right(8);
        state[c] = self.add(&state[c], &state[d])?;
        state[b] = self.xor(&state[b], &state[c])?.rotate_right(7);
        Ok(())
    }

    pub(super) fn compress(&mut self) -> Result<[WordWires; 16], Blake3Error> {
        let mut state = initial_state()?;
        let mut message = [WordWires::ZERO; 16];
        for (index, word) in message.iter_mut().enumerate() {
            *word = WordWires::private(index * 32)?;
        }
        let mut schedule: [usize; 16] = std::array::from_fn(|index| index);
        self.compress_round(&mut state, &message, &schedule)?;
        for _ in 1..7 {
            schedule = std::array::from_fn(|index| {
                schedule[MESSAGE_PERMUTATION[index]]
            });
            self.compress_round(&mut state, &message, &schedule)?;
        }
        self.output_rows(&state)?;
        Ok(state)
    }

    fn compress_round(
        &mut self,
        state: &mut [WordWires; 16],
        message: &[WordWires; 16],
        schedule: &[usize; 16],
    ) -> Result<(), Blake3Error> {
        for (index, indices) in G_INDICES.into_iter().enumerate() {
            self.mix(
                state,
                indices,
                [
                    &message[schedule[2 * index]],
                    &message[schedule[2 * index + 1]],
                ],
            )?;
        }
        Ok(())
    }

    fn output_rows(
        &mut self,
        state: &[WordWires; 16],
    ) -> Result<(), Blake3Error> {
        for index in 0..8 {
            self.output_xor(
                &state[index],
                &state[index + 8],
                &WordWires::public(384 + index * 32)?,
            )?;
        }
        for index in 0..8 {
            self.output_xor(
                &state[index + 8],
                &WordWires::public(index * 32)?,
                &WordWires::public(640 + index * 32)?,
            )?;
        }
        Ok(())
    }

    pub(super) fn finish(
        mut self,
        state: &[WordWires; 16],
    ) -> Result<CompressionProgram, Blake3Error> {
        if self.rows != ROWS || self.next_private != PRIVATE_BITS {
            return Err(Blake3Error::CircuitShape {
                rows: self.rows,
                private_bits: self.next_private,
            });
        }
        let views = [
            self.matrices[0].views(&mut self.memory, self.budget)?,
            self.matrices[1].views(&mut self.memory, self.budget)?,
            self.matrices[2].views(&mut self.memory, self.budget)?,
        ];
        let entries = total(
            &self.matrices.each_ref().map(|matrix| matrix.entries.len()),
        )?;
        let borrowed = total(&[
            bytes::<SparseEntry>(entries)?,
            bytes::<&[SparseEntry]>(ROWS * 3)?,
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
        self.memory.include(circuit.storage_bytes()?)?;
        Ok(CompressionProgram {
            circuit,
            recipes: self.recipes,
            state: *state,
            build_peak_bytes: self.memory.peak,
        })
    }
}

fn initial_state() -> Result<[WordWires; 16], Blake3Error> {
    let mut state = [WordWires::ZERO; 16];
    for (index, word) in state[..8].iter_mut().enumerate() {
        *word = WordWires::public(index * 32)?;
    }
    for (word, value) in state[8..12].iter_mut().zip(&IV[..4]) {
        *word = WordWires::constant(*value);
    }
    for (index, word) in state[12..].iter_mut().enumerate() {
        *word = WordWires::public(256 + index * 32)?;
    }
    Ok(state)
}
