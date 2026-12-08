mod gadgets;
pub(super) mod witness;

use std::mem::size_of;

use b_spartan::r1cs::{
    Circuit, CircuitDimensions, CircuitInput, FrontendLimits, MatrixId,
    SparseEntry,
};
use b_spartan_core::{CodecBudget, CodecResource};

use super::constants::K;
use super::resources::{
    ExampleLimits, LiveInventory, bytes, checked, push, total,
};
use super::{
    CompressionProgram, INPUT_COLUMNS, PRIVATE_BITS, PRIVATE_START,
    PUBLIC_BITS, RAW_ENTRIES, RECIPES, ROWS,
};
use crate::error::Sha256Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct WireId(u32);

impl WireId {
    const ZERO: Self = Self(u32::MAX);
    const ONE: Self = Self(0);

    fn column(self) -> Result<Option<usize>, Sha256Error> {
        if self == Self::ZERO {
            return Ok(None);
        }
        let column =
            usize::try_from(self.0).map_err(|_| Sha256Error::Overflow)?;
        if column >= INPUT_COLUMNS {
            return Err(Sha256Error::Wire { column });
        }
        Ok(Some(column))
    }
}

impl TryFrom<usize> for WireId {
    type Error = Sha256Error;

    fn try_from(column: usize) -> Result<Self, Self::Error> {
        if column >= INPUT_COLUMNS {
            return Err(Sha256Error::Wire { column });
        }
        Ok(Self(
            u32::try_from(column).map_err(|_| Sha256Error::Overflow)?,
        ))
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct WordWires([WireId; 32]);

impl WordWires {
    const ZERO: Self = Self([WireId::ZERO; 32]);

    fn starting_at(column: usize) -> Result<Self, Sha256Error> {
        let mut output = Self::ZERO;
        for (bit, wire) in output.0.iter_mut().enumerate() {
            *wire = WireId::try_from(checked(column.checked_add(bit))?)?;
        }
        Ok(output)
    }

    pub(super) fn public(offset: usize) -> Result<Self, Sha256Error> {
        let end = checked(offset.checked_add(32))?;
        if end > PUBLIC_BITS {
            return Err(Sha256Error::Wire { column: end });
        }
        Self::starting_at(checked(offset.checked_add(1))?)
    }

    fn private(slot: usize) -> Result<Self, Sha256Error> {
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

    fn shift_right(self, count: usize) -> Self {
        if count >= 32 {
            return Self::ZERO;
        }
        Self(std::array::from_fn(|bit| {
            self.0.get(bit + count).copied().unwrap_or(WireId::ZERO)
        }))
    }
}

#[derive(Clone, Copy, Debug)]
enum Operation {
    Add,
    Xor,
    Choose,
    Majority,
}

#[derive(Clone, Copy, Debug)]
enum BooleanOperation {
    Xor,
    Choose,
    Majority,
}

impl From<BooleanOperation> for Operation {
    fn from(value: BooleanOperation) -> Self {
        match value {
            BooleanOperation::Xor => Self::Xor,
            BooleanOperation::Choose => Self::Choose,
            BooleanOperation::Majority => Self::Majority,
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Sigma {
    Small0,
    Small1,
    Big0,
    Big1,
}

impl Sigma {
    fn operands(self, input: WordWires) -> [WordWires; 3] {
        let (rotations, last) = match self {
            Self::Small0 => ([7, 18], input.shift_right(3)),
            Self::Small1 => ([17, 19], input.shift_right(10)),
            Self::Big0 => ([2, 13], input.rotate_right(22)),
            Self::Big1 => ([6, 11], input.rotate_right(25)),
        };
        [
            input.rotate_right(rotations[0]),
            input.rotate_right(rotations[1]),
            last,
        ]
    }
}

impl Operation {
    fn evaluate(self, words: [u32; 3]) -> u32 {
        let [first, second, third] = words;
        match self {
            Self::Add => first.wrapping_add(second),
            Self::Xor => first ^ second ^ third,
            Self::Choose => (first & second) ^ (!first & third),
            Self::Majority => {
                (first & second) ^ (first & third) ^ (second & third)
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Recipe {
    operation: Operation,
    operands: [WordWires; 3],
    destination: usize,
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
    ) -> Result<Self, Sha256Error> {
        let entries = memory.allocate(entries, budget)?;
        let mut offsets = memory.allocate(ROWS + 1, budget)?;
        push(&mut offsets, 0)?;
        Ok(Self { entries, offsets })
    }

    fn append(&mut self, wires: &[WireId]) -> Result<(), Sha256Error> {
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
    ) -> Result<Vec<&'a [SparseEntry]>, Sha256Error> {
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
    ) -> Result<Self, Sha256Error> {
        budget.charge(CodecResource::Work, 0)?;
        limits.check_construction()?;
        let mut memory = LiveInventory::new(
            limits,
            total(&[
                size_of::<Self>(),
                bytes::<WordWires>(128)?,
                size_of::<Recipe>(),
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

    fn allocate(&mut self) -> Result<usize, Sha256Error> {
        let start = self.next_private;
        let end = checked(start.checked_add(32))?;
        if end > PRIVATE_BITS {
            return Err(Sha256Error::Capacity {
                required: end,
                capacity: PRIVATE_BITS,
            });
        }
        self.next_private = end;
        Ok(start)
    }

    fn row(&mut self, terms: [&[WireId]; 3]) -> Result<(), Sha256Error> {
        let next = checked(self.rows.checked_add(1))?;
        if next > ROWS {
            return Err(Sha256Error::Capacity {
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

    pub(super) fn compress(&mut self) -> Result<[WordWires; 8], Sha256Error> {
        let schedule = self.schedule()?;
        let mut state = [WordWires::ZERO; 8];
        for (index, word) in state.iter_mut().enumerate() {
            *word = WordWires::public(index * 32)?;
        }
        for (message, constant) in schedule.iter().zip(K) {
            state = self.round(&state, *message, constant)?;
        }
        for (index, word) in state.iter().enumerate() {
            self.output_add(
                &WordWires::public(index * 32)?,
                word,
                &WordWires::public(256 + index * 32)?,
            )?;
        }
        Ok(state)
    }

    fn schedule(&mut self) -> Result<[WordWires; 64], Sha256Error> {
        let mut schedule = [WordWires::ZERO; 64];
        for (index, word) in schedule[..16].iter_mut().enumerate() {
            *word = WordWires::private(index * 32)?;
        }
        for index in 16..64 {
            let low = self.sigma(schedule[index - 2], Sigma::Small1)?;
            let high = self.sigma(schedule[index - 15], Sigma::Small0)?;
            let first = self.add(&low, &schedule[index - 7])?;
            let second = self.add(&first, &high)?;
            schedule[index] = self.add(&second, &schedule[index - 16])?;
        }
        Ok(schedule)
    }

    fn round(
        &mut self,
        state: &[WordWires; 8],
        message: WordWires,
        constant: u32,
    ) -> Result<[WordWires; 8], Sha256Error> {
        let [
            state_a,
            state_b,
            state_c,
            state_d,
            state_e,
            state_f,
            state_g,
            state_h,
        ] = state;
        let sigma1 = self.sigma(*state_e, Sigma::Big1)?;
        let choice = self.boolean(
            BooleanOperation::Choose,
            &[*state_e, *state_f, *state_g],
        )?;
        let first = self.add(state_h, &sigma1)?;
        let second = self.add(&first, &choice)?;
        let third = self.add(&second, &WordWires::constant(constant))?;
        let t1 = self.add(&third, &message)?;
        let sigma0 = self.sigma(*state_a, Sigma::Big0)?;
        let majority = self.boolean(
            BooleanOperation::Majority,
            &[*state_a, *state_b, *state_c],
        )?;
        let t2 = self.add(&sigma0, &majority)?;
        let next_a = self.add(&t1, &t2)?;
        let next_e = self.add(state_d, &t1)?;
        Ok([
            next_a, *state_a, *state_b, *state_c, next_e, *state_e, *state_f,
            *state_g,
        ])
    }

    fn check_counts(&self) -> Result<(), Sha256Error> {
        if self.rows != ROWS || self.next_private != PRIVATE_BITS {
            return Err(Sha256Error::CircuitShape {
                rows: self.rows,
                private_bits: self.next_private,
            });
        }
        if self.recipes.len() != RECIPES {
            return Err(Sha256Error::RecipeCount {
                actual: self.recipes.len(),
                expected: RECIPES,
            });
        }
        for ((matrix, id), expected) in self
            .matrices
            .iter()
            .zip([MatrixId::A, MatrixId::B, MatrixId::C])
            .zip(RAW_ENTRIES)
        {
            if matrix.entries.len() != expected {
                return Err(Sha256Error::MatrixCount {
                    matrix: id,
                    actual: matrix.entries.len(),
                    expected,
                });
            }
        }
        Ok(())
    }

    pub(super) fn finish(
        mut self,
        state: &[WordWires; 8],
    ) -> Result<CompressionProgram, Sha256Error> {
        self.check_counts()?;
        let views = [
            self.matrices[0].views(&mut self.memory, self.budget)?,
            self.matrices[1].views(&mut self.memory, self.budget)?,
            self.matrices[2].views(&mut self.memory, self.budget)?,
        ];
        let borrowed = total(&[
            bytes::<SparseEntry>(RAW_ENTRIES.iter().sum())?,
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
        check_normalized_counts(&circuit, self.budget)?;
        self.memory.include(circuit.storage_bytes()?)?;
        Ok(CompressionProgram {
            circuit,
            recipes: self.recipes,
            state: *state,
            build_peak_bytes: self.memory.peak,
        })
    }
}

fn check_normalized_counts(
    circuit: &Circuit,
    budget: &mut CodecBudget,
) -> Result<(), Sha256Error> {
    budget.charge(CodecResource::Work, ROWS * 3)?;
    for (matrix, expected) in [
        (MatrixId::A, 72_561),
        (MatrixId::B, 51_538),
        (MatrixId::C, 115_081),
    ] {
        let actual = (0..ROWS).try_fold(0_usize, |count, row| {
            checked(count.checked_add(circuit.row(matrix, row)?.len()))
        })?;
        if actual != expected {
            return Err(Sha256Error::MatrixCount {
                matrix,
                actual,
                expected,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::component::resources::{component_budget, component_limits};

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn check_recipe(recipe: &Recipe, index: usize) -> TestResult {
        assert_eq!(recipe.destination, 512 + index * 32);
        for word in &recipe.operands {
            for wire in word.0 {
                if let Some(column) = wire.column()? {
                    assert!(column <= 256 || column >= PRIVATE_START);
                    assert!(column < PRIVATE_START + recipe.destination);
                }
            }
        }
        Ok(())
    }

    fn check_feed_forward(
        builder: &Builder<'_>,
        state: &[WordWires; 8],
    ) -> TestResult {
        let matrix = &builder.matrices[0];
        for (index, word) in state.iter().enumerate() {
            let row = ROWS - 256 + index * 32;
            let entries =
                &matrix.entries[matrix.offsets[row]..matrix.offsets[row + 1]];
            let expected = [
                WordWires::public(index * 32)?.0[0],
                word.0[0],
                WordWires::public(256 + index * 32)?.0[0],
            ];
            assert_eq!(entries.len(), expected.len());
            for (entry, wire) in entries.iter().zip(expected) {
                assert_eq!(Some(entry.column), wire.column()?);
            }
        }
        Ok(())
    }

    #[test]
    fn topology_has_unique_ordered_destinations_and_original_feed_forward()
    -> TestResult {
        let limits = component_limits();
        let mut budget = component_budget();
        let mut builder = Builder::new(&limits, &mut budget)?;
        let state = builder.compress()?;
        builder.check_counts()?;
        for (index, recipe) in builder.recipes.iter().enumerate() {
            check_recipe(recipe, index)?;
        }
        check_feed_forward(&builder, &state)?;
        assert_eq!(builder.rows, ROWS);
        assert_eq!(builder.next_private, PRIVATE_BITS);
        Ok(())
    }

    #[test]
    fn builder_rejects_incomplete_shape_recipes_and_raw_matrices() -> TestResult
    {
        let limits = component_limits();
        let mut budget = component_budget();
        let mut builder = Builder::new(&limits, &mut budget)?;
        assert!(matches!(
            builder.check_counts(),
            Err(Sha256Error::CircuitShape {
                rows: 0,
                private_bits: 512
            })
        ));
        builder.compress()?;
        let recipe = builder.recipes.pop().ok_or(Sha256Error::RecipeCount {
            actual: 0,
            expected: RECIPES,
        })?;
        assert!(matches!(
            builder.check_counts(),
            Err(Sha256Error::RecipeCount { .. })
        ));
        push(&mut builder.recipes, recipe)?;
        let entry = builder.matrices[0].entries.pop().ok_or(
            Sha256Error::MatrixCount {
                matrix: MatrixId::A,
                actual: 0,
                expected: RAW_ENTRIES[0],
            },
        )?;
        assert!(matches!(
            builder.check_counts(),
            Err(Sha256Error::MatrixCount {
                matrix: MatrixId::A,
                ..
            })
        ));
        push(&mut builder.matrices[0].entries, entry)?;
        builder.check_counts()?;
        Ok(())
    }

    #[test]
    fn row_and_private_capacity_checks_precede_buffer_use() -> TestResult {
        let limits = component_limits();
        let mut budget = component_budget();
        let mut builder = Builder::new(&limits, &mut budget)?;
        builder.rows = ROWS;
        assert!(matches!(
            builder.row([&[], &[], &[]]),
            Err(Sha256Error::Capacity { capacity: ROWS, .. })
        ));
        builder.next_private = PRIVATE_BITS;
        assert!(matches!(
            builder.allocate(),
            Err(Sha256Error::Capacity {
                capacity: PRIVATE_BITS,
                ..
            })
        ));
        builder.next_private = usize::MAX;
        assert!(matches!(builder.allocate(), Err(Sha256Error::Overflow)));
        builder.rows = usize::MAX;
        assert!(matches!(
            builder.row([&[], &[], &[]]),
            Err(Sha256Error::Overflow)
        ));
        Ok(())
    }
}
