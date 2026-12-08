mod circuit;
mod constants;
mod input;
mod resources;

use std::mem::{size_of, size_of_val};

use b_spartan::r1cs::{
    BatchIdentity, Circuit, FrontendLimits, Statement, StatementInput,
    WitnessBatch,
};
use b_spartan_core::{CodecBudget, CodecResource};

use crate::error::Sha256Error;
use circuit::witness::Assignment;
use circuit::{Builder, Recipe, WordWires};
use input::{AssignmentInput, CompressionOutput, default_inputs};
use resources::{
    ExampleLimits, LiveInventory, bytes, checked, component_budget,
    component_limits, push, total,
};

const PUBLIC_BITS: usize = 512;
const PRIVATE_BITS: usize = 30_720;
const PRIVATE_BYTES: usize = PRIVATE_BITS / 8;
const ROWS: usize = 30_464;
const MAX_BATCH: usize = 16;
const PRIVATE_START: usize = 1 + PUBLIC_BITS;
const INPUT_COLUMNS: usize = PRIVATE_START + PRIVATE_BITS;
const RECIPES: usize = 944;
const RAW_ENTRIES: [usize; 3] = [72_561, 51_538, 115_977];
const CANONICAL_NONZEROS: usize = 239_180;
const CIRCUIT_BYTES: usize = 36 + ROWS * 24 + CANONICAL_NONZEROS * 8;
const DEFAULT_BATCH_IDENTITY: &[u8] =
    b"b-spartan/sha256-compression/example-v1";

pub(super) struct WitnessReport {
    pub(super) batch_size: usize,
    pub(super) rows: usize,
    pub(super) accounted_peak_bytes: usize,
}

#[tracing::instrument(skip_all)]
pub(super) fn check_default_witnesses(
    command_scratch_bytes: usize,
) -> Result<WitnessReport, Sha256Error> {
    let runner_scratch_bytes = total(&[
        command_scratch_bytes,
        size_of::<CodecBudget>(),
        size_of::<[ExampleLimits; 2]>(),
        size_of::<WitnessReport>(),
    ])?;
    let limits = component_limits();
    let mut budget = component_budget();
    let program = {
        let phase_limits = limits.with_external(runner_scratch_bytes)?;
        CompressionProgram::build(&phase_limits, &mut budget)?
    };
    let inputs = default_inputs();
    let generated = {
        let phase_limits = limits.with_external(runner_scratch_bytes)?;
        program.generate(&inputs, &phase_limits, &mut budget)?
    };
    let relation_limits = limits
        .with_external(total(&[runner_scratch_bytes, size_of_val(&inputs)])?)?;
    program.check_relation(
        &generated,
        DEFAULT_BATCH_IDENTITY,
        &relation_limits,
        &mut budget,
    )?;
    Ok(WitnessReport {
        batch_size: generated.batch_size,
        rows: program.circuit.dimensions().rows,
        accounted_peak_bytes: program
            .build_peak_bytes
            .max(generated.generation_peak_bytes),
    })
}

struct CompressionProgram {
    circuit: Circuit,
    recipes: Vec<Recipe>,
    state: [WordWires; 8],
    build_peak_bytes: usize,
}

struct GeneratedBatch {
    public_bits: Vec<u8>,
    private_bytes: Vec<u8>,
    batch_size: usize,
    generation_peak_bytes: usize,
}

impl CompressionProgram {
    #[tracing::instrument(skip_all)]
    fn build(
        limits: &ExampleLimits,
        budget: &mut CodecBudget,
    ) -> Result<Self, Sha256Error> {
        let mut builder = Builder::new(limits, budget)?;
        let state = builder.compress()?;
        builder.finish(&state)
    }

    fn storage_bytes(&self) -> Result<usize, Sha256Error> {
        total(&[
            self.circuit.storage_bytes()?,
            size_of::<Self>() - size_of::<Circuit>(),
            bytes::<Recipe>(self.recipes.capacity())?,
        ])
    }

    #[tracing::instrument(skip_all)]
    fn generate(
        &self,
        inputs: &[AssignmentInput],
        limits: &ExampleLimits,
        budget: &mut CodecBudget,
    ) -> Result<GeneratedBatch, Sha256Error> {
        ExampleLimits::check_batch(inputs.len())?;
        limits.check_shape(inputs.len())?;
        self.circuit.encoded_len(&limits.frontend)?;
        let scratch = PUBLIC_BITS
            + size_of::<Assignment>()
            + size_of::<GeneratedBatch>()
            + size_of::<LiveInventory<'_>>()
            + size_of::<Recipe>()
            + size_of::<[WordWires; 4]>()
            + size_of::<[u32; 48]>();
        let owned =
            total(&[self.storage_bytes()?, size_of_val(inputs), scratch])?;
        let mut memory = LiveInventory::new(limits, owned)?;
        let public_count = checked(inputs.len().checked_mul(PUBLIC_BITS))?;
        let private_count = checked(inputs.len().checked_mul(PRIVATE_BYTES))?;
        let mut public_bits = memory.allocate(public_count, budget)?;
        let mut private_bytes = memory.allocate(private_count, budget)?;
        let mut assignment =
            Assignment::new(PRIVATE_BITS, &mut memory, budget)?;
        for input in inputs {
            self.assign(
                input,
                &mut assignment,
                &mut public_bits,
                &mut private_bytes,
                budget,
            )?;
        }
        Ok(GeneratedBatch {
            public_bits,
            private_bytes,
            batch_size: inputs.len(),
            generation_peak_bytes: memory.peak,
        })
    }

    fn assign(
        &self,
        input: &AssignmentInput,
        assignment: &mut Assignment,
        public: &mut Vec<u8>,
        private: &mut Vec<u8>,
        budget: &mut CodecBudget,
    ) -> Result<(), Sha256Error> {
        budget.charge(CodecResource::Work, PRIVATE_BITS * 4 + PUBLIC_BITS)?;
        let bits = input.public_bits();
        assignment.reset(&input.block)?;
        for recipe in &self.recipes {
            recipe.execute(assignment, &bits, budget)?;
        }
        self.check_output(assignment, &bits, &input.expected)?;
        assignment.pack_into(private)?;
        for value in bits {
            push(public, value)?;
        }
        Ok(())
    }

    fn check_output(
        &self,
        assignment: &Assignment,
        public: &[u8],
        expected: &CompressionOutput,
    ) -> Result<(), Sha256Error> {
        for index in 0..8 {
            let actual = assignment
                .read_word(&self.state[index], public)?
                .wrapping_add(
                    assignment
                        .read_word(&WordWires::public(index * 32)?, public)?,
                );
            if actual != expected.0[index] {
                return Err(Sha256Error::OutputMismatch {
                    word: index,
                    expected: expected.0[index],
                    actual,
                });
            }
        }
        Ok(())
    }

    #[tracing::instrument(skip_all)]
    fn check_relation(
        &self,
        batch: &GeneratedBatch,
        identity: &[u8],
        limits: &ExampleLimits,
        budget: &mut CodecBudget,
    ) -> Result<(), Sha256Error> {
        ExampleLimits::check_batch(batch.batch_size)?;
        let external = total(&[
            limits.external_live_bytes,
            self.storage_bytes()? - self.circuit.storage_bytes()?,
            size_of::<GeneratedBatch>(),
            size_of::<Statement<'_>>(),
            size_of::<WitnessBatch<'_>>(),
            size_of::<[FrontendLimits; 2]>(),
            batch.public_bits.capacity() - batch.public_bits.len(),
            batch.private_bytes.capacity() - batch.private_bytes.len(),
        ])?;
        let statement_limits =
            limits.frontend(total(&[external, batch.private_bytes.len()])?)?;
        let statement = Statement::new(
            &self.circuit,
            StatementInput {
                batch_size: batch.batch_size,
                public_bits: &batch.public_bits,
                batch_identity: BatchIdentity::from(identity),
            },
            &statement_limits,
            budget,
        )?;
        let limits = limits.frontend(external)?;
        let witness = WitnessBatch::new(
            &statement,
            &batch.private_bytes,
            &limits,
            budget,
        )?;
        Ok(statement.check_relation(&witness, &limits, budget)?)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/component.rs"]
mod tests;
