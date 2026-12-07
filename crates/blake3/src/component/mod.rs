mod circuit;
mod input;
mod resources;

use std::mem::{size_of, size_of_val};

use b_spartan::r1cs::{
    BatchIdentity, Circuit, FrontendLimits, Statement, StatementInput,
    WitnessBatch,
};
use b_spartan_core::{CodecBudget, CodecResource};

use crate::error::Blake3Error;
use circuit::witness::Assignment;
use circuit::{Builder, Recipe, WordWires};
use input::{
    AssignmentInput, CompressionContext, CompressionOutput, default_inputs,
};
use resources::{
    ExampleLimits, LiveInventory, bytes, checked, component_budget,
    component_limits, push, total,
};

const PUBLIC_BITS: usize = 896;
const PRIVATE_BITS: usize = 28_848;
const PRIVATE_BYTES: usize = PRIVATE_BITS / 8;
const ROWS: usize = 28_848;
const MAX_BATCH: usize = 16;
const PRIVATE_START: usize = 1 + PUBLIC_BITS;
const INPUT_COLUMNS: usize = PRIVATE_START + PRIVATE_BITS;
const RECIPES: usize = 560;
const RAW_ENTRIES: [usize; 3] = [86_208, 38_928, 20_496];
const CANONICAL_NONZEROS: usize = 145_524;
const CIRCUIT_BYTES: usize = 36 + ROWS * 24 + CANONICAL_NONZEROS * 8;
const DEFAULT_BATCH_IDENTITY: &[u8] =
    b"b-spartan/blake3-compression/example-v1";
const IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// Completed witness-check counts and accounted construction/generation peak.
pub struct WitnessReport {
    batch_size: usize,
    rows: usize,
    accounted_peak_bytes: usize,
}

impl WitnessReport {
    /// Number of checked compression instances.
    #[must_use]
    pub const fn batch_size(&self) -> usize {
        self.batch_size
    }

    /// Number of Boolean relation rows per instance.
    #[must_use]
    pub const fn rows(&self) -> usize {
        self.rows
    }

    /// Accounted peak bytes during construction and witness generation.
    #[must_use]
    pub const fn accounted_peak_bytes(&self) -> usize {
        self.accounted_peak_bytes
    }
}

/// Checks the fixed compression batch, accounting for the caller's live scratch.
///
/// # Errors
/// Returns resource, witness-generation or Boolean relation failures.
#[tracing::instrument(skip_all)]
pub fn check_default_witnesses(
    caller_scratch_bytes: usize,
) -> Result<WitnessReport, Blake3Error> {
    let runner_scratch_bytes = total(&[
        caller_scratch_bytes,
        size_of::<CodecBudget>(),
        size_of::<[ExampleLimits; 2]>(),
        size_of::<CompressionContext>(),
        size_of::<WitnessReport>(),
    ])?;
    let limits = component_limits();
    let mut budget = component_budget();
    let program = {
        let phase_limits = limits.with_external(runner_scratch_bytes)?;
        CompressionProgram::build(&phase_limits, &mut budget)?
    };
    let inputs =
        default_inputs(&program, &limits, &mut budget, runner_scratch_bytes)?;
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
    state: [WordWires; 16],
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
    ) -> Result<Self, Blake3Error> {
        let mut builder = Builder::new(limits, budget)?;
        let state = builder.compress()?;
        builder.finish(&state)
    }

    fn storage_bytes(&self) -> Result<usize, Blake3Error> {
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
    ) -> Result<GeneratedBatch, Blake3Error> {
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
    ) -> Result<(), Blake3Error> {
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
    ) -> Result<(), Blake3Error> {
        for index in 0..16 {
            let (left, right) = if index < 8 {
                (self.state[index], self.state[index + 8])
            } else {
                (self.state[index], WordWires::public((index - 8) * 32)?)
            };
            let actual = assignment.read_word(&left, public)?
                ^ assignment.read_word(&right, public)?;
            if actual != expected.0[index] {
                return Err(Blake3Error::OutputMismatch {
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
    ) -> Result<(), Blake3Error> {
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
