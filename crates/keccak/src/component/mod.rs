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

use crate::error::KeccakError;
use circuit::witness::Assignment;
use input::{PackedTriple, default_inputs};
use resources::{
    ComponentLimits, LiveInventory, bytes, checked, component_budget,
    component_limits, push, total,
};

const PUBLIC_BITS: usize = 9_600;
const PRIVATE_BITS: usize = 110_400;
const PRIVATE_BYTES: usize = PRIVATE_BITS / 8;
const ROWS: usize = 115_200;
const MAX_BATCH: usize = 16;
const PRIVATE_START: usize = 1 + PUBLIC_BITS;
const INPUT_COLUMNS: usize = PRIVATE_START + PRIVATE_BITS;
const RAW_ENTRIES: [usize; 3] = [1_382_400, 1_267_200, 1_382_658];
const CANONICAL_NONZEROS: usize = 4_032_258;
const CIRCUIT_BYTES: usize = 36 + ROWS * 24 + CANONICAL_NONZEROS * 8;
const DEFAULT_BATCH_IDENTITY: &[u8] = b"b-spartan/keccak-f/triple-example-v1";

pub(super) struct WitnessReport {
    pub(super) batch_size: usize,
    pub(super) rows: usize,
    pub(super) accounted_peak_bytes: usize,
}

#[tracing::instrument(skip_all)]
pub(super) fn check_default_witnesses(
    command_scratch_bytes: usize,
) -> Result<WitnessReport, KeccakError> {
    let runner_scratch_bytes = total(&[
        command_scratch_bytes,
        size_of::<CodecBudget>(),
        size_of::<[ComponentLimits; 2]>(),
        size_of::<WitnessReport>(),
    ])?;
    let limits = component_limits();
    let mut budget = component_budget();
    let program = PermutationProgram::build(
        &limits.with_external(runner_scratch_bytes)?,
        &mut budget,
    )?;
    let inputs = default_inputs();
    let generated = program.generate(
        &inputs,
        &limits.with_external(runner_scratch_bytes)?,
        &mut budget,
    )?;
    program.check_relation(
        &generated,
        DEFAULT_BATCH_IDENTITY,
        &limits.with_external(total(&[
            runner_scratch_bytes,
            size_of_val(&inputs),
        ])?)?,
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

struct PermutationProgram {
    circuit: Circuit,
    build_peak_bytes: usize,
}

struct GeneratedBatch {
    public_bits: Vec<u8>,
    private_bytes: Vec<u8>,
    batch_size: usize,
    generation_peak_bytes: usize,
}

impl PermutationProgram {
    #[tracing::instrument(skip_all)]
    fn build(
        limits: &ComponentLimits,
        budget: &mut CodecBudget,
    ) -> Result<Self, KeccakError> {
        let built = circuit::build(limits, budget)?;
        Ok(Self {
            circuit: built.circuit,
            build_peak_bytes: built.peak_bytes,
        })
    }

    fn storage_bytes(&self) -> Result<usize, KeccakError> {
        total(&[
            self.circuit.storage_bytes()?,
            size_of::<Self>() - size_of::<Circuit>(),
        ])
    }

    #[tracing::instrument(skip_all)]
    fn generate(
        &self,
        inputs: &[PackedTriple],
        limits: &ComponentLimits,
        budget: &mut CodecBudget,
    ) -> Result<GeneratedBatch, KeccakError> {
        budget.charge(CodecResource::Work, 0)?;
        ComponentLimits::check_batch(inputs.len())?;
        limits.check_shape(inputs.len())?;
        self.circuit.encoded_len(&limits.frontend)?;
        budget.charge(
            CodecResource::Work,
            checked(inputs.len().checked_mul(PUBLIC_BITS * 16 + 4096))?,
        )?;
        let scratch = total(&[
            PUBLIC_BITS,
            size_of::<Assignment>(),
            size_of::<GeneratedBatch>(),
            size_of::<LiveInventory<'_>>(),
            bytes::<u64>(256)?,
            bytes::<usize>(64)?,
        ])?;
        let owned =
            total(&[self.storage_bytes()?, size_of_val(inputs), scratch])?;
        let mut memory = LiveInventory::new(limits, owned)?;
        let public_count = checked(inputs.len().checked_mul(PUBLIC_BITS))?;
        let private_count = checked(inputs.len().checked_mul(PRIVATE_BYTES))?;
        let mut public_bits = memory.allocate(public_count, budget)?;
        let mut private_bytes = memory.allocate(private_count, budget)?;
        let mut assignment = Assignment::new(&mut memory, budget)?;
        for input in inputs {
            assignment.generate(input, budget)?;
            assignment.pack_into(&mut private_bytes, budget)?;
            for bit in input.public_bits() {
                push(&mut public_bits, bit)?;
            }
        }
        Ok(GeneratedBatch {
            public_bits,
            private_bytes,
            batch_size: inputs.len(),
            generation_peak_bytes: memory.peak,
        })
    }

    #[tracing::instrument(skip_all)]
    fn check_relation(
        &self,
        batch: &GeneratedBatch,
        identity: &[u8],
        limits: &ComponentLimits,
        budget: &mut CodecBudget,
    ) -> Result<(), KeccakError> {
        budget.charge(CodecResource::Work, 4096)?;
        ComponentLimits::check_batch(batch.batch_size)?;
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
