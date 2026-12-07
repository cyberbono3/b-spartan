use std::ffi::OsString;
use std::io::Write;
use std::mem::{size_of, size_of_val};

use b_spartan::r1cs::{
    BatchIdentity, Circuit, CircuitDimensions, CircuitInput, FrontendError,
    FrontendLimits, FrontendQuantity, SparseEntry, Statement, StatementInput,
    WitnessBatch,
};
use b_spartan_core::{
    CodecBudget, CodecError, CodecLimits, CodecResource, LayoutLimits,
    OriginalDimensions, PackedShape,
};
use thiserror::Error;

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
const ORACLE_SCRATCH_BYTES: usize =
    size_of::<[u32; 192]>() + size_of::<[usize; 48]>();
const DEFAULT_BATCH_IDENTITY: &[u8] =
    b"b-spartan/blake3-compression/example-v1";
const RUNNER_SCRATCH_BYTES: usize = size_of::<CodecBudget>()
    + size_of::<[ExampleLimits; 2]>()
    + size_of::<CompressionContext>()
    + size_of::<WitnessReport>()
    + size_of::<ExecutionMode>();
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

/// Typed argument, resource, component and output failures.
#[derive(Debug, Error)]
pub enum Blake3Error {
    #[error(
        "proving is unavailable: the public proof facade and admitted profile are not implemented; use --check-witness for component checks"
    )]
    ProvingUnavailable,
    #[error("unknown argument {argument:?}")]
    UnknownArgument { argument: OsString },
    #[error("unexpected additional argument {argument:?}")]
    ExtraArgument { argument: OsString },
    #[error("could not write example output")]
    Output(#[from] std::io::Error),
    #[error("example size arithmetic overflow")]
    Overflow,
    #[error("live storage {actual} exceeds limit {limit}")]
    LiveLimit { actual: usize, limit: usize },
    #[error("batch size {actual} is outside 1..={maximum}")]
    BatchSize { actual: usize, maximum: usize },
    #[error("block length {actual} exceeds 64")]
    BlockLength { actual: u32 },
    #[error("flags {actual} contain reserved bits")]
    Flags { actual: u32 },
    #[error("constructed {rows} rows and {private_bits} private bits")]
    CircuitShape { rows: usize, private_bits: usize },
    #[error("capacity {capacity} cannot hold {required} elements")]
    Capacity { required: usize, capacity: usize },
    #[error("invalid original column {column}")]
    Wire { column: usize },
    #[error("private slot {slot} was read before initialization")]
    Uninitialized { slot: usize },
    #[error("private slot {slot} was written twice")]
    DuplicateWrite { slot: usize },
    #[error("private slot {slot} was not assigned")]
    MissingAssignment { slot: usize },
    #[error("assignment value {value} is not a bit")]
    NonBit { value: u8 },
    #[error("output word {word} is {actual}, expected {expected}")]
    OutputMismatch {
        word: usize,
        expected: u32,
        actual: u32,
    },
    #[error(transparent)]
    Frontend(#[from] FrontendError),
    #[error(transparent)]
    Codec(#[from] CodecError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExecutionMode {
    Prove,
    CheckWitness,
    Help,
}

impl ExecutionMode {
    fn parse(
        mut args: impl Iterator<Item = OsString>,
    ) -> Result<Self, Blake3Error> {
        let Some(argument) = args.next() else {
            return Ok(Self::Prove);
        };
        let mode = if argument == "--check-witness" {
            Self::CheckWitness
        } else if argument == "--help" {
            Self::Help
        } else {
            return Err(Blake3Error::UnknownArgument { argument });
        };
        if let Some(argument) = args.next() {
            return Err(Blake3Error::ExtraArgument { argument });
        }
        Ok(mode)
    }
}

/// Runs the bounded BLAKE3 example command.
///
/// # Errors
/// Returns argument, unavailable-proving, component, resource or output failures.
#[tracing::instrument(skip_all)]
pub fn run(
    args: impl Iterator<Item = OsString>,
    output: &mut impl Write,
) -> Result<(), Blake3Error> {
    match ExecutionMode::parse(args)? {
        ExecutionMode::Prove => Err(Blake3Error::ProvingUnavailable),
        ExecutionMode::CheckWitness => check_default_witnesses()?.write(output),
        ExecutionMode::Help => {
            output.write_all(
                b"Usage: blake3_prove [--check-witness | --help]\n\
Default proving is unavailable until the public facade and profile are admitted.\n\
--check-witness checks three BLAKE3 compression witnesses and Boolean relations.\n\
It does not generate or verify a proof.\n",
            )?;
            Ok(())
        }
    }
}

struct WitnessReport {
    batch_size: usize,
    rows: usize,
    accounted_peak_bytes: usize,
}

impl WitnessReport {
    fn write(&self, output: &mut impl Write) -> Result<(), Blake3Error> {
        writeln!(
            output,
            "Witness generation and Boolean relation checks passed for {} BLAKE3 compression instances ({} rows each).",
            self.batch_size, self.rows,
        )?;
        writeln!(
            output,
            "Recorded construction/generation peak: {} accounted bytes.",
            self.accounted_peak_bytes,
        )?;
        output.write_all(b"No proof was generated or verified.\n")?;
        Ok(())
    }
}

fn component_limits() -> ExampleLimits {
    ExampleLimits {
        frontend: FrontendLimits {
            layout: LayoutLimits {
                max_batch_size: MAX_BATCH,
                max_rows: 32_768,
                max_input_wires: INPUT_COLUMNS,
                max_public_bits: PUBLIC_BITS * MAX_BATCH,
                max_private_bits: PRIVATE_BITS * MAX_BATCH,
                max_table_elements: 1_048_576,
                max_table_bytes: 16_777_216,
            },
            max_raw_entries: 145_632,
            max_nonzeros: 145_632,
            max_circuit_bytes: 3_000_000,
            max_batch_identity_bytes: 64,
            max_live_bytes: 64 * 1024 * 1024,
            max_work_units: 2_000_000_000,
        },
        max_live_bytes: 64 * 1024 * 1024,
        external_live_bytes: 0,
        max_batch: MAX_BATCH,
    }
}

fn component_budget() -> CodecBudget {
    CodecBudget::new(CodecLimits {
        bytes: 64 * 1024 * 1024,
        allocation: 512 * 1024 * 1024,
        work: 2_000_000_000,
    })
}

#[tracing::instrument(skip_all)]
fn check_default_witnesses() -> Result<WitnessReport, Blake3Error> {
    let limits = component_limits();
    let mut budget = component_budget();
    let program = {
        let phase_limits = limits.with_external(RUNNER_SCRATCH_BYTES)?;
        CompressionProgram::build(&phase_limits, &mut budget)?
    };
    let inputs = default_inputs(&program, &limits, &mut budget)?;
    let generated = {
        let phase_limits = limits.with_external(RUNNER_SCRATCH_BYTES)?;
        program.generate(&inputs, &phase_limits, &mut budget)?
    };
    let relation_limits = limits
        .with_external(total(&[RUNNER_SCRATCH_BYTES, size_of_val(&inputs)])?)?;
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

fn default_inputs(
    program: &CompressionProgram,
    limits: &ExampleLimits,
    budget: &mut CodecBudget,
) -> Result<[AssignmentInput; 3], Blake3Error> {
    let owned = total(&[
        RUNNER_SCRATCH_BYTES,
        program.storage_bytes()?,
        size_of::<[AssignmentInput; 3]>(),
    ])?;
    limits.check_live(owned)?;
    let counted_input =
        size_of::<CompressionContext>() + size_of::<MessageBlock>();
    let external = checked(owned.checked_sub(counted_input))?;
    let oracle_limits = limits.with_external(external)?;
    budget.charge(CodecResource::Work, 3 * 64)?;
    let context = CompressionContext::new(IV, 0, 64, 11)?;
    let mut inputs = [AssignmentInput {
        context,
        block: MessageBlock([0; 64]),
        expected: CompressionOutput([0; 16]),
    }; 3];
    for (byte, value) in inputs[1].block.0.iter_mut().zip(0_u8..) {
        *byte = value;
    }
    inputs[2].block.0.fill(0xff);
    for input in &mut inputs {
        input.expected =
            input.context.oracle(&input.block, &oracle_limits, budget)?;
    }
    Ok(inputs)
}

fn checked(value: Option<usize>) -> Result<usize, Blake3Error> {
    value.ok_or(Blake3Error::Overflow)
}

fn bytes<T>(count: usize) -> Result<usize, Blake3Error> {
    checked(count.checked_mul(size_of::<T>()))
}

fn total(values: &[usize]) -> Result<usize, Blake3Error> {
    values
        .iter()
        .try_fold(0_usize, |sum, value| checked(sum.checked_add(*value)))
}

fn push<T>(values: &mut Vec<T>, value: T) -> Result<(), Blake3Error> {
    let required = checked(values.len().checked_add(1))?;
    if required > values.capacity() {
        return Err(Blake3Error::Capacity {
            required,
            capacity: values.capacity(),
        });
    }
    values.push(value);
    Ok(())
}

struct ExampleLimits {
    frontend: FrontendLimits,
    max_live_bytes: usize,
    external_live_bytes: usize,
    max_batch: usize,
}

impl ExampleLimits {
    fn with_external(
        &self,
        external_live_bytes: usize,
    ) -> Result<Self, Blake3Error> {
        self.check_live(external_live_bytes)?;
        Ok(Self {
            frontend: self.frontend(0)?,
            max_live_bytes: self.max_live_bytes,
            external_live_bytes,
            max_batch: self.max_batch,
        })
    }

    fn check_shape(&self, batch_size: usize) -> Result<(), Blake3Error> {
        PackedShape::new(
            OriginalDimensions {
                batch_size,
                rows: ROWS,
                public_bits: PUBLIC_BITS,
                private_bits: PRIVATE_BITS,
            },
            &self.frontend.layout,
        )
        .map_err(FrontendError::from)?;
        Ok(())
    }

    fn check_construction(&self) -> Result<(), Blake3Error> {
        self.check_shape(1)?;
        for (actual, limit, quantity) in [
            (
                CANONICAL_NONZEROS,
                self.frontend.max_raw_entries,
                FrontendQuantity::RawEntries,
            ),
            (
                CANONICAL_NONZEROS,
                self.frontend.max_nonzeros,
                FrontendQuantity::Nonzeros,
            ),
            (
                CIRCUIT_BYTES,
                self.frontend.max_circuit_bytes,
                FrontendQuantity::CircuitBytes,
            ),
        ] {
            if actual > limit {
                return Err(FrontendError::Limit {
                    quantity,
                    actual,
                    limit,
                }
                .into());
            }
        }
        Ok(())
    }

    fn check_live(&self, actual: usize) -> Result<(), Blake3Error> {
        if actual > self.max_live_bytes {
            return Err(Blake3Error::LiveLimit {
                actual,
                limit: self.max_live_bytes,
            });
        }
        Ok(())
    }

    fn check_batch(&self, actual: usize) -> Result<(), Blake3Error> {
        let maximum = self.max_batch.min(MAX_BATCH);
        if actual == 0 || actual > maximum {
            return Err(Blake3Error::BatchSize { actual, maximum });
        }
        Ok(())
    }

    fn frontend(&self, external: usize) -> Result<FrontendLimits, Blake3Error> {
        self.check_live(external)?;
        let source = &self.frontend;
        let layout = &source.layout;
        Ok(FrontendLimits {
            layout: LayoutLimits {
                max_batch_size: layout.max_batch_size,
                max_rows: layout.max_rows,
                max_input_wires: layout.max_input_wires,
                max_public_bits: layout.max_public_bits,
                max_private_bits: layout.max_private_bits,
                max_table_elements: layout.max_table_elements,
                max_table_bytes: layout.max_table_bytes,
            },
            max_raw_entries: source.max_raw_entries,
            max_nonzeros: source.max_nonzeros,
            max_circuit_bytes: source.max_circuit_bytes,
            max_batch_identity_bytes: source.max_batch_identity_bytes,
            max_live_bytes: source
                .max_live_bytes
                .min(self.max_live_bytes - external),
            max_work_units: source.max_work_units,
        })
    }
}

struct LiveInventory<'a> {
    limits: &'a ExampleLimits,
    live: usize,
    peak: usize,
}

impl<'a> LiveInventory<'a> {
    fn new(
        limits: &'a ExampleLimits,
        owned: usize,
    ) -> Result<Self, Blake3Error> {
        let live = total(&[limits.external_live_bytes, owned])?;
        limits.check_live(live)?;
        Ok(Self {
            limits,
            live,
            peak: live,
        })
    }

    fn include(&mut self, amount: usize) -> Result<(), Blake3Error> {
        self.live = total(&[self.live, amount])?;
        self.limits.check_live(self.live)?;
        self.peak = self.peak.max(self.live);
        Ok(())
    }

    fn allocate<T>(
        &mut self,
        count: usize,
        budget: &mut CodecBudget,
    ) -> Result<Vec<T>, Blake3Error> {
        self.limits
            .check_live(total(&[self.live, bytes::<T>(count)?])?)?;
        let count = u64::try_from(count).map_err(|_| Blake3Error::Overflow)?;
        let values = budget.allocate::<T>(count, count)?;
        self.include(bytes::<T>(values.capacity())?)?;
        Ok(values)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CompressionContext {
    cv: [u32; 8],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl CompressionContext {
    fn new(
        cv: [u32; 8],
        counter: u64,
        block_len: u32,
        flags: u32,
    ) -> Result<Self, Blake3Error> {
        if block_len > 64 {
            return Err(Blake3Error::BlockLength { actual: block_len });
        }
        if flags & !0x7f != 0 {
            return Err(Blake3Error::Flags { actual: flags });
        }
        Ok(Self {
            cv,
            counter,
            block_len,
            flags,
        })
    }

    fn parameters(&self) -> [u32; 4] {
        let counter = self.counter.to_le_bytes();
        [
            u32::from_le_bytes([
                counter[0], counter[1], counter[2], counter[3],
            ]),
            u32::from_le_bytes([
                counter[4], counter[5], counter[6], counter[7],
            ]),
            self.block_len,
            self.flags,
        ]
    }

    #[tracing::instrument(skip_all)]
    fn oracle(
        &self,
        block: &MessageBlock,
        limits: &ExampleLimits,
        budget: &mut CodecBudget,
    ) -> Result<CompressionOutput, Blake3Error> {
        let scratch = ORACLE_SCRATCH_BYTES
            + size_of::<Self>()
            + size_of::<MessageBlock>();
        limits.check_live(total(&[limits.external_live_bytes, scratch])?)?;
        budget.charge(CodecResource::Work, 4096)?;
        Ok(CompressionOutput(p3_blake3::compress_raw_xof(
            &self.cv,
            &block.words(),
            &self.parameters(),
        )))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct MessageBlock([u8; 64]);

impl MessageBlock {
    fn words(&self) -> [u32; 16] {
        std::array::from_fn(|index| {
            let offset = index * 4;
            u32::from_le_bytes([
                self.0[offset],
                self.0[offset + 1],
                self.0[offset + 2],
                self.0[offset + 3],
            ])
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CompressionOutput([u32; 16]);

#[derive(Clone, Copy)]
struct AssignmentInput {
    context: CompressionContext,
    block: MessageBlock,
    expected: CompressionOutput,
}

impl AssignmentInput {
    fn public_bits(&self) -> [u8; PUBLIC_BITS] {
        let mut output = [0; PUBLIC_BITS];
        let words = self
            .context
            .cv
            .into_iter()
            .chain(self.context.parameters())
            .chain(self.expected.0);
        for (word, bits) in words.zip(output.as_chunks_mut::<32>().0) {
            for (bit, target) in bits.iter_mut().enumerate() {
                *target = u8::from(word & (1 << bit) != 0);
            }
        }
        output
    }
}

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
struct WordWires([WireId; 32]);

impl WordWires {
    const ZERO: Self = Self([WireId::ZERO; 32]);

    fn starting_at(column: usize) -> Result<Self, Blake3Error> {
        let mut output = Self::ZERO;
        for (bit, wire) in output.0.iter_mut().enumerate() {
            *wire = WireId::try_from(checked(column.checked_add(bit))?)?;
        }
        Ok(output)
    }

    fn public(offset: usize) -> Result<Self, Blake3Error> {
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
enum Recipe {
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

impl Recipe {
    fn execute(
        self,
        assignment: &mut Assignment,
        public: &[u8],
        budget: &mut CodecBudget,
    ) -> Result<(), Blake3Error> {
        budget.charge(CodecResource::Work, 256)?;
        match self {
            Self::Add32 {
                left,
                right,
                destination,
            } => {
                let (a, b) =
                    assignment.operands(&left, &right, destination, public)?;
                assignment.add(destination, a, b)
            }
            Self::Xor32 {
                left,
                right,
                destination,
            } => {
                let (a, b) =
                    assignment.operands(&left, &right, destination, public)?;
                assignment.write_word(destination, a ^ b)
            }
        }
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

struct Builder<'a> {
    matrices: [RawMatrix; 3],
    recipes: Vec<Recipe>,
    next_private: usize,
    rows: usize,
    memory: LiveInventory<'a>,
    budget: &'a mut CodecBudget,
}

impl<'a> Builder<'a> {
    fn new(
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

    fn compress(&mut self) -> Result<[WordWires; 16], Blake3Error> {
        let mut state = initial_state()?;
        let mut message = [WordWires::ZERO; 16];
        for (index, word) in message.iter_mut().enumerate() {
            *word = WordWires::private(index * 32)?;
        }
        let mut schedule: [usize; 16] = std::array::from_fn(|index| index);
        for _ in 0..7 {
            for (index, indices) in G_INDICES.into_iter().enumerate() {
                self.mix(
                    &mut state,
                    indices,
                    [
                        &message[schedule[2 * index]],
                        &message[schedule[2 * index + 1]],
                    ],
                )?;
            }
            schedule = std::array::from_fn(|index| {
                schedule[MESSAGE_PERMUTATION[index]]
            });
        }
        self.output_rows(&state)?;
        Ok(state)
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

    fn finish(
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

struct Assignment {
    bits: Vec<u8>,
    initialized: Vec<u8>,
}

impl Assignment {
    fn new(
        private_bits: usize,
        memory: &mut LiveInventory<'_>,
        budget: &mut CodecBudget,
    ) -> Result<Self, Blake3Error> {
        if private_bits > PRIVATE_BITS {
            return Err(Blake3Error::Capacity {
                required: private_bits,
                capacity: PRIVATE_BITS,
            });
        }
        let marker_bytes = private_bits.div_ceil(8);
        budget.charge(
            CodecResource::Work,
            total(&[private_bits, marker_bytes])?,
        )?;
        let mut bits = memory.allocate(private_bits, budget)?;
        bits.resize(private_bits, 0);
        let mut initialized = memory.allocate(marker_bytes, budget)?;
        initialized.resize(marker_bytes, 0);
        Ok(Self { bits, initialized })
    }

    fn reset(&mut self, block: &MessageBlock) -> Result<(), Blake3Error> {
        self.bits.fill(0);
        self.initialized.fill(0);
        for (byte, value) in block.0.iter().enumerate() {
            for bit in 0..8 {
                self.write(byte * 8 + bit, (value >> bit) & 1)?;
            }
        }
        Ok(())
    }

    fn marker(&self, slot: usize) -> Result<(usize, u8), Blake3Error> {
        if slot >= self.bits.len() {
            return Err(Blake3Error::Wire {
                column: checked(PRIVATE_START.checked_add(slot))?,
            });
        }
        Ok((slot / 8, 1 << (slot % 8)))
    }

    fn write(&mut self, slot: usize, value: u8) -> Result<(), Blake3Error> {
        if value > 1 {
            return Err(Blake3Error::NonBit { value });
        }
        let (byte, mask) = self.marker(slot)?;
        if self.initialized[byte] & mask != 0 {
            return Err(Blake3Error::DuplicateWrite { slot });
        }
        self.bits[slot] = value;
        self.initialized[byte] |= mask;
        Ok(())
    }

    fn read(&self, wire: WireId, public: &[u8]) -> Result<u8, Blake3Error> {
        let Some(column) = wire.column()? else {
            return Ok(0);
        };
        if column == 0 {
            return Ok(1);
        }
        if column < PRIVATE_START {
            let value =
                *public.get(column - 1).ok_or(Blake3Error::Wire { column })?;
            if value > 1 {
                return Err(Blake3Error::NonBit { value });
            }
            return Ok(value);
        }
        let slot = column - PRIVATE_START;
        let (byte, mask) = self.marker(slot)?;
        if self.initialized[byte] & mask == 0 {
            return Err(Blake3Error::Uninitialized { slot });
        }
        Ok(self.bits[slot])
    }

    fn read_word(
        &self,
        word: &WordWires,
        public: &[u8],
    ) -> Result<u32, Blake3Error> {
        word.0.iter().enumerate().try_fold(0, |value, (bit, wire)| {
            Ok(value | (u32::from(self.read(*wire, public)?) << bit))
        })
    }

    fn operands(
        &self,
        left: &WordWires,
        right: &WordWires,
        destination: usize,
        public: &[u8],
    ) -> Result<(u32, u32), Blake3Error> {
        let first = checked(PRIVATE_START.checked_add(destination))?;
        for wire in left.0.iter().chain(&right.0) {
            if let Some(column) = wire.column()?
                && column >= first
            {
                return Err(Blake3Error::Uninitialized {
                    slot: column - PRIVATE_START,
                });
            }
        }
        Ok((
            self.read_word(left, public)?,
            self.read_word(right, public)?,
        ))
    }

    fn write_word(
        &mut self,
        destination: usize,
        value: u32,
    ) -> Result<(), Blake3Error> {
        for bit in 0..32 {
            self.write(
                checked(destination.checked_add(bit))?,
                u8::from(value & (1 << bit) != 0),
            )?;
        }
        Ok(())
    }

    fn add(
        &mut self,
        destination: usize,
        left: u32,
        right: u32,
    ) -> Result<(), Blake3Error> {
        let mut carries = [0; 31];
        let mut carry = 0;
        for (bit, output) in carries.iter_mut().enumerate() {
            let a = (left >> bit) & 1;
            let b = (right >> bit) & 1;
            carry = (a & b) | ((a ^ b) & carry);
            *output = u8::from(carry != 0);
        }
        let sum = left.wrapping_add(right);
        self.write_word(destination, sum)?;
        for (bit, value) in carries.into_iter().enumerate() {
            self.write(checked(destination.checked_add(32 + bit))?, value)?;
        }
        Ok(())
    }

    fn check_complete(&self) -> Result<(), Blake3Error> {
        for slot in 0..self.bits.len() {
            let (byte, mask) = self.marker(slot)?;
            if self.initialized[byte] & mask == 0 {
                return Err(Blake3Error::MissingAssignment { slot });
            }
        }
        Ok(())
    }

    fn pack_into(&self, target: &mut Vec<u8>) -> Result<(), Blake3Error> {
        self.check_complete()?;
        for bits in self.bits.chunks(8) {
            let byte = bits
                .iter()
                .enumerate()
                .fold(0, |value, (bit, one)| value | (*one << bit));
            push(target, byte)?;
        }
        Ok(())
    }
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
        limits.check_batch(inputs.len())?;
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
        limits.check_batch(batch.batch_size)?;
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
mod tests {
    use std::error::Error;

    use b_spartan::r1cs::{
        BatchIdentity, FrontendQuantity, MatrixId, Statement, StatementInput,
        WitnessBatch,
    };
    use b_spartan_core::CodecLimits;

    use super::*;

    type TestResult<T = ()> = Result<T, Box<dyn Error>>;

    #[test]
    fn runner_requires_explicit_component_mode() -> TestResult {
        assert_eq!(
            ExecutionMode::parse(std::iter::empty())?,
            ExecutionMode::Prove
        );
        let mut output = Vec::new();
        assert!(matches!(
            run(std::iter::empty(), &mut output),
            Err(Blake3Error::ProvingUnavailable)
        ));
        assert!(output.is_empty());
        Ok(())
    }

    #[test]
    fn runner_rejects_unknown_and_additional_arguments() -> TestResult {
        let mut output = Vec::new();
        assert!(matches!(
            run([OsString::from("--prove")].into_iter(), &mut output),
            Err(Blake3Error::UnknownArgument { argument }) if argument == "--prove"
        ));
        for (first, expected) in [
            ("--help", ExecutionMode::Help),
            ("--check-witness", ExecutionMode::CheckWitness),
        ] {
            assert_eq!(
                ExecutionMode::parse([OsString::from(first)].into_iter())?,
                expected
            );
            assert!(matches!(
                run([OsString::from(first), OsString::from("extra")].into_iter(), &mut output),
                Err(Blake3Error::ExtraArgument { argument }) if argument == "extra"
            ));
        }
        assert!(output.is_empty());
        Ok(())
    }

    #[test]
    fn argument_parser_reads_at_most_two_items() -> TestResult {
        assert_eq!(
            ExecutionMode::parse(
                [OsString::from("--check-witness")].into_iter()
            )?,
            ExecutionMode::CheckWitness
        );
        let mut reads = 0;
        let arguments = std::iter::from_fn(|| {
            reads += 1;
            Some(OsString::from("--check-witness"))
        });
        assert!(matches!(
            ExecutionMode::parse(arguments),
            Err(Blake3Error::ExtraArgument { argument }) if argument == "--check-witness"
        ));
        assert_eq!(reads, 2);
        Ok(())
    }

    #[test]
    fn help_describes_component_scope() -> TestResult {
        let mut output = Vec::new();
        run([OsString::from("--help")].into_iter(), &mut output)?;
        let text = std::str::from_utf8(&output)?;
        assert!(
            text.starts_with(
                "Usage: blake3_prove [--check-witness | --help]\n"
            )
        );
        assert!(text.contains("It does not generate or verify a proof."));
        Ok(())
    }

    #[test]
    fn witness_runner_executes_the_default_batch() -> TestResult {
        let mut output = Vec::new();
        run([OsString::from("--check-witness")].into_iter(), &mut output)?;
        let text = std::str::from_utf8(&output)?;
        assert!(text.starts_with(
            "Witness generation and Boolean relation checks passed for 3 BLAKE3 compression instances (28848 rows each).\n"
        ));
        assert!(text.contains("Recorded construction/generation peak:"));
        assert!(text.ends_with("No proof was generated or verified.\n"));
        Ok(())
    }

    #[test]
    fn runner_preserves_output_failures() -> TestResult {
        for argument in ["--help", "--check-witness"] {
            run([OsString::from(argument)].into_iter(), &mut std::io::sink())?;
            let mut storage = [];
            assert!(matches!(
                run([OsString::from(argument)].into_iter(), &mut storage.as_mut_slice()),
                Err(Blake3Error::Output(error)) if error.kind() == std::io::ErrorKind::WriteZero
            ));
        }
        Ok(())
    }

    const REFERENCE_IV: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    const NONSTANDARD_CV: [u32; 8] = [
        0,
        1,
        u32::MAX,
        0x8000_0000,
        0x0123_4567,
        0x89ab_cdef,
        0x7654_3210,
        0xfedc_ba98,
    ];
    const REFERENCE_HEX: [&str; 8] = [
        "4d006976636a8696d909a630a4081aad4d7c50f81afdee04020bf05086ab6a55f2b12a4cef048f50bc8e854b948c7144d83bc7ba7c006bf7d6ce3976b698fd94",
        "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98fc9cc56cb831ffe33ea8e7e1d1df09b26efd2767670066aa82d023b1dfe8ab1b",
        "a90f27f0a6cad08ce5b5ffd6cba9dd44e292597db9dedfd06ed609f2276d69d96e64987a51f4178d84ffafc18d4b02309beaf99c62b7d01dca4ea2b92dd39e59",
        "c488e773426093d20041c5b53c6c3f428ae4792f7858a0bd7fcb092b38509c0572b3d2b0e1eabd2bbe4ce18881b42766879e34a812d5e94d9b31dddcf3aaa86e",
        "983de3b0f764e195ba2f6c29d94fbca86cf9f0aab6523684ce69a2cf810a500ab696346d63a8617921bb2b80bd18a47749c2a6cfabb3b77e9685a48bc8b2d3a5",
        "936c36b10ec51ad92154fb19fec0c79b48fe9a7ece8c4e5fc4e37ba80d2ebfc1e060246032f65c255ebb165b0e1f50e45262f126853597a65ed8b30fe78012ec",
        "4b42faf0ec998513e500117dc40c71579c1c0984dd0e41894df78abb35d1afb51663865ea8d4bd11aa375447d33cfe19776b3ff063089520a1378638dae4922c",
        "3fd841ed3c4c172b509a6e0ed67e7205c9971147e1249b6ef4a2a50efea940666b365b9d53328bdd5fab157f0d3251499602ce2f5454177989e3219f56920e2b",
    ];

    fn limits() -> ExampleLimits {
        component_limits()
    }

    fn budget() -> CodecBudget {
        component_budget()
    }

    fn ascending() -> [u8; 64] {
        let mut bytes = [0; 64];
        for (byte, value) in bytes.iter_mut().zip(0_u8..) {
            *byte = value;
        }
        bytes
    }

    fn reference_output(index: usize) -> TestResult<CompressionOutput> {
        let encoded = REFERENCE_HEX[index].as_bytes();
        assert_eq!(encoded.len(), 128);
        let mut bytes = [0; 64];
        for (byte, digits) in bytes.iter_mut().zip(encoded.as_chunks::<2>().0) {
            *byte = u8::from_str_radix(std::str::from_utf8(digits)?, 16)?;
        }
        let mut words = [0; 16];
        for (word, bytes) in words.iter_mut().zip(bytes.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*bytes);
        }
        Ok(CompressionOutput(words))
    }

    fn reference_case(index: usize) -> TestResult<AssignmentInput> {
        let patterns = [[0; 64], ascending(), [255; 64]];
        let (cv, counter, length, flags, pattern) = [
            (REFERENCE_IV, 0, 64, 11, 0),
            (REFERENCE_IV, 0, 64, 11, 1),
            (REFERENCE_IV, 0, 64, 11, 2),
            (NONSTANDARD_CV, 0, 0, 0, 1),
            (NONSTANDARD_CV, 1, 1, 1, 2),
            (NONSTANDARD_CV, 0x0123_4567_89ab_cdef, 63, 127, 1),
            (REFERENCE_IV, 0x8000_0000_0000_0000, 64, 4, 0),
            (NONSTANDARD_CV, u64::MAX, 0, 64, 2),
        ][index];
        Ok(AssignmentInput {
            context: CompressionContext::new(cv, counter, length, flags)?,
            block: MessageBlock(patterns[pattern]),
            expected: reference_output(index)?,
        })
    }

    fn inputs(count: usize) -> TestResult<Vec<AssignmentInput>> {
        (0..count).map(|index| reference_case(index % 8)).collect()
    }

    fn statement<'a>(
        program: &'a CompressionProgram,
        batch: &'a GeneratedBatch,
        limits: &ExampleLimits,
        budget: &mut CodecBudget,
    ) -> Result<Statement<'a>, FrontendError> {
        Statement::new(
            &program.circuit,
            StatementInput {
                batch_size: batch.private_bytes.len() / PRIVATE_BYTES,
                public_bits: &batch.public_bits,
                batch_identity: BatchIdentity::from(
                    b"blake3-component-v1".as_slice(),
                ),
            },
            &limits.frontend,
            budget,
        )
    }

    #[test]
    fn frozen_reference_vectors_check_all_output_words() -> TestResult {
        for index in 0..REFERENCE_HEX.len() {
            let input = reference_case(index)?;
            let actual =
                input
                    .context
                    .oracle(&input.block, &limits(), &mut budget())?;
            assert_eq!(actual.0, input.expected.0, "reference case {index}");
        }
        Ok(())
    }

    #[test]
    fn oracle_bounds_include_dependency_scratch_and_charge_work() -> TestResult
    {
        let input = reference_case(5)?;
        let mut limits = limits();
        limits.external_live_bytes = 37;
        limits.max_live_bytes = ORACLE_SCRATCH_BYTES
            + size_of::<CompressionContext>()
            + size_of::<MessageBlock>()
            + 37;
        assert_eq!(
            input.context.oracle(&input.block, &limits, &mut budget())?,
            input.expected
        );
        limits.max_live_bytes -= 1;
        assert!(matches!(
            input.context.oracle(&input.block, &limits, &mut budget()),
            Err(Blake3Error::LiveLimit { .. })
        ));
        limits.max_live_bytes += 1;
        let mut shared = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 0,
            work: 4095,
        });
        assert!(matches!(
            input.context.oracle(&input.block, &limits, &mut shared),
            Err(Blake3Error::Codec(CodecError::ResourceLimit {
                resource: CodecResource::Work,
                ..
            }))
        ));
        assert!(matches!(
            input.context.oracle(&input.block, &limits, &mut shared),
            Err(Blake3Error::Codec(CodecError::Failed))
        ));
        assert_eq!(
            input.context.oracle(&input.block, &limits, &mut budget())?,
            input.expected
        );
        Ok(())
    }

    #[test]
    fn context_rejects_unsupported_length_and_flag_bits() -> TestResult {
        CompressionContext::new(NONSTANDARD_CV, u64::MAX, 64, 127)?;
        assert!(matches!(
            CompressionContext::new(REFERENCE_IV, 0, 65, 0),
            Err(Blake3Error::BlockLength { actual: 65 })
        ));
        assert!(matches!(
            CompressionContext::new(REFERENCE_IV, 0, 0, 128),
            Err(Blake3Error::Flags { actual: 128 })
        ));
        assert!(matches!(
            CompressionContext::new(REFERENCE_IV, 0, u32::MAX, 0),
            Err(Blake3Error::BlockLength { actual: u32::MAX })
        ));
        Ok(())
    }

    #[test]
    fn circuit_shape_nonzeros_and_identity_are_deterministic() -> TestResult {
        let first = CompressionProgram::build(&limits(), &mut budget())?;
        let second = CompressionProgram::build(&limits(), &mut budget())?;
        let dimensions = first.circuit.dimensions();
        assert_eq!(dimensions.rows, 28_848);
        assert_eq!(dimensions.public_bits, 896);
        assert_eq!(dimensions.private_bits, 28_848);
        let mut counts = [0; 3];
        for (count, matrix) in
            counts
                .iter_mut()
                .zip([MatrixId::A, MatrixId::B, MatrixId::C])
        {
            for row in 0..dimensions.rows {
                let entries = first.circuit.row(matrix, row)?;
                assert_eq!(entries, second.circuit.row(matrix, row)?);
                assert!(entries.windows(2).all(|pair| pair[0] < pair[1]));
                *count += entries.len();
            }
        }
        assert_eq!(counts, [86_100, 38_928, 20_496]);
        assert_eq!(first.circuit.nonzeros(), 145_524);
        assert_eq!(first.circuit.digest(), second.circuit.digest());
        Ok(())
    }

    #[test]
    fn all_supported_batch_geometries_satisfy_the_real_frontend() -> TestResult
    {
        let limits = limits();
        let program = CompressionProgram::build(&limits, &mut budget())?;
        for count in [1_usize, 2, 3, 5, 9, 16] {
            let cases = inputs(count)?;
            let generated = program.generate(&cases, &limits, &mut budget())?;
            assert_eq!(generated.public_bits.len(), count * 896);
            assert_eq!(generated.private_bytes.len(), count * 3_606);
            program.check_relation(
                &generated,
                b"batch-v1",
                &limits,
                &mut budget(),
            )?;
            let statement =
                statement(&program, &generated, &limits, &mut budget())?;
            let shape = statement.shape().dimensions();
            assert_eq!(shape.batch_size, count.next_power_of_two());
            assert_eq!(shape.rows, 32_768);
            assert_eq!(shape.half_width, 32_768);
            assert_eq!(shape.columns, 65_536);
            assert_eq!(shape.packed_elements, 256 * count.next_power_of_two());
            assert_eq!(shape.d_x, 15);
            assert_eq!(shape.d_y, 16);
            assert_eq!(shape.n_p, 8 + count.next_power_of_two().ilog2());
            assert!(std::ptr::eq(
                statement.circuit(),
                &raw const program.circuit
            ));
            for (packed, input) in generated
                .private_bytes
                .as_chunks::<PRIVATE_BYTES>()
                .0
                .iter()
                .zip(&cases)
            {
                assert_eq!(&packed[..64], &input.block.0);
            }
        }
        Ok(())
    }

    #[test]
    fn generation_rejects_false_expected_output_and_recovers() -> TestResult {
        let limits = limits();
        let program = CompressionProgram::build(&limits, &mut budget())?;
        let mut cases = inputs(1)?;
        let accepted = program.generate(&cases, &limits, &mut budget())?;
        cases[0].expected.0[15] ^= 1;
        assert!(matches!(
            program.generate(&cases, &limits, &mut budget()),
            Err(Blake3Error::OutputMismatch { word: 15, .. })
        ));
        cases[0].expected.0[15] ^= 1;
        let recovered = program.generate(&cases, &limits, &mut budget())?;
        assert_eq!(accepted.private_bytes, recovered.private_bytes);
        assert_eq!(accepted.public_bits, recovered.public_bits);
        Ok(())
    }

    #[test]
    fn every_public_output_bit_is_constrained() -> TestResult {
        let limits = limits();
        let program = CompressionProgram::build(&limits, &mut budget())?;
        let mut generated =
            program.generate(&inputs(1)?, &limits, &mut budget())?;
        program.check_relation(
            &generated,
            b"outputs",
            &limits,
            &mut budget(),
        )?;
        for bit in 0..512 {
            generated.public_bits[384 + bit] ^= 1;
            assert!(matches!(
                program.check_relation(&generated, b"outputs", &limits, &mut budget()),
                Err(Blake3Error::Frontend(FrontendError::Unsatisfied { instance: 0, row }))
                    if row == ROWS - 512 + bit
            ));
            generated.public_bits[384 + bit] ^= 1;
        }
        program.check_relation(
            &generated,
            b"outputs",
            &limits,
            &mut budget(),
        )?;
        Ok(())
    }

    #[test]
    fn changed_message_sum_carry_and_xor_reach_their_constraints() -> TestResult
    {
        let limits = limits();
        let program = CompressionProgram::build(&limits, &mut budget())?;
        let mut generated =
            program.generate(&inputs(1)?, &limits, &mut budget())?;
        program.check_relation(&generated, b"wires", &limits, &mut budget())?;
        for (slot, expected_row) in [(0, 63), (512, 0), (544, 1), (638, 126)] {
            generated.private_bytes[slot / 8] ^= 1 << (slot % 8);
            assert!(matches!(
                program.check_relation(&generated, b"wires", &limits, &mut budget()),
                Err(Blake3Error::Frontend(FrontendError::Unsatisfied { instance: 0, row }))
                    if row == expected_row
            ));
            generated.private_bytes[slot / 8] ^= 1 << (slot % 8);
        }
        program.check_relation(&generated, b"wires", &limits, &mut budget())?;
        Ok(())
    }

    #[test]
    fn batch_bounds_and_frontend_shapes_fail_closed() -> TestResult {
        let limits = limits();
        let program = CompressionProgram::build(&limits, &mut budget())?;
        assert!(matches!(
            program.generate(&[], &limits, &mut budget()),
            Err(Blake3Error::BatchSize { actual: 0, .. })
        ));
        assert!(matches!(
            program.generate(&inputs(17)?, &limits, &mut budget()),
            Err(Blake3Error::BatchSize {
                actual: 17,
                maximum: 16
            })
        ));
        let mut generated =
            program.generate(&inputs(1)?, &limits, &mut budget())?;
        generated.public_bits[0] = 2;
        assert!(matches!(
            program.check_relation(
                &generated,
                b"shape",
                &limits,
                &mut budget()
            ),
            Err(Blake3Error::Frontend(FrontendError::NonBit {
                quantity: FrontendQuantity::PublicBits,
                index: 0,
                value: 2
            }))
        ));
        generated.public_bits[0] = 1;
        assert!(generated.public_bits.pop().is_some());
        assert!(matches!(
            program.check_relation(
                &generated,
                b"shape",
                &limits,
                &mut budget()
            ),
            Err(Blake3Error::Frontend(FrontendError::Count {
                quantity: FrontendQuantity::PublicBits,
                ..
            }))
        ));
        Ok(())
    }

    #[test]
    fn separately_constructed_statement_rejects_witness_association()
    -> TestResult {
        let limits = limits();
        let program = CompressionProgram::build(&limits, &mut budget())?;
        let generated =
            program.generate(&inputs(1)?, &limits, &mut budget())?;
        let first = statement(&program, &generated, &limits, &mut budget())?;
        let second = statement(&program, &generated, &limits, &mut budget())?;
        let witness = WitnessBatch::new(
            &first,
            &generated.private_bytes,
            &limits.frontend,
            &mut budget(),
        )?;
        first.check_relation(&witness, &limits.frontend, &mut budget())?;
        assert!(matches!(
            second.check_relation(&witness, &limits.frontend, &mut budget()),
            Err(FrontendError::WitnessMismatch)
        ));
        Ok(())
    }

    struct Gadget {
        circuit: Circuit,
        recipe: Recipe,
        output: WordWires,
        private_bits: usize,
    }

    impl Gadget {
        fn new(addition: bool) -> TestResult<Self> {
            let limits = limits();
            let mut shared = budget();
            let mut builder = Builder::new(&limits, &mut shared)?;
            let left = WordWires::public(0)?;
            let right = WordWires::public(32)?;
            let output = if addition {
                builder.add(&left, &right)?
            } else {
                builder.xor(&left, &right)?
            };
            let views = builder.matrices.each_ref().map(|matrix| {
                matrix
                    .offsets
                    .windows(2)
                    .map(|offset| &matrix.entries[offset[0]..offset[1]])
                    .collect::<Vec<_>>()
            });
            let circuit = Circuit::new(
                CircuitInput {
                    dimensions: CircuitDimensions {
                        rows: builder.rows,
                        public_bits: PUBLIC_BITS,
                        private_bits: builder.next_private,
                    },
                    matrices: [&views[0], &views[1], &views[2]],
                },
                &limits.frontend,
                &mut budget(),
            )?;
            Ok(Self {
                circuit,
                recipe: builder.recipes[0],
                output,
                private_bits: builder.next_private,
            })
        }

        fn assign(
            &self,
            left: u32,
            right: u32,
        ) -> TestResult<(Assignment, [u8; PUBLIC_BITS])> {
            let limits = limits();
            let mut memory = LiveInventory::new(&limits, 0)?;
            let mut assignment =
                Assignment::new(self.private_bits, &mut memory, &mut budget())?;
            assignment.reset(&MessageBlock([0; 64]))?;
            let mut public = [0; PUBLIC_BITS];
            for (word, bits) in [left, right]
                .into_iter()
                .zip(public.as_chunks_mut::<32>().0)
            {
                for (index, bit) in bits.iter_mut().enumerate() {
                    *bit = u8::from(word & (1 << index) != 0);
                }
            }
            self.recipe
                .execute(&mut assignment, &public, &mut budget())?;
            assignment.check_complete()?;
            Ok((assignment, public))
        }

        fn check(
            &self,
            assignment: &Assignment,
            public: &[u8],
        ) -> Result<(), Blake3Error> {
            let limits = limits();
            let count = u64::try_from(self.private_bits.div_ceil(8))
                .map_err(|_| Blake3Error::Overflow)?;
            let mut packed = budget().allocate(count, count)?;
            assignment.pack_into(&mut packed)?;
            let statement = Statement::new(
                &self.circuit,
                StatementInput {
                    batch_size: 1,
                    public_bits: public,
                    batch_identity: BatchIdentity::from(b"gadget".as_slice()),
                },
                &limits.frontend,
                &mut budget(),
            )?;
            let witness = WitnessBatch::new(
                &statement,
                &packed,
                &limits.frontend,
                &mut budget(),
            )?;
            statement.check_relation(
                &witness,
                &limits.frontend,
                &mut budget(),
            )?;
            Ok(())
        }
    }

    #[test]
    fn xor_gadget_accepts_exactly_its_boolean_truth_table() -> TestResult {
        let gadget = Gadget::new(false)?;
        for (left, right) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
            let (mut assignment, public) = gadget.assign(left, right)?;
            gadget.check(&assignment, &public)?;
            for output in [0, 1] {
                assignment.bits[512] = output;
                let result = gadget.check(&assignment, &public);
                if u32::from(output) == left ^ right {
                    result?;
                } else {
                    assert!(matches!(
                        result,
                        Err(Blake3Error::Frontend(
                            FrontendError::Unsatisfied {
                                instance: 0,
                                row: 0
                            }
                        ))
                    ));
                }
            }
        }
        Ok(())
    }

    #[test]
    fn full_adder_accepts_exactly_its_boolean_truth_table() -> TestResult {
        let gadget = Gadget::new(true)?;
        for pattern in 0_u8..8 {
            let left = pattern & 1;
            let right = (pattern >> 1) & 1;
            let carry = (pattern >> 2) & 1;
            let total = left + right + carry;
            let (mut assignment, public) = gadget.assign(
                u32::from(2 * left + carry),
                u32::from(2 * right + carry),
            )?;
            gadget.check(&assignment, &public)?;
            assert_eq!(assignment.bits[544], carry);
            for proposed in 0_u8..4 {
                assignment.bits[513] = proposed & 1;
                assignment.bits[545] = proposed >> 1;
                let result = gadget.check(&assignment, &public);
                if proposed == total {
                    result?;
                } else {
                    assert!(matches!(
                        result,
                        Err(Blake3Error::Frontend(
                            FrontendError::Unsatisfied { instance: 0, .. }
                        ))
                    ));
                }
            }
        }
        Ok(())
    }

    #[test]
    fn atomic_word_addition_initializes_every_sum_and_carry() -> TestResult {
        let gadget = Gadget::new(true)?;
        let mut cases = vec![
            (0, 0),
            (u32::MAX, 1),
            (u32::MAX, u32::MAX),
            (0xaaaa_aaaa, 0x5555_5555),
        ];
        for bit in 1..32 {
            cases.push(((1_u32 << bit) - 1, 1));
        }
        for (left, right) in cases {
            let (assignment, public) = gadget.assign(left, right)?;
            assert_eq!(
                assignment.read_word(&gadget.output, &public)?,
                left.wrapping_add(right)
            );
            for bit in 0..31 {
                let mask = (1_u64 << (bit + 1)) - 1;
                let lower_sum =
                    (u64::from(left) & mask) + (u64::from(right) & mask);
                assert_eq!(
                    assignment.bits[544 + bit],
                    u8::from(lower_sum > mask)
                );
            }
            assignment.check_complete()?;
            gadget.check(&assignment, &public)?;
        }
        Ok(())
    }

    #[test]
    fn rotations_and_little_endian_words_preserve_every_bit() -> TestResult {
        let limits = limits();
        let mut memory = LiveInventory::new(&limits, 0)?;
        let assignment = Assignment::new(0, &mut memory, &mut budget())?;
        for position in 0..32 {
            for shift in [16_usize, 12, 8, 7] {
                let value = 1_u32 << position;
                let wires = WordWires::constant(value).rotate_right(shift);
                assert_eq!(
                    assignment.read_word(&wires, &[])?,
                    value.rotate_right(u32::try_from(shift)?)
                );
            }
        }
        let words = MessageBlock(ascending()).words();
        assert_eq!(words[0], 0x0302_0100);
        assert_eq!(words[15], 0x3f3e_3d3c);
        assert_eq!(
            reference_case(5)?.context.parameters(),
            [0x89ab_cdef, 0x0123_4567, 63, 127]
        );
        Ok(())
    }

    #[test]
    fn assignment_rejects_uninitialized_duplicate_and_invalid_wires()
    -> TestResult {
        let limits = limits();
        let mut memory = LiveInventory::new(&limits, 0)?;
        let mut assignment = Assignment::new(575, &mut memory, &mut budget())?;
        assert!(matches!(
            assignment.check_complete(),
            Err(Blake3Error::MissingAssignment { slot: 0 })
        ));
        let first = WireId::try_from(PRIVATE_START)?;
        assert!(matches!(
            assignment.read(first, &[]),
            Err(Blake3Error::Uninitialized { slot: 0 })
        ));
        assert!(matches!(
            assignment.write(0, 2),
            Err(Blake3Error::NonBit { value: 2 })
        ));
        assignment.write(0, 1)?;
        assert_eq!(assignment.read(first, &[])?, 1);
        assert!(matches!(
            assignment.write(0, 0),
            Err(Blake3Error::DuplicateWrite { slot: 0 })
        ));
        assert!(matches!(
            assignment.write(575, 0),
            Err(Blake3Error::Wire { .. })
        ));
        assert!(matches!(
            assignment.read(WireId::try_from(1)?, &[2]),
            Err(Blake3Error::NonBit { value: 2 })
        ));
        let premature = Recipe::Add32 {
            left: WordWires::private(512)?,
            right: WordWires::ZERO,
            destination: 512,
        };
        assert!(matches!(
            premature.execute(&mut assignment, &[], &mut budget()),
            Err(Blake3Error::Uninitialized { slot: 512 })
        ));
        assignment.reset(&MessageBlock([0; 64]))?;
        assert_eq!(assignment.read(first, &[])?, 0);
        assert!(matches!(
            assignment.check_complete(),
            Err(Blake3Error::MissingAssignment { slot: 512 })
        ));
        assert!(matches!(
            WireId::try_from(INPUT_COLUMNS),
            Err(Blake3Error::Wire {
                column: INPUT_COLUMNS
            })
        ));
        assert!(matches!(
            WordWires::public(PUBLIC_BITS - 31),
            Err(Blake3Error::Wire { .. })
        ));
        assert!(matches!(
            WordWires::private(usize::MAX),
            Err(Blake3Error::Overflow)
        ));
        Ok(())
    }

    fn dense_assignment(batch: &GeneratedBatch, instance: usize) -> Vec<u8> {
        let mut assignment = vec![0; INPUT_COLUMNS];
        assignment[0] = 1;
        assignment[1..PRIVATE_START].copy_from_slice(
            &batch.public_bits
                [instance * PUBLIC_BITS..(instance + 1) * PUBLIC_BITS],
        );
        let private = &batch.private_bytes
            [instance * PRIVATE_BYTES..(instance + 1) * PRIVATE_BYTES];
        for (slot, target) in assignment[PRIVATE_START..].iter_mut().enumerate()
        {
            *target = (private[slot / 8] >> (slot % 8)) & 1;
        }
        assignment
    }

    #[test]
    fn independently_expanded_dense_rows_agree_with_sparse_evaluation()
    -> TestResult {
        let limits = limits();
        let program = CompressionProgram::build(&limits, &mut budget())?;
        let generated =
            program.generate(&inputs(2)?, &limits, &mut budget())?;
        program.check_relation(&generated, b"dense", &limits, &mut budget())?;
        let mut dense = vec![0; INPUT_COLUMNS];
        for instance in 0..2 {
            let assignment = dense_assignment(&generated, instance);
            for row in (0..128)
                .chain((128..ROWS - 512).step_by(307))
                .chain((ROWS - 512..ROWS).step_by(31))
            {
                let mut products = [0; 3];
                for (value, matrix) in products.iter_mut().zip([
                    MatrixId::A,
                    MatrixId::B,
                    MatrixId::C,
                ]) {
                    dense.fill(0);
                    let columns = program.circuit.row(matrix, row)?;
                    for &column in columns {
                        dense[column] ^= 1;
                    }
                    *value = dense
                        .iter()
                        .zip(&assignment)
                        .fold(0, |sum, (coefficient, bit)| {
                            sum ^ (coefficient & bit)
                        });
                    let sparse = columns
                        .iter()
                        .fold(0, |sum, &column| sum ^ assignment[column]);
                    assert_eq!(*value, sparse);
                }
                assert_eq!(
                    (products[0] & products[1]) ^ products[2],
                    0,
                    "row {row}"
                );
            }
        }
        Ok(())
    }

    fn is_live_limit<T>(result: &Result<T, Blake3Error>) -> bool {
        matches!(
            result,
            Err(Blake3Error::LiveLimit { .. }
                | Blake3Error::Frontend(FrontendError::Limit {
                    quantity: FrontendQuantity::LiveBytes,
                    ..
                }))
        )
    }

    #[test]
    fn exact_construction_and_generation_peaks_include_external_storage()
    -> TestResult {
        let mut limits = limits();
        let program = CompressionProgram::build(&limits, &mut budget())?;
        limits.max_live_bytes = program.build_peak_bytes;
        let digest = program.circuit.digest();
        drop(program);
        let exact = CompressionProgram::build(&limits, &mut budget())?;
        assert_eq!(exact.circuit.digest(), digest);
        drop(exact);
        limits.max_live_bytes -= 1;
        assert!(is_live_limit(&CompressionProgram::build(
            &limits,
            &mut budget()
        )));
        limits.max_live_bytes += 1;
        limits.external_live_bytes = 1;
        assert!(is_live_limit(&CompressionProgram::build(
            &limits,
            &mut budget()
        )));
        limits = self::limits();
        let program = CompressionProgram::build(&limits, &mut budget())?;
        let cases = inputs(3)?;
        let generated = program.generate(&cases, &limits, &mut budget())?;
        limits.max_live_bytes = generated.generation_peak_bytes;
        drop(generated);
        let exact = program.generate(&cases, &limits, &mut budget())?;
        assert_eq!(exact.private_bytes.len(), 3 * PRIVATE_BYTES);
        program.check_relation(&exact, b"exact", &limits, &mut budget())?;
        drop(exact);
        limits.external_live_bytes = 1;
        assert!(is_live_limit(&program.generate(
            &cases,
            &limits,
            &mut budget()
        )));
        Ok(())
    }

    #[test]
    fn retained_capacity_slack_is_charged_before_relation_checking()
    -> TestResult {
        let mut limits = limits();
        let program = CompressionProgram::build(&limits, &mut budget())?;
        let mut generated =
            program.generate(&inputs(1)?, &limits, &mut budget())?;
        let identity = b"slack";
        let live = program.storage_bytes()?
            + size_of::<GeneratedBatch>()
            + size_of::<Statement<'_>>()
            + size_of::<WitnessBatch<'_>>()
            + size_of::<[FrontendLimits; 2]>()
            + generated.public_bits.capacity()
            + generated.private_bytes.capacity()
            + identity.len();
        limits.max_live_bytes = live;
        program.check_relation(&generated, identity, &limits, &mut budget())?;
        generated.public_bits.try_reserve_exact(
            generated.public_bits.capacity() + 64 - generated.public_bits.len(),
        )?;
        assert!(is_live_limit(&program.check_relation(
            &generated,
            identity,
            &limits,
            &mut budget()
        )));
        limits.max_live_bytes += generated.public_bits.capacity() - PUBLIC_BITS;
        program.check_relation(&generated, identity, &limits, &mut budget())?;
        limits.max_live_bytes -= 1;
        assert!(is_live_limit(&program.check_relation(
            &generated,
            identity,
            &limits,
            &mut budget()
        )));
        Ok(())
    }

    #[test]
    fn overflow_capacity_and_failed_budget_are_structured() -> TestResult {
        assert!(matches!(checked(None), Err(Blake3Error::Overflow)));
        assert!(matches!(
            bytes::<u64>(usize::MAX),
            Err(Blake3Error::Overflow)
        ));
        assert!(matches!(
            total(&[usize::MAX, 1]),
            Err(Blake3Error::Overflow)
        ));
        assert!(matches!(
            push(&mut Vec::<u8>::new(), 0),
            Err(Blake3Error::Capacity {
                required: 1,
                capacity: 0
            })
        ));
        let mut shared = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 0,
            work: 2_000_000_000,
        });
        assert!(matches!(
            CompressionProgram::build(&limits(), &mut shared),
            Err(Blake3Error::Codec(CodecError::ResourceLimit {
                resource: CodecResource::Allocation,
                ..
            }))
        ));
        assert!(matches!(
            CompressionProgram::build(&limits(), &mut shared),
            Err(Blake3Error::Codec(CodecError::Failed))
        ));
        CompressionProgram::build(&limits(), &mut budget())?;
        let mut caps = limits();
        caps.external_live_bytes = usize::MAX;
        assert!(matches!(
            LiveInventory::new(&caps, 1),
            Err(Blake3Error::Overflow)
        ));
        Ok(())
    }

    #[test]
    fn initial_carry_is_exactly_the_and_truth_table() -> TestResult {
        let gadget = Gadget::new(true)?;
        for (left, right) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
            let (mut assignment, public) = gadget.assign(left, right)?;
            gadget.check(&assignment, &public)?;
            for proposed in [0, 1] {
                assignment.bits[544] = proposed;
                let result = gadget.check(&assignment, &public);
                if u32::from(proposed) == left & right {
                    result?;
                } else {
                    assert!(matches!(
                        result,
                        Err(Blake3Error::Frontend(
                            FrontendError::Unsatisfied {
                                instance: 0,
                                row: 1
                            }
                        ))
                    ));
                }
            }
        }
        Ok(())
    }

    #[test]
    fn current_frontend_limits_reject_before_an_empty_allocation_budget()
    -> TestResult {
        let mut limits = limits();
        let program = CompressionProgram::build(&limits, &mut budget())?;
        limits.frontend.layout.max_rows = ROWS - 1;
        let mut shared = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 0,
            work: 2_000_000_000,
        });
        assert!(matches!(
            CompressionProgram::build(&limits, &mut shared),
            Err(Blake3Error::Frontend(FrontendError::Layout(
                b_spartan_core::LayoutError::LimitExceeded {
                    quantity: b_spartan_core::LayoutQuantity::Rows,
                    ..
                }
            )))
        ));
        shared.charge(CodecResource::Work, 0)?;
        assert!(matches!(
            program.generate(&inputs(1)?, &limits, &mut shared),
            Err(Blake3Error::Frontend(FrontendError::Layout(
                b_spartan_core::LayoutError::LimitExceeded {
                    quantity: b_spartan_core::LayoutQuantity::Rows,
                    ..
                }
            )))
        ));
        shared.charge(CodecResource::Work, 0)?;
        Ok(())
    }

    #[test]
    fn private_length_and_generator_work_failure_are_distinct() -> TestResult {
        let limits = limits();
        let program = CompressionProgram::build(&limits, &mut budget())?;
        let cases = inputs(1)?;
        let mut generated = program.generate(&cases, &limits, &mut budget())?;
        assert!(generated.private_bytes.pop().is_some());
        assert!(
            matches!(program.check_relation(&generated, b"private", &limits, &mut budget()),
                Err(Blake3Error::Frontend(FrontendError::Count { quantity: FrontendQuantity::PrivateBytes, expected: PRIVATE_BYTES, actual })) if actual == PRIVATE_BYTES - 1
            )
        );
        let mut exhausted = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 1_000_000,
            work: 0,
        });
        assert!(matches!(
            program.generate(&cases, &limits, &mut exhausted),
            Err(Blake3Error::Codec(CodecError::ResourceLimit {
                resource: CodecResource::Work,
                ..
            }))
        ));
        assert!(matches!(
            exhausted.charge(CodecResource::Work, 0),
            Err(CodecError::Failed)
        ));
        program.generate(&cases, &limits, &mut budget())?;
        Ok(())
    }
}
