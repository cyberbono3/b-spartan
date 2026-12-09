use std::mem::size_of;

use b_spartan_core::{CodecBudget, CodecResource};

use super::resources::{ExampleLimits, checked, total};
use super::{CompressionProgram, IV, PUBLIC_BITS};
use crate::blake3::error::Blake3Error;

const ORACLE_SCRATCH_BYTES: usize =
    size_of::<[u32; 192]>() + size_of::<[usize; 48]>();

pub(super) fn default_inputs(
    program: &CompressionProgram,
    limits: &ExampleLimits,
    budget: &mut CodecBudget,
    runner_scratch_bytes: usize,
) -> Result<[AssignmentInput; 3], Blake3Error> {
    let owned = total(&[
        runner_scratch_bytes,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct CompressionContext {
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
pub(super) struct MessageBlock(pub(super) [u8; 64]);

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
pub(super) struct CompressionOutput(pub(super) [u32; 16]);

#[derive(Clone, Copy)]
pub(super) struct AssignmentInput {
    context: CompressionContext,
    pub(super) block: MessageBlock,
    pub(super) expected: CompressionOutput,
}

impl AssignmentInput {
    pub(super) fn public_bits(&self) -> [u8; PUBLIC_BITS] {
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

#[cfg(test)]
#[path = "../../../tests/blake3/unit/fixtures.rs"]
pub(super) mod fixtures;

#[cfg(test)]
#[path = "../../../tests/blake3/unit/input.rs"]
mod tests;
