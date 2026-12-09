use b_spartan_core::{CodecBudget, CodecResource};

use super::{Recipe, WireId, WordWires};
use crate::sha256::component::input::MessageBlock;
use crate::sha256::component::resources::{
    LiveInventory, checked, push, total,
};
use crate::sha256::component::{PRIVATE_BITS, PRIVATE_START};
use crate::sha256::error::Sha256Error;

impl Recipe {
    pub(in crate::sha256::component) fn execute(
        self,
        assignment: &mut Assignment,
        public: &[u8],
        budget: &mut CodecBudget,
    ) -> Result<(), Sha256Error> {
        budget.charge(CodecResource::Work, 384)?;
        let words =
            assignment.operands(&self.operands, self.destination, public)?;
        assignment.write_word(self.destination, self.operation.evaluate(words))
    }
}

pub(in crate::sha256::component) struct Assignment {
    bits: Vec<u8>,
    initialized: Vec<u8>,
}

impl Assignment {
    pub(in crate::sha256::component) fn new(
        private_bits: usize,
        memory: &mut LiveInventory<'_>,
        budget: &mut CodecBudget,
    ) -> Result<Self, Sha256Error> {
        if private_bits > PRIVATE_BITS {
            return Err(Sha256Error::Capacity {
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

    pub(in crate::sha256::component) fn reset(
        &mut self,
        block: &MessageBlock,
    ) -> Result<(), Sha256Error> {
        self.bits.fill(0);
        self.initialized.fill(0);
        for (index, value) in <[u32; 16]>::from(block).into_iter().enumerate() {
            self.write_word(index * 32, value)?;
        }
        Ok(())
    }

    fn marker(&self, slot: usize) -> Result<(usize, u8), Sha256Error> {
        if slot >= self.bits.len() {
            return Err(Sha256Error::Wire {
                column: checked(PRIVATE_START.checked_add(slot))?,
            });
        }
        Ok((slot / 8, 1 << (slot % 8)))
    }

    fn write(&mut self, slot: usize, value: u8) -> Result<(), Sha256Error> {
        if value > 1 {
            return Err(Sha256Error::NonBit { value });
        }
        let (byte, mask) = self.marker(slot)?;
        if self.initialized[byte] & mask != 0 {
            return Err(Sha256Error::DuplicateWrite { slot });
        }
        self.bits[slot] = value;
        self.initialized[byte] |= mask;
        Ok(())
    }

    fn read(&self, wire: WireId, public: &[u8]) -> Result<u8, Sha256Error> {
        let Some(column) = wire.column()? else {
            return Ok(0);
        };
        if column == 0 {
            return Ok(1);
        }
        if column < PRIVATE_START {
            let value =
                *public.get(column - 1).ok_or(Sha256Error::Wire { column })?;
            if value > 1 {
                return Err(Sha256Error::NonBit { value });
            }
            return Ok(value);
        }
        let slot = column - PRIVATE_START;
        let (byte, mask) = self.marker(slot)?;
        if self.initialized[byte] & mask == 0 {
            return Err(Sha256Error::Uninitialized { slot });
        }
        Ok(self.bits[slot])
    }

    pub(in crate::sha256::component) fn read_word(
        &self,
        word: &WordWires,
        public: &[u8],
    ) -> Result<u32, Sha256Error> {
        word.0.iter().enumerate().try_fold(0, |value, (bit, wire)| {
            Ok(value | (u32::from(self.read(*wire, public)?) << bit))
        })
    }

    fn operands(
        &self,
        words: &[WordWires; 3],
        destination: usize,
        public: &[u8],
    ) -> Result<[u32; 3], Sha256Error> {
        let first = checked(PRIVATE_START.checked_add(destination))?;
        let mut values = [0; 3];
        for (word, value) in words.iter().zip(&mut values) {
            Self::check_operand(word, first)?;
            *value = self.read_word(word, public)?;
        }
        Ok(values)
    }

    fn check_operand(
        word: &WordWires,
        first: usize,
    ) -> Result<(), Sha256Error> {
        for wire in word.0 {
            if let Some(column) = wire.column()? {
                if column >= first {
                    return Err(Sha256Error::Uninitialized {
                        slot: column - PRIVATE_START,
                    });
                }
                if (257..PRIVATE_START).contains(&column) {
                    return Err(Sha256Error::Wire { column });
                }
            }
        }
        Ok(())
    }

    fn write_word(
        &mut self,
        destination: usize,
        value: u32,
    ) -> Result<(), Sha256Error> {
        for bit in 0..32 {
            self.write(
                checked(destination.checked_add(bit))?,
                u8::from(value & (1 << bit) != 0),
            )?;
        }
        Ok(())
    }

    fn check_complete(&self) -> Result<(), Sha256Error> {
        for slot in 0..self.bits.len() {
            let (byte, mask) = self.marker(slot)?;
            if self.initialized[byte] & mask == 0 {
                return Err(Sha256Error::MissingAssignment { slot });
            }
        }
        Ok(())
    }

    pub(in crate::sha256::component) fn pack_into(
        &self,
        target: &mut Vec<u8>,
    ) -> Result<(), Sha256Error> {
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

#[cfg(test)]
#[path = "../../../../tests/sha256/unit/witness.rs"]
mod tests;
