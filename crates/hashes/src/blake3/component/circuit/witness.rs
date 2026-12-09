use b_spartan_core::{CodecBudget, CodecResource};

use super::super::input::MessageBlock;
use super::super::resources::{LiveInventory, checked, push, total};
use super::super::{PRIVATE_BITS, PRIVATE_START};
use super::{Recipe, WireId, WordWires};
use crate::blake3::error::Blake3Error;

impl Recipe {
    pub(in crate::blake3) fn execute(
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

pub(in crate::blake3) struct Assignment {
    bits: Vec<u8>,
    initialized: Vec<u8>,
}

impl Assignment {
    pub(in crate::blake3) fn new(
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

    pub(in crate::blake3) fn reset(
        &mut self,
        block: &MessageBlock,
    ) -> Result<(), Blake3Error> {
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

    pub(in crate::blake3) fn read_word(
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

    pub(in crate::blake3) fn pack_into(
        &self,
        target: &mut Vec<u8>,
    ) -> Result<(), Blake3Error> {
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
#[path = "../../../../tests/blake3/unit/witness.rs"]
mod tests;
