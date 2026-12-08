use b_spartan_core::{CodecBudget, CodecResource};

use crate::component::constants::{ROTATIONS, ROUND_CONSTANTS};
use crate::component::input::PackedTriple;
use crate::component::resources::{LiveInventory, checked, push, total};
use crate::component::{PRIVATE_BITS, PRIVATE_BYTES, PRIVATE_START};
use crate::error::KeccakError;

const ROUND_WORK: usize = 5 * 32 + 25 * 64 + 64;
const STATE_WRITE_WORK: usize = 1600 * 32 + 25 * 8;
const GENERATION_WORK: usize = PRIVATE_BITS
    + PRIVATE_BYTES
    + 3 * (25 + 24 * ROUND_WORK + 23 * STATE_WRITE_WORK + 25 * 8);
const PACK_WORK: usize = PRIVATE_BITS * 48 + PRIVATE_BYTES * 8 + 64;

pub(in crate::component) struct Assignment {
    bits: Vec<u8>,
    initialized: Vec<u8>,
    ready: bool,
}

impl Assignment {
    pub(in crate::component) fn new(
        memory: &mut LiveInventory<'_>,
        budget: &mut CodecBudget,
    ) -> Result<Self, KeccakError> {
        budget.charge(
            CodecResource::Work,
            total(&[PRIVATE_BITS, PRIVATE_BYTES])?,
        )?;
        let mut bits = memory.allocate(PRIVATE_BITS, budget)?;
        bits.resize(PRIVATE_BITS, 0);
        let mut initialized = memory.allocate(PRIVATE_BYTES, budget)?;
        initialized.resize(PRIVATE_BYTES, 0);
        Ok(Self {
            bits,
            initialized,
            ready: false,
        })
    }

    #[tracing::instrument(skip_all)]
    pub(in crate::component) fn generate(
        &mut self,
        input: &PackedTriple,
        budget: &mut CodecBudget,
    ) -> Result<(), KeccakError> {
        self.ready = false;
        budget.charge(CodecResource::Work, GENERATION_WORK)?;
        self.bits.fill(0);
        self.initialized.fill(0);
        for (permutation, case) in input.0.iter().enumerate() {
            let mut state = case.incoming.0;
            for (round_index, constant) in
                ROUND_CONSTANTS.into_iter().enumerate()
            {
                round(&mut state, constant);
                if round_index < 23 {
                    self.write_state(permutation, round_index, &state)?;
                }
            }
            for (lane, (&actual, &expected)) in
                state.iter().zip(&case.expected.0).enumerate()
            {
                if actual != expected {
                    return Err(KeccakError::OutputMismatch {
                        permutation,
                        lane,
                        expected,
                        actual,
                    });
                }
            }
        }
        self.ready = true;
        Ok(())
    }

    fn marker(&self, slot: usize) -> Result<(usize, u8), KeccakError> {
        if slot >= self.bits.len() {
            return Err(KeccakError::Wire {
                column: checked(PRIVATE_START.checked_add(slot))?,
            });
        }
        Ok((slot / 8, 1 << (slot % 8)))
    }

    fn write(&mut self, slot: usize, value: u8) -> Result<(), KeccakError> {
        if value > 1 {
            return Err(KeccakError::NonBit { value });
        }
        let (byte, mask) = self.marker(slot)?;
        if self.initialized[byte] & mask != 0 {
            return Err(KeccakError::DuplicateWrite { slot });
        }
        self.bits[slot] = value;
        self.initialized[byte] |= mask;
        Ok(())
    }

    fn read(&self, slot: usize) -> Result<u8, KeccakError> {
        let (byte, mask) = self.marker(slot)?;
        if self.initialized[byte] & mask == 0 {
            return Err(KeccakError::Uninitialized { slot });
        }
        let value = self.bits[slot];
        if value > 1 {
            return Err(KeccakError::NonBit { value });
        }
        Ok(value)
    }

    fn write_state(
        &mut self,
        permutation: usize,
        round_index: usize,
        state: &[u64; 25],
    ) -> Result<(), KeccakError> {
        let state_index = checked(
            permutation
                .checked_mul(23)
                .and_then(|index| index.checked_add(round_index)),
        )?;
        let start = checked(state_index.checked_mul(1600))?;
        for (lane, value) in state.iter().enumerate() {
            let offset = checked(start.checked_add(lane * 64))?;
            for bit in 0..64 {
                self.write(
                    checked(offset.checked_add(bit))?,
                    u8::from(value & (1 << bit) != 0),
                )?;
            }
        }
        Ok(())
    }

    fn check_complete(&self) -> Result<(), KeccakError> {
        for slot in 0..PRIVATE_BITS {
            match self.read(slot) {
                Err(KeccakError::Uninitialized { slot }) => {
                    return Err(KeccakError::MissingAssignment { slot });
                }
                value => {
                    value?;
                }
            }
        }
        Ok(())
    }

    pub(in crate::component) fn pack_into(
        &self,
        target: &mut Vec<u8>,
        budget: &mut CodecBudget,
    ) -> Result<(), KeccakError> {
        budget.charge(CodecResource::Work, PACK_WORK)?;
        if !self.ready {
            return Err(KeccakError::WitnessUnavailable);
        }
        let required = checked(target.len().checked_add(PRIVATE_BYTES))?;
        if required > target.capacity() {
            return Err(KeccakError::Capacity {
                required,
                capacity: target.capacity(),
            });
        }
        self.check_complete()?;
        for byte_index in 0..PRIVATE_BYTES {
            let mut byte = 0;
            for bit in 0..8 {
                byte |= self.read(byte_index * 8 + bit)? << bit;
            }
            push(target, byte)?;
        }
        Ok(())
    }
}

fn theta(state: &mut [u64; 25]) {
    let parity: [u64; 5] = std::array::from_fn(|x| {
        state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
    });
    let delta: [u64; 5] = std::array::from_fn(|x| {
        parity[(x + 4) % 5] ^ parity[(x + 1) % 5].rotate_left(1)
    });
    for (index, lane) in state.iter_mut().enumerate() {
        *lane ^= delta[index % 5];
    }
}

fn rho_pi(state: &[u64; 25]) -> [u64; 25] {
    let mut output = [0; 25];
    for y in 0..5 {
        for x in 0..5 {
            let index = x + 5 * y;
            output[y + 5 * ((2 * x + 3 * y) % 5)] =
                state[index].rotate_left(ROTATIONS[index]);
        }
    }
    output
}

fn round(state: &mut [u64; 25], constant: u64) {
    theta(state);
    let rotated = rho_pi(state);
    for y in 0..5 {
        for x in 0..5 {
            state[x + 5 * y] = rotated[x + 5 * y]
                ^ (!rotated[(x + 1) % 5 + 5 * y]
                    & rotated[(x + 2) % 5 + 5 * y]);
        }
    }
    state[0] ^= constant;
}

#[cfg(test)]
#[path = "../../../tests/unit/witness.rs"]
mod tests;
