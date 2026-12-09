use b_spartan_core::{CodecBudget, CodecResource};

use crate::keccak::component::constants::{ROTATIONS, ROUND_CONSTANTS};
use crate::keccak::component::input::PackedTriple;
use crate::keccak::component::resources::{
    LiveInventory, checked, push, total,
};
use crate::keccak::component::{PRIVATE_BITS, PRIVATE_BYTES, PRIVATE_START};
use crate::keccak::error::KeccakError;

const GRID_WIDTH: usize = 5;
const STATE_LANES: usize = GRID_WIDTH * GRID_WIDTH;
const LANE_BITS: usize = 64;
const STATE_BITS: usize = STATE_LANES * LANE_BITS;
const BYTE_BITS: usize = 8;
const PRIVATE_ROUNDS: usize = ROUND_CONSTANTS.len() - 1;

const ROUND_WORK: usize = GRID_WIDTH * 32 + STATE_LANES * 64 + 64;
const STATE_WRITE_WORK: usize = STATE_BITS * 32 + STATE_LANES * 8;
const GENERATION_WORK: usize = PRIVATE_BITS
    + PRIVATE_BYTES
    + 3 * (STATE_LANES
        + ROUND_CONSTANTS.len() * ROUND_WORK
        + PRIVATE_ROUNDS * STATE_WRITE_WORK
        + STATE_LANES * 8);
const PACK_WORK: usize = PRIVATE_BITS * 48 + PRIVATE_BYTES * 8 + 64;

type WitnessResult<T = ()> = Result<T, KeccakError>;
type State = [u64; STATE_LANES];

struct CheckedBits<'a>(&'a [u8]);

impl CheckedBits<'_> {
    fn packed_bytes(&self) -> impl Iterator<Item = u8> {
        self.0.as_chunks::<BYTE_BITS>().0.iter().map(|bits| {
            bits.iter()
                .enumerate()
                .fold(0, |byte, (shift, bit)| byte | (bit << shift))
        })
    }
}

fn check_bit(value: u8) -> WitnessResult {
    if value > 1 {
        return Err(KeccakError::NonBit { value });
    }
    Ok(())
}

pub(in crate::keccak) struct Assignment {
    bits: Vec<u8>,
    initialized: Vec<u8>,
    ready: bool,
}

impl Assignment {
    pub(in crate::keccak) fn new(
        memory: &mut LiveInventory<'_>,
        budget: &mut CodecBudget,
    ) -> WitnessResult<Self> {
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
    pub(in crate::keccak) fn generate(
        &mut self,
        input: &PackedTriple,
        budget: &mut CodecBudget,
    ) -> WitnessResult {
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
                if round_index < PRIVATE_ROUNDS {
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

    fn marker(&self, slot: usize) -> WitnessResult<(usize, u8)> {
        if slot >= self.bits.len() {
            return Err(KeccakError::Wire {
                column: checked(PRIVATE_START.checked_add(slot))?,
            });
        }
        Ok((slot / BYTE_BITS, 1 << (slot % BYTE_BITS)))
    }

    fn write(&mut self, slot: usize, value: u8) -> WitnessResult {
        check_bit(value)?;
        let (byte, mask) = self.marker(slot)?;
        if self.initialized[byte] & mask != 0 {
            return Err(KeccakError::DuplicateWrite { slot });
        }
        self.bits[slot] = value;
        self.initialized[byte] |= mask;
        Ok(())
    }

    fn read(&self, slot: usize) -> WitnessResult<u8> {
        let (byte, mask) = self.marker(slot)?;
        if self.initialized[byte] & mask == 0 {
            return Err(KeccakError::Uninitialized { slot });
        }
        let value = self.bits[slot];
        check_bit(value)?;
        Ok(value)
    }

    fn write_state(
        &mut self,
        permutation: usize,
        round_index: usize,
        state: &State,
    ) -> WitnessResult {
        let state_index = checked(
            permutation
                .checked_mul(PRIVATE_ROUNDS)
                .and_then(|index| index.checked_add(round_index)),
        )?;
        let start = checked(state_index.checked_mul(STATE_BITS))?;
        for (lane, value) in state.iter().enumerate() {
            let offset = checked(start.checked_add(lane * LANE_BITS))?;
            #[rustfmt::skip]
            for bit in 0..LANE_BITS { self.write(checked(offset.checked_add(bit))?, u8::from(value & (1 << bit) != 0))?; };
        }
        Ok(())
    }

    fn check_complete(&self) -> WitnessResult<CheckedBits<'_>> {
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
        Ok(CheckedBits(&self.bits[..PRIVATE_BITS]))
    }

    pub(in crate::keccak) fn pack_into(
        &self,
        target: &mut Vec<u8>,
        budget: &mut CodecBudget,
    ) -> WitnessResult {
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
        let bits = self.check_complete()?;
        for byte in bits.packed_bytes() {
            push(target, byte)?;
        }
        Ok(())
    }
}

fn theta(state: &mut State) {
    let parity: [u64; GRID_WIDTH] = std::array::from_fn(|x| {
        state[x]
            ^ state[x + GRID_WIDTH]
            ^ state[x + 2 * GRID_WIDTH]
            ^ state[x + 3 * GRID_WIDTH]
            ^ state[x + 4 * GRID_WIDTH]
    });
    let delta: [u64; GRID_WIDTH] = std::array::from_fn(|x| {
        parity[(x + GRID_WIDTH - 1) % GRID_WIDTH]
            ^ parity[(x + 1) % GRID_WIDTH].rotate_left(1)
    });
    for (index, lane) in state.iter_mut().enumerate() {
        *lane ^= delta[index % GRID_WIDTH];
    }
}

fn rho_pi(state: &State) -> State {
    let mut output = [0; STATE_LANES];
    for y in 0..GRID_WIDTH {
        for x in 0..GRID_WIDTH {
            let index = x + GRID_WIDTH * y;
            output[y + GRID_WIDTH * ((2 * x + 3 * y) % GRID_WIDTH)] =
                state[index].rotate_left(ROTATIONS[index]);
        }
    }
    output
}

fn round(state: &mut State, constant: u64) {
    theta(state);
    let rotated = rho_pi(state);
    for y in 0..GRID_WIDTH {
        for x in 0..GRID_WIDTH {
            let index = x + GRID_WIDTH * y;
            state[index] = rotated[index]
                ^ (!rotated[(x + 1) % GRID_WIDTH + GRID_WIDTH * y]
                    & rotated[(x + 2) % GRID_WIDTH + GRID_WIDTH * y]);
        }
    }
    state[0] ^= constant;
}

#[cfg(test)]
#[path = "../../../../tests/keccak/unit/witness.rs"]
mod tests;
