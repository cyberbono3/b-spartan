use b_spartan_core::{CodecBudget, CodecResource};

use super::{Recipe, WireId, WordWires};
use crate::component::input::MessageBlock;
use crate::component::resources::{LiveInventory, checked, push, total};
use crate::component::{PRIVATE_BITS, PRIVATE_START};
use crate::error::Sha256Error;

impl Recipe {
    pub(in crate::component) fn execute(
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

pub(in crate::component) struct Assignment {
    bits: Vec<u8>,
    initialized: Vec<u8>,
}

impl Assignment {
    pub(in crate::component) fn new(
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

    pub(in crate::component) fn reset(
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

    pub(in crate::component) fn read_word(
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

    pub(in crate::component) fn pack_into(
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
mod tests {
    use super::*;
    use crate::component::circuit::{INPUT_COLUMNS, Operation, PUBLIC_BITS};
    use crate::component::resources::{component_budget, component_limits};

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    #[test]
    fn reset_uses_big_endian_words_and_clears_previous_assignment() -> TestResult
    {
        let limits = component_limits();
        let mut memory = LiveInventory::new(&limits, 0)?;
        let mut assignment =
            Assignment::new(544, &mut memory, &mut component_budget())?;
        let mut block = MessageBlock([0; 64]);
        for (byte, value) in block.0.iter_mut().zip(0_u8..) {
            *byte = value;
        }
        assignment.reset(&block)?;
        assert_eq!(
            assignment.read_word(&WordWires::private(0)?, &[])?,
            0x0001_0203
        );
        assert_eq!(
            assignment.read_word(&WordWires::private(480)?, &[])?,
            0x3c3d_3e3f
        );
        assignment.write_word(512, u32::MAX)?;
        assignment.check_complete()?;
        let mut packed = component_budget().allocate(68, 68)?;
        assignment.pack_into(&mut packed)?;
        assert_eq!(&packed[..4], &[3, 2, 1, 0]);
        assignment.reset(&MessageBlock([0; 64]))?;
        assert!(assignment.bits.iter().all(|bit| *bit == 0));
        assert!(matches!(
            assignment.check_complete(),
            Err(Sha256Error::MissingAssignment { slot: 512 })
        ));
        Ok(())
    }

    #[test]
    fn initialization_and_public_bit_errors_are_structured() -> TestResult {
        let limits = component_limits();
        let mut memory = LiveInventory::new(&limits, 0)?;
        let mut assignment =
            Assignment::new(544, &mut memory, &mut component_budget())?;
        let private = WireId::try_from(PRIVATE_START)?;
        assert!(matches!(
            assignment.read(private, &[]),
            Err(Sha256Error::Uninitialized { slot: 0 })
        ));
        assert!(matches!(
            assignment.write(0, 2),
            Err(Sha256Error::NonBit { value: 2 })
        ));
        assignment.write(0, 1)?;
        assert_eq!(assignment.read(private, &[])?, 1);
        assert!(matches!(
            assignment.write(0, 0),
            Err(Sha256Error::DuplicateWrite { slot: 0 })
        ));
        assert!(matches!(
            assignment.write(544, 0),
            Err(Sha256Error::Wire { .. })
        ));
        assert!(matches!(
            assignment.read(WireId::try_from(1)?, &[2]),
            Err(Sha256Error::NonBit { value: 2 })
        ));
        assert!(matches!(
            assignment.read(WireId::try_from(1)?, &[]),
            Err(Sha256Error::Wire { column: 1 })
        ));
        Ok(())
    }

    #[test]
    fn recipes_reject_future_and_expected_output_operands() -> TestResult {
        let limits = component_limits();
        let mut memory = LiveInventory::new(&limits, 0)?;
        let mut assignment =
            Assignment::new(544, &mut memory, &mut component_budget())?;
        assignment.reset(&MessageBlock([0; 64]))?;
        let mut recipe = Recipe {
            operation: Operation::Add,
            operands: [
                WordWires::private(512)?,
                WordWires::ZERO,
                WordWires::ZERO,
            ],
            destination: 512,
        };
        assert!(matches!(
            recipe.execute(&mut assignment, &[], &mut component_budget()),
            Err(Sha256Error::Uninitialized { slot: 512 })
        ));
        recipe.operands[0] = WordWires::public(256)?;
        assert!(matches!(
            recipe.execute(
                &mut assignment,
                &[0; PUBLIC_BITS],
                &mut component_budget()
            ),
            Err(Sha256Error::Wire { column: 257 })
        ));
        recipe.operands[0] = WordWires::constant(u32::MAX);
        recipe.operands[1] = WordWires::constant(1);
        recipe.execute(&mut assignment, &[], &mut component_budget())?;
        assert_eq!(assignment.read_word(&WordWires::private(512)?, &[])?, 0);
        assignment.check_complete()?;
        Ok(())
    }

    #[test]
    fn wire_bounds_and_assignment_capacity_reject_without_panics() -> TestResult
    {
        let limits = component_limits();
        let mut memory = LiveInventory::new(&limits, 0)?;
        assert!(matches!(
            Assignment::new(
                PRIVATE_BITS + 1,
                &mut memory,
                &mut component_budget()
            ),
            Err(Sha256Error::Capacity { .. })
        ));
        assert!(matches!(
            WireId::try_from(INPUT_COLUMNS),
            Err(Sha256Error::Wire {
                column: INPUT_COLUMNS
            })
        ));
        assert!(matches!(
            WireId(u32::MAX - 1).column(),
            Err(Sha256Error::Wire { .. })
        ));
        assert!(matches!(
            WordWires::public(PUBLIC_BITS - 31),
            Err(Sha256Error::Wire { .. })
        ));
        assert!(matches!(
            WordWires::public(usize::MAX),
            Err(Sha256Error::Overflow)
        ));
        assert!(matches!(
            WordWires::private(usize::MAX),
            Err(Sha256Error::Overflow)
        ));
        assert!(matches!(
            WordWires::starting_at(INPUT_COLUMNS - 31),
            Err(Sha256Error::Wire { .. })
        ));
        Ok(())
    }

    #[test]
    fn constant_rotations_and_shifts_preserve_every_bit() -> TestResult {
        let limits = component_limits();
        let mut memory = LiveInventory::new(&limits, 0)?;
        let assignment =
            Assignment::new(0, &mut memory, &mut component_budget())?;
        for position in 0..32 {
            let value = 1_u32 << position;
            for count in 0_u8..32 {
                let word = WordWires::constant(value);
                assert_eq!(
                    assignment.read_word(
                        &word.rotate_right(usize::from(count)),
                        &[]
                    )?,
                    value.rotate_right(u32::from(count))
                );
                assert_eq!(
                    assignment.read_word(
                        &word.shift_right(usize::from(count)),
                        &[]
                    )?,
                    value >> count
                );
            }
        }
        assert_eq!(
            assignment.read_word(
                &WordWires::constant(1).shift_right(usize::MAX),
                &[]
            )?,
            0
        );
        Ok(())
    }

    #[test]
    fn packing_requires_complete_assignment_and_bounded_output() -> TestResult {
        let limits = component_limits();
        let mut memory = LiveInventory::new(&limits, 0)?;
        let mut assignment =
            Assignment::new(512, &mut memory, &mut component_budget())?;
        assert!(matches!(
            assignment.pack_into(&mut Vec::new()),
            Err(Sha256Error::MissingAssignment { slot: 0 })
        ));
        assignment.reset(&MessageBlock([0; 64]))?;
        assert!(matches!(
            assignment.pack_into(&mut Vec::new()),
            Err(Sha256Error::Capacity {
                required: 1,
                capacity: 0
            })
        ));
        assert!(matches!(
            assignment.marker(usize::MAX),
            Err(Sha256Error::Overflow)
        ));
        Ok(())
    }
}
