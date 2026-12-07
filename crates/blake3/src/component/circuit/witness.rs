use b_spartan_core::{CodecBudget, CodecResource};

use super::super::input::MessageBlock;
use super::super::resources::{LiveInventory, checked, push, total};
use super::super::{PRIVATE_BITS, PRIVATE_START};
use super::{Recipe, WireId, WordWires};
use crate::error::Blake3Error;

impl Recipe {
    pub(in crate::component) fn execute(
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

pub(in crate::component) struct Assignment {
    bits: Vec<u8>,
    initialized: Vec<u8>,
}

impl Assignment {
    pub(in crate::component) fn new(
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

    pub(in crate::component) fn reset(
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

    pub(in crate::component) fn read_word(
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

    pub(in crate::component) fn pack_into(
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
mod tests {
    use b_spartan::r1cs::{
        BatchIdentity, Circuit, CircuitDimensions, CircuitInput, FrontendError,
        Statement, StatementInput, WitnessBatch,
    };

    use super::super::{Builder, INPUT_COLUMNS, PUBLIC_BITS};
    use super::*;
    use crate::component::input::fixtures::{TestResult, budget, limits};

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
            for shift in [16_u8, 12, 8, 7] {
                let value = 1_u32 << position;
                let wires =
                    WordWires::constant(value).rotate_right(usize::from(shift));
                assert_eq!(
                    assignment.read_word(&wires, &[])?,
                    value.rotate_right(u32::from(shift))
                );
            }
        }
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
}
