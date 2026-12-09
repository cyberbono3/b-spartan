use b_spartan::r1cs::{
    BatchIdentity, Circuit, CircuitDimensions, CircuitInput, FrontendError,
    Statement, StatementInput, WitnessBatch,
};

use super::super::{Builder, INPUT_COLUMNS, PUBLIC_BITS};
use super::*;
use crate::blake3::component::input::fixtures::{TestResult, budget, limits};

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
            builder.add(&left, &right)
        } else {
            builder.xor(&left, &right)
        }?;
        Self::circuit(&mut builder).map(|circuit| Self {
            circuit,
            recipe: builder.recipes[0],
            output,
            private_bits: builder.next_private,
        })
    }

    fn circuit(builder: &mut Builder<'_>) -> TestResult<Circuit> {
        let views = [
            builder.matrices[0].views(
                builder.rows,
                &mut builder.memory,
                builder.budget,
            )?,
            builder.matrices[1].views(
                builder.rows,
                &mut builder.memory,
                builder.budget,
            )?,
            builder.matrices[2].views(
                builder.rows,
                &mut builder.memory,
                builder.budget,
            )?,
        ];
        Circuit::new(
            CircuitInput {
                dimensions: CircuitDimensions {
                    rows: builder.rows,
                    public_bits: PUBLIC_BITS,
                    private_bits: builder.next_private,
                },
                matrices: [&views[0], &views[1], &views[2]],
            },
            &builder.memory.limits().frontend,
            &mut budget(),
        )
        .map_err(Into::into)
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
        statement.check_relation(&witness, &limits.frontend, &mut budget())?;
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
                    Err(Blake3Error::Frontend(FrontendError::Unsatisfied {
                        instance: 0,
                        row: 0
                    }))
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
                    Err(Blake3Error::Frontend(FrontendError::Unsatisfied {
                        instance: 0,
                        ..
                    }))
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
            assert_eq!(assignment.bits[544 + bit], u8::from(lower_sum > mask));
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
fn assignment_rejects_uninitialized_duplicate_and_invalid_wires() -> TestResult
{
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
                    Err(Blake3Error::Frontend(FrontendError::Unsatisfied {
                        instance: 0,
                        row: 1
                    }))
                ));
            }
        }
    }
    Ok(())
}
