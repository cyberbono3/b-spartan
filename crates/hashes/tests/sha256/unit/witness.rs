use super::*;
use crate::sha256::component::circuit::{
    INPUT_COLUMNS, Operation, PUBLIC_BITS,
};
use crate::sha256::component::resources::{component_budget, component_limits};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[test]
fn reset_uses_big_endian_words_and_clears_previous_assignment() -> TestResult {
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
        operands: [WordWires::private(512)?, WordWires::ZERO, WordWires::ZERO],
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
fn wire_bounds_and_assignment_capacity_reject_without_panics() -> TestResult {
    let limits = component_limits();
    let mut memory = LiveInventory::new(&limits, 0)?;
    assert!(matches!(
        Assignment::new(PRIVATE_BITS + 1, &mut memory, &mut component_budget()),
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
    let assignment = Assignment::new(0, &mut memory, &mut component_budget())?;
    for position in 0..32 {
        let value = 1_u32 << position;
        for count in 0_u8..32 {
            let word = WordWires::constant(value);
            assert_eq!(
                assignment
                    .read_word(&word.rotate_right(usize::from(count)), &[])?,
                value.rotate_right(u32::from(count))
            );
            assert_eq!(
                assignment
                    .read_word(&word.shift_right(usize::from(count)), &[])?,
                value >> count
            );
        }
    }
    assert_eq!(
        assignment
            .read_word(&WordWires::constant(1).shift_right(usize::MAX), &[])?,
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
