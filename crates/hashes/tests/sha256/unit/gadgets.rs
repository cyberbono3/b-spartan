use super::*;
use crate::resource::LiveInventory;
use crate::sha256::component::circuit::PRIVATE_START;
use crate::sha256::component::resources::{component_budget, component_limits};
use b_spartan::r1cs::SparseEntry;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Values {
    inputs: [u32; 3],
    output: u32,
}

impl Values {
    fn bit(&self, column: usize) -> Result<u8, Sha256Error> {
        if column == 0 {
            return Ok(1);
        }
        if (1..=96).contains(&column) {
            let index = column - 1;
            return Ok(u8::from(
                self.inputs[index / 32] & (1 << (index % 32)) != 0,
            ));
        }
        let first = PRIVATE_START + 512;
        if (first..first + 32).contains(&column) {
            return Ok(u8::from(self.output & (1 << (column - first)) != 0));
        }
        Err(Sha256Error::Wire { column })
    }
}

type MatrixViews<'a> = [Vec<&'a [SparseEntry]>; 3];

fn views<'a>(builder: &'a Builder<'_>) -> TestResult<MatrixViews<'a>> {
    let limits = component_limits();
    let mut memory = LiveInventory::new(&limits, 0)?;
    let mut budget = component_budget();
    Ok([
        builder.matrices[0].views(builder.rows, &mut memory, &mut budget)?,
        builder.matrices[1].views(builder.rows, &mut memory, &mut budget)?,
        builder.matrices[2].views(builder.rows, &mut memory, &mut budget)?,
    ])
}

fn linear(entries: &[SparseEntry], values: &Values) -> TestResult<u8> {
    entries
        .iter()
        .try_fold(0, |value, entry| Ok(value ^ values.bit(entry.column)?))
}

fn holds(
    matrices: &MatrixViews<'_>,
    values: &Values,
    rows: usize,
) -> TestResult<bool> {
    assert!(matrices.iter().all(|matrix| matrix.len() >= rows));
    for ((a, b), c) in matrices[0]
        .iter()
        .zip(&matrices[1])
        .zip(&matrices[2])
        .take(rows)
    {
        let a = linear(a, values)?;
        let b = linear(b, values)?;
        let c = linear(c, values)?;
        if (a & b) ^ c != 0 {
            return Ok(false);
        }
    }
    Ok(true)
}

fn public_operands() -> TestResult<[WordWires; 3]> {
    Ok([
        WordWires::public(0)?,
        WordWires::public(32)?,
        WordWires::public(64)?,
    ])
}

#[test]
fn addition_prefixes_accept_exactly_all_small_wrapping_sums() -> TestResult {
    let limits = component_limits();
    let mut budget = component_budget();
    let mut builder = Builder::new(&limits, &mut budget)?;
    let [left, right, _] = public_operands()?;
    builder.add(&left, &right)?;
    views(&builder).and_then(|matrices| check_addition_prefixes(&matrices))
}

fn check_addition_prefixes(matrices: &MatrixViews<'_>) -> TestResult {
    let mut cases = 0;
    for width in 1..=5 {
        let size = 1_u32 << width;
        for first in 0..size {
            for second in 0..size {
                for output in 0..size {
                    let values = Values {
                        inputs: [first, second, 0],
                        output,
                    };
                    assert_eq!(
                        holds(matrices, &values, width)?,
                        output == (first + second) % size
                    );
                    cases += 1;
                }
            }
        }
    }
    assert_eq!(cases, 37_448);
    Ok(())
}

fn check_full_addition(
    matrices: &MatrixViews<'_>,
    left: u32,
    right: u32,
) -> TestResult {
    let mut values = Values {
        inputs: [left, right, 0],
        output: left.wrapping_add(right),
    };
    assert!(holds(matrices, &values, 32)?);
    assert!(matrices.iter().all(|matrix| matrix.len() == 32));
    let recovered = left ^ right ^ values.output;
    let mut carry = 0_u32;
    for bit in 0..32 {
        assert_eq!((recovered >> bit) & 1, carry);
        let total = ((left >> bit) & 1) + ((right >> bit) & 1) + carry;
        assert_eq!((values.output >> bit) & 1, total & 1);
        carry = total >> 1;
    }
    let full_sum = u64::from(left) + u64::from(right);
    assert_eq!(u64::from(carry), full_sum >> 32);
    assert_eq!(u64::from(values.output), full_sum & u64::from(u32::MAX));
    for bit in 0..32 {
        values.output ^= 1 << bit;
        assert!(!holds(matrices, &values, 32)?);
        values.output ^= 1 << bit;
    }
    Ok(())
}

#[test]
fn emitted_addition_binds_carries_overflow_and_every_sum_bit() -> TestResult {
    let limits = component_limits();
    let mut budget = component_budget();
    let mut builder = Builder::new(&limits, &mut budget)?;
    let [left, right, _] = public_operands()?;
    builder.add(&left, &right)?;
    views(&builder).and_then(|matrices| check_addition_cases(&matrices))
}

fn check_addition_cases(matrices: &MatrixViews<'_>) -> TestResult {
    for (a, b) in [(0, 0), (u32::MAX, 1), (u32::MAX, u32::MAX)] {
        check_full_addition(matrices, a, b)?;
    }
    for bit in 1..32 {
        check_full_addition(matrices, (1 << bit) - 1, 1)?;
    }
    let mut state = 0x9e37_79b9_u32;
    for _ in 0..64 {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        check_full_addition(matrices, state, state.rotate_left(13))?;
    }
    Ok(())
}

fn boolean_truth_table(operation: BooleanOperation) -> TestResult {
    let limits = component_limits();
    let mut budget = component_budget();
    let mut builder = Builder::new(&limits, &mut budget)?;
    builder.boolean(operation, &public_operands()?)?;
    views(&builder)
        .and_then(|matrices| check_boolean_values(&matrices, operation))
}

fn check_boolean_values(
    matrices: &MatrixViews<'_>,
    operation: BooleanOperation,
) -> TestResult {
    for pattern in 0_u32..8 {
        let inputs = [pattern & 1, (pattern >> 1) & 1, (pattern >> 2) & 1];
        let expected = match operation {
            BooleanOperation::Choose => {
                if inputs[0] == 1 {
                    inputs[1]
                } else {
                    inputs[2]
                }
            }
            BooleanOperation::Majority => {
                u32::from(inputs.iter().sum::<u32>() >= 2)
            }
            BooleanOperation::Xor => inputs.iter().sum::<u32>() % 2,
        };
        for output in 0..=1 {
            assert_eq!(
                holds(matrices, &Values { inputs, output }, 32)?,
                output == expected
            );
        }
    }
    Ok(())
}

#[test]
fn choice_majority_and_xor_rows_match_independent_truth_tables() -> TestResult {
    for operation in [
        BooleanOperation::Choose,
        BooleanOperation::Majority,
        BooleanOperation::Xor,
    ] {
        boolean_truth_table(operation)?;
    }
    Ok(())
}

fn sigma_expected(kind: Sigma, input: u32) -> u32 {
    match kind {
        Sigma::Small0 => {
            input.rotate_right(7) ^ input.rotate_right(18) ^ (input >> 3)
        }
        Sigma::Small1 => {
            input.rotate_right(17) ^ input.rotate_right(19) ^ (input >> 10)
        }
        Sigma::Big0 => {
            input.rotate_right(2)
                ^ input.rotate_right(13)
                ^ input.rotate_right(22)
        }
        Sigma::Big1 => {
            input.rotate_right(6)
                ^ input.rotate_right(11)
                ^ input.rotate_right(25)
        }
    }
}

fn check_sigma(kind: Sigma) -> TestResult {
    let limits = component_limits();
    let mut budget = component_budget();
    let mut builder = Builder::new(&limits, &mut budget)?;
    builder.sigma(WordWires::public(0)?, kind)?;
    views(&builder).and_then(|matrices| check_sigma_values(&matrices, kind))
}

fn check_sigma_values(matrices: &MatrixViews<'_>, kind: Sigma) -> TestResult {
    for position in 0..32 {
        let input = 1_u32 << position;
        let mut values = Values {
            inputs: [input, 0, 0],
            output: sigma_expected(kind, input),
        };
        assert!(holds(matrices, &values, 32)?);
        values.output ^= 1 << position;
        assert!(!holds(matrices, &values, 32)?);
    }
    Ok(())
}

#[test]
fn sigma_rows_match_numeric_rotations_and_zero_filled_shifts() -> TestResult {
    for kind in [Sigma::Small0, Sigma::Small1, Sigma::Big0, Sigma::Big1] {
        check_sigma(kind)?;
    }
    Ok(())
}
