use b_spartan_core::{BinaryField128 as F, CodecBudget, CodecResource};
use p3_field::PrimeCharacteristicRing;

use crate::sumcheck::resources::{count, limit, size};
use crate::sumcheck::{SpartanError, SpartanPart, SpartanQuantity};

pub(super) fn work_bound(elements: usize) -> Result<usize, SpartanError> {
    size(1024 + 256 * elements as u128)
}

pub(super) fn bit_mle(
    bits: &[u8],
    point: &[F],
    budget: &mut CodecBudget,
) -> Result<F, SpartanError> {
    let kept = point.len().checked_sub(7).ok_or(SpartanError::Overflow)?;
    let elements = 1_usize
        .checked_shl(u32::try_from(kept).map_err(|_| SpartanError::Overflow)?)
        .ok_or(SpartanError::Overflow)?;
    count(bits.len(), size(elements as u128 * 16)?, SpartanPart::Table)?;
    let work = work_bound(elements)?;
    budget.charge(CodecResource::Work, work)?;
    let count = u64::try_from(elements).map_err(|_| SpartanError::Overflow)?;
    let mut table = budget.allocate::<F>(count, count)?;
    limit(
        table.capacity(),
        size(2 * elements as u128)?,
        SpartanQuantity::Capacity,
    )?;
    let weights: [F; 128] =
        core::array::from_fn(|index| boolean_weight(&point[kept..], index));
    for chunk in bits.as_chunks::<16>().0 {
        let value = weights.iter().enumerate().fold(
            F::ZERO,
            |sum, (index, &weight)| {
                if chunk[index / 8] & (1 << (index % 8)) == 0 {
                    sum
                } else {
                    sum + weight
                }
            },
        );
        table.push(value);
    }
    for &coordinate in &point[..kept] {
        let half = table.len() / 2;
        for index in 0..half {
            table[index] = (F::ONE + coordinate) * table[index]
                + coordinate * table[index + half];
        }
        table.truncate(half);
    }
    table.first().copied().ok_or(SpartanError::Overflow)
}

fn boolean_weight(point: &[F], index: usize) -> F {
    point
        .iter()
        .enumerate()
        .fold(F::ONE, |weight, (bit, &coordinate)| {
            weight
                * if index & (1 << (point.len() - bit - 1)) == 0 {
                    F::ONE + coordinate
                } else {
                    coordinate
                }
        })
}

#[cfg(test)]
mod tests {
    use b_spartan_core::{CodecLimits, TowerBytes};

    use super::*;

    fn budget() -> CodecBudget {
        CodecBudget::new(CodecLimits {
            bytes: 4096,
            allocation: 4096,
            work: 1 << 20,
        })
    }

    #[test]
    fn bit_and_point_orders_are_independent() -> Result<(), SpartanError> {
        for index in [0, 7, 8, 63, 64, 127, 128, 255] {
            let mut bits = [0; 32];
            bits[index / 8] = 1 << (index % 8);
            let mut point: [F; 8] = core::array::from_fn(|bit| {
                F::from_bool(index & (1 << (7 - bit)) != 0)
            });
            assert_eq!(bit_mle(&bits, &point, &mut budget())?, F::ONE);
            point[0] += F::ONE;
            assert_eq!(bit_mle(&bits, &point, &mut budget())?, F::ZERO);
        }
        Ok(())
    }

    #[test]
    fn constant_tables_hold_at_arbitrary_points() -> Result<(), SpartanError> {
        let point: [F; 8] = core::array::from_fn(|index| {
            TowerBytes::from((0x1234_u128 + index as u128).to_le_bytes()).into()
        });
        assert_eq!(bit_mle(&[0; 32], &point, &mut budget())?, F::ZERO);
        assert_eq!(bit_mle(&[255; 32], &point, &mut budget())?, F::ONE);
        Ok(())
    }
}
