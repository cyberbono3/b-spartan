use b_spartan_core::{BinaryField128, TowerBytes};
use sha2::{Digest, Sha256};

use super::{
    GeneratorError,
    error::OracleCheckpoint,
    model::{Case, Mode, SEED, parse_hex},
};

const BASIS: &str =
    include_str!("../../../core/tests/fixtures/tower-ghash-v1.tsv");

pub(crate) struct FieldMap {
    images: [u128; 128],
    pivots: [u128; 128],
    coefficients: [u128; 128],
}

impl FieldMap {
    pub(crate) fn new() -> Result<Self, GeneratorError> {
        let mut map = Self {
            images: [0; 128],
            pivots: [0; 128],
            coefficients: [0; 128],
        };
        let mut lines = BASIS.lines();
        if lines.next()
            != Some("tower-ghash-v1\tindex,tower_le,p3_typed_be,ghash_le")
        {
            return Err(GeneratorError::Oracle {
                checkpoint: OracleCheckpoint::Basis,
            });
        }
        for index in 0..128 {
            let fields: Vec<_> = lines
                .next()
                .ok_or(GeneratorError::Oracle {
                    checkpoint: OracleCheckpoint::Basis,
                })?
                .split('\t')
                .collect();
            if fields.len() != 4 || fields[0] != index.to_string() {
                return Err(GeneratorError::Oracle {
                    checkpoint: OracleCheckpoint::Basis,
                });
            }
            if u128::from_le_bytes(parse_hex(fields[1])?) != 1_u128 << index
                || u128::from_be_bytes(parse_hex(fields[2])?) != 1_u128 << index
            {
                return Err(GeneratorError::Oracle {
                    checkpoint: OracleCheckpoint::Basis,
                });
            }
            map.images[index] = u128::from_le_bytes(parse_hex(fields[3])?);
            map.insert(map.images[index], 1_u128 << index)?;
        }
        if lines.next().is_some() {
            return Err(GeneratorError::Oracle {
                checkpoint: OracleCheckpoint::Basis,
            });
        }
        Ok(map)
    }

    fn insert(
        &mut self,
        mut image: u128,
        mut coefficient: u128,
    ) -> Result<(), GeneratorError> {
        while image != 0 {
            let bit = 127 - image.leading_zeros() as usize;
            if self.pivots[bit] == 0 {
                self.pivots[bit] = image;
                self.coefficients[bit] = coefficient;
                return Ok(());
            }
            image ^= self.pivots[bit];
            coefficient ^= self.coefficients[bit];
        }
        Err(GeneratorError::Oracle {
            checkpoint: OracleCheckpoint::Basis,
        })
    }

    pub(crate) fn tower(
        &self,
        mut polynomial: u128,
    ) -> Result<[u8; 16], GeneratorError> {
        let mut bits = 0;
        while polynomial != 0 {
            let bit = 127 - polynomial.leading_zeros() as usize;
            if self.pivots[bit] == 0 {
                return Err(GeneratorError::Oracle {
                    checkpoint: OracleCheckpoint::Basis,
                });
            }
            polynomial ^= self.pivots[bit];
            bits ^= self.coefficients[bit];
        }
        Ok(bits.to_le_bytes())
    }

    pub(crate) fn polynomial(&self, tower: [u8; 16]) -> u128 {
        let bits = u128::from_le_bytes(tower);
        self.images
            .iter()
            .enumerate()
            .fold(0, |value, (bit, image)| {
                value ^ (image * ((bits >> bit) & 1))
            })
    }
}

pub(crate) struct Arithmetic {
    remaining: usize,
    used: usize,
}

impl Arithmetic {
    pub(crate) const fn new(work: usize) -> Self {
        Self {
            remaining: work,
            used: 0,
        }
    }
    pub(crate) const fn used(&self) -> usize {
        self.used
    }

    pub(crate) fn mul(
        &mut self,
        mut left: u128,
        mut right: u128,
    ) -> Result<u128, GeneratorError> {
        self.remaining = self
            .remaining
            .checked_sub(128)
            .ok_or(GeneratorError::OracleWork)?;
        self.used =
            self.used.checked_add(128).ok_or(GeneratorError::Overflow)?;
        let mut product = 0;
        for _ in 0..128 {
            product ^= left * (right & 1);
            let carry = left >> 127;
            left = (left << 1) ^ (0x87 * carry);
            right >>= 1;
        }
        Ok(product)
    }
}

pub(crate) struct FactoredTable {
    coefficient: u128,
    factors: Vec<u128>,
    unit: bool,
}

impl FactoredTable {
    pub(crate) fn new(case: Case) -> Self {
        let n = case.variables();
        let mode = case.mode();
        let factor = |index: u128| {
            let bits = SEED
                ^ u128::from(n)
                ^ (u128::from(mode.code()) << 96)
                ^ index.wrapping_mul(0x9e37_79b9_7f4a_7c15_d1b5_4a32_d192_ed03);
            (1 << 127) | (bits & ((1 << 127) - 1))
        };
        Self {
            coefficient: if mode == Mode::BoundaryUnit {
                0x87 << 112
            } else {
                factor(0)
            },
            factors: (1..=n).map(|index| factor(u128::from(index))).collect(),
            unit: mode == Mode::BoundaryUnit,
        }
    }

    pub(crate) fn materialize(
        &self,
        arithmetic: &mut Arithmetic,
    ) -> Result<Vec<u128>, GeneratorError> {
        let count = 1_usize
            .checked_shl(
                u32::try_from(self.factors.len())
                    .map_err(|_| GeneratorError::Overflow)?,
            )
            .ok_or(GeneratorError::Overflow)?;
        if count > 131_072 {
            return Err(GeneratorError::OracleMemory);
        }
        let mut table = Vec::new();
        table.try_reserve_exact(count)?;
        if table.capacity() > count * 2 {
            return Err(GeneratorError::OracleMemory);
        }
        table.resize(count, 0);
        if self.unit {
            table[count - 1] = self.coefficient;
        } else {
            table[0] = self.coefficient;
            for index in 1..count {
                let bit = index.trailing_zeros() as usize;
                table[index] = arithmetic
                    .mul(table[index & (index - 1)], self.factors[bit])?;
            }
        }
        Ok(table)
    }

    pub(crate) fn point(case: Case) -> Vec<u128> {
        (0..case.variables())
            .map(|j| match case.mode() {
                Mode::FullField => (1 << 127) ^ (SEED + u128::from(j)),
                Mode::MixedZeroOne => u128::from((case.variables() + j) % 2),
                Mode::BoundaryUnit => u128::from(2 + j % 3),
            })
            .collect()
    }

    pub(crate) fn evaluate(
        &self,
        point: &[u128],
        arithmetic: &mut Arithmetic,
    ) -> Result<u128, GeneratorError> {
        if point.len() != self.factors.len() {
            return Err(GeneratorError::Oracle {
                checkpoint: OracleCheckpoint::Evaluation,
            });
        }
        let mut claim = self.coefficient;
        for (&z, &factor) in point.iter().rev().zip(&self.factors) {
            let weight = if self.unit {
                z
            } else {
                1 ^ z ^ arithmetic.mul(z, factor)?
            };
            claim = arithmetic.mul(claim, weight)?;
        }
        Ok(claim)
    }

    pub(crate) fn fold(
        &mut self,
        challenges: &[u128],
        arithmetic: &mut Arithmetic,
    ) -> Result<(), GeneratorError> {
        if challenges.len() > self.factors.len() {
            return Err(GeneratorError::Oracle {
                checkpoint: OracleCheckpoint::Terminal,
            });
        }
        for (&r, &factor) in challenges.iter().zip(&self.factors) {
            let weight = if self.unit {
                r
            } else {
                1 ^ r ^ arithmetic.mul(r, factor)?
            };
            self.coefficient = arithmetic.mul(self.coefficient, weight)?;
        }
        self.factors.drain(..challenges.len());
        Ok(())
    }

    pub(crate) fn root(
        &self,
        columns: usize,
        arithmetic: &mut Arithmetic,
    ) -> Result<[u8; 32], GeneratorError> {
        self.root_delta(columns, 0, arithmetic)
    }

    pub(crate) fn changed_direct_root(
        &self,
        arithmetic: &mut Arithmetic,
    ) -> Result<[u8; 32], GeneratorError> {
        if self.factors.len() > 8 {
            return Err(GeneratorError::OracleMemory);
        }
        self.root_delta(1, 1, arithmetic)
    }

    fn root_delta(
        &self,
        columns: usize,
        constant_delta: u128,
        arithmetic: &mut Arithmetic,
    ) -> Result<[u8; 32], GeneratorError> {
        let size = 1_usize << self.factors.len();
        if !columns.is_power_of_two() || columns > size || columns > 256 {
            return Err(GeneratorError::Oracle {
                checkpoint: OracleCheckpoint::Root,
            });
        }
        let rows = size / columns;
        let encoded = rows.checked_mul(4).ok_or(GeneratorError::Overflow)?;
        if encoded > 2048 {
            return Err(GeneratorError::OracleMemory);
        }
        let mut leaves = Vec::new();
        leaves.try_reserve_exact(encoded)?;
        if leaves.capacity() > encoded * 2 {
            return Err(GeneratorError::OracleMemory);
        }
        for query in 0..encoded {
            let mut row = self.row(columns, query, arithmetic)?;
            row[0] ^= constant_delta;
            let live = leaves
                .capacity()
                .checked_mul(32)
                .and_then(|bytes| {
                    row.capacity()
                        .checked_mul(16)
                        .and_then(|row_bytes| bytes.checked_add(row_bytes))
                })
                .ok_or(GeneratorError::Overflow)?;
            if live > 16 << 20 {
                return Err(GeneratorError::OracleMemory);
            }
            let mut prehash = Sha256::new();
            prehash.update(
                u32::try_from(columns)
                    .map_err(|_| GeneratorError::Overflow)?
                    .to_le_bytes(),
            );
            for value in row {
                prehash.update(value.to_le_bytes());
            }
            leaves.push(*blake3::hash(&prehash.finalize()).as_bytes());
        }
        while leaves.len() > 1 {
            for index in 0..leaves.len() / 2 {
                let mut bytes = [0; 64];
                bytes[..32].copy_from_slice(&leaves[2 * index]);
                bytes[32..].copy_from_slice(&leaves[2 * index + 1]);
                leaves[index] = *blake3::hash(&bytes).as_bytes();
            }
            leaves.truncate(leaves.len() / 2);
        }
        leaves.first().copied().ok_or(GeneratorError::Oracle {
            checkpoint: OracleCheckpoint::Root,
        })
    }

    pub(crate) fn row(
        &self,
        columns: usize,
        query: usize,
        arithmetic: &mut Arithmetic,
    ) -> Result<Vec<u128>, GeneratorError> {
        if !columns.is_power_of_two()
            || columns > 256
            || columns > 1 << self.factors.len()
            || query >= 4 * ((1 << self.factors.len()) / columns)
        {
            return Err(GeneratorError::OracleMemory);
        }
        let c = columns.ilog2() as usize;
        let mut coefficient = self.coefficient;
        for h in 0..self.factors.len() - c {
            let mut subspace = 1;
            for u in 0..1_usize << h {
                subspace =
                    arithmetic.mul(subspace, query as u128 ^ u as u128)?;
            }
            let weight = if self.unit {
                subspace
            } else {
                1 ^ arithmetic.mul(self.factors[c + h], subspace)?
            };
            coefficient = arithmetic.mul(coefficient, weight)?;
        }
        let mut result = Vec::new();
        result.try_reserve_exact(columns)?;
        if result.capacity() > columns * 2 {
            return Err(GeneratorError::OracleMemory);
        }
        result.resize(columns, 0);
        if self.unit {
            result[columns - 1] = coefficient;
        } else {
            result[0] = coefficient;
            for index in 1..columns {
                result[index] = arithmetic.mul(
                    result[index & (index - 1)],
                    self.factors[index.trailing_zeros() as usize],
                )?;
            }
        }
        Ok(result)
    }
}

pub(crate) fn mle(
    mut table: Vec<u128>,
    point: &[u128],
    arithmetic: &mut Arithmetic,
) -> Result<u128, GeneratorError> {
    if table.len()
        != 1_usize
            .checked_shl(
                u32::try_from(point.len())
                    .map_err(|_| GeneratorError::Overflow)?,
            )
            .ok_or(GeneratorError::Overflow)?
    {
        return Err(GeneratorError::Oracle {
            checkpoint: OracleCheckpoint::Evaluation,
        });
    }
    for &z in point {
        let half = table.len() / 2;
        for index in 0..half {
            table[index] ^=
                arithmetic.mul(z, table[index] ^ table[index + half])?;
        }
        table.truncate(half);
    }
    table.first().copied().ok_or(GeneratorError::Oracle {
        checkpoint: OracleCheckpoint::Evaluation,
    })
}

pub(crate) fn public_fields(
    values: &[u128],
    map: &FieldMap,
) -> Result<Vec<BinaryField128>, GeneratorError> {
    if values.len() > 131_072 {
        return Err(GeneratorError::OracleMemory);
    }
    let mut fields = Vec::new();
    fields.try_reserve_exact(values.len())?;
    if fields.capacity() > values.len() * 2 {
        return Err(GeneratorError::OracleMemory);
    }
    for &value in values {
        fields.push(BinaryField128::from(TowerBytes::from(map.tower(value)?)));
    }
    Ok(fields)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn field_map_and_multiplication_have_independent_controls()
    -> Result<(), GeneratorError> {
        let map = FieldMap::new()?;
        let mut arithmetic = Arithmetic::new(131_072);
        for bit in 0..128 {
            let tower = (1_u128 << bit).to_le_bytes();
            assert_eq!(map.tower(map.polynomial(tower))?, tower);
        }
        assert_eq!(arithmetic.mul(1 << 127, 2)?, 0x87);
        assert_eq!(arithmetic.mul(u128::MAX, 2)?, u128::MAX ^ 0x86);
        assert!(matches!(
            Arithmetic::new(127).mul(1, 1),
            Err(GeneratorError::OracleWork)
        ));
        Ok(())
    }

    #[test]
    fn factored_and_halving_claims_agree_at_boundaries()
    -> Result<(), GeneratorError> {
        let mut arithmetic = Arithmetic::new(8_000_000);
        for n in [0, 1, 8] {
            for mode in Mode::ALL {
                let case = Case::new(n, mode)?;
                let table = FactoredTable::new(case);
                let point = FactoredTable::point(case);
                assert_eq!(
                    mle(
                        table.materialize(&mut arithmetic)?,
                        &point,
                        &mut arithmetic
                    )?,
                    table.evaluate(&point, &mut arithmetic)?
                );
            }
        }
        Ok(())
    }

    #[test]
    fn scalar_roots_match_inherited_literals() -> Result<(), GeneratorError> {
        let mut arithmetic = Arithmetic::new(100_000);
        for (value, root) in [
            (
                0,
                "e10da0176e8567b71f25615b3120e060ad8fb08d61837b4fe3f27f5dd20f2e2f",
            ),
            (
                1,
                "93f4130a14e9762ecaeb1383dbb57d8f687888e36ad7cd35f4b9d8805d21bbab",
            ),
            (
                0x8001_0203_0405_0607_0809_0a0b_0c0d_0e0f,
                "e0b6e112a854e062e8c66371d29a58a09d5073893379078eaca96d6c07eac8da",
            ),
        ] {
            let table = FactoredTable {
                coefficient: value,
                factors: Vec::new(),
                unit: false,
            };
            assert_eq!(table.root(1, &mut arithmetic)?, parse_hex::<32>(root)?);
        }
        Ok(())
    }

    #[test]
    fn direct_constant_delta_matches_an_independent_scalar_root()
    -> Result<(), GeneratorError> {
        let zero = FactoredTable {
            coefficient: 0,
            factors: Vec::new(),
            unit: false,
        };
        assert_eq!(
            zero.changed_direct_root(&mut Arithmetic::new(10_000))?,
            parse_hex::<32>(
                "93f4130a14e9762ecaeb1383dbb57d8f687888e36ad7cd35f4b9d8805d21bbab"
            )?
        );
        assert!(matches!(
            FactoredTable::new(Case::new(9, Mode::FullField)?)
                .changed_direct_root(&mut Arithmetic::new(10_000)),
            Err(GeneratorError::OracleMemory)
        ));
        Ok(())
    }
}
