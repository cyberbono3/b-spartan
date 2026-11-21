use b_spartan_core::BinaryField128;
use ligerito_binary_fields::BinaryElem128;
use p3_binary_field::{Ghash128, TowerLevel};

pub(crate) struct NativeValue(BinaryElem128);

impl From<BinaryField128> for NativeValue {
    fn from(value: BinaryField128) -> Self {
        Self(BinaryElem128::from_value(Ghash128::from(value).to_repr()))
    }
}

impl From<NativeValue> for BinaryElem128 {
    fn from(value: NativeValue) -> Self {
        value.0
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use ligerito_binary_fields::BinaryFieldElement;

    use super::{
        BinaryElem128, BinaryField128, Ghash128, NativeValue, TowerLevel,
    };

    type TestResult = Result<(), Box<dyn Error>>;

    const BASIS_FIXTURE: &str =
        include_str!("../../core/tests/fixtures/tower-ghash-v1.tsv");

    #[test]
    fn native_values_match_every_frozen_tower_basis_vector() -> TestResult {
        assert!(BASIS_FIXTURE.len() <= 16 * 1024);
        let mut lines = BASIS_FIXTURE.lines();
        assert_eq!(
            lines.next(),
            Some("tower-ghash-v1\tindex,tower_le,p3_typed_be,ghash_le")
        );
        assert_eq!(lines.clone().count(), 128);
        for (index, line) in lines.enumerate() {
            assert_eq!(line.split('\t').count(), 4);
            let mut columns = [""; 4];
            for (column, value) in columns.iter_mut().zip(line.split('\t')) {
                *column = value;
            }
            assert_eq!(columns[0].parse::<usize>()?, index);
            let tower_bytes =
                u128::from_str_radix(columns[1], 16)?.to_be_bytes();
            let native_bytes =
                u128::from_str_radix(columns[3], 16)?.to_be_bytes();
            let tower = BinaryField128::from_le_bytes(tower_bytes);
            assert_eq!(tower.to_repr(), 1_u128 << index);
            let native = BinaryElem128::from(NativeValue::from(tower));
            assert_eq!(native.poly().value().to_le_bytes(), native_bytes);
        }
        Ok(())
    }

    #[test]
    #[expect(
        clippy::unnecessary_wraps,
        reason = "Repository tests return Result."
    )]
    fn full_width_tower_patterns_preserve_native_arithmetic() -> TestResult {
        let patterns = [
            0,
            1,
            2,
            0x80,
            0x100,
            1 << 63,
            1 << 64,
            1 << 127,
            u128::MAX,
            0x0123_4567_89ab_cdef_fedc_ba98_7654_3210,
            0x8001_0203_0405_0607_0809_0a0b_0c0d_0e0f,
        ];
        for left in patterns {
            let tower_left = BinaryField128::from_repr(left);
            let native_left =
                BinaryElem128::from(NativeValue::from(tower_left));
            assert_eq!(
                native_left.poly().value(),
                Ghash128::from(tower_left).to_repr()
            );
            for right in patterns {
                let tower_right = BinaryField128::from_repr(right);
                let native_right =
                    BinaryElem128::from(NativeValue::from(tower_right));
                assert_eq!(
                    native_left.add(&native_right),
                    BinaryElem128::from(NativeValue::from(
                        tower_left + tower_right
                    ))
                );
                assert_eq!(
                    native_left.mul(&native_right),
                    BinaryElem128::from(NativeValue::from(
                        tower_left * tower_right
                    ))
                );
            }
        }
        Ok(())
    }

    #[test]
    #[expect(
        clippy::unnecessary_wraps,
        reason = "Repository tests return Result."
    )]
    fn converted_native_products_match_fixed_polynomial_vectors() -> TestResult
    {
        let products = [
            (0, u128::MAX, 0),
            (1, u128::MAX, u128::MAX),
            (1 << 127, 2, 0x87),
            (u128::MAX, 2, u128::MAX ^ 0x86),
            (
                0x1234_5678_9abc_def0_fedc_ba98_7654_3210,
                0xfedc_ba98_7654_3210_0123_4567_89ab_cdef,
                0x3a2c_0e48_9187_a7d2_7da6_f2f7_38e3_b409,
            ),
        ];
        for (left, right, expected) in products {
            let tower_left = BinaryField128::from(Ghash128::from_repr(left));
            let tower_right = BinaryField128::from(Ghash128::from_repr(right));
            let native_left =
                BinaryElem128::from(NativeValue::from(tower_left));
            let native_right =
                BinaryElem128::from(NativeValue::from(tower_right));
            assert_eq!(native_left.poly().value(), left);
            assert_eq!(native_right.poly().value(), right);
            assert_eq!(native_left.mul(&native_right).poly().value(), expected);
        }
        Ok(())
    }
}
