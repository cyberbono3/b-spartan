use std::error::Error;

use b_spartan_core::TowerBytes;
use ligerito_binary_fields::BinaryFieldElement;
use p3_challenger::fs::TranscriptField;
use p3_field::Field;

use super::{BinaryElem128, BinaryField128, Ghash128, NativeValue, TowerLevel};

mod basis {
    include!("../../../core/tests/support/basis.rs");
}

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn native_values_match_every_frozen_tower_basis_vector() -> TestResult {
    for vector in basis::basis_vectors()? {
        let tower = BinaryField128::from_le_bytes(vector.tower);
        assert_eq!(tower.to_repr(), 1_u128 << vector.index);
        assert_eq!(tower.to_repr().to_be_bytes(), vector.typed);
        let native = BinaryElem128::from(NativeValue::from(tower));
        assert_eq!(native.poly().value().to_le_bytes(), vector.ghash);
        let expected_native =
            BinaryElem128::from_value(u128::from_le_bytes(vector.ghash));
        let recovered =
            BinaryField128::from(NativeValue::from(expected_native));
        assert_eq!(recovered, tower);
        assert_eq!(<[u8; 16]>::from(TowerBytes::from(recovered)), vector.tower);
        let mut typed = Vec::new();
        BinaryField128::encode(&tower, &mut typed);
        assert_eq!(typed, vector.typed);
        assert!(matches!(
            BinaryField128::decode(&vector.typed),
            Ok(decoded) if decoded == tower
        ));
    }
    Ok(())
}

#[test]
#[expect(clippy::unnecessary_wraps, reason = "Repository tests return Result.")]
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
        let native_left = BinaryElem128::from(NativeValue::from(tower_left));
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
#[expect(clippy::unnecessary_wraps, reason = "Repository tests return Result.")]
fn converted_native_products_match_fixed_polynomial_vectors() -> TestResult {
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
        let native_left = BinaryElem128::from(NativeValue::from(tower_left));
        let native_right = BinaryElem128::from(NativeValue::from(tower_right));
        assert_eq!(native_left.poly().value(), left);
        assert_eq!(native_right.poly().value(), right);
        assert_eq!(native_left.mul(&native_right).poly().value(), expected);
    }
    Ok(())
}

#[test]
#[expect(clippy::unnecessary_wraps, reason = "Repository tests return Result.")]
fn full_width_native_values_and_inverses_match_independent_vectors()
-> TestResult {
    let vectors = [
        (
            0x0123_4567_89ab_cdef_fedc_ba98_7654_3210,
            0x3daf_ebe4_3586_d072_ee84_e3cb_c38d_92b4,
            0xda0d_5c3d_68d5_c005_b2af_e886_8919_2b26,
        ),
        (
            0x8001_0203_0405_0607_0809_0a0b_0c0d_0e0f,
            0x327e_8bb4_3271_2304_80dc_6b13_85fc_df1d,
            0x968d_66b6_1b72_b58e_47a5_f8ad_e223_1164,
        ),
        (
            u128::MAX,
            0x3f0a_5247_b6c5_fcde_bb8a_0cea_0732_52b4,
            0x7e5f_11cd_179b_376b_9459_a53d_95f6_700d,
        ),
        (
            1 << 127,
            0x81bc_0812_fb2d_abfa_39e8_2eef_e29d_bfff,
            0x49f1_de70_5ee4_744e_e03f_4c05_1bc6_48ec,
        ),
    ];
    for (tower_bits, native_bits, inverse_bits) in vectors {
        let tower = BinaryField128::from_repr(tower_bits);
        let native = BinaryElem128::from(NativeValue::from(tower));
        assert_eq!(native.poly().value(), native_bits);
        assert_eq!(BinaryField128::from(NativeValue::from(native)), tower);
        assert_ne!(native, BinaryElem128::zero());
        let inverse = native.inv();
        assert_eq!(inverse.poly().value(), inverse_bits);
        assert_eq!(native.mul(&inverse), BinaryElem128::one());
        assert_eq!(
            tower * BinaryField128::from(NativeValue::from(inverse)),
            BinaryField128::from_repr(1)
        );
    }
    let zero = BinaryField128::from_repr(0);
    assert_eq!(
        BinaryElem128::from(NativeValue::from(zero)),
        BinaryElem128::zero()
    );
    assert_eq!(
        BinaryField128::from(NativeValue::from(BinaryElem128::zero())),
        zero
    );
    Ok(())
}

#[test]
#[expect(clippy::unnecessary_wraps, reason = "Repository tests return Result.")]
fn native_inverse_edges_match_polynomial_vectors() -> TestResult {
    let vectors = [
        (1, 1),
        (2, 0x8000_0000_0000_0000_0000_0000_0000_0043),
        (1 << 127, 0xb604_395d_27ef_1a8b_6043_95d2_7ef1_a8ee),
        (u128::MAX, 0xfe08_629e_8e4b_766a_fc10_c53d_1c96_eca8),
    ];
    for (value, expected) in vectors {
        let native = BinaryElem128::from_value(value);
        assert_ne!(native, BinaryElem128::zero());
        assert_eq!(native.inv().poly().value(), expected);
        assert_eq!(
            native.mul(&BinaryElem128::from_value(expected)),
            BinaryElem128::one()
        );
        let tower = BinaryField128::from(NativeValue::from(native));
        let inverse = BinaryField128::from(NativeValue::from(
            BinaryElem128::from_value(expected),
        ));
        assert_eq!(tower * inverse, BinaryField128::from_repr(1));
        assert_eq!(BinaryElem128::from(NativeValue::from(tower)), native);
    }
    Ok(())
}

#[test]
fn native_interpolation_nodes_preserve_tower_selection() -> TestResult {
    let expected = [
        0,
        1,
        0x295a_c0b1_f473_1af9_676a_ac9f_a4b2_0b08,
        0x295a_c0b1_f473_1af9_676a_ac9f_a4b2_0b09,
    ];
    for (index, expected) in expected.into_iter().enumerate() {
        let tower = BinaryField128::interpolation_node(index);
        assert_eq!(tower.to_repr(), u128::try_from(index)?);
        let native = BinaryElem128::from(NativeValue::from(tower));
        assert_eq!(native.poly().value(), expected);
    }
    let third = BinaryElem128::from(NativeValue::from(
        BinaryField128::interpolation_node(2),
    ));
    assert_ne!(third, BinaryElem128::from_value(2));
    assert_ne!(third, BinaryElem128::one().add(&BinaryElem128::one()));
    Ok(())
}
