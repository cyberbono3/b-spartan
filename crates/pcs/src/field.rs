use b_spartan_core::BinaryField128;
use ligerito_binary_fields::{BinaryElem128, BinaryFieldElement};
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

impl From<BinaryElem128> for NativeValue {
    fn from(value: BinaryElem128) -> Self {
        Self(value)
    }
}

impl From<NativeValue> for BinaryField128 {
    fn from(value: NativeValue) -> Self {
        Ghash128::from_repr(value.0.poly().value()).into()
    }
}
