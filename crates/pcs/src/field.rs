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
