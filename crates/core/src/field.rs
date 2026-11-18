pub use p3_binary_field::BinaryField128;
use p3_binary_field::TowerLevel;

/// Exactly 16 little-endian bytes in the public binary tower basis.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TowerBytes([u8; 16]);

impl From<[u8; 16]> for TowerBytes {
    fn from(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
}

impl From<TowerBytes> for [u8; 16] {
    fn from(bytes: TowerBytes) -> Self {
        bytes.0
    }
}

impl From<BinaryField128> for TowerBytes {
    fn from(value: BinaryField128) -> Self {
        Self(value.to_repr().to_le_bytes())
    }
}

impl From<TowerBytes> for BinaryField128 {
    fn from(bytes: TowerBytes) -> Self {
        Self::from_le_bytes(bytes.0)
    }
}
