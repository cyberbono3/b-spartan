use p3_multilinear_util::point::PointView;
use thiserror::Error;

use crate::{BinaryField128, PackedShape};

/// An MSB-order, full-field packed evaluation claim borrowing its coordinates.
pub struct PackedClaim<'a> {
    point: PointView<'a, BinaryField128>,
    value: BinaryField128,
}

/// A point whose length differs from the trusted packed dimension.
#[derive(Debug, Error, PartialEq)]
pub enum ClaimError {
    #[error("packed point has {actual} coordinates; expected {expected}")]
    PointLength { expected: u32, actual: usize },
}

impl<'a> PackedClaim<'a> {
    #[expect(
        clippy::missing_errors_doc,
        reason = "Error contracts are in crates/core/README.md per the comment policy."
    )]
    pub fn new(
        point: PointView<'a, BinaryField128>,
        value: BinaryField128,
        shape: &PackedShape,
    ) -> Result<Self, ClaimError> {
        let expected = shape.dimensions().n_p;
        let actual = point.num_variables();
        if u32::try_from(actual) != Ok(expected) {
            return Err(ClaimError::PointLength { expected, actual });
        }
        Ok(Self { point, value })
    }

    pub const fn point(&self) -> PointView<'a, BinaryField128> {
        self.point
    }

    pub const fn value(&self) -> BinaryField128 {
        self.value
    }
}
