use super::{
    DIMENSIONS, FixtureError,
    fixture_data::{FIXTURE_CAPS, FixtureCaps},
};
use b_spartan_core::{
    CodecBudget, CodecLimits, LayoutLimits, OriginalDimensions, PackedShape,
};
use b_spartan_pcs::OpeningLimits;

pub(super) struct Caps {
    data: &'static FixtureCaps,
}

impl Caps {
    pub(super) fn new(n: usize) -> Result<Self, FixtureError> {
        let index = DIMENSIONS
            .iter()
            .position(|&dimension| dimension == n)
            .ok_or(FixtureError::Record { line: 0 })?;
        Ok(Self {
            data: &FIXTURE_CAPS[index],
        })
    }

    pub(super) fn opening(&self) -> &OpeningLimits {
        &self.data.opening
    }

    pub(super) fn budget(
        &self,
        extra_wire: usize,
    ) -> Result<CodecBudget, FixtureError> {
        Ok(CodecBudget::new(CodecLimits {
            bytes: self
                .data
                .codec
                .bytes
                .checked_add(extra_wire)
                .ok_or(FixtureError::Overflow)?,
            allocation: self.data.codec.allocation,
            work: self.data.codec.work,
        }))
    }

    pub(super) fn shape(
        &self,
    ) -> Result<PackedShape, b_spartan_core::LayoutError> {
        let elements =
            self.data.opening.commitment.geometry.max_packed_elements;
        PackedShape::new(
            OriginalDimensions {
                batch_size: elements,
                rows: 1,
                public_bits: 0,
                private_bits: 0,
            },
            &LayoutLimits {
                max_batch_size: elements,
                max_rows: 1,
                max_input_wires: 1,
                max_public_bits: 0,
                max_private_bits: 0,
                max_table_elements: elements * 256,
                max_table_bytes: elements * 4096,
            },
        )
    }
}
