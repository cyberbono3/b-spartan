use super::{DIMENSIONS, FixtureError};
use b_spartan_core::{
    CodecBudget, CodecLimits, LayoutLimits, OriginalDimensions, PackedShape,
};
use b_spartan_pcs::{
    CommitmentLimits, GeometryLimits, OpeningLimits, TranscriptLimits,
};

const VALUES: [[usize; 15]; 6] = [
    [
        1, 1, 4, 2, 352, 13, 21_054_744, 20_972_440, 4_656_645, 330, 26_096, 0,
        464, 291_988, 9_315_884,
    ],
    [
        2, 1, 8, 3, 704, 27, 21_058_896, 20_972_896, 4_736_901, 346, 26_192, 0,
        512, 300_404, 9_477_038,
    ],
    [
        256, 1, 1024, 10, 90_112, 3583, 21_928_136, 21_082_792, 10_238_117,
        4136, 38_720, 0, 8752, 1_976_180, 20_628_522,
    ],
    [
        512,
        2,
        1024,
        10,
        270_688,
        11_044,
        23_838_856,
        21_692_392,
        1_976_898_927,
        2088,
        33_920,
        8197,
        243_920,
        6_994_908,
        3_941_507_714,
    ],
    [
        65_536,
        256,
        1024,
        10,
        6_123_184,
        376_825,
        42_339_464,
        31_187_576,
        5_791_245_839,
        2088,
        35_264,
        8204,
        895_056,
        58_984_092,
        8_765_771_817,
    ],
    [
        131_072,
        256,
        2048,
        11,
        11_497_136,
        709_305,
        53_489_968,
        37_606_032,
        10_120_902_831,
        4136,
        41_456,
        8204,
        909_408,
        92_611_484,
        14_264_743_721,
    ],
];

pub(super) struct Caps {
    values: [usize; 15],
}

impl Caps {
    pub(super) fn new(n: usize) -> Result<Self, FixtureError> {
        let index = DIMENSIONS
            .iter()
            .position(|&dimension| dimension == n)
            .ok_or(FixtureError::Record { line: 0 })?;
        Ok(Self {
            values: VALUES[index],
        })
    }

    pub(super) fn opening(&self) -> OpeningLimits {
        let v = self.values;
        OpeningLimits {
            commitment: CommitmentLimits {
                geometry: GeometryLimits {
                    max_packed_elements: v[0],
                    max_row_width: v[1],
                    max_encoded_rows: v[2],
                    max_tree_depth: v[3],
                    max_allocation_bytes: v[4],
                    max_work_units: v[5],
                },
                max_peak_bytes: v[6],
                max_retained_bytes: v[7],
                max_work_units: v[8],
            },
            transcript: TranscriptLimits {
                max_frame_bytes: v[9],
                max_buffer_bytes: v[10],
                max_draws: v[11],
            },
        }
    }

    pub(super) fn budget(
        &self,
        extra_wire: usize,
    ) -> Result<CodecBudget, FixtureError> {
        Ok(CodecBudget::new(CodecLimits {
            bytes: self.values[12]
                .checked_add(extra_wire)
                .ok_or(FixtureError::Overflow)?,
            allocation: self.values[13],
            work: self.values[14],
        }))
    }

    pub(super) fn shape(
        &self,
    ) -> Result<PackedShape, b_spartan_core::LayoutError> {
        let elements = self.values[0];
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
