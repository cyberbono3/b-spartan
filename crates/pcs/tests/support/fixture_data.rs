use b_spartan_core::CodecLimits;
use b_spartan_pcs::{
    CommitmentLimits, GeometryLimits, OpeningLimits, TranscriptLimits,
};

pub(crate) struct FixtureCaps {
    pub(crate) opening: OpeningLimits,
    pub(crate) codec: CodecLimits,
}

pub(crate) static FIXTURE_CAPS: [FixtureCaps; 6] = [
    FixtureCaps {
        opening: OpeningLimits {
            commitment: CommitmentLimits {
                geometry: GeometryLimits {
                    max_packed_elements: 1,
                    max_row_width: 1,
                    max_encoded_rows: 4,
                    max_tree_depth: 2,
                    max_allocation_bytes: 352,
                    max_work_units: 13,
                },
                max_peak_bytes: 21_054_744,
                max_retained_bytes: 20_972_440,
                max_work_units: 4_656_645,
            },
            transcript: TranscriptLimits {
                max_frame_bytes: 330,
                max_buffer_bytes: 26_096,
                max_draws: 0,
            },
        },
        codec: CodecLimits {
            bytes: 464,
            allocation: 291_988,
            work: 9_315_884,
        },
    },
    FixtureCaps {
        opening: OpeningLimits {
            commitment: CommitmentLimits {
                geometry: GeometryLimits {
                    max_packed_elements: 2,
                    max_row_width: 1,
                    max_encoded_rows: 8,
                    max_tree_depth: 3,
                    max_allocation_bytes: 704,
                    max_work_units: 27,
                },
                max_peak_bytes: 21_058_896,
                max_retained_bytes: 20_972_896,
                max_work_units: 4_736_901,
            },
            transcript: TranscriptLimits {
                max_frame_bytes: 346,
                max_buffer_bytes: 26_192,
                max_draws: 0,
            },
        },
        codec: CodecLimits {
            bytes: 512,
            allocation: 300_404,
            work: 9_477_038,
        },
    },
    FixtureCaps {
        opening: OpeningLimits {
            commitment: CommitmentLimits {
                geometry: GeometryLimits {
                    max_packed_elements: 256,
                    max_row_width: 1,
                    max_encoded_rows: 1_024,
                    max_tree_depth: 10,
                    max_allocation_bytes: 90_112,
                    max_work_units: 3_583,
                },
                max_peak_bytes: 21_928_136,
                max_retained_bytes: 21_082_792,
                max_work_units: 10_238_117,
            },
            transcript: TranscriptLimits {
                max_frame_bytes: 4_136,
                max_buffer_bytes: 38_720,
                max_draws: 0,
            },
        },
        codec: CodecLimits {
            bytes: 8_752,
            allocation: 1_976_180,
            work: 20_628_522,
        },
    },
    FixtureCaps {
        opening: OpeningLimits {
            commitment: CommitmentLimits {
                geometry: GeometryLimits {
                    max_packed_elements: 512,
                    max_row_width: 2,
                    max_encoded_rows: 1_024,
                    max_tree_depth: 10,
                    max_allocation_bytes: 270_688,
                    max_work_units: 11_044,
                },
                max_peak_bytes: 23_838_856,
                max_retained_bytes: 21_692_392,
                max_work_units: 1_976_898_927,
            },
            transcript: TranscriptLimits {
                max_frame_bytes: 2_088,
                max_buffer_bytes: 33_920,
                max_draws: 8_197,
            },
        },
        codec: CodecLimits {
            bytes: 243_920,
            allocation: 6_994_908,
            work: 3_941_507_714,
        },
    },
    FixtureCaps {
        opening: OpeningLimits {
            commitment: CommitmentLimits {
                geometry: GeometryLimits {
                    max_packed_elements: 65_536,
                    max_row_width: 256,
                    max_encoded_rows: 1_024,
                    max_tree_depth: 10,
                    max_allocation_bytes: 6_123_184,
                    max_work_units: 376_825,
                },
                max_peak_bytes: 42_339_464,
                max_retained_bytes: 31_187_576,
                max_work_units: 5_791_245_839,
            },
            transcript: TranscriptLimits {
                max_frame_bytes: 2_088,
                max_buffer_bytes: 35_264,
                max_draws: 8_204,
            },
        },
        codec: CodecLimits {
            bytes: 895_056,
            allocation: 58_984_092,
            work: 8_765_771_817,
        },
    },
    FixtureCaps {
        opening: OpeningLimits {
            commitment: CommitmentLimits {
                geometry: GeometryLimits {
                    max_packed_elements: 131_072,
                    max_row_width: 256,
                    max_encoded_rows: 2_048,
                    max_tree_depth: 11,
                    max_allocation_bytes: 11_497_136,
                    max_work_units: 709_305,
                },
                max_peak_bytes: 53_489_968,
                max_retained_bytes: 37_606_032,
                max_work_units: 10_120_902_831,
            },
            transcript: TranscriptLimits {
                max_frame_bytes: 4_136,
                max_buffer_bytes: 41_456,
                max_draws: 8_204,
            },
        },
        codec: CodecLimits {
            bytes: 909_408,
            allocation: 92_611_484,
            work: 14_264_743_721,
        },
    },
];
