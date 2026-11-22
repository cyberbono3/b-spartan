use b_spartan_core::{
    CodecBudget, CodecLimits, LayoutLimits, OriginalDimensions, PackedShape,
};
use b_spartan_pcs::{
    CandidateGeometry, CommitmentLimits, GeometryLimits, OpeningLimits,
    TranscriptLimits,
};

use super::{
    GeneratorError,
    input::{Input, Records},
    model::{Case, decimal},
};

const VALUES: [[usize; 19]; 6] = [
    [
        1, 1, 4, 2, 352, 13, 21_054_744, 20_972_440, 4_656_645, 330, 26_096, 0,
        464, 291_988, 9_315_884, 20_971_520, 16_777_216, 13_599_744, 3_600_000,
    ],
    [
        2, 1, 8, 3, 704, 27, 21_058_896, 20_972_896, 4_736_901, 346, 26_192, 0,
        512, 300_404, 9_477_038, 20_971_520, 16_777_216, 13_664_256, 3_600_000,
    ],
    [
        256, 1, 1024, 10, 90_112, 3583, 21_928_136, 21_082_792, 10_238_117,
        4136, 38_720, 0, 8752, 1_976_180, 20_628_522, 20_971_520, 16_777_216,
        96_374_784, 3_600_000,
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
        20_971_520,
        16_777_216,
        122_966_016,
        3_600_000,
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
        20_971_520,
        16_777_216,
        410_112_000,
        3_600_000,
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
        20_971_520,
        16_777_216,
        952_750_080,
        3_600_000,
    ],
];

pub(crate) struct CaseLimits {
    values: [usize; 19],
}

impl CaseLimits {
    pub(crate) fn inventory(
        text: &str,
        input: &Input,
    ) -> Result<Vec<Self>, GeneratorError> {
        let mut records = Records::new(text)?;
        records.fixed("format", "pcs-s5-fixture-limits-v1")?;
        let mut result = Vec::new();
        result.try_reserve_exact(input.cases.len())?;
        for (index, case) in input.cases.iter().enumerate() {
            let row = records.next::<21>("case")?;
            if row[1] != case.id() {
                return Err(GeneratorError::Record {
                    line: index + 2,
                    column: 1,
                });
            }
            let mut values = [0; 19];
            for (slot, value) in values.iter_mut().zip(&row[2..]) {
                *slot = decimal(value, index + 2)?;
            }
            if values != VALUES[index / 3] {
                return Err(GeneratorError::Record {
                    line: index + 2,
                    column: 2,
                });
            }
            result.push(Self { values });
        }
        records.finish()?;
        Ok(result)
    }

    pub(crate) fn opening(&self) -> OpeningLimits {
        OpeningLimits {
            commitment: CommitmentLimits {
                geometry: GeometryLimits {
                    max_packed_elements: self.values[0],
                    max_row_width: self.values[1],
                    max_encoded_rows: self.values[2],
                    max_tree_depth: self.values[3],
                    max_allocation_bytes: self.values[4],
                    max_work_units: self.values[5],
                },
                max_peak_bytes: self.values[6],
                max_retained_bytes: self.values[7],
                max_work_units: self.values[8],
            },
            transcript: TranscriptLimits {
                max_frame_bytes: self.values[9],
                max_buffer_bytes: self.values[10],
                max_draws: self.values[11],
            },
        }
    }

    pub(crate) fn budget(&self) -> CodecBudget {
        CodecBudget::new(CodecLimits {
            bytes: self.values[12],
            allocation: self.values[13],
            work: self.values[14],
        })
    }

    pub(crate) const fn caller_ceiling(&self) -> usize {
        self.values[15]
    }
    pub(crate) const fn oracle_bytes(&self) -> usize {
        self.values[16]
    }
    pub(crate) const fn oracle_work(&self) -> usize {
        self.values[17]
    }
    pub(crate) const fn timeout_ms(&self) -> usize {
        self.values[18]
    }

    pub(crate) fn shape(case: Case) -> Result<PackedShape, GeneratorError> {
        let elements = case
            .elements()
            .checked_mul(256)
            .ok_or(GeneratorError::Overflow)?;
        Ok(PackedShape::new(
            OriginalDimensions {
                batch_size: case.elements(),
                rows: 1,
                public_bits: 0,
                private_bits: 0,
            },
            &LayoutLimits {
                max_batch_size: case.elements(),
                max_rows: 1,
                max_input_wires: 1,
                max_public_bits: 0,
                max_private_bits: 0,
                max_table_elements: elements,
                max_table_bytes: elements
                    .checked_mul(16)
                    .ok_or(GeneratorError::Overflow)?,
            },
        )?)
    }

    pub(crate) fn geometry(
        &self,
        case: Case,
    ) -> Result<CandidateGeometry, GeneratorError> {
        Ok(CandidateGeometry::new(
            case.elements(),
            &self.opening().commitment.geometry,
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixturegen::model::{DIMENSIONS, Mode};
    #[test]
    fn admitted_geometry_and_numeric_shell_match_each_case()
    -> Result<(), GeneratorError> {
        for (variables, values) in DIMENSIONS.into_iter().zip(VALUES) {
            let case = Case::new(variables, Mode::FullField)?;
            let limits = CaseLimits { values };
            let geometry = limits.geometry(case)?;
            assert_eq!(geometry.packed_elements(), case.elements());
            assert_eq!(geometry.resources().allocation_bytes, values[4]);
            assert_eq!(geometry.resources().work_units, values[5]);
            let shape = CaseLimits::shape(case)?;
            assert_eq!(shape.dimensions().packed_elements, case.elements());
        }
        Ok(())
    }
}
