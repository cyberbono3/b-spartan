use b_spartan_core::{
    CodecBudget, CodecLimits, LayoutLimits, OriginalDimensions, PackedShape,
};
use b_spartan_pcs::{CandidateGeometry, OpeningLimits};

use super::{
    GeneratorError,
    fixture_data::{FIXTURE_CAPS, FixtureCaps},
    input::{Input, Records},
    model::{Case, decimal},
};

const ORACLE_WORK: [usize; 6] = [
    13_599_744,
    13_664_256,
    96_374_784,
    122_966_016,
    410_112_000,
    952_750_080,
];

struct MaintenanceCaps {
    caller_ceiling: usize,
    oracle_bytes: usize,
    timeout_ms: usize,
}

const MAINTENANCE_CAPS: MaintenanceCaps = MaintenanceCaps {
    caller_ceiling: 20_971_520,
    oracle_bytes: 16_777_216,
    timeout_ms: 3_600_000,
};

pub(crate) struct CaseLimits {
    caps: &'static FixtureCaps,
    maintenance: &'static MaintenanceCaps,
    oracle_work: usize,
}

impl CaseLimits {
    #[cfg(test)]
    pub(super) fn n9_fixture() -> Self {
        Self {
            caps: &FIXTURE_CAPS[3],
            maintenance: &MAINTENANCE_CAPS,
            oracle_work: ORACLE_WORK[3],
        }
    }

    pub(crate) fn inventory(
        text: &str,
        input: &Input,
    ) -> Result<Vec<Self>, GeneratorError> {
        let mut records = Records::new(text)?;
        records.fixed(["format", "pcs-s5-fixture-limits-v1"])?;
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
            let limits = Self {
                caps: &FIXTURE_CAPS[index / 3],
                maintenance: &MAINTENANCE_CAPS,
                oracle_work: ORACLE_WORK[index / 3],
            };
            if values != limits.values() {
                return Err(GeneratorError::Record {
                    line: index + 2,
                    column: 2,
                });
            }
            result.push(limits);
        }
        records.finish()?;
        Ok(result)
    }

    fn values(&self) -> [usize; 19] {
        let commitment = &self.caps.opening.commitment;
        let geometry = &commitment.geometry;
        let transcript = &self.caps.opening.transcript;
        let codec = &self.caps.codec;
        [
            geometry.max_packed_elements,
            geometry.max_row_width,
            geometry.max_encoded_rows,
            geometry.max_tree_depth,
            geometry.max_allocation_bytes,
            geometry.max_work_units,
            commitment.max_peak_bytes,
            commitment.max_retained_bytes,
            commitment.max_work_units,
            transcript.max_frame_bytes,
            transcript.max_buffer_bytes,
            transcript.max_draws,
            codec.bytes,
            codec.allocation,
            codec.work,
            self.caller_ceiling(),
            self.oracle_bytes(),
            self.oracle_work(),
            self.timeout_ms(),
        ]
    }

    pub(crate) fn opening(&self) -> &OpeningLimits {
        &self.caps.opening
    }

    pub(crate) fn budget(&self) -> CodecBudget {
        CodecBudget::new(CodecLimits {
            bytes: self.caps.codec.bytes,
            allocation: self.caps.codec.allocation,
            work: self.caps.codec.work,
        })
    }

    pub(crate) const fn caller_ceiling(&self) -> usize {
        self.maintenance.caller_ceiling
    }
    pub(crate) const fn oracle_bytes(&self) -> usize {
        self.maintenance.oracle_bytes
    }
    pub(crate) const fn oracle_work(&self) -> usize {
        self.oracle_work
    }
    pub(crate) const fn timeout_ms(&self) -> usize {
        self.maintenance.timeout_ms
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
    fn scalar_inventory_preserves_reviewed_caps_and_rejects_changes()
    -> Result<(), GeneratorError> {
        let input = Input {
            commit: [0; 20],
            tree: [0; 20],
            lock: [0; 32],
            limits_hash: [0; 32],
            cases: vec![Case::new(0, Mode::FullField)?],
        };
        let text = concat!(
            "format\tpcs-s5-fixture-limits-v1\n",
            "case\tpcs/opening-v1/n0/full_field\t1\t1\t4\t2\t352\t13\t21054744\t20972440\t4656645\t330\t26096\t0\t464\t291988\t9315884\t20971520\t16777216\t13599744\t3600000\n",
        );
        let limits = CaseLimits::inventory(text, &input)?;
        assert_eq!(limits.len(), 1);
        assert_eq!(
            limits[0].opening().commitment.geometry.max_packed_elements,
            1
        );
        assert_eq!(limits[0].opening().transcript.max_draws, 0);
        assert_eq!(limits[0].oracle_work(), 13_599_744);
        assert!(matches!(
            CaseLimits::inventory(
                &text.replacen("n0/full_field", "n1/full_field", 1),
                &input,
            ),
            Err(GeneratorError::Record { line: 2, column: 1 })
        ));
        assert!(matches!(
            CaseLimits::inventory(
                &text.replacen("\t352\t", "\t353\t", 1),
                &input
            ),
            Err(GeneratorError::Record { line: 2, column: 2 })
        ));
        assert!(matches!(
            CaseLimits::inventory(
                &text.replacen("\t352\t", "\t0352\t", 1),
                &input
            ),
            Err(GeneratorError::Record { line: 2, column: 0 })
        ));
        assert!(matches!(
            CaseLimits::inventory(&format!("{text}case\textra\n"), &input),
            Err(GeneratorError::Record { line: 3, column: 0 })
        ));
        Ok(())
    }

    #[test]
    fn admitted_geometry_and_numeric_shell_match_each_case()
    -> Result<(), GeneratorError> {
        for ((variables, caps), oracle_work) in
            DIMENSIONS.into_iter().zip(&FIXTURE_CAPS).zip(ORACLE_WORK)
        {
            let case = Case::new(variables, Mode::FullField)?;
            let limits = CaseLimits {
                caps,
                maintenance: &MAINTENANCE_CAPS,
                oracle_work,
            };
            let geometry = limits.geometry(case)?;
            assert_eq!(geometry.packed_elements(), case.elements());
            assert_eq!(
                geometry.resources().allocation_bytes,
                caps.opening.commitment.geometry.max_allocation_bytes
            );
            assert_eq!(
                geometry.resources().work_units,
                caps.opening.commitment.geometry.max_work_units
            );
            let shape = CaseLimits::shape(case)?;
            assert_eq!(shape.dimensions().packed_elements, case.elements());
        }
        Ok(())
    }
}
