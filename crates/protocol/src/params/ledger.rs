use b_spartan_core::PackedShape;
use b_spartan_pcs::CandidateGeometry;

use super::resources::{checked, sum};
use super::{PolicyError, PolicyQuantity};

/// Conditional numerators over GF128, excluding candidate, hash and FS losses.
#[derive(Debug, PartialEq, Eq)]
pub struct ConditionalLedger {
    pub residual: usize,
    pub outer: usize,
    pub rho: usize,
    pub inner: usize,
    pub ring: usize,
    pub pcs: usize,
    pub field_total: usize,
    pub tensor_proximity: usize,
    pub query_events: usize,
}

impl ConditionalLedger {
    pub(super) fn new(
        shape: &PackedShape,
        geometry: &CandidateGeometry,
    ) -> Result<Self, PolicyError> {
        let dimensions = shape.dimensions();
        let residual = dimensions.outer_rounds as usize;
        let outer = residual * 3;
        let rho = 2;
        let inner = dimensions.d_y as usize * 2;
        let ring = dimensions.n_p as usize * 2 + 7;
        let pcs = geometry.events().conditional_field_numerator;
        let field_total = sum(
            &[residual, outer, rho, inner, ring, pcs],
            PolicyQuantity::WorkUnits,
        )?;
        let tensor_proximity =
            geometry.levels().iter().try_fold(0_usize, |total, level| {
                checked(
                    level
                        .encoded_rows
                        .checked_mul(level.fold_variables as usize)
                        .and_then(|value| value.checked_add(total)),
                    PolicyQuantity::WorkUnits,
                )
            })?;
        Ok(Self {
            residual,
            outer,
            rho,
            inner,
            ring,
            pcs,
            field_total,
            tensor_proximity,
            query_events: geometry.events().query_events,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use b_spartan_core::{LayoutLimits, OriginalDimensions};
    use b_spartan_pcs::GeometryLimits;

    use super::*;

    fn geometry_limits() -> GeometryLimits {
        GeometryLimits {
            max_packed_elements: 1 << 28,
            max_row_width: 256,
            max_encoded_rows: 1 << 22,
            max_tree_depth: 22,
            max_allocation_bytes: usize::MAX,
            max_work_units: usize::MAX,
        }
    }

    fn shape(variables: u32) -> Result<PackedShape, Box<dyn Error>> {
        Ok(PackedShape::new(
            OriginalDimensions {
                batch_size: 1,
                rows: 1,
                public_bits: 0,
                private_bits: 128_usize
                    .checked_shl(variables)
                    .ok_or("test shape overflow")?,
            },
            &LayoutLimits {
                max_batch_size: usize::MAX,
                max_rows: usize::MAX,
                max_input_wires: usize::MAX,
                max_public_bits: usize::MAX,
                max_private_bits: usize::MAX,
                max_table_elements: usize::MAX,
                max_table_bytes: usize::MAX,
            },
        )?)
    }

    #[test]
    fn conditional_ledger_keeps_branch_events_separate()
    -> Result<(), Box<dyn Error>> {
        for (variables, pcs, field, tensor, queries) in [
            (0, 0, 25, 0, 0),
            (1, 0, 29, 0, 0),
            (8, 0, 57, 0, 0),
            (9, 165, 226, 1536, 2),
            (16, 179, 268, 8704, 2),
            (17, 179, 272, 17_408, 2),
            (24, 193, 314, 2_105_344, 2),
            (25, 355, 480, 4_211_712, 3),
            (28, 361, 498, 33_689_600, 3),
        ] {
            let shape = shape(variables)?;
            let geometry = CandidateGeometry::new(
                shape.dimensions().packed_elements,
                &geometry_limits(),
            )?;
            let ledger = ConditionalLedger::new(&shape, &geometry)?;
            assert_eq!(ledger.residual, 0);
            assert_eq!(ledger.outer, 0);
            assert_eq!(ledger.rho, 2);
            assert_eq!(ledger.pcs, pcs);
            assert_eq!(ledger.field_total, field);
            assert_eq!(ledger.tensor_proximity, tensor);
            assert_eq!(ledger.query_events, queries);
        }
        Ok(())
    }
}
