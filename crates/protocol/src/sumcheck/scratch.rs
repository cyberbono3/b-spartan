use b_spartan_core::{
    BinaryField128 as F, CapacityRequest, CodecBudget, PackedShape, Transcript,
};
use p3_field::PrimeCharacteristicRing;

use crate::r1cs::WitnessBatch;

use super::resources::size;
use super::tables::{InnerTables, MatrixProducts};
use super::{LiveReduction, SpartanError, SpartanRequest};

#[derive(Default)]
pub(crate) struct ReductionScratch {
    pub(super) products: MatrixProducts,
    pub(super) inner: InnerTables,
}

#[derive(Clone, Copy, Default)]
pub(super) struct ScratchPlan {
    pub peak_bytes: usize,
    pub retained_bytes: usize,
    pub reservation_work: usize,
}

#[cfg(test)]
pub(super) fn scalar_fixture_plan(shape: &PackedShape) -> ScratchPlan {
    let d = shape.dimensions();
    assert_eq!(
        (d.batch_size, d.rows, d.half_width, d.columns),
        (1, 1, 128, 256)
    );
    // Cold forecasts allow twice the scalar fixture's 643 fields.
    ScratchPlan {
        peak_bytes: 20_576,
        retained_bytes: 20_576,
        reservation_work: 643,
    }
}

impl ReductionScratch {
    pub(crate) fn storage_bytes(&self) -> Result<usize, SpartanError> {
        let elements =
            self.buffers().iter().try_fold(0_u128, |total, values| {
                total
                    .checked_add(values.capacity() as u128)
                    .ok_or(SpartanError::Overflow)
            })?;
        size(elements * size_of::<F>() as u128)
    }

    pub(crate) fn clear(&mut self) {
        for values in self.buffers_mut() {
            values.clear();
        }
    }

    #[tracing::instrument(skip_all)]
    pub(crate) fn prove(
        &mut self,
        request: &SpartanRequest<'_>,
        witness: &WitnessBatch<'_>,
        transcript: &mut Transcript,
        budget: &mut CodecBudget,
        claim_point: Vec<F>,
    ) -> Result<LiveReduction, SpartanError> {
        let result = super::driver::prove_reduction_with_scratch(
            request,
            witness,
            transcript,
            budget,
            self,
            claim_point,
        );
        self.clear();
        result
    }

    pub(super) fn plan(
        &self,
        shape: &PackedShape,
    ) -> Result<ScratchPlan, SpartanError> {
        self.buffers().into_iter().zip(targets(shape)).try_fold(
            ScratchPlan::default(),
            |plan, (values, target)| {
                plan.with_buffer(values.capacity(), target)
            },
        )
    }

    pub(super) fn reserve(
        &mut self,
        shape: &PackedShape,
        budget: &mut CodecBudget,
    ) -> Result<(), SpartanError> {
        for (values, target) in
            self.buffers_mut().into_iter().zip(targets(shape))
        {
            reserve_fields(values, target, budget)?;
        }
        Ok(())
    }

    fn buffers(&self) -> [&Vec<F>; 6] {
        [
            &self.products.a,
            &self.products.b,
            &self.products.c,
            &self.inner.k,
            &self.inner.z,
            &self.inner.w,
        ]
    }

    fn buffers_mut(&mut self) -> [&mut Vec<F>; 6] {
        [
            &mut self.products.a,
            &mut self.products.b,
            &mut self.products.c,
            &mut self.inner.k,
            &mut self.inner.z,
            &mut self.inner.w,
        ]
    }
}

impl ScratchPlan {
    fn with_buffer(
        self,
        capacity: usize,
        target: usize,
    ) -> Result<Self, SpartanError> {
        let growth = capacity < target;
        let replacement = if growth { target as u128 } else { 0 };
        let retained = (capacity as u128).max(2 * replacement);
        let old = if growth { capacity as u128 } else { 0 };
        Ok(Self {
            peak_bytes: size(self.peak_bytes as u128 + 16 * (retained + old))?,
            retained_bytes: size(self.retained_bytes as u128 + 16 * retained)?,
            reservation_work: size(
                self.reservation_work as u128 + replacement,
            )?,
        })
    }
}

fn targets(shape: &PackedShape) -> [usize; 6] {
    let dimensions = shape.dimensions();
    [
        dimensions.row_elements,
        dimensions.row_elements,
        dimensions.row_elements,
        dimensions.columns,
        dimensions.columns,
        dimensions.half_width,
    ]
}

fn reserve_fields(
    values: &mut Vec<F>,
    target: usize,
    budget: &mut CodecBudget,
) -> Result<(), SpartanError> {
    let maximum = size((values.capacity() as u128).max(2 * target as u128))?;
    let values =
        CapacityRequest::new(values, target).reserve(budget, target)?;
    super::resources::limit(
        values.capacity(),
        maximum,
        super::SpartanQuantity::Capacity,
    )?;
    values.resize(target, F::ZERO);
    Ok(())
}

#[cfg(test)]
mod tests {
    use b_spartan_core::{CodecError, CodecLimits, CodecResource};

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn budget(allocation: usize, work: usize) -> CodecBudget {
        CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation,
            work,
        })
    }

    #[test]
    fn scalar_fixture_plan_matches_hand_derived_capacities() -> TestResult {
        let limits = b_spartan_core::LayoutLimits {
            max_batch_size: 1,
            max_rows: 1,
            max_input_wires: 16,
            max_public_bits: 1,
            max_private_bits: 8,
            max_table_elements: 256,
            max_table_bytes: 4096,
        };
        for (public_bits, private_bits) in [(0, 8), (1, 1)] {
            let shape = PackedShape::new(
                b_spartan_core::OriginalDimensions {
                    batch_size: 1,
                    rows: 1,
                    public_bits,
                    private_bits,
                },
                &limits,
            )?;
            let actual = ReductionScratch::default().plan(&shape)?;
            let expected = scalar_fixture_plan(&shape);
            assert_eq!(actual.peak_bytes, expected.peak_bytes);
            assert_eq!(actual.retained_bytes, expected.retained_bytes);
            assert_eq!(actual.reservation_work, expected.reservation_work);
        }
        Ok(())
    }

    #[test]
    fn growth_charges_full_capacity_and_reuse_needs_no_reservation_allowance()
    -> TestResult {
        let mut values = vec![F::ONE; 2];
        let mut shared = budget(128, 8);
        reserve_fields(&mut values, 8, &mut shared)?;
        assert_eq!(values.len(), 8);
        assert_eq!(values.capacity(), 8);
        assert!(matches!(
            shared.charge(CodecResource::Allocation, 1),
            Err(CodecError::ResourceLimit {
                resource: CodecResource::Allocation,
                requested: 1,
                remaining: 0,
            })
        ));
        values.clear();
        reserve_fields(&mut values, 8, &mut budget(0, 0))?;
        assert_eq!(values, vec![F::ZERO; 8]);
        Ok(())
    }

    #[test]
    fn failed_budget_rejects_even_when_capacity_is_sufficient() -> TestResult {
        let mut values = vec![F::ONE; 8];
        let mut shared = budget(0, 0);
        assert!(matches!(
            shared.charge(CodecResource::Work, 1),
            Err(CodecError::ResourceLimit {
                resource: CodecResource::Work,
                ..
            })
        ));
        assert!(matches!(
            reserve_fields(&mut values, 8, &mut shared),
            Err(SpartanError::Budget(CodecError::Failed))
        ));
        assert_eq!(values, vec![F::ONE; 8]);
        reserve_fields(&mut values, 8, &mut budget(0, 0))?;
        Ok(())
    }

    #[test]
    fn growth_refusal_preserves_actual_capacity_for_the_next_attempt()
    -> TestResult {
        let mut values = vec![F::ONE; 2];
        let capacity = values.capacity();
        assert!(matches!(
            reserve_fields(&mut values, 8, &mut budget(127, 8)),
            Err(SpartanError::Budget(CodecError::ResourceLimit {
                resource: CodecResource::Allocation,
                requested: 128,
                remaining: 127,
            }))
        ));
        assert_eq!(values, vec![F::ONE; 2]);
        assert_eq!(values.capacity(), capacity);
        reserve_fields(&mut values, 8, &mut budget(128, 8))?;
        assert_eq!(values.len(), 8);
        Ok(())
    }

    #[test]
    fn storage_plan_counts_full_retained_capacity_and_growth_overlap()
    -> TestResult {
        let fresh = ScratchPlan::default().with_buffer(0, 8)?;
        assert_eq!(fresh.retained_bytes, 256);
        assert_eq!(fresh.peak_bytes, 256);
        assert_eq!(fresh.reservation_work, 8);
        let growing = ScratchPlan::default().with_buffer(2, 8)?;
        assert_eq!(growing.retained_bytes, 256);
        assert_eq!(growing.peak_bytes, 288);
        assert_eq!(growing.reservation_work, 8);
        let reused = ScratchPlan::default().with_buffer(17, 8)?;
        assert_eq!(reused.retained_bytes, 272);
        assert_eq!(reused.peak_bytes, 272);
        assert_eq!(reused.reservation_work, 0);
        assert!(matches!(
            ScratchPlan::default().with_buffer(usize::MAX, 8),
            Err(SpartanError::Overflow)
        ));
        Ok(())
    }
}
