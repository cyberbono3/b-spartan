use std::mem::size_of;

use b_spartan::r1cs::{FrontendError, FrontendLimits, FrontendQuantity};
use b_spartan_core::{
    CodecBudget, CodecLimits, LayoutLimits, OriginalDimensions, PackedShape,
};

use super::{
    CANONICAL_NONZEROS, CIRCUIT_BYTES, INPUT_COLUMNS, MAX_BATCH, PRIVATE_BITS,
    PUBLIC_BITS, RAW_ENTRIES, ROWS,
};
use crate::error::KeccakError;

pub(super) fn component_limits() -> ComponentLimits {
    ComponentLimits {
        frontend: FrontendLimits {
            layout: LayoutLimits {
                max_batch_size: MAX_BATCH,
                max_rows: 131_072,
                max_input_wires: INPUT_COLUMNS,
                max_public_bits: PUBLIC_BITS * MAX_BATCH,
                max_private_bits: PRIVATE_BITS * MAX_BATCH,
                max_table_elements: 4_194_304,
                max_table_bytes: 67_108_864,
            },
            max_raw_entries: CANONICAL_NONZEROS,
            max_nonzeros: CANONICAL_NONZEROS,
            max_circuit_bytes: CIRCUIT_BYTES,
            max_batch_identity_bytes: 64,
            max_live_bytes: 256 * 1024 * 1024,
            max_work_units: 4_000_000_000,
        },
        max_live_bytes: 256 * 1024 * 1024,
        external_live_bytes: 0,
    }
}

pub(super) fn component_budget() -> CodecBudget {
    CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 512 * 1024 * 1024,
        work: 4_000_000_000,
    })
}

pub(super) fn checked(value: Option<usize>) -> Result<usize, KeccakError> {
    value.ok_or(KeccakError::Overflow)
}

pub(super) fn bytes<T>(count: usize) -> Result<usize, KeccakError> {
    checked(count.checked_mul(size_of::<T>()))
}

pub(super) fn total(values: &[usize]) -> Result<usize, KeccakError> {
    values
        .iter()
        .try_fold(0_usize, |sum, value| checked(sum.checked_add(*value)))
}

pub(super) fn push<T>(
    values: &mut Vec<T>,
    value: T,
) -> Result<(), KeccakError> {
    let required = checked(values.len().checked_add(1))?;
    if required > values.capacity() {
        return Err(KeccakError::Capacity {
            required,
            capacity: values.capacity(),
        });
    }
    values.push(value);
    Ok(())
}

pub(super) struct ComponentLimits {
    pub(super) frontend: FrontendLimits,
    pub(super) max_live_bytes: usize,
    pub(super) external_live_bytes: usize,
}

impl ComponentLimits {
    pub(super) fn with_external(
        &self,
        external_live_bytes: usize,
    ) -> Result<Self, KeccakError> {
        self.check_live(external_live_bytes)?;
        Ok(Self {
            frontend: self.frontend(0)?,
            max_live_bytes: self.max_live_bytes,
            external_live_bytes,
        })
    }

    pub(super) fn check_shape(
        &self,
        batch_size: usize,
    ) -> Result<(), KeccakError> {
        PackedShape::new(
            OriginalDimensions {
                batch_size,
                rows: ROWS,
                public_bits: PUBLIC_BITS,
                private_bits: PRIVATE_BITS,
            },
            &self.frontend.layout,
        )
        .map_err(FrontendError::from)?;
        Ok(())
    }

    pub(super) fn check_construction(&self) -> Result<(), KeccakError> {
        self.check_shape(1)?;
        for (actual, limit, quantity) in [
            (
                3_189_973_477,
                self.frontend.max_work_units,
                FrontendQuantity::WorkUnits,
            ),
            (
                RAW_ENTRIES.iter().sum(),
                self.frontend.max_raw_entries,
                FrontendQuantity::RawEntries,
            ),
            (
                CANONICAL_NONZEROS,
                self.frontend.max_nonzeros,
                FrontendQuantity::Nonzeros,
            ),
            (
                CIRCUIT_BYTES,
                self.frontend.max_circuit_bytes,
                FrontendQuantity::CircuitBytes,
            ),
        ] {
            if actual > limit {
                return Err(FrontendError::Limit {
                    quantity,
                    actual,
                    limit,
                }
                .into());
            }
        }
        Ok(())
    }

    pub(super) fn check_live(&self, actual: usize) -> Result<(), KeccakError> {
        if actual > self.max_live_bytes {
            return Err(KeccakError::LiveLimit {
                actual,
                limit: self.max_live_bytes,
            });
        }
        Ok(())
    }

    pub(super) fn check_batch(actual: usize) -> Result<(), KeccakError> {
        if actual == 0 || actual > MAX_BATCH {
            return Err(KeccakError::BatchSize {
                actual,
                maximum: MAX_BATCH,
            });
        }
        Ok(())
    }

    pub(super) fn frontend(
        &self,
        external: usize,
    ) -> Result<FrontendLimits, KeccakError> {
        self.check_live(external)?;
        let source = &self.frontend;
        let layout = &source.layout;
        Ok(FrontendLimits {
            layout: LayoutLimits {
                max_batch_size: layout.max_batch_size,
                max_rows: layout.max_rows,
                max_input_wires: layout.max_input_wires,
                max_public_bits: layout.max_public_bits,
                max_private_bits: layout.max_private_bits,
                max_table_elements: layout.max_table_elements,
                max_table_bytes: layout.max_table_bytes,
            },
            max_raw_entries: source.max_raw_entries,
            max_nonzeros: source.max_nonzeros,
            max_circuit_bytes: source.max_circuit_bytes,
            max_batch_identity_bytes: source.max_batch_identity_bytes,
            max_live_bytes: source
                .max_live_bytes
                .min(self.max_live_bytes - external),
            max_work_units: source.max_work_units,
        })
    }
}

pub(super) struct LiveInventory<'a> {
    pub(super) limits: &'a ComponentLimits,
    pub(super) live: usize,
    pub(super) peak: usize,
}

impl<'a> LiveInventory<'a> {
    pub(super) fn new(
        limits: &'a ComponentLimits,
        owned: usize,
    ) -> Result<Self, KeccakError> {
        let live = total(&[limits.external_live_bytes, owned])?;
        limits.check_live(live)?;
        Ok(Self {
            limits,
            live,
            peak: live,
        })
    }

    pub(super) fn include(&mut self, amount: usize) -> Result<(), KeccakError> {
        self.live = total(&[self.live, amount])?;
        self.limits.check_live(self.live)?;
        self.peak = self.peak.max(self.live);
        Ok(())
    }

    pub(super) fn allocate<T>(
        &mut self,
        count: usize,
        budget: &mut CodecBudget,
    ) -> Result<Vec<T>, KeccakError> {
        self.limits
            .check_live(total(&[self.live, bytes::<T>(count)?])?)?;
        let count = u64::try_from(count).map_err(|_| KeccakError::Overflow)?;
        let values = budget.allocate::<T>(count, count)?;
        self.include(bytes::<T>(values.capacity())?)?;
        Ok(values)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/resources.rs"]
mod tests;
