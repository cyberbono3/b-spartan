use std::mem::size_of;

use b_spartan::r1cs::{FrontendError, FrontendLimits, FrontendQuantity};
use b_spartan_core::{
    CodecBudget, CodecLimits, LayoutLimits, OriginalDimensions, PackedShape,
};

use super::{
    CANONICAL_NONZEROS, CIRCUIT_BYTES, INPUT_COLUMNS, MAX_BATCH, PRIVATE_BITS,
    PUBLIC_BITS, RAW_ENTRIES, ROWS,
};
use crate::error::Sha256Error;

pub(super) fn component_limits() -> ExampleLimits {
    ExampleLimits {
        frontend: FrontendLimits {
            layout: LayoutLimits {
                max_batch_size: MAX_BATCH,
                max_rows: 32_768,
                max_input_wires: INPUT_COLUMNS,
                max_public_bits: PUBLIC_BITS * MAX_BATCH,
                max_private_bits: PRIVATE_BITS * MAX_BATCH,
                max_table_elements: 1_048_576,
                max_table_bytes: 16_777_216,
            },
            max_raw_entries: 240_076,
            max_nonzeros: CANONICAL_NONZEROS,
            max_circuit_bytes: 3_000_000,
            max_batch_identity_bytes: 64,
            max_live_bytes: 64 * 1024 * 1024,
            max_work_units: 2_000_000_000,
        },
        max_live_bytes: 64 * 1024 * 1024,
        external_live_bytes: 0,
    }
}

pub(super) fn component_budget() -> CodecBudget {
    CodecBudget::new(CodecLimits {
        bytes: 64 * 1024 * 1024,
        allocation: 512 * 1024 * 1024,
        work: 2_000_000_000,
    })
}

pub(super) fn checked(value: Option<usize>) -> Result<usize, Sha256Error> {
    value.ok_or(Sha256Error::Overflow)
}

pub(super) fn bytes<T>(count: usize) -> Result<usize, Sha256Error> {
    checked(count.checked_mul(size_of::<T>()))
}

pub(super) fn total(values: &[usize]) -> Result<usize, Sha256Error> {
    values
        .iter()
        .try_fold(0_usize, |sum, value| checked(sum.checked_add(*value)))
}

pub(super) fn push<T>(
    values: &mut Vec<T>,
    value: T,
) -> Result<(), Sha256Error> {
    let required = checked(values.len().checked_add(1))?;
    if required > values.capacity() {
        return Err(Sha256Error::Capacity {
            required,
            capacity: values.capacity(),
        });
    }
    values.push(value);
    Ok(())
}

pub(super) struct ExampleLimits {
    pub(super) frontend: FrontendLimits,
    pub(super) max_live_bytes: usize,
    pub(super) external_live_bytes: usize,
}

impl ExampleLimits {
    pub(super) fn with_external(
        &self,
        external_live_bytes: usize,
    ) -> Result<Self, Sha256Error> {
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
    ) -> Result<(), Sha256Error> {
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

    pub(super) fn check_construction(&self) -> Result<(), Sha256Error> {
        self.check_shape(1)?;
        for (actual, limit, quantity) in [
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

    pub(super) fn check_live(&self, actual: usize) -> Result<(), Sha256Error> {
        if actual > self.max_live_bytes {
            return Err(Sha256Error::LiveLimit {
                actual,
                limit: self.max_live_bytes,
            });
        }
        Ok(())
    }

    pub(super) fn check_batch(actual: usize) -> Result<(), Sha256Error> {
        if actual == 0 || actual > MAX_BATCH {
            return Err(Sha256Error::BatchSize {
                actual,
                maximum: MAX_BATCH,
            });
        }
        Ok(())
    }

    pub(super) fn frontend(
        &self,
        external: usize,
    ) -> Result<FrontendLimits, Sha256Error> {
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
    pub(super) limits: &'a ExampleLimits,
    pub(super) live: usize,
    pub(super) peak: usize,
}

impl<'a> LiveInventory<'a> {
    pub(super) fn new(
        limits: &'a ExampleLimits,
        owned: usize,
    ) -> Result<Self, Sha256Error> {
        let live = total(&[limits.external_live_bytes, owned])?;
        limits.check_live(live)?;
        Ok(Self {
            limits,
            live,
            peak: live,
        })
    }

    pub(super) fn include(&mut self, amount: usize) -> Result<(), Sha256Error> {
        self.live = total(&[self.live, amount])?;
        self.limits.check_live(self.live)?;
        self.peak = self.peak.max(self.live);
        Ok(())
    }

    pub(super) fn allocate<T>(
        &mut self,
        count: usize,
        budget: &mut CodecBudget,
    ) -> Result<Vec<T>, Sha256Error> {
        self.limits
            .check_live(total(&[self.live, bytes::<T>(count)?])?)?;
        let count = u64::try_from(count).map_err(|_| Sha256Error::Overflow)?;
        let values = budget.allocate::<T>(count, count)?;
        self.include(bytes::<T>(values.capacity())?)?;
        Ok(values)
    }
}

#[cfg(test)]
mod tests {
    use b_spartan_core::{CodecError, CodecResource};

    use super::super::CompressionProgram;
    type TestResult = Result<(), Box<dyn std::error::Error>>;
    fn budget() -> CodecBudget {
        component_budget()
    }
    fn limits() -> ExampleLimits {
        component_limits()
    }
    use super::*;

    #[test]
    fn overflow_capacity_and_failed_budget_are_structured() -> TestResult {
        assert!(matches!(checked(None), Err(Sha256Error::Overflow)));
        assert!(matches!(
            bytes::<u64>(usize::MAX),
            Err(Sha256Error::Overflow)
        ));
        assert!(matches!(
            total(&[usize::MAX, 1]),
            Err(Sha256Error::Overflow)
        ));
        assert!(matches!(
            push(&mut Vec::<u8>::new(), 0),
            Err(Sha256Error::Capacity {
                required: 1,
                capacity: 0
            })
        ));
        let mut shared = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 0,
            work: 2_000_000_000,
        });
        assert!(matches!(
            CompressionProgram::build(&limits(), &mut shared),
            Err(Sha256Error::Codec(CodecError::ResourceLimit {
                resource: CodecResource::Allocation,
                ..
            }))
        ));
        assert!(matches!(
            CompressionProgram::build(&limits(), &mut shared),
            Err(Sha256Error::Codec(CodecError::Failed))
        ));
        CompressionProgram::build(&limits(), &mut budget())?;
        let mut caps = limits();
        caps.external_live_bytes = usize::MAX;
        assert!(matches!(
            LiveInventory::new(&caps, 1),
            Err(Sha256Error::Overflow)
        ));
        Ok(())
    }
}
