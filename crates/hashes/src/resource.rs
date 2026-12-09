use std::mem::size_of;

use b_spartan::r1cs::{FrontendError, FrontendLimits};
use b_spartan_core::{CodecBudget, CodecError, LayoutLimits};
use thiserror::Error;

#[derive(Debug, Error)]
pub(crate) enum ResourceError {
    #[error("component size arithmetic overflow")]
    Overflow,
    #[error("live storage {actual} exceeds limit {limit}")]
    LiveLimit { actual: usize, limit: usize },
    #[error("capacity {capacity} cannot hold {required} elements")]
    Capacity { required: usize, capacity: usize },
    #[error("invalid original column {column}")]
    Wire { column: usize },
    #[error(transparent)]
    Frontend(#[from] FrontendError),
    #[error(transparent)]
    Codec(#[from] CodecError),
}

pub(crate) fn checked(value: Option<usize>) -> Result<usize, ResourceError> {
    value.ok_or(ResourceError::Overflow)
}

pub(crate) fn bytes<T>(count: usize) -> Result<usize, ResourceError> {
    checked(count.checked_mul(size_of::<T>()))
}

pub(crate) fn total(values: &[usize]) -> Result<usize, ResourceError> {
    values
        .iter()
        .try_fold(0_usize, |sum, value| checked(sum.checked_add(*value)))
}

pub(crate) fn push<T>(
    values: &mut Vec<T>,
    value: T,
) -> Result<(), ResourceError> {
    let required = checked(values.len().checked_add(1))?;
    if required > values.capacity() {
        return Err(ResourceError::Capacity {
            required,
            capacity: values.capacity(),
        });
    }
    values.push(value);
    Ok(())
}

pub(crate) struct Limits {
    pub(crate) frontend: FrontendLimits,
    pub(crate) max_live_bytes: usize,
    pub(crate) external_live_bytes: usize,
}

impl Limits {
    pub(crate) fn with_external(
        &self,
        external_live_bytes: usize,
    ) -> Result<Self, ResourceError> {
        self.check_live(external_live_bytes)?;
        Ok(Self {
            frontend: self.frontend(0)?,
            max_live_bytes: self.max_live_bytes,
            external_live_bytes,
        })
    }

    pub(crate) fn check_live(
        &self,
        actual: usize,
    ) -> Result<(), ResourceError> {
        if actual > self.max_live_bytes {
            return Err(ResourceError::LiveLimit {
                actual,
                limit: self.max_live_bytes,
            });
        }
        Ok(())
    }

    pub(crate) fn frontend(
        &self,
        external: usize,
    ) -> Result<FrontendLimits, ResourceError> {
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
pub(crate) struct LiveInventory<'a> {
    limits: &'a Limits,
    live: usize,
    peak: usize,
}

impl<'a> LiveInventory<'a> {
    pub(crate) const fn limits(&self) -> &'a Limits {
        self.limits
    }

    pub(crate) const fn live(&self) -> usize {
        self.live
    }

    pub(crate) const fn peak(&self) -> usize {
        self.peak
    }

    pub(crate) fn new(
        limits: &'a Limits,
        owned: usize,
    ) -> Result<Self, ResourceError> {
        let live = total(&[limits.external_live_bytes, owned])?;
        limits.check_live(live)?;
        Ok(Self {
            limits,
            live,
            peak: live,
        })
    }

    pub(crate) fn include(
        &mut self,
        amount: usize,
    ) -> Result<(), ResourceError> {
        self.live = total(&[self.live, amount])?;
        self.limits.check_live(self.live)?;
        self.peak = self.peak.max(self.live);
        Ok(())
    }

    pub(crate) fn allocate<T>(
        &mut self,
        count: usize,
        budget: &mut CodecBudget,
    ) -> Result<Vec<T>, ResourceError> {
        self.limits
            .check_live(total(&[self.live, bytes::<T>(count)?])?)?;
        let count =
            u64::try_from(count).map_err(|_| ResourceError::Overflow)?;
        let values = budget.allocate::<T>(count, count)?;
        self.include(bytes::<T>(values.capacity())?)?;
        Ok(values)
    }
}

#[cfg(test)]
mod tests {
    use b_spartan_core::{CodecLimits, CodecResource};

    use super::*;

    fn limits() -> Limits {
        Limits {
            frontend: FrontendLimits {
                layout: LayoutLimits {
                    max_batch_size: 16,
                    max_rows: 32,
                    max_input_wires: 128,
                    max_public_bits: 128,
                    max_private_bits: 128,
                    max_table_elements: 256,
                    max_table_bytes: 4096,
                },
                max_raw_entries: 64,
                max_nonzeros: 32,
                max_circuit_bytes: 1024,
                max_batch_identity_bytes: 64,
                max_live_bytes: 32,
                max_work_units: 1024,
            },
            max_live_bytes: 64,
            external_live_bytes: 8,
        }
    }

    #[test]
    fn checked_sizes_and_bounded_push_preserve_values()
    -> Result<(), ResourceError> {
        assert_eq!(checked(Some(3))?, 3);
        assert!(matches!(checked(None), Err(ResourceError::Overflow)));
        assert!(matches!(
            bytes::<u64>(usize::MAX),
            Err(ResourceError::Overflow)
        ));
        assert!(matches!(
            total(&[usize::MAX, 1]),
            Err(ResourceError::Overflow)
        ));
        assert_eq!(total(&[])?, 0);
        let mut values = Vec::with_capacity(1);
        push(&mut values, 7)?;
        assert!(matches!(
            push(&mut values, 9),
            Err(ResourceError::Capacity {
                required: 2,
                capacity: 1
            })
        ));
        assert_eq!(values, [7]);
        Ok(())
    }

    #[test]
    fn external_limits_preserve_frontend_caps() -> Result<(), ResourceError> {
        let caps = limits();
        assert_eq!(caps.frontend(0)?.max_live_bytes, 32);
        assert_eq!(caps.frontend(40)?.max_live_bytes, 24);
        assert_eq!(caps.frontend(64)?.max_live_bytes, 0);
        assert!(matches!(
            caps.frontend(65),
            Err(ResourceError::LiveLimit {
                actual: 65,
                limit: 64
            })
        ));
        let scoped = caps.with_external(16)?;
        assert_eq!(scoped.external_live_bytes, 16);
        assert_eq!(scoped.frontend.max_raw_entries, 64);
        assert_eq!(scoped.frontend.layout.max_rows, 32);
        assert!(matches!(
            caps.with_external(65),
            Err(ResourceError::LiveLimit {
                actual: 65,
                limit: 64
            })
        ));
        Ok(())
    }

    #[test]
    fn inventory_preserves_exact_limits_and_failed_include()
    -> Result<(), ResourceError> {
        let mut caps = limits();
        caps.max_live_bytes = 32;
        let mut inventory = LiveInventory::new(&caps, 8)?;
        assert_eq!(inventory.live(), 16);
        assert_eq!(inventory.limits().max_live_bytes, 32);
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 16,
            work: 16,
        });
        let values = inventory.allocate::<u8>(16, &mut budget)?;
        assert_eq!(values.capacity(), 16);
        assert_eq!(inventory.peak(), 32);
        inventory.include(0)?;
        assert!(matches!(
            inventory.include(1),
            Err(ResourceError::LiveLimit {
                actual: 33,
                limit: 32
            })
        ));
        assert_eq!(inventory.live(), 33);
        assert_eq!(inventory.peak(), 32);
        assert!(matches!(
            LiveInventory::new(&caps, usize::MAX),
            Err(ResourceError::Overflow)
        ));
        Ok(())
    }

    #[test]
    fn allocation_failure_remains_latched() -> Result<(), ResourceError> {
        let caps = limits();
        let mut inventory = LiveInventory::new(&caps, 0)?;
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 0,
            work: 1024,
        });
        assert!(matches!(
            inventory.allocate::<u8>(1, &mut budget),
            Err(ResourceError::Codec(CodecError::ResourceLimit {
                resource: CodecResource::Allocation,
                requested: 1,
                remaining: 0,
            }))
        ));
        assert!(matches!(
            inventory.allocate::<u8>(0, &mut budget),
            Err(ResourceError::Codec(CodecError::Failed))
        ));
        assert_eq!(inventory.live(), 8);
        assert_eq!(inventory.peak(), 8);
        Ok(())
    }
}
