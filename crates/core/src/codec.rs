use std::collections::TryReserveError;
use std::num::NonZeroUsize;

use thiserror::Error;

use crate::{BinaryField128, TowerBytes};

/// Caller-owned cumulative caps, independent of live or retained memory.
pub struct CodecLimits {
    pub bytes: usize,
    pub allocation: usize,
    pub work: usize,
}

/// The resource exhausted by a codec operation.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum CodecResource {
    Bytes,
    Allocation,
    Work,
}

/// Shared, nonrefundable allowances with persistent failure across borrowers.
pub struct CodecBudget {
    remaining: CodecLimits,
    failed: bool,
}

/// Exclusive reusable storage with one recorded reservation decision.
pub struct CapacityRequest<'a, T> {
    output: &'a mut Vec<T>,
    target: usize,
    growth: Option<NonZeroUsize>,
}

impl<'a, T> CapacityRequest<'a, T> {
    #[must_use]
    pub fn new(output: &'a mut Vec<T>, target: usize) -> Self {
        if output.capacity() < target {
            return Self {
                output,
                target,
                growth: NonZeroUsize::new(target),
            };
        }
        Self {
            output,
            target,
            growth: None,
        }
    }

    #[must_use]
    pub fn retained_elements(&self) -> usize {
        self.output.capacity()
    }

    #[must_use]
    pub fn replacement_elements(&self) -> usize {
        self.growth.map_or(0, NonZeroUsize::get)
    }

    #[must_use]
    pub fn reservation_work(&self) -> usize {
        self.replacement_elements()
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/core/README.md."
    )]
    pub fn reserve(
        self,
        budget: &mut CodecBudget,
        maximum: usize,
    ) -> Result<&'a mut Vec<T>, CodecError> {
        budget.ensure_active()?;
        if self.target > maximum {
            return budget.reject(CodecError::CapacityLimit {
                count: self.target,
                maximum,
            });
        }
        self.execute(budget)
    }

    fn execute(
        self,
        budget: &mut CodecBudget,
    ) -> Result<&'a mut Vec<T>, CodecError> {
        if let Some(count) = self.growth {
            budget.charge(CodecResource::Work, count.get())?;
            budget.reserve_into(self.output, count.get())?;
        }
        Ok(self.output)
    }
}

/// Input bounds, byte decoding, capacity and shared resource failures.
#[derive(Debug, Error)]
pub enum CodecError {
    #[error("codec budget has already failed")]
    Failed,
    #[error("count {count} exceeds caller maximum {maximum}")]
    CountLimit { count: u64, maximum: u64 },
    #[error("capacity target {count} exceeds caller maximum {maximum}")]
    CapacityLimit { count: usize, maximum: usize },
    #[error("count {count} does not fit the platform size")]
    CountOverflow { count: u64 },
    #[error("codec size arithmetic overflow")]
    SizeOverflow,
    #[error("need {needed} bytes, but only {remaining} input bytes remain")]
    Truncated { needed: usize, remaining: usize },
    #[error("need {needed} bytes, but only {remaining} output bytes remain")]
    OutputTooSmall { needed: usize, remaining: usize },
    #[error("{remaining} input bytes remain")]
    TrailingBytes { remaining: usize },
    #[error("{remaining} output bytes remain unwritten")]
    IncompleteOutput { remaining: usize },
    #[error("{resource:?} charge {requested} exceeds remaining {remaining}")]
    ResourceLimit {
        resource: CodecResource,
        requested: usize,
        remaining: usize,
    },
    #[error("could not reserve {bytes} bytes")]
    Allocation {
        bytes: usize,
        #[source]
        source: TryReserveError,
    },
}

impl CodecBudget {
    #[must_use]
    pub const fn new(limits: CodecLimits) -> Self {
        Self {
            remaining: limits,
            failed: false,
        }
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/core/README.md."
    )]
    pub fn charge(
        &mut self,
        resource: CodecResource,
        amount: usize,
    ) -> Result<(), CodecError> {
        self.ensure_active()?;
        let remaining = match resource {
            CodecResource::Bytes => &mut self.remaining.bytes,
            CodecResource::Allocation => &mut self.remaining.allocation,
            CodecResource::Work => &mut self.remaining.work,
        };
        let Some(next) = remaining.checked_sub(amount) else {
            let remaining = *remaining;
            return self.reject(CodecError::ResourceLimit {
                resource,
                requested: amount,
                remaining,
            });
        };
        *remaining = next;
        Ok(())
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/core/README.md."
    )]
    pub fn count(
        &mut self,
        count: u64,
        maximum: u64,
    ) -> Result<usize, CodecError> {
        let count = self.checked_count(count, maximum)?;
        self.charge(CodecResource::Work, count.max(1))?;
        Ok(count)
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/core/README.md."
    )]
    pub fn allocate<T>(
        &mut self,
        count: u64,
        maximum: u64,
    ) -> Result<Vec<T>, CodecError> {
        let count = self.count(count, maximum)?;
        self.reserve(count)
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/core/README.md."
    )]
    pub fn reserve_capacity<T>(
        &mut self,
        output: &mut Vec<T>,
        count: u64,
        maximum: u64,
    ) -> Result<(), CodecError> {
        let count = self.checked_count(count, maximum)?;
        CapacityRequest::new(output, count)
            .execute(self)
            .map(|_| ())
    }

    fn checked_count(
        &mut self,
        count: u64,
        maximum: u64,
    ) -> Result<usize, CodecError> {
        self.ensure_active()?;
        if count > maximum {
            return self.reject(CodecError::CountLimit { count, maximum });
        }
        match usize::try_from(count) {
            Ok(count) => Ok(count),
            Err(_) => self.reject(CodecError::CountOverflow { count }),
        }
    }

    fn reserve<T>(&mut self, count: usize) -> Result<Vec<T>, CodecError> {
        let mut output = Vec::new();
        self.reserve_into(&mut output, count)?;
        Ok(output)
    }

    fn reserve_into<T>(
        &mut self,
        output: &mut Vec<T>,
        count: usize,
    ) -> Result<(), CodecError> {
        let Some(bytes) = count.checked_mul(size_of::<T>()) else {
            return self.reject(CodecError::SizeOverflow);
        };
        self.charge(CodecResource::Allocation, bytes)?;
        if let Err(source) = output.try_reserve_exact(count - output.len()) {
            return self.reject(CodecError::Allocation { bytes, source });
        }
        self.charge_capacity::<T>(output.capacity(), bytes)
    }

    fn charge_capacity<T>(
        &mut self,
        capacity: usize,
        requested_bytes: usize,
    ) -> Result<(), CodecError> {
        let Some(excess) = capacity
            .checked_mul(size_of::<T>())
            .and_then(|bytes| bytes.checked_sub(requested_bytes))
        else {
            return self.reject(CodecError::SizeOverflow);
        };
        self.charge(CodecResource::Allocation, excess)
    }

    fn transfer(&mut self, bytes: usize) -> Result<(), CodecError> {
        self.charge(CodecResource::Bytes, bytes)?;
        self.charge(CodecResource::Work, bytes.max(1))
    }

    fn ensure_active(&self) -> Result<(), CodecError> {
        if self.failed {
            Err(CodecError::Failed)
        } else {
            Ok(())
        }
    }

    fn reject<T>(&mut self, error: CodecError) -> Result<T, CodecError> {
        self.failed = true;
        Err(error)
    }
}

/// A borrowed input cursor delegated intact to nested decoders.
pub struct CodecReader<'input, 'budget> {
    input: &'input [u8],
    position: usize,
    budget: &'budget mut CodecBudget,
}

impl<'input, 'budget> CodecReader<'input, 'budget> {
    pub const fn new(
        input: &'input [u8],
        budget: &'budget mut CodecBudget,
    ) -> Self {
        Self {
            input,
            position: 0,
            budget,
        }
    }

    #[must_use]
    pub const fn buffer_len(&self) -> usize {
        self.input.len()
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/core/README.md."
    )]
    pub fn charge_work(&mut self, amount: usize) -> Result<(), CodecError> {
        self.budget.charge(CodecResource::Work, amount)
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/core/README.md."
    )]
    pub fn read_bytes(
        &mut self,
        length: usize,
    ) -> Result<&'input [u8], CodecError> {
        let end = self.available(length)?;
        self.budget.transfer(length)?;
        let bytes = &self.input[self.position..end];
        self.position = end;
        Ok(bytes)
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/core/README.md."
    )]
    pub fn read_u32(&mut self) -> Result<u32, CodecError> {
        Ok(u32::from_le_bytes(self.read_array()?))
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/core/README.md."
    )]
    pub fn read_u64(&mut self) -> Result<u64, CodecError> {
        Ok(u64::from_le_bytes(self.read_array()?))
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/core/README.md."
    )]
    pub fn read_field(&mut self) -> Result<BinaryField128, CodecError> {
        Ok(TowerBytes::from(self.read_array()?).into())
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/core/README.md."
    )]
    pub fn read_digest(&mut self) -> Result<[u8; 32], CodecError> {
        self.read_array()
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/core/README.md."
    )]
    pub fn allocate<T>(
        &mut self,
        count: u64,
        maximum: u64,
        minimum_wire_bytes: usize,
    ) -> Result<Vec<T>, CodecError> {
        let count = self.budget.checked_count(count, maximum)?;
        let Some(bytes) = count.checked_mul(minimum_wire_bytes) else {
            return self.budget.reject(CodecError::SizeOverflow);
        };
        self.available(bytes)?;
        self.budget.charge(CodecResource::Work, count.max(1))?;
        self.budget.reserve(count)
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/core/README.md."
    )]
    pub fn finish(self) -> Result<(), CodecError> {
        self.budget.ensure_active()?;
        let remaining = self.input.len() - self.position;
        if remaining != 0 {
            return self.budget.reject(CodecError::TrailingBytes { remaining });
        }
        Ok(())
    }

    fn available(&mut self, length: usize) -> Result<usize, CodecError> {
        self.budget.ensure_active()?;
        let Some(end) = self.position.checked_add(length) else {
            return self.budget.reject(CodecError::SizeOverflow);
        };
        if end > self.input.len() {
            return self.budget.reject(CodecError::Truncated {
                needed: length,
                remaining: self.input.len() - self.position,
            });
        }
        Ok(end)
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], CodecError> {
        let mut bytes = [0; N];
        bytes.copy_from_slice(self.read_bytes(N)?);
        Ok(bytes)
    }
}

/// A fixed output slice with no hidden allocation or growth.
pub struct CodecWriter<'output, 'budget> {
    output: &'output mut [u8],
    position: usize,
    budget: &'budget mut CodecBudget,
}

impl<'output, 'budget> CodecWriter<'output, 'budget> {
    pub fn new(
        output: &'output mut [u8],
        budget: &'budget mut CodecBudget,
    ) -> Self {
        Self {
            output,
            position: 0,
            budget,
        }
    }

    #[must_use]
    pub const fn buffer_len(&self) -> usize {
        self.output.len()
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/core/README.md."
    )]
    pub fn charge_work(&mut self, amount: usize) -> Result<(), CodecError> {
        self.budget.charge(CodecResource::Work, amount)
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/core/README.md."
    )]
    pub fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), CodecError> {
        self.budget.ensure_active()?;
        let Some(end) = self.position.checked_add(bytes.len()) else {
            return self.budget.reject(CodecError::SizeOverflow);
        };
        if end > self.output.len() {
            return self.budget.reject(CodecError::OutputTooSmall {
                needed: bytes.len(),
                remaining: self.output.len() - self.position,
            });
        }
        self.budget.transfer(bytes.len())?;
        self.output[self.position..end].copy_from_slice(bytes);
        self.position = end;
        Ok(())
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/core/README.md."
    )]
    pub fn write_u32(&mut self, value: u32) -> Result<(), CodecError> {
        self.write_bytes(&value.to_le_bytes())
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/core/README.md."
    )]
    pub fn write_u64(&mut self, value: u64) -> Result<(), CodecError> {
        self.write_bytes(&value.to_le_bytes())
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/core/README.md."
    )]
    pub fn write_field(
        &mut self,
        value: BinaryField128,
    ) -> Result<(), CodecError> {
        self.write_bytes(&<[u8; 16]>::from(TowerBytes::from(value)))
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/core/README.md."
    )]
    pub fn write_digest(
        &mut self,
        digest: &[u8; 32],
    ) -> Result<(), CodecError> {
        self.write_bytes(digest)
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/core/README.md."
    )]
    pub fn finish(self) -> Result<(), CodecError> {
        self.budget.ensure_active()?;
        let remaining = self.output.len() - self.position;
        if remaining != 0 {
            return self
                .budget
                .reject(CodecError::IncompleteOutput { remaining });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CapacityRequest, CodecBudget, CodecError, CodecLimits, CodecReader,
        CodecResource, CodecWriter,
    };

    #[test]
    fn capacity_request_abandonment_preserves_storage_and_budget()
    -> Result<(), CodecError> {
        let mut values = vec![7_u16, 11];
        let capacity = values.capacity();
        let pointer = values.as_ptr();
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 32,
            work: 9,
        });
        {
            let request = CapacityRequest::new(&mut values, 8);
            assert_eq!(request.retained_elements(), capacity);
            assert_eq!(request.replacement_elements(), 8);
            assert_eq!(request.reservation_work(), 8);
            budget.charge(CodecResource::Work, 1)?;
        }
        assert_eq!(values, [7, 11]);
        assert_eq!(values.capacity(), capacity);
        assert_eq!(values.as_ptr(), pointer);
        assert_eq!(budget.remaining.allocation, 32);
        assert_eq!(budget.remaining.work, 8);
        assert!(!budget.failed);
        Ok(())
    }

    #[test]
    fn capacity_request_grows_then_reuses_without_charges()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut values = vec![7_u16, 11];
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 128,
            work: 8,
        });
        let output =
            CapacityRequest::new(&mut values, 8).reserve(&mut budget, 8)?;
        assert_eq!(output, &[7, 11]);
        let capacity = output.capacity();
        assert!(capacity >= 8);
        let remaining = budget.remaining.allocation;
        assert_eq!(remaining, 128 - 2 * capacity);
        assert_eq!(budget.remaining.work, 0);
        for target in [0, 1, capacity] {
            let request = CapacityRequest::new(&mut values, target);
            assert_eq!(request.retained_elements(), capacity);
            assert_eq!(request.replacement_elements(), 0);
            assert_eq!(request.reservation_work(), 0);
            let output = request.reserve(&mut budget, target)?;
            assert_eq!(output, &[7, 11]);
            assert_eq!(output.capacity(), capacity);
        }
        assert_eq!(budget.remaining.allocation, remaining);
        assert_eq!(budget.remaining.work, 0);
        Ok(())
    }

    #[test]
    fn capacity_request_rechecks_budget_before_count_on_reuse()
    -> Result<(), CodecError> {
        let mut values = vec![7_u8];
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 0,
            work: 0,
        });
        let request = CapacityRequest::new(&mut values, 1);
        assert!(matches!(
            budget.charge(CodecResource::Work, 1),
            Err(CodecError::ResourceLimit {
                resource: CodecResource::Work,
                requested: 1,
                remaining: 0,
            })
        ));
        assert!(matches!(
            request.reserve(&mut budget, 0),
            Err(CodecError::Failed)
        ));
        assert!(matches!(
            budget.reserve_capacity(&mut values, 1, 0),
            Err(CodecError::Failed)
        ));
        let mut fresh = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 0,
            work: 0,
        });
        assert!(matches!(
            CapacityRequest::new(&mut values, 1).reserve(&mut fresh, 0),
            Err(CodecError::CapacityLimit {
                count: 1,
                maximum: 0
            })
        ));
        assert!(fresh.failed);
        assert_eq!(values, [7]);
        assert_eq!(fresh.remaining.work, 0);
        let mut retry = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 0,
            work: 0,
        });
        assert_eq!(
            CapacityRequest::new(&mut values, 1).reserve(&mut retry, 1)?,
            &[7]
        );
        Ok(())
    }

    #[test]
    fn capacity_request_work_failure_precedes_byte_overflow()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut values = vec![7_u16];
        let target = (usize::MAX / 2)
            .checked_add(1)
            .ok_or(CodecError::SizeOverflow)?;
        let maximum = target;
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: usize::MAX,
            work: 0,
        });
        assert!(matches!(
            CapacityRequest::new(&mut values, target).reserve(&mut budget, maximum),
            Err(CodecError::ResourceLimit {
                resource: CodecResource::Work,
                requested,
                remaining: 0,
            }) if requested == target
        ));
        assert_eq!(budget.remaining.allocation, usize::MAX);
        assert!(budget.failed);
        let mut fresh = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: usize::MAX,
            work: usize::MAX,
        });
        assert!(matches!(
            CapacityRequest::new(&mut values, target)
                .reserve(&mut fresh, maximum),
            Err(CodecError::SizeOverflow)
        ));
        assert_eq!(fresh.remaining.work, usize::MAX - target);
        assert_eq!(fresh.remaining.allocation, usize::MAX);
        assert!(fresh.failed);
        assert_eq!(values, [7]);
        Ok(())
    }

    #[test]
    fn capacity_request_allocation_refusal_retains_work_debit()
    -> Result<(), CodecError> {
        let mut values = vec![7_u8; 4];
        let capacity = values.capacity();
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 15,
            work: 16,
        });
        assert!(matches!(
            CapacityRequest::new(&mut values, 16).reserve(&mut budget, 16),
            Err(CodecError::ResourceLimit {
                resource: CodecResource::Allocation,
                requested: 16,
                remaining: 15,
            })
        ));
        assert_eq!(budget.remaining.work, 0);
        assert_eq!(budget.remaining.allocation, 15);
        assert!(budget.failed);
        assert_eq!(values, [7; 4]);
        assert_eq!(values.capacity(), capacity);
        let mut retry = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 64,
            work: 16,
        });
        let output =
            CapacityRequest::new(&mut values, 16).reserve(&mut retry, 16)?;
        assert_eq!(output, &[7; 4]);
        assert!(output.capacity() >= 16);
        Ok(())
    }

    #[test]
    fn capacity_request_impossible_capacity_retains_requested_debit()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut values = vec![7_u8];
        let capacity = values.capacity();
        let target = usize::try_from(isize::MAX)?
            .checked_add(1)
            .ok_or(CodecError::SizeOverflow)?;
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: usize::MAX,
            work: usize::MAX,
        });
        assert!(matches!(
            CapacityRequest::new(&mut values, target)
                .reserve(&mut budget, target),
            Err(CodecError::Allocation { bytes, .. }) if bytes == target
        ));
        assert_eq!(budget.remaining.work, usize::MAX - target);
        assert_eq!(budget.remaining.allocation, usize::MAX - target);
        assert!(budget.failed);
        assert_eq!(values, [7]);
        assert_eq!(values.capacity(), capacity);
        Ok(())
    }

    #[test]
    fn capacity_request_zero_sized_reuse_differs_from_allocation()
    -> Result<(), CodecError> {
        let mut values = Vec::<()>::new();
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 0,
            work: 0,
        });
        let request = CapacityRequest::new(&mut values, 3);
        assert_eq!(request.retained_elements(), usize::MAX);
        assert_eq!(request.replacement_elements(), 0);
        assert_eq!(request.reservation_work(), 0);
        assert!(request.reserve(&mut budget, 3)?.is_empty());
        assert!(
            CapacityRequest::new(&mut values, usize::MAX)
                .reserve(&mut budget, usize::MAX)?
                .is_empty()
        );
        assert_eq!(budget.remaining.allocation, 0);
        assert_eq!(budget.remaining.work, 0);
        assert!(matches!(
            budget.allocate::<()>(1, 1),
            Err(CodecError::ResourceLimit {
                resource: CodecResource::Work,
                requested: 1,
                remaining: 0,
            })
        ));
        Ok(())
    }

    #[test]
    fn capacity_request_growth_limit_precedes_reservation_debits()
    -> Result<(), CodecError> {
        let mut values = vec![7_u8];
        let capacity = values.capacity();
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 0,
            work: 0,
        });
        assert!(matches!(
            CapacityRequest::new(&mut values, 8).reserve(&mut budget, 7),
            Err(CodecError::CapacityLimit {
                count: 8,
                maximum: 7
            })
        ));
        assert_eq!(budget.remaining.work, 0);
        assert_eq!(budget.remaining.allocation, 0);
        assert!(budget.failed);
        assert_eq!(values, [7]);
        assert_eq!(values.capacity(), capacity);
        let mut retry = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 0,
            work: 0,
        });
        assert_eq!(
            CapacityRequest::new(&mut values, 1).reserve(&mut retry, 1)?,
            &[7]
        );
        Ok(())
    }

    #[test]
    fn failure_preserves_prior_and_partial_debits() -> Result<(), CodecError> {
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 4,
            allocation: 8,
            work: 3,
        });
        budget.charge(CodecResource::Allocation, 2)?;
        assert!(matches!(
            budget.transfer(4),
            Err(CodecError::ResourceLimit {
                resource: CodecResource::Work,
                requested: 4,
                remaining: 3,
            })
        ));
        assert_eq!(budget.remaining.bytes, 0);
        assert_eq!(budget.remaining.allocation, 6);
        assert_eq!(budget.remaining.work, 3);
        assert!(matches!(
            budget.charge(CodecResource::Allocation, 0),
            Err(CodecError::Failed)
        ));
        assert_eq!(budget.remaining.allocation, 6);
        Ok(())
    }

    #[test]
    fn reader_and_writer_share_conversion_work() -> Result<(), CodecError> {
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 8,
            allocation: 0,
            work: 13,
        });
        let input = 7_u32.to_le_bytes();
        let mut reader = CodecReader::new(&input, &mut budget);
        assert_eq!(reader.buffer_len(), 4);
        reader.charge_work(3)?;
        assert_eq!(reader.read_u32()?, 7);
        assert_eq!(reader.buffer_len(), 4);
        reader.finish()?;
        let mut output = [0; 4];
        let mut writer = CodecWriter::new(&mut output, &mut budget);
        assert_eq!(writer.buffer_len(), 4);
        writer.charge_work(2)?;
        writer.write_u32(7)?;
        assert_eq!(writer.buffer_len(), 4);
        writer.finish()?;
        assert_eq!(output, input);
        assert_eq!(budget.remaining.bytes, 0);
        assert_eq!(budget.remaining.work, 0);
        assert_eq!(budget.remaining.allocation, 0);
        Ok(())
    }

    #[test]
    fn borrowed_work_failure_poisoning_preserves_output()
    -> Result<(), CodecError> {
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 4,
            allocation: 0,
            work: 2,
        });
        let mut reader = CodecReader::new(&[], &mut budget);
        reader.charge_work(2)?;
        assert!(matches!(
            reader.charge_work(1),
            Err(CodecError::ResourceLimit {
                resource: CodecResource::Work,
                requested: 1,
                remaining: 0,
            })
        ));
        assert!(matches!(reader.finish(), Err(CodecError::Failed)));
        let mut output = [9; 4];
        let mut writer = CodecWriter::new(&mut output, &mut budget);
        assert_eq!(writer.buffer_len(), 4);
        assert!(matches!(writer.charge_work(0), Err(CodecError::Failed)));
        assert!(matches!(writer.write_u32(7), Err(CodecError::Failed)));
        assert!(matches!(writer.finish(), Err(CodecError::Failed)));
        assert_eq!(output, [9; 4]);
        assert_eq!(budget.remaining.bytes, 4);
        Ok(())
    }

    #[test]
    fn reservation_charges_capacity_and_zero_sized_work()
    -> Result<(), CodecError> {
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 32,
            work: 4,
        });
        let values = budget.allocate::<u64>(3, 3)?;
        assert_eq!(values.len(), 0);
        assert!(values.capacity() >= 3);
        assert_eq!(budget.remaining.allocation, 32 - 8 * values.capacity());
        let empty = budget.allocate::<()>(1, 1)?;
        assert_eq!(empty.len(), 0);
        assert_eq!(budget.remaining.allocation, 32 - 8 * values.capacity());
        assert_eq!(budget.remaining.work, 0);
        Ok(())
    }

    #[test]
    fn capacity_reuse_preserves_values_without_recharging()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 128,
            work: 8,
        });
        let mut values = vec![7_u64, 11];
        budget.reserve_capacity(&mut values, 8, 8)?;
        assert_eq!(values, [7, 11]);
        let capacity = values.capacity();
        let pointer = values.as_ptr();
        let remaining = budget.remaining.allocation;
        assert_eq!(remaining, 128 - capacity * size_of::<u64>());
        assert_eq!(budget.remaining.work, 0);
        budget.reserve_capacity(
            &mut values,
            u64::try_from(capacity)?,
            u64::MAX,
        )?;
        assert_eq!(values.as_ptr(), pointer);
        assert_eq!(values.capacity(), capacity);
        assert_eq!(values, [7, 11]);
        assert_eq!(budget.remaining.allocation, remaining);
        assert_eq!(budget.remaining.work, 0);
        Ok(())
    }

    #[test]
    fn capacity_reuse_validates_limits_and_failed_budgets()
    -> Result<(), CodecError> {
        let mut values = vec![7_u64];
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 0,
            work: 0,
        });
        let mut zero_sized = Vec::<()>::new();
        budget.reserve_capacity(&mut zero_sized, 3, 3)?;
        assert!(zero_sized.is_empty());
        budget.reserve_capacity(&mut values, 0, 0)?;
        assert!(matches!(
            budget.reserve_capacity(&mut values, 1, 0),
            Err(CodecError::CountLimit {
                count: 1,
                maximum: 0
            })
        ));
        assert!(matches!(
            budget.reserve_capacity(&mut values, 0, 0),
            Err(CodecError::Failed)
        ));
        assert_eq!(values, [7]);
        Ok(())
    }

    #[test]
    fn failed_growth_latches_without_changing_existing_values()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: usize::MAX,
            work: usize::MAX,
        });
        let mut values = vec![7_u8];
        let bytes = isize::MAX as usize + 1;
        let count = u64::try_from(bytes)?;
        let pointer = values.as_ptr();
        assert!(matches!(
            budget.reserve_capacity(&mut values, count, count),
            Err(CodecError::Allocation { bytes: actual, .. }) if actual == bytes
        ));
        assert_eq!(values, [7]);
        assert_eq!(values.as_ptr(), pointer);
        assert_eq!(budget.remaining.allocation, usize::MAX - bytes);
        assert!(matches!(
            budget.reserve_capacity(&mut values, 1, 1),
            Err(CodecError::Failed)
        ));
        Ok(())
    }

    #[test]
    fn capacity_excess_consumes_only_its_extra_allowance()
    -> Result<(), CodecError> {
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 8,
            work: 0,
        });
        budget.charge(CodecResource::Allocation, 4)?;
        budget.charge_capacity::<u8>(8, 4)?;
        assert_eq!(budget.remaining.allocation, 0);
        budget.charge(CodecResource::Allocation, 0)?;
        Ok(())
    }

    #[test]
    fn uncovered_capacity_excess_latches_after_requested_debit()
    -> Result<(), CodecError> {
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 7,
            work: 0,
        });
        budget.charge(CodecResource::Allocation, 4)?;
        assert!(matches!(
            budget.charge_capacity::<u8>(8, 4),
            Err(CodecError::ResourceLimit {
                resource: CodecResource::Allocation,
                requested: 4,
                remaining: 3,
            })
        ));
        assert_eq!(budget.remaining.allocation, 3);
        assert!(matches!(
            budget.charge(CodecResource::Allocation, 0),
            Err(CodecError::Failed)
        ));
        Ok(())
    }

    #[test]
    fn capacity_arithmetic_overflow_latches() -> Result<(), CodecError> {
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 8,
            work: 0,
        });
        budget.charge(CodecResource::Allocation, 2)?;
        assert!(matches!(
            budget.charge_capacity::<u16>(usize::MAX, 2),
            Err(CodecError::SizeOverflow)
        ));
        assert_eq!(budget.remaining.allocation, 6);
        assert!(matches!(
            budget.charge(CodecResource::Allocation, 0),
            Err(CodecError::Failed)
        ));
        Ok(())
    }
}
