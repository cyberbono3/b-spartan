use std::collections::TryReserveError;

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

/// Input bounds, byte decoding, capacity and shared resource failures.
#[derive(Debug, Error)]
pub enum CodecError {
    #[error("codec budget has already failed")]
    Failed,
    #[error("count {count} exceeds caller maximum {maximum}")]
    CountLimit { count: u64, maximum: u64 },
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
        let Some(bytes) = count.checked_mul(size_of::<T>()) else {
            return self.reject(CodecError::SizeOverflow);
        };
        self.charge(CodecResource::Allocation, bytes)?;
        let mut output = Vec::new();
        if let Err(source) = output.try_reserve_exact(count) {
            return self.reject(CodecError::Allocation { bytes, source });
        }
        Ok(output)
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
    use super::{CodecBudget, CodecError, CodecLimits, CodecResource};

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
}
