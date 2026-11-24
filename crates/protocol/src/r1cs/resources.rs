use b_spartan_core::{CodecBudget, CodecResource, LayoutLimits};

use super::{FrontendError, FrontendQuantity};

/// Explicit current frontend ceilings in addition to cumulative codec allowances.
pub struct FrontendLimits {
    pub layout: LayoutLimits,
    pub max_raw_entries: usize,
    pub max_nonzeros: usize,
    pub max_circuit_bytes: usize,
    pub max_batch_identity_bytes: usize,
    pub max_live_bytes: usize,
    pub max_work_units: usize,
}

pub(super) fn checked(value: Option<usize>) -> Result<usize, FrontendError> {
    value.ok_or(FrontendError::Overflow)
}

pub(super) fn count(
    actual: usize,
    expected: usize,
    quantity: FrontendQuantity,
) -> Result<(), FrontendError> {
    if actual != expected {
        return Err(FrontendError::Count {
            quantity,
            expected,
            actual,
        });
    }
    Ok(())
}

pub(super) fn bound(
    actual: usize,
    limit: usize,
    quantity: FrontendQuantity,
) -> Result<(), FrontendError> {
    if actual > limit {
        return Err(FrontendError::Limit {
            quantity,
            limit,
            actual,
        });
    }
    Ok(())
}

pub(super) fn work(
    amount: usize,
    limits: &FrontendLimits,
    budget: &mut CodecBudget,
) -> Result<(), FrontendError> {
    bound(amount, limits.max_work_units, FrontendQuantity::WorkUnits)?;
    budget.charge(CodecResource::Work, amount)?;
    Ok(())
}
