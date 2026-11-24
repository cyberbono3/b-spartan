use std::mem::size_of;

use b_spartan_core::{CodecBudget, CodecResource};
use b_spartan_pcs::{CallerMemory, OpeningLimits};

use crate::r1cs::{FrontendLimits, Statement};

use super::{ExpectedContext, PolicyError, PolicyQuantity, VerifierPolicy};

pub(super) const PREFLIGHT_WORK: usize = 1024;

/// Current frontend/native ceilings and aggregate policy limits.
pub struct PolicyLimits {
    pub frontend: FrontendLimits,
    pub pcs: OpeningLimits,
    pub max_context_bytes: usize,
    pub max_peak_bytes: usize,
    pub max_retained_bytes: usize,
    pub max_work_units: usize,
    pub max_transcript_bytes: usize,
}

/// Other live storage, excluding frontend and policy handles; transcript is included.
#[derive(Clone, Copy, Debug)]
pub struct PolicyMemory {
    pub caller: CallerMemory,
    pub transcript_bytes: usize,
}

/// Current preflight costs; neither full-proof costs nor an allocation reservation.
#[derive(Debug, PartialEq, Eq)]
pub struct PolicyResources {
    pub context_bytes: usize,
    pub live_bytes: usize,
    pub retained_bytes: usize,
    pub work_units: usize,
}

impl PolicyLimits {
    pub(super) fn validate(&self) -> Result<(), PolicyError> {
        for (actual, limit, quantity) in [
            (
                self.pcs.commitment.max_peak_bytes,
                self.max_peak_bytes,
                PolicyQuantity::PeakBytes,
            ),
            (
                self.pcs.commitment.max_retained_bytes,
                self.max_retained_bytes,
                PolicyQuantity::RetainedBytes,
            ),
            (
                self.pcs.commitment.max_work_units,
                self.max_work_units,
                PolicyQuantity::WorkUnits,
            ),
            (
                self.pcs.transcript.max_buffer_bytes,
                self.max_transcript_bytes,
                PolicyQuantity::TranscriptBytes,
            ),
        ] {
            bound(actual, limit, quantity)?;
        }
        Ok(())
    }
}

impl PolicyMemory {
    fn validate(self, limits: &PolicyLimits) -> Result<(), PolicyError> {
        let caller = self.caller;
        if caller.retained_bytes > caller.live_bytes
            || self.transcript_bytes > caller.live_bytes
        {
            return Err(PolicyError::CallerMemory {
                live: caller.live_bytes,
                retained: caller.retained_bytes,
                transcript: self.transcript_bytes,
            });
        }
        bound(
            self.transcript_bytes,
            limits.max_transcript_bytes,
            PolicyQuantity::TranscriptBytes,
        )
    }
}

impl PolicyResources {
    pub(super) fn new(
        statement: &Statement<'_>,
        memory: PolicyMemory,
        limits: &PolicyLimits,
    ) -> Result<Self, PolicyError> {
        use PolicyQuantity as Q;
        memory.validate(limits)?;
        let context_bytes = checked(
            statement.binding_len(&limits.frontend)?.checked_add(32),
            Q::ContextBytes,
        )?;
        bound(context_bytes, limits.max_context_bytes, Q::ContextBytes)?;
        let circuit = statement.circuit().storage_bytes()?;
        let handles = sum(
            &[
                size_of::<VerifierPolicy>(),
                size_of::<ExpectedContext<'_>>(),
                size_of::<Statement<'_>>(),
            ],
            Q::PeakBytes,
        )?;
        let live_bytes = sum(
            &[
                circuit,
                statement.public_bits().len(),
                statement.batch_identity().as_bytes().len(),
                handles,
                memory.caller.live_bytes,
            ],
            Q::PeakBytes,
        )?;
        let retained_bytes = sum(
            &[
                circuit,
                statement.public_bits().len(),
                statement.batch_identity().as_bytes().len(),
                handles,
                memory.caller.retained_bytes,
            ],
            Q::RetainedBytes,
        )?;
        bound(live_bytes, limits.max_peak_bytes, Q::PeakBytes)?;
        bound(retained_bytes, limits.max_retained_bytes, Q::RetainedBytes)?;
        Ok(Self {
            context_bytes,
            live_bytes,
            retained_bytes,
            work_units: PREFLIGHT_WORK,
        })
    }
}

pub(super) fn checked(
    value: Option<usize>,
    quantity: PolicyQuantity,
) -> Result<usize, PolicyError> {
    value.ok_or(PolicyError::Overflow { quantity })
}

pub(super) fn sum(
    values: &[usize],
    quantity: PolicyQuantity,
) -> Result<usize, PolicyError> {
    values.iter().try_fold(0_usize, |total, &value| {
        checked(total.checked_add(value), quantity)
    })
}

pub(super) fn bound(
    actual: usize,
    limit: usize,
    quantity: PolicyQuantity,
) -> Result<(), PolicyError> {
    if actual > limit {
        return Err(PolicyError::Limit {
            quantity,
            actual,
            limit,
        });
    }
    Ok(())
}

pub(super) fn charge_work(
    work: usize,
    limits: &PolicyLimits,
    budget: &mut CodecBudget,
) -> Result<(), PolicyError> {
    bound(work, limits.max_work_units, PolicyQuantity::WorkUnits)?;
    budget.charge(CodecResource::Work, work)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::super::policy::tests::{circuit, limits, memory, statement};
    use super::*;

    #[test]
    fn checked_resource_arithmetic_rejects_overflow()
    -> Result<(), Box<dyn Error>> {
        assert_eq!(sum(&[2, 3], PolicyQuantity::PeakBytes)?, 5);
        assert!(matches!(
            sum(&[usize::MAX, 1], PolicyQuantity::PeakBytes),
            Err(PolicyError::Overflow {
                quantity: PolicyQuantity::PeakBytes
            })
        ));
        bound(10, 10, PolicyQuantity::ContextBytes)?;
        assert!(matches!(
            bound(11, 10, PolicyQuantity::ContextBytes),
            Err(PolicyError::Limit {
                quantity: PolicyQuantity::ContextBytes,
                actual: 11,
                limit: 10
            })
        ));
        Ok(())
    }

    #[test]
    fn nested_ceilings_cannot_exceed_application_policy()
    -> Result<(), Box<dyn Error>> {
        limits().validate()?;
        for index in 0..4 {
            let mut current = limits();
            let quantity = match index {
                0 => {
                    current.max_peak_bytes -= 1;
                    PolicyQuantity::PeakBytes
                }
                1 => {
                    current.max_retained_bytes -= 1;
                    PolicyQuantity::RetainedBytes
                }
                2 => {
                    current.max_work_units -= 1;
                    PolicyQuantity::WorkUnits
                }
                _ => {
                    current.max_transcript_bytes -= 1;
                    PolicyQuantity::TranscriptBytes
                }
            };
            assert!(matches!(
                current.validate(),
                Err(PolicyError::Limit { quantity: actual, .. }) if actual == quantity
            ));
        }
        Ok(())
    }

    #[test]
    fn caller_capacity_is_bounded_before_resource_use()
    -> Result<(), Box<dyn Error>> {
        memory().validate(&limits())?;
        let mut invalid = memory();
        invalid.caller.retained_bytes = 1;
        assert!(matches!(
            invalid.validate(&limits()),
            Err(PolicyError::CallerMemory {
                retained: 1,
                live: 0,
                ..
            })
        ));
        invalid.caller.retained_bytes = 0;
        invalid.transcript_bytes = 1;
        assert!(matches!(
            invalid.validate(&limits()),
            Err(PolicyError::CallerMemory {
                transcript: 1,
                live: 0,
                ..
            })
        ));
        invalid.caller.live_bytes = 1;
        invalid.validate(&limits())?;
        Ok(())
    }

    #[test]
    fn current_live_and_retained_caps_include_frontend_storage()
    -> Result<(), Box<dyn Error>> {
        let circuit = circuit()?;
        let statement = statement(&circuit)?;
        let costs = PolicyResources::new(&statement, memory(), &limits())?;
        let mut current = limits();
        current.max_peak_bytes = costs.live_bytes;
        current.max_retained_bytes = costs.retained_bytes;
        current.max_context_bytes = costs.context_bytes;
        PolicyResources::new(&statement, memory(), &current)?;
        let mut retained = memory();
        retained.caller.live_bytes = 1;
        retained.caller.retained_bytes = 1;
        current.max_peak_bytes += 1;
        assert!(matches!(
            PolicyResources::new(&statement, retained, &current),
            Err(PolicyError::Limit {
                quantity: PolicyQuantity::RetainedBytes,
                ..
            })
        ));
        current.max_peak_bytes -= 2;
        assert!(matches!(
            PolicyResources::new(&statement, memory(), &current),
            Err(PolicyError::Limit {
                quantity: PolicyQuantity::PeakBytes,
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn caller_size_overflow_and_context_limit_reject()
    -> Result<(), Box<dyn Error>> {
        let circuit = circuit()?;
        let statement = statement(&circuit)?;
        let mut oversized = memory();
        oversized.caller.live_bytes = usize::MAX;
        assert!(matches!(
            PolicyResources::new(&statement, oversized, &limits()),
            Err(PolicyError::Overflow {
                quantity: PolicyQuantity::PeakBytes
            })
        ));
        let mut current = limits();
        current.max_context_bytes = 65;
        assert!(matches!(
            PolicyResources::new(&statement, memory(), &current),
            Err(PolicyError::Limit {
                quantity: PolicyQuantity::ContextBytes,
                actual: 66,
                limit: 65
            })
        ));
        Ok(())
    }
}
