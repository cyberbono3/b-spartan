use b_spartan_core::{
    BinaryField128, LayoutLimits, OriginalDimensions, PackedShape,
    TranscriptFrameLimits,
};
use b_spartan_pcs::{
    CallerMemory, CandidateGeometry, CommitmentRoot, OpeningLimits, PcsProfile,
};
use p3_field::PrimeCharacteristicRing;

use super::{RingError, RingPart, RingQuantity};

/// Current component ceilings, independent of cumulative shared codec allowances.
pub struct RingLimits {
    pub layout: LayoutLimits,
    pub pcs: OpeningLimits,
    pub max_peak_bytes: usize,
    pub max_retained_bytes: usize,
    pub max_work_units: usize,
    pub max_transcript_bytes: usize,
    pub frames: TranscriptFrameLimits,
}

/// Trusted component shape and native profile; no runtime-profile admission.
pub struct RingContext<'a> {
    pub(super) shape: &'a PackedShape,
    pub(super) profile: PcsProfile,
    pub(super) geometry: CandidateGeometry,
}

impl<'a> RingContext<'a> {
    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/protocol/README.md."
    )]
    pub fn new(
        shape: &'a PackedShape,
        profile: PcsProfile,
        limits: &RingLimits,
    ) -> Result<Self, RingError> {
        PackedShape::new(*shape.original(), &limits.layout)?;
        let geometry = CandidateGeometry::new(
            shape.dimensions().packed_elements,
            &limits.pcs.commitment.geometry,
        )?;
        Ok(Self {
            shape,
            profile,
            geometry,
        })
    }

    pub(super) fn validate(
        &self,
        limits: &RingLimits,
    ) -> Result<(), RingError> {
        Self::new(self.shape, self.profile, limits)?;
        Ok(())
    }

    pub(super) fn identity(&self) -> ContextIdentity {
        ContextIdentity {
            original: *self.shape.original(),
            profile: self.profile,
        }
    }

    pub(super) fn variables(&self) -> usize {
        self.shape.dimensions().n_p as usize
    }
}

/// One incoming bit-table claim in MSB point order.
#[derive(Clone, Copy)]
pub struct RingClaim<'a> {
    pub(super) point: &'a [BinaryField128],
    pub(super) value: BinaryField128,
    pub(super) prefix: usize,
}

impl<'a> RingClaim<'a> {
    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/protocol/README.md."
    )]
    pub fn new(
        point: &'a [BinaryField128],
        value: BinaryField128,
        context: &RingContext<'_>,
    ) -> Result<Self, RingError> {
        let n = context.variables();
        check_count(point.len(), n + 7, RingPart::InputPoint)?;
        let prefix = point[..n]
            .iter()
            .take_while(|&&v| {
                v == BinaryField128::ZERO || v == BinaryField128::ONE
            })
            .count();
        let address = point[..prefix].iter().try_fold(0_usize, |a, &v| {
            a.checked_mul(2)
                .and_then(|a| {
                    a.checked_add(usize::from(v == BinaryField128::ONE))
                })
                .ok_or(RingError::Overflow)
        })?;
        let span = 1_usize
            .checked_shl(
                u32::try_from(n - prefix).map_err(|_| RingError::Overflow)?,
            )
            .ok_or(RingError::Overflow)?;
        let end = address
            .checked_add(1)
            .and_then(|a| a.checked_mul(span))
            .ok_or(RingError::Overflow)?;
        check_limit(
            end,
            context.geometry.packed_elements(),
            RingQuantity::Capacity,
        )?;
        Ok(Self {
            point,
            value,
            prefix,
        })
    }
}

/// Trusted original root, incoming claim, current limits and explicit external memory.
pub struct RingRequest<'a> {
    pub context: &'a RingContext<'a>,
    pub root: CommitmentRoot,
    pub claim: RingClaim<'a>,
    pub limits: &'a RingLimits,
    pub caller_memory: CallerMemory,
}

impl RingRequest<'_> {
    pub(super) fn validate(&self) -> Result<(), RingError> {
        self.context.validate(self.limits)?;
        self.limits.check_pcs_limits()?;
        RingClaim::new(self.claim.point, self.claim.value, self.context)?;
        check_memory(
            self.caller_memory,
            size(self.claim.point.len() as u128 * 16)?,
        )
    }

    pub(super) fn rounds(&self) -> usize {
        self.context.variables() - self.claim.prefix
    }
}

impl RingLimits {
    pub(crate) fn check_pcs_limits(&self) -> Result<(), RingError> {
        check_limit(
            self.pcs.commitment.max_peak_bytes,
            self.max_peak_bytes,
            RingQuantity::PeakBytes,
        )?;
        check_limit(
            self.pcs.commitment.max_retained_bytes,
            self.max_retained_bytes,
            RingQuantity::RetainedBytes,
        )?;
        check_limit(
            self.pcs.commitment.max_work_units,
            self.max_work_units,
            RingQuantity::WorkUnits,
        )?;
        check_limit(
            self.pcs.transcript.max_buffer_bytes,
            self.max_transcript_bytes,
            RingQuantity::TranscriptBytes,
        )
    }
}

#[cfg(feature = "prover")]
/// Packed LSB-first input bytes before any incoming claim is selected.
pub struct RingCommitRequest<'a> {
    pub context: &'a RingContext<'a>,
    pub bits: &'a [u8],
    pub limits: &'a RingLimits,
    pub caller_memory: CallerMemory,
}

#[derive(Clone, Copy, PartialEq)]
pub(super) struct ContextIdentity {
    original: OriginalDimensions,
    profile: PcsProfile,
}

pub(super) fn size(value: u128) -> Result<usize, RingError> {
    let value = usize::try_from(value).map_err(|_| RingError::Overflow)?;
    isize::try_from(value).map_err(|_| RingError::Overflow)?;
    Ok(value)
}

pub(super) fn check_count(
    actual: usize,
    expected: usize,
    part: RingPart,
) -> Result<(), RingError> {
    if actual != expected {
        return Err(RingError::Count {
            part,
            expected,
            actual,
        });
    }
    Ok(())
}

pub(super) fn check_limit(
    actual: usize,
    limit: usize,
    quantity: RingQuantity,
) -> Result<(), RingError> {
    if actual > limit {
        return Err(RingError::Limit {
            quantity,
            actual,
            limit,
        });
    }
    Ok(())
}

pub(super) fn check_memory(
    memory: CallerMemory,
    minimum: usize,
) -> Result<(), RingError> {
    if memory.retained_bytes > memory.live_bytes || memory.live_bytes < minimum
    {
        return Err(RingError::CallerMemory {
            live: memory.live_bytes,
            retained: memory.retained_bytes,
            minimum,
        });
    }
    Ok(())
}

pub(super) fn with_storage(
    memory: CallerMemory,
    extra: usize,
) -> Result<CallerMemory, RingError> {
    Ok(CallerMemory {
        live_bytes: size(memory.live_bytes as u128 + extra as u128)?,
        retained_bytes: size(memory.retained_bytes as u128 + extra as u128)?,
    })
}
