use crate::r1cs::FrontendError;
use crate::ring_switch::{RingCodecError, RingError};
use crate::sumcheck::SpartanError;
use b_spartan_core::{CodecError, TranscriptError};
use thiserror::Error;

/// Resource category for aggregate component ceilings.
#[derive(Debug, PartialEq, Eq)]
pub enum EnvelopeQuantity {
    Peak,
    Retained,
    Transcript,
    Capacity,
    Work,
}

/// Failure of checked aggregate component verification.
#[derive(Debug, Error)]
pub enum EnvelopeError {
    #[error("envelope arithmetic overflow")]
    Overflow,
    #[error("invalid external memory accounting")]
    CallerMemory,
    #[error("context differs from the expected canonical binding")]
    Context,
    #[cfg(all(test, feature = "prover"))]
    #[error("stored same-run witness claim differs from verified claim")]
    Claim,
    #[error("{quantity:?} requires {actual}, exceeding {limit}")]
    Limit {
        quantity: EnvelopeQuantity,
        actual: usize,
        limit: usize,
    },
    #[error(transparent)]
    Codec(#[from] CodecError),
    #[error(transparent)]
    Transcript(#[from] TranscriptError),
    #[error(transparent)]
    Frontend(#[from] FrontendError),
    #[error(transparent)]
    Spartan(#[from] SpartanError),
    #[error(transparent)]
    Ring(#[from] RingError),
    #[error(transparent)]
    RingCodec(#[from] RingCodecError),
}

pub(super) fn size(value: u128) -> Result<usize, EnvelopeError> {
    let value = usize::try_from(value).map_err(|_| EnvelopeError::Overflow)?;
    isize::try_from(value).map_err(|_| EnvelopeError::Overflow)?;
    Ok(value)
}

pub(super) fn bound(
    actual: usize,
    limit: usize,
    quantity: EnvelopeQuantity,
) -> Result<(), EnvelopeError> {
    if actual > limit {
        return Err(EnvelopeError::Limit {
            quantity,
            actual,
            limit,
        });
    }
    Ok(())
}
