use b_spartan_core::{ClaimError, CodecError, LayoutError, TranscriptError};
use b_spartan_pcs::{
    CommitmentError, OpeningCodecError, OpeningError, ParameterError,
};
use p3_sumcheck::ring_switch::bits::{
    BitPackingError, BitRingSwitchError, BitRingSwitchProofError,
    MalformedBitTensor,
};
use thiserror::Error;

use super::resource::RingResourceError;

/// The checked ring storage or work ceiling involved in a rejection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingQuantity {
    PeakBytes,
    RetainedBytes,
    WorkUnits,
    TranscriptBytes,
    Capacity,
}

/// Ring context, resource, reduction and exact PCS handoff failures.
#[derive(Debug, Error)]
pub enum RingError {
    #[error(transparent)]
    Layout(#[from] LayoutError),
    #[error(transparent)]
    Parameters(#[from] ParameterError),
    #[error(transparent)]
    Claim(#[from] ClaimError),
    #[error(transparent)]
    Codec(#[from] CodecError),
    #[error(transparent)]
    Transcript(#[from] TranscriptError),
    #[error(transparent)]
    Resource(#[from] RingResourceError),
    #[error(transparent)]
    Commitment(#[from] CommitmentError),
    #[error(transparent)]
    Opening(#[from] OpeningError),
    #[error(transparent)]
    Packing(#[from] BitPackingError),
    #[error(transparent)]
    Setup(#[from] BitRingSwitchError),
    #[error(transparent)]
    Reduction(#[from] BitRingSwitchProofError),
    #[error("ring size arithmetic overflow")]
    Overflow,
    #[error("ring context or original root differs from the owned object")]
    Context,
    #[error("ring {part:?} count {actual} differs from expected {expected}")]
    Count {
        part: RingPart,
        expected: usize,
        actual: usize,
    },
    #[error(
        "caller memory live {live}, retained {retained}, required at least {minimum}"
    )]
    CallerMemory {
        live: usize,
        retained: usize,
        minimum: usize,
    },
    #[error("ring {quantity:?} {actual} exceeds limit {limit}")]
    Limit {
        quantity: RingQuantity,
        actual: usize,
        limit: usize,
    },
}

/// A shape derived from trusted context rather than a proof field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingPart {
    InputPoint,
    PackedBits,
    Tensor,
    Rounds,
    Successor,
    Grinding,
}

/// Canonical ring envelope and nested PCS decoding failures.
#[derive(Debug, Error)]
pub enum RingCodecError {
    #[error(transparent)]
    Ring(#[from] RingError),
    #[error(transparent)]
    Codec(#[from] CodecError),
    #[error(transparent)]
    Pcs(#[from] OpeningCodecError),
    #[error(transparent)]
    Tensor(#[from] MalformedBitTensor),
    #[error("unsupported ring wire revision {actual}")]
    Revision { actual: u32 },
}
