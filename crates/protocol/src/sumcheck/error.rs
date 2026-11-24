use std::collections::TryReserveError;

use b_spartan_core::{CodecError, TranscriptError};
use p3_sumcheck::generic_degree::GenericDegreeError;
use thiserror::Error;

use crate::r1cs::FrontendError;

/// The ordinary Spartan reduction whose claim failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpartanStage {
    Outer,
    Inner,
}

/// A shape component fixed by the expected statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpartanPart {
    OuterRounds,
    InnerRounds,
    RoundWidth,
    Grinding,
    Point,
    Table,
}

/// A current component resource ceiling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpartanQuantity {
    PeakBytes,
    RetainedBytes,
    WorkUnits,
    TranscriptBytes,
    Capacity,
}

/// Structured failures of the scoped Spartan reduction.
#[derive(Debug, Error)]
pub enum SpartanError {
    #[error("frontend validation failed: {0}")]
    Frontend(#[from] FrontendError),
    #[error("shared budget failed: {0}")]
    Budget(#[from] CodecError),
    #[error("transcript operation failed: {0}")]
    Transcript(#[from] TranscriptError),
    #[error("generic sumcheck failed: {0}")]
    Driver(#[from] GenericDegreeError),
    #[error("{part:?} count {actual} differs from expected {expected}")]
    Count {
        part: SpartanPart,
        expected: usize,
        actual: usize,
    },
    #[error("{stage:?} initial claim differs from the expected sum")]
    InitialClaim { stage: SpartanStage },
    #[error("{stage:?} terminal identity failed")]
    TerminalClaim { stage: SpartanStage },
    #[error("Spartan resource arithmetic overflow")]
    Overflow,
    #[error("capacity {actual} exceeds limit {limit}")]
    Capacity { actual: usize, limit: usize },
    #[error("{quantity:?} usage {actual} exceeds limit {limit}")]
    Limit {
        quantity: SpartanQuantity,
        actual: usize,
        limit: usize,
    },
    #[error("retained caller memory {retained} exceeds live memory {live}")]
    CallerMemory { live: usize, retained: usize },
    #[error("could not reserve {bytes} bytes")]
    Allocation {
        bytes: usize,
        #[source]
        source: TryReserveError,
    },
}
