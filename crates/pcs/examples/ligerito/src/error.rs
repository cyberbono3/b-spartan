use std::io;

use b_spartan_core::{ClaimError, CodecError, LayoutError};
use b_spartan_pcs::{
    CommitmentError, OpeningCodecError, OpeningError, ParameterError,
};
use thiserror::Error;

use super::command::MAX_VARIABLES;

#[derive(Debug, Error)]
pub(super) enum DemoError {
    #[error("explicit --component selection is required")]
    ComponentRequired,
    #[error("--help must be the only argument")]
    HelpMustBeStandalone,
    #[error("--component occurs more than once")]
    DuplicateComponent,
    #[error("--num-variables occurs more than once")]
    DuplicateDimension,
    #[error("--num-variables needs a decimal value")]
    MissingDimension,
    #[error("the dimension must contain one or two decimal digits")]
    InvalidDimension,
    #[error("dimension {variables} exceeds {MAX_VARIABLES}")]
    UnsupportedDimension { variables: u32 },
    #[error("unknown option or unexpected positional argument")]
    UnexpectedArgument,
    #[error("argument length {bytes} exceeds 32 bytes")]
    ArgumentLength { bytes: usize },
    #[error("more than three arguments were supplied")]
    ArgumentCount,
    #[error("example size arithmetic does not fit this platform")]
    SizeOverflow,
    #[error("table has {actual} entries; expected {expected}")]
    TableLength { expected: usize, actual: usize },
    #[error("point has {actual} coordinates; expected {expected}")]
    PointLength { expected: usize, actual: usize },
    #[error("checked shape and PCS geometry disagree")]
    ShapeMismatch,
    #[error("folding did not produce a constant polynomial")]
    Nonconstant,
    #[error("caller live bytes {actual} exceed current cap {limit}")]
    CurrentMemory { actual: usize, limit: usize },
    #[error("caller retained bytes {actual} exceed current cap {limit}")]
    CurrentRetained { actual: usize, limit: usize },
    #[error(transparent)]
    Layout(#[from] LayoutError),
    #[error(transparent)]
    Claim(#[from] ClaimError),
    #[error(transparent)]
    Codec(#[from] CodecError),
    #[error(transparent)]
    Parameters(#[from] ParameterError),
    #[error(transparent)]
    Commitment(#[from] CommitmentError),
    #[error(transparent)]
    Opening(#[from] OpeningError),
    #[error(transparent)]
    ProofLength(#[from] OpeningCodecError),
    #[error(transparent)]
    Output(#[from] io::Error),
}
