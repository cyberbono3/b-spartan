use std::ffi::OsString;

use b_spartan::r1cs::FrontendError;
use b_spartan_core::CodecError;
use thiserror::Error;

/// Typed argument, resource, component and output failures.
#[derive(Debug, Error)]
pub enum Blake3Error {
    #[error(
        "proving is unavailable: the public proof facade and admitted profile are not implemented; use --check-witness for component checks"
    )]
    ProvingUnavailable,
    #[error("unknown argument {argument:?}")]
    UnknownArgument { argument: OsString },
    #[error("unexpected additional argument {argument:?}")]
    ExtraArgument { argument: OsString },
    #[error("could not write example output")]
    Output(#[from] std::io::Error),
    #[error("example size arithmetic overflow")]
    Overflow,
    #[error("live storage {actual} exceeds limit {limit}")]
    LiveLimit { actual: usize, limit: usize },
    #[error("batch size {actual} is outside 1..={maximum}")]
    BatchSize { actual: usize, maximum: usize },
    #[error("block length {actual} exceeds 64")]
    BlockLength { actual: u32 },
    #[error("flags {actual} contain reserved bits")]
    Flags { actual: u32 },
    #[error("constructed {rows} rows and {private_bits} private bits")]
    CircuitShape { rows: usize, private_bits: usize },
    #[error("capacity {capacity} cannot hold {required} elements")]
    Capacity { required: usize, capacity: usize },
    #[error("invalid original column {column}")]
    Wire { column: usize },
    #[error("private slot {slot} was read before initialization")]
    Uninitialized { slot: usize },
    #[error("private slot {slot} was written twice")]
    DuplicateWrite { slot: usize },
    #[error("private slot {slot} was not assigned")]
    MissingAssignment { slot: usize },
    #[error("assignment value {value} is not a bit")]
    NonBit { value: u8 },
    #[error("output word {word} is {actual}, expected {expected}")]
    OutputMismatch {
        word: usize,
        expected: u32,
        actual: u32,
    },
    #[error(transparent)]
    Frontend(#[from] FrontendError),
    #[error(transparent)]
    Codec(#[from] CodecError),
}

impl From<crate::resource::ResourceError> for Blake3Error {
    fn from(error: crate::resource::ResourceError) -> Self {
        use crate::resource::ResourceError;
        match error {
            ResourceError::Overflow => Self::Overflow,
            ResourceError::LiveLimit { actual, limit } => {
                Self::LiveLimit { actual, limit }
            }
            ResourceError::Capacity { required, capacity } => {
                Self::Capacity { required, capacity }
            }
            ResourceError::Wire { column } => Self::Wire { column },
            ResourceError::Frontend(error) => Self::Frontend(error),
            ResourceError::Codec(error) => Self::Codec(error),
        }
    }
}

impl From<crate::command::ArgumentError> for Blake3Error {
    fn from(error: crate::command::ArgumentError) -> Self {
        match error {
            crate::command::ArgumentError::Unknown { argument } => {
                Self::UnknownArgument { argument }
            }
            crate::command::ArgumentError::Extra { argument } => {
                Self::ExtraArgument { argument }
            }
        }
    }
}
