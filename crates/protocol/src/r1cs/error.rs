use b_spartan_core::{CodecError, LayoutError};
use thiserror::Error;

use super::MatrixId;

/// The frontend input, resource or representation involved in a failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrontendQuantity {
    Rows,
    RawEntries,
    Nonzeros,
    CircuitBytes,
    BindingBytes,
    BatchIdentityBytes,
    LiveBytes,
    WorkUnits,
    PublicBits,
    PrivateBytes,
    Row,
    Column,
    RowPoint,
    WirePoint,
    TablePoint,
    Version,
    LayoutId,
    BasisId,
}

/// Malformed frontend inputs, bounded resource failures and unsatisfied Boolean rows.
#[derive(Debug, Error)]
pub enum FrontendError {
    #[error("frontend layout failed: {0}")]
    Layout(#[from] LayoutError),
    #[error("frontend budget or bytes failed: {0}")]
    Budget(#[from] CodecError),
    #[error("frontend size arithmetic overflow")]
    Overflow,
    #[error("{quantity:?} has length {actual}; expected {expected}")]
    Count {
        quantity: FrontendQuantity,
        expected: usize,
        actual: usize,
    },
    #[error("{quantity:?} value {actual} exceeds limit {limit}")]
    Limit {
        quantity: FrontendQuantity,
        limit: usize,
        actual: usize,
    },
    #[error("{quantity:?} input {index} has non-bit value {value}")]
    NonBit {
        quantity: FrontendQuantity,
        index: usize,
        value: u8,
    },
    #[error("{matrix:?} row {row} column {column} exceeds wire bound {bound}")]
    InputIndex {
        matrix: MatrixId,
        row: usize,
        column: usize,
        bound: usize,
    },
    #[error("{quantity:?} index {index} exceeds bound {bound}")]
    Index {
        quantity: FrontendQuantity,
        index: usize,
        bound: usize,
    },
    #[error("{matrix:?} row {row} index {column} does not follow {previous}")]
    NonCanonical {
        matrix: MatrixId,
        row: usize,
        previous: usize,
        column: usize,
    },
    #[error(
        "{quantity:?} identifier {actual} differs from supported {expected}"
    )]
    Identifier {
        quantity: FrontendQuantity,
        expected: u32,
        actual: u32,
    },
    #[error(
        "instance {instance} has nonzero unused witness bits in byte {value}"
    )]
    TailBits { instance: usize, value: u8 },
    #[error("instance {instance} does not satisfy row {row}")]
    Unsatisfied { instance: usize, row: usize },
    #[error("witness view belongs to another statement")]
    WitnessMismatch,
}
