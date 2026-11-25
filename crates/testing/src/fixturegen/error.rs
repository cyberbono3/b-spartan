use std::{
    collections::TryReserveError, io, num::ParseIntError, path::PathBuf,
};

use thiserror::Error;

#[derive(Debug, Error)]
pub(crate) enum GeneratorError {
    #[error(transparent)]
    RingFixture(#[from] super::ring::error::FixtureError),
    #[error("expected --input PATH --output PATH, or --help")]
    Arguments,
    #[error("maintenance path is not confined: {path:?}")]
    Path { path: PathBuf },
    #[error("maintenance I/O failed for {path:?}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("maintenance size {actual} exceeds {maximum}")]
    Size { actual: usize, maximum: usize },
    #[error("accepted parent asset changed: {path:?}")]
    AssetIntegrity { path: PathBuf },
    #[error("invalid TSV record at line {line}, column {column}")]
    Record { line: usize, column: usize },
    #[error("invalid integer at line {line}")]
    Integer {
        line: usize,
        #[source]
        source: ParseIntError,
    },
    #[error("invalid lowercase hexadecimal encoding")]
    Hex,
    #[error("maintenance arithmetic overflow")]
    Overflow,
    #[error("maintenance allocation failed")]
    Allocation(#[from] TryReserveError),
    #[error("independent oracle mismatch at {checkpoint:?}")]
    Oracle { checkpoint: OracleCheckpoint },
    #[error("independent oracle work limit exceeded")]
    OracleWork,
    #[error("independent oracle storage limit exceeded")]
    OracleMemory,
    #[error("maintenance provenance differs at {item:?}")]
    Provenance { item: ProvenanceItem },
    #[error("maintenance process {program} exited with {code:?}")]
    Process {
        program: &'static str,
        code: Option<i32>,
    },
    #[error("maintenance input is not UTF-8")]
    Utf8(#[from] std::str::Utf8Error),
    #[error("maintenance output formatting failed")]
    Format(#[from] std::fmt::Error),
    #[error("maintenance deadline exceeded")]
    Deadline,
    #[error("negative result differs from its independently fixed expectation")]
    Negative,
    #[error("opening unexpectedly accepted; required {expected:?}")]
    UnexpectedAcceptance { expected: super::manifest::Expected },
    #[error("opening rejection differs from {expected:?}")]
    UnexpectedRejection {
        expected: super::manifest::Expected,
        #[source]
        actual: b_spartan_pcs::OpeningError,
    },
    #[error(transparent)]
    Reference(#[from] b_spartan_tests::ReferenceError),
    #[error(transparent)]
    Parameters(#[from] b_spartan_pcs::ParameterError),
    #[error(transparent)]
    Commitment(#[from] b_spartan_pcs::CommitmentError),
    #[error(transparent)]
    Opening(#[from] b_spartan_pcs::OpeningError),
    #[error(transparent)]
    OpeningCodec(#[from] b_spartan_pcs::OpeningCodecError),
    #[error(transparent)]
    Codec(#[from] b_spartan_core::CodecError),
    #[error(transparent)]
    Layout(#[from] b_spartan_core::LayoutError),
    #[error(transparent)]
    Claim(#[from] b_spartan_core::ClaimError),
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum ProvenanceItem {
    Source,
    Tree,
    Lock,
    Toolchain,
    Target,
    Dependency,
    Limits,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OracleCheckpoint {
    Basis,
    Root,
    Evaluation,
    Round,
    Authentication,
    Terminal,
}

impl From<super::fixture_format::MetadataError> for GeneratorError {
    fn from(error: super::fixture_format::MetadataError) -> Self {
        match error {
            super::fixture_format::MetadataError::Size {
                actual,
                maximum,
                ..
            } => Self::Size { actual, maximum },
            super::fixture_format::MetadataError::Record { line, column } => {
                Self::Record { line, column }
            }
            super::fixture_format::MetadataError::Integer { line, source } => {
                Self::Integer { line, source }
            }
            super::fixture_format::MetadataError::Hex => Self::Hex,
            super::fixture_format::MetadataError::Overflow => Self::Overflow,
        }
    }
}
