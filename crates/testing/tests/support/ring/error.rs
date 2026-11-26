use thiserror::Error;

#[derive(Debug, Error)]
pub(crate) enum FixtureError {
    #[error(transparent)]
    Metadata(#[from] super::fixture_format::MetadataError),
    #[error("fixture allocation failed")]
    Allocation(#[from] std::collections::TryReserveError),
    #[error("fixture size arithmetic overflow")]
    Overflow,
    #[error("fixture integrity differs at {0:?}")]
    Integrity(FixtureCheckpoint),
    #[error("fixture I/O failed for {path:?}")]
    Io {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(transparent)]
    Utf8(#[from] std::str::Utf8Error),
    #[error(transparent)]
    Format(#[from] std::fmt::Error),
    #[error("fixture unexpectedly accepted; required {expected:?}")]
    UnexpectedAcceptance { expected: super::record::Mutation },
    #[error("fixture rejection differs from {expected:?}")]
    UnexpectedRejection {
        expected: super::record::Mutation,
        #[source]
        actual: b_spartan::ring_switch::RingCodecError,
    },
    #[error(transparent)]
    Layout(#[from] b_spartan_core::LayoutError),
    #[error(transparent)]
    Ring(#[from] b_spartan::ring_switch::RingError),
    #[error(transparent)]
    Wire(#[from] b_spartan::ring_switch::RingCodecError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FixtureCheckpoint {
    Metadata,
    Point,
    Resources,
    Proof,
    Claim,
    Transcript,
}
