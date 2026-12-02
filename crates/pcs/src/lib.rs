#![doc = include_str!("../tests/features/setup.md")]
#![cfg_attr(
    not(feature = "prover"),
    doc = include_str!("../tests/features/absence.md")
)]
#![cfg_attr(
    feature = "prover",
    doc = include_str!("../tests/features/availability.md")
)]

#[cfg(feature = "prover")]
mod commitment;
pub mod component;
mod field;
mod functional;
mod opening;
mod params;
mod resources;
mod root;
mod schedule;
mod transcript;

#[cfg(feature = "prover")]
pub use commitment::{CommitmentRequest, CommitmentScratch, CommitmentState};

pub use functional::FunctionalError;
pub use opening::wire::{OpeningCodecError, OpeningHeaderField};
pub use opening::{
    DirectOpening, OpeningError, OpeningLimits, OpeningPart, OpeningProof,
    OpeningRequest, OpeningWireVersion, RecursiveOpening,
};
pub use resources::{
    CallerMemory, CommitmentError, CommitmentLimits, CommitmentQuantity,
};
pub use root::CommitmentRoot;
pub use transcript::{PcsTranscriptError, TranscriptLimits};

pub use params::{
    AdmissionError, CandidateGeometry, GeometryLimits, GeometryQuantity,
    GeometryResources, LevelGeometry, ParameterError, PcsBranch,
    PcsEventCounts, PcsProfile,
};
