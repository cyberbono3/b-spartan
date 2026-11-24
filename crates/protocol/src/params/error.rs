use b_spartan_core::CodecError;
use b_spartan_pcs::{AdmissionError, ParameterError, PcsProfile};
use thiserror::Error;

use crate::r1cs::FrontendError;

use super::{ProtocolVersion, SecurityModel};

/// The authoritative context component that differed from its echo.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContextField {
    Version,
    Profile,
    Circuit,
    OriginalDimensions,
    PaddedDimensions,
    Layout,
    Basis,
    PublicInputs,
    BatchIdentity,
    SecurityMinimum,
}

/// A current policy resource ceiling, independent of cumulative allowances.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyQuantity {
    ContextBytes,
    PeakBytes,
    RetainedBytes,
    WorkUnits,
    TranscriptBytes,
}

/// Caller-policy, context and resource failures without runtime approval.
#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("unknown protocol identifier")]
    UnknownProtocol,
    #[error("PCS profile configuration is missing")]
    MissingProfile,
    #[error("the requested security minimum must be nonzero")]
    EmptySecurityMinimum,
    #[error("security model {actual:?} differs from required {expected:?}")]
    SecurityModel {
        expected: SecurityModel,
        actual: SecurityModel,
    },
    #[error("security minimum {actual} is below required {minimum}")]
    SecurityDowngrade { minimum: u32, actual: u32 },
    #[error("context field {field:?} differs from the caller expectation")]
    Context { field: ContextField },
    #[error("{quantity:?} arithmetic overflow")]
    Overflow { quantity: PolicyQuantity },
    #[error("{quantity:?} {actual} exceeds current limit {limit}")]
    Limit {
        quantity: PolicyQuantity,
        actual: usize,
        limit: usize,
    },
    #[error(
        "caller memory live {live} cannot contain retained {retained} and transcript {transcript}"
    )]
    CallerMemory {
        live: usize,
        retained: usize,
        transcript: usize,
    },
    #[error(
        "application {version:?}/{profile:?} has no approved security mapping"
    )]
    UnapprovedApplication {
        version: ProtocolVersion,
        profile: PcsProfile,
    },
    #[error(transparent)]
    Frontend(#[from] FrontendError),
    #[error(transparent)]
    Parameters(#[from] ParameterError),
    #[error(transparent)]
    Codec(#[from] CodecError),
    #[error(transparent)]
    Admission(#[from] AdmissionError),
}
