use std::collections::TryReserveError;
use std::mem::{align_of, size_of};

use b_spartan_core::CodecError;
use ligerito_binary_fields::BinaryElem128;
use ligerito_merkle::Hash;
use thiserror::Error;

#[cfg(feature = "prover")]
use crate::CandidateGeometry;
use crate::{AdmissionError, GeometryLimits, ParameterError, PcsProfile};

/// Current limits for one PCS commitment operation and its eligible scratch.
pub struct CommitmentLimits {
    pub geometry: GeometryLimits,
    pub max_peak_bytes: usize,
    pub max_retained_bytes: usize,
    pub max_work_units: usize,
}

/// Other caller-owned storage live throughout the current operation.
#[derive(Clone, Copy, Debug)]
pub struct CallerMemory {
    pub live_bytes: usize,
    pub retained_bytes: usize,
}

impl CallerMemory {
    pub(crate) fn validate(self) -> Result<(), CommitmentError> {
        if self.retained_bytes > self.live_bytes {
            return Err(CommitmentError::CallerMemory {
                live_bytes: self.live_bytes,
                retained_bytes: self.retained_bytes,
            });
        }
        Ok(())
    }
}

/// The native storage or structural work budget involved in a failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitmentQuantity {
    PeakBytes,
    RetainedBytes,
    WorkUnits,
}

/// Commitment policy, compatibility, resource and allocation failures.
#[derive(Debug, Error)]
pub enum CommitmentError {
    #[error(transparent)]
    Codec(#[from] CodecError),
    #[error(transparent)]
    Admission(#[from] AdmissionError),
    #[error(transparent)]
    Parameters(#[from] ParameterError),
    #[error("table length {actual} differs from expected {expected}")]
    TableLength { expected: usize, actual: usize },
    #[error("scratch and commitment contexts differ")]
    ContextMismatch,
    #[error("the native memory layout is unsupported")]
    UnsupportedLayout,
    #[error(
        "caller retained bytes {retained_bytes} exceed live bytes {live_bytes}"
    )]
    CallerMemory {
        live_bytes: usize,
        retained_bytes: usize,
    },
    #[error("{quantity:?} does not fit the supported allocation size")]
    SizeOverflow { quantity: CommitmentQuantity },
    #[error("{quantity:?} {actual} exceeds current limit {limit}")]
    LimitExceeded {
        quantity: CommitmentQuantity,
        actual: usize,
        limit: usize,
    },
    #[error("native input reservation failed")]
    Allocation(#[from] TryReserveError),
    #[error("native commitment construction returned no root")]
    MissingRoot,
}

pub(crate) fn check_capacity<T>(
    buffer: &Vec<T>,
    requested: usize,
) -> Result<(), CommitmentError> {
    let maximum = bounded_size(
        requested as u128 * 2 * size_of::<T>() as u128,
        CommitmentQuantity::RetainedBytes,
    )?;
    let actual = bounded_size(
        buffer.capacity() as u128 * size_of::<T>() as u128,
        CommitmentQuantity::RetainedBytes,
    )?;
    check_limit(actual, maximum, CommitmentQuantity::RetainedBytes)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct CommitmentContext {
    pub(crate) profile: PcsProfile,
    pub(crate) elements: usize,
    pub(crate) rows: usize,
    pub(crate) columns: usize,
    pub(crate) encoded_rows: usize,
}

impl CommitmentContext {
    #[cfg(feature = "prover")]
    pub(crate) fn new(
        profile: PcsProfile,
        geometry: &CandidateGeometry,
    ) -> Self {
        let level = &geometry.levels()[0];
        Self {
            profile,
            elements: geometry.packed_elements(),
            rows: level.row_count,
            columns: level.row_width,
            encoded_rows: level.encoded_rows,
        }
    }
}

pub(crate) struct CommitmentResources {
    pub(crate) peak_bytes: usize,
    #[cfg(feature = "prover")]
    pub(crate) retained_bytes: usize,
    pub(crate) work_units: usize,
}

impl CommitmentResources {
    pub(crate) fn new(
        context: CommitmentContext,
        capacity: usize,
    ) -> Result<Self, CommitmentError> {
        let elements = context.elements as u128;
        let rows = context.rows as u128;
        let encoded_rows = context.encoded_rows as u128;
        let columns = context.columns as u128;
        let depth = u128::from(context.encoded_rows.ilog2());
        let fields = size_of::<BinaryElem128>() as u128;
        let hashes = size_of::<Hash>() as u128;
        let retained = retained_field_bytes(context, capacity)
            + (2 * encoded_rows + 4) * hashes
            + (depth + 1) * size_of::<Vec<Hash>>() as u128;
        let encoder = (3 * encoded_rows + rows + 2 * depth + 1) * fields;
        let row_hashing =
            encoded_rows * hashes + encoded_rows.min(256) * columns * fields;
        let work = 128 * elements
            + 16 * encoded_rows * (columns + 1) * (depth + 1)
            + 4096 * (depth + 1) * (depth + 1)
            + 16 * 4 * elements
            + 64 * (2 * encoded_rows - 1);
        Ok(Self {
            peak_bytes: bounded_size(
                retained + encoder + row_hashing,
                CommitmentQuantity::PeakBytes,
            )?,
            #[cfg(feature = "prover")]
            retained_bytes: bounded_size(
                retained,
                CommitmentQuantity::RetainedBytes,
            )?,
            work_units: usize::try_from(work).map_err(|_| {
                CommitmentError::SizeOverflow {
                    quantity: CommitmentQuantity::WorkUnits,
                }
            })?,
        })
    }

    #[cfg(feature = "prover")]
    pub(crate) fn check(
        &self,
        limits: &CommitmentLimits,
    ) -> Result<(), CommitmentError> {
        check_limit(
            self.peak_bytes,
            limits.max_peak_bytes,
            CommitmentQuantity::PeakBytes,
        )?;
        check_limit(
            self.retained_bytes,
            limits.max_retained_bytes,
            CommitmentQuantity::RetainedBytes,
        )?;
        check_limit(
            self.work_units,
            limits.max_work_units,
            CommitmentQuantity::WorkUnits,
        )
    }
}

pub(crate) fn retained_field_bytes(
    context: CommitmentContext,
    capacity: usize,
) -> u128 {
    (capacity as u128 + 4 * context.elements as u128)
        * size_of::<BinaryElem128>() as u128
}

pub(crate) fn bounded_size(
    value: u128,
    quantity: CommitmentQuantity,
) -> Result<usize, CommitmentError> {
    let value = usize::try_from(value)
        .map_err(|_| CommitmentError::SizeOverflow { quantity })?;
    if value > isize::MAX as usize {
        return Err(CommitmentError::SizeOverflow { quantity });
    }
    Ok(value)
}

pub(crate) fn check_limit(
    actual: usize,
    limit: usize,
    quantity: CommitmentQuantity,
) -> Result<(), CommitmentError> {
    if actual > limit {
        return Err(CommitmentError::LimitExceeded {
            quantity,
            actual,
            limit,
        });
    }
    Ok(())
}

pub(crate) fn check_layout(
    little_endian: bool,
    size: usize,
    alignment: usize,
) -> Result<(), CommitmentError> {
    if !little_endian || size != 16 || alignment != align_of::<u128>() {
        return Err(CommitmentError::UnsupportedLayout);
    }
    Ok(())
}
