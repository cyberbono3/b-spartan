use std::collections::TryReserveError;
use std::mem::{align_of, size_of};

use b_spartan_core::BinaryField128;
use ligerito::data_structures::RecursiveLigeroWitness;
use ligerito::ligero::ligero_commit;
use ligerito_binary_fields::BinaryElem128;
use ligerito_merkle::Hash;
use ligerito_reed_solomon::ReedSolomon;
use thiserror::Error;

use crate::field::NativeValue;
use crate::{
    AdmissionError, CandidateGeometry, GeometryLimits, ParameterError,
    PcsProfile,
};

/// Current limits for one PCS commitment operation and its eligible scratch.
pub struct CommitmentLimits {
    pub geometry: GeometryLimits,
    pub max_peak_bytes: usize,
    pub max_retained_bytes: usize,
    pub max_work_units: usize,
}

/// Caller-owned candidate geometry, table, profile and current limits.
#[derive(Clone, Copy)]
pub struct CommitmentRequest<'a> {
    pub profile: PcsProfile,
    pub geometry: &'a CandidateGeometry,
    pub table: &'a [BinaryField128],
    pub limits: &'a CommitmentLimits,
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
    Admission(#[from] AdmissionError),
    #[error(transparent)]
    Parameters(#[from] ParameterError),
    #[error("table length {actual} differs from expected {expected}")]
    TableLength { expected: usize, actual: usize },
    #[error("scratch and commitment contexts differ")]
    ContextMismatch,
    #[error("the native memory layout is unsupported")]
    UnsupportedLayout,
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

/// The original native 32-byte commitment, without profile approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitmentRoot([u8; 32]);

impl From<CommitmentRoot> for [u8; 32] {
    fn from(root: CommitmentRoot) -> Self {
        root.0
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct CommitmentContext {
    profile: PcsProfile,
    elements: usize,
    rows: usize,
    columns: usize,
    encoded_rows: usize,
}

impl CommitmentContext {
    fn new(profile: PcsProfile, geometry: &CandidateGeometry) -> Self {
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

struct CommitmentResources {
    peak_bytes: usize,
    retained_bytes: usize,
    work_units: usize,
}

impl CommitmentResources {
    fn new(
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

    fn check(&self, limits: &CommitmentLimits) -> Result<(), CommitmentError> {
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

/// Eligible native input capacity, separate from every live commitment state.
#[derive(Default)]
pub struct CommitmentScratch {
    context: Option<CommitmentContext>,
    input: Vec<BinaryElem128>,
}

impl CommitmentScratch {
    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/pcs/README.md."
    )]
    pub fn commit(
        &mut self,
        request: CommitmentRequest<'_>,
    ) -> Result<CommitmentState<'_>, CommitmentError> {
        self.input.clear();
        request.profile.check_admission()?;
        self.commit_component(request)
    }

    fn commit_component(
        &mut self,
        request: CommitmentRequest<'_>,
    ) -> Result<CommitmentState<'_>, CommitmentError> {
        self.input.clear();
        let result = self.commit_inner(request);
        match result {
            Ok(retained) => Ok(CommitmentState {
                retained,
                lease: ScratchLease {
                    scratch: self,
                    released_input: None,
                },
            }),
            Err(error) => {
                self.input.clear();
                Err(error)
            }
        }
    }

    fn commit_inner(
        &mut self,
        request: CommitmentRequest<'_>,
    ) -> Result<RetainedCommitment, CommitmentError> {
        let geometry = CandidateGeometry::new(
            request.geometry.packed_elements(),
            &request.limits.geometry,
        )?;
        let context = CommitmentContext::new(request.profile, &geometry);
        self.check_context(context)?;
        if request.table.len() != context.elements {
            return Err(CommitmentError::TableLength {
                expected: context.elements,
                actual: request.table.len(),
            });
        }
        check_layout(
            cfg!(target_endian = "little"),
            size_of::<BinaryElem128>(),
            align_of::<BinaryElem128>(),
        )?;
        CommitmentResources::new(
            context,
            self.input.capacity().max(context.elements),
        )?
        .check(request.limits)?;
        self.input.try_reserve_exact(context.elements)?;
        CommitmentResources::new(context, self.input.capacity())?
            .check(request.limits)?;
        self.input.extend(
            request
                .table
                .iter()
                .copied()
                .map(|value| BinaryElem128::from(NativeValue::from(value))),
        );
        let encoder = ReedSolomon::new(context.rows, context.encoded_rows);
        let witness =
            ligero_commit(&self.input, context.rows, context.columns, &encoder);
        let root = CommitmentRoot(
            witness
                .tree
                .get_root()
                .root
                .ok_or(CommitmentError::MissingRoot)?,
        );
        let retained_bytes =
            retained_bytes(context, self.input.capacity(), &witness)?;
        check_limit(
            retained_bytes,
            request.limits.max_retained_bytes,
            CommitmentQuantity::RetainedBytes,
        )?;
        self.context = Some(context);
        Ok(RetainedCommitment {
            context,
            root,
            input: std::mem::take(&mut self.input),
            witness,
        })
    }

    fn check_context(
        &self,
        context: CommitmentContext,
    ) -> Result<(), CommitmentError> {
        if self.context.is_some_and(|expected| expected != context) {
            return Err(CommitmentError::ContextMismatch);
        }
        Ok(())
    }
}

struct RetainedCommitment {
    context: CommitmentContext,
    root: CommitmentRoot,
    input: Vec<BinaryElem128>,
    witness: RecursiveLigeroWitness<BinaryElem128>,
}

/// Original native buffers exclusively borrowing their originating scratch.
pub struct CommitmentState<'scratch> {
    retained: RetainedCommitment,
    lease: ScratchLease<'scratch>,
}

struct ScratchLease<'scratch> {
    scratch: &'scratch mut CommitmentScratch,
    released_input: Option<Vec<BinaryElem128>>,
}

impl Drop for ScratchLease<'_> {
    fn drop(&mut self) {
        if let Some(mut input) = self.released_input.take() {
            input.clear();
            self.scratch.input = input;
        }
    }
}

impl CommitmentState<'_> {
    #[must_use]
    pub const fn root(&self) -> CommitmentRoot {
        self.retained.root
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/pcs/README.md."
    )]
    pub fn release(
        mut self,
        limits: &CommitmentLimits,
    ) -> Result<(), CommitmentError> {
        let state = self.retained;
        CandidateGeometry::new(state.context.elements, &limits.geometry)?;
        check_limit(
            2 * state.witness.tree.layers.len() + 2,
            limits.max_work_units,
            CommitmentQuantity::WorkUnits,
        )?;
        let retained = retained_bytes(
            state.context,
            state.input.capacity(),
            &state.witness,
        )? as u128
            + self.lease.scratch.input.capacity() as u128
                * size_of::<BinaryElem128>() as u128;
        let retained =
            bounded_size(retained, CommitmentQuantity::RetainedBytes)?;
        check_limit(
            retained,
            limits.max_retained_bytes,
            CommitmentQuantity::RetainedBytes,
        )?;
        check_limit(
            retained,
            limits.max_peak_bytes,
            CommitmentQuantity::PeakBytes,
        )?;
        drop(state.witness);
        self.lease.released_input = Some(state.input);
        Ok(())
    }
}

fn retained_field_bytes(context: CommitmentContext, capacity: usize) -> u128 {
    (capacity as u128 + 4 * context.elements as u128)
        * size_of::<BinaryElem128>() as u128
}

fn retained_bytes(
    context: CommitmentContext,
    capacity: usize,
    witness: &RecursiveLigeroWitness<BinaryElem128>,
) -> Result<usize, CommitmentError> {
    let field_bytes = retained_field_bytes(context, capacity);
    let tree_bytes = witness
        .tree
        .layers
        .iter()
        .map(|layer| layer.capacity() as u128 * size_of::<Hash>() as u128)
        .sum::<u128>()
        + witness.tree.layers.capacity() as u128
            * size_of::<Vec<Hash>>() as u128;
    bounded_size(field_bytes + tree_bytes, CommitmentQuantity::RetainedBytes)
}

fn bounded_size(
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

fn check_limit(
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

fn check_layout(
    little_endian: bool,
    size: usize,
    alignment: usize,
) -> Result<(), CommitmentError> {
    if !little_endian || size != 16 || alignment != align_of::<u128>() {
        return Err(CommitmentError::UnsupportedLayout);
    }
    Ok(())
}
