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
///
/// ```compile_fail,E0499
/// use b_spartan_pcs::{CommitmentError, CommitmentRequest, CommitmentScratch};
/// fn overlap(scratch: &mut CommitmentScratch, request: CommitmentRequest<'_>)
///     -> Result<(), CommitmentError>
/// {
///     let first = scratch.commit(request)?;
///     let _root = first.root();
///     let second = scratch.commit(request)?;
///     drop(second);
///     Ok(())
/// }
/// ```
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

#[cfg(test)]
mod tests {
    use std::error::Error;

    use ligerito_binary_fields::BinaryFieldElement;
    use p3_binary_field::{Ghash128, TowerLevel};

    use super::*;

    type TestResult<T = ()> = Result<T, Box<dyn Error>>;

    fn limits() -> CommitmentLimits {
        CommitmentLimits {
            geometry: GeometryLimits {
                max_packed_elements: 1 << 28,
                max_row_width: 256,
                max_encoded_rows: 1 << 22,
                max_tree_depth: 22,
                max_allocation_bytes: usize::MAX,
                max_work_units: usize::MAX,
            },
            max_peak_bytes: usize::MAX,
            max_retained_bytes: usize::MAX,
            max_work_units: usize::MAX,
        }
    }

    pub(super) fn request<'a>(
        table: &'a [BinaryField128],
        geometry: &'a CandidateGeometry,
        limits: &'a CommitmentLimits,
    ) -> CommitmentRequest<'a> {
        CommitmentRequest {
            profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
            geometry,
            table,
            limits,
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    pub(super) struct StateIdentity {
        input: *const BinaryElem128,
        tree: *const Vec<Hash>,
        leaves: *const Hash,
        root: CommitmentRoot,
    }

    impl From<&CommitmentState<'_>> for StateIdentity {
        fn from(state: &CommitmentState<'_>) -> Self {
            Self {
                input: state.retained.input.as_ptr(),
                tree: state.retained.witness.tree.layers.as_ptr(),
                leaves: state.retained.witness.tree.layers[0].as_ptr(),
                root: state.root(),
            }
        }
    }

    fn expected_root(hex: &str) -> TestResult<[u8; 32]> {
        assert_eq!(hex.len(), 64);
        let mut bytes = [0; 32];
        bytes[..16].copy_from_slice(
            &u128::from_str_radix(&hex[..32], 16)?.to_be_bytes(),
        );
        bytes[16..].copy_from_slice(
            &u128::from_str_radix(&hex[32..], 16)?.to_be_bytes(),
        );
        Ok(bytes)
    }

    #[test]
    fn commitments_match_independent_native_root_vectors() -> TestResult {
        let cases: [(&[u128], &str); 4] = [
            (
                &[0],
                "e10da0176e8567b71f25615b3120e060ad8fb08d61837b4fe3f27f5dd20f2e2f",
            ),
            (
                &[1],
                "93f4130a14e9762ecaeb1383dbb57d8f687888e36ad7cd35f4b9d8805d21bbab",
            ),
            (
                &[0, 0, 1, 0],
                "0da3f4e8338e5d43eac649114380be30f4ef0d811dac9439df10ef09526243de",
            ),
            (
                &[0x8001_0203_0405_0607_0809_0a0b_0c0d_0e0f],
                "e0b6e112a854e062e8c66371d29a58a09d5073893379078eaca96d6c07eac8da",
            ),
        ];
        let limits = limits();
        for (raw, hex) in cases {
            let table: Vec<_> = raw
                .iter()
                .map(|value| BinaryField128::from(Ghash128::from_repr(*value)))
                .collect();
            let geometry =
                CandidateGeometry::new(table.len(), &limits.geometry)?;
            let mut scratch = CommitmentScratch::default();
            let state = scratch
                .commit_component(request(&table, &geometry, &limits))?;
            assert_eq!(<[u8; 32]>::from(state.root()), expected_root(hex)?);
            assert_eq!(state.retained.input.len(), table.len());
            assert_eq!(state.retained.witness.num_cols(), 1);
            assert_eq!(state.retained.witness.num_rows(), 4 * table.len());
            assert!(state.lease.scratch.input.is_empty());
            assert_eq!(state.lease.scratch.input.capacity(), 0);
        }
        Ok(())
    }

    fn polynomial_product(mut left: u128, mut right: u128) -> u128 {
        let mut product = 0;
        for _ in 0..128 {
            if right & 1 != 0 {
                product ^= left;
            }
            let high = left >> 127;
            left <<= 1;
            if high != 0 {
                left ^= 0x87;
            }
            right >>= 1;
        }
        product
    }

    #[test]
    fn recursive_shape_rows_match_independent_novel_basis() -> TestResult {
        let limits = limits();
        let geometry = CandidateGeometry::new(512, &limits.geometry)?;
        let mut table = vec![BinaryField128::from_repr(0); 512];
        let coefficients = [
            (0, 0x8001_0203_0405_0607_0809_0a0b_0c0d_0e0f),
            (1, 0x1234_5678_9abc_def0_fedc_ba98_7654_3210),
            (2, 0x1234),
            (4, 0xfedc),
        ];
        for (index, value) in coefficients {
            table[index] = BinaryField128::from(Ghash128::from_repr(value));
        }
        let mut state_scratch = CommitmentScratch::default();
        let state = state_scratch
            .commit_component(request(&table, &geometry, &limits))?;
        assert_eq!(state.retained.witness.num_cols(), 2);
        assert_eq!(state.retained.witness.num_rows(), 1024);
        for q in 0..1024 {
            let point = q as u128;
            let expected = coefficients[0].1
                ^ polynomial_product(coefficients[2].1, point)
                ^ polynomial_product(
                    coefficients[3].1,
                    polynomial_product(point, point ^ 1),
                );
            let row = state.retained.witness.row(q);
            assert_eq!(row.len(), 2);
            assert_eq!(row[0].poly().value(), expected);
            assert_eq!(row[1].poly().value(), coefficients[1].1);
        }
        let bound = CommitmentResources::new(
            state.retained.context,
            state.retained.input.capacity(),
        )?;
        assert!(
            retained_bytes(
                state.retained.context,
                state.retained.input.capacity(),
                &state.retained.witness
            )? <= bound.retained_bytes
        );
        Ok(())
    }

    #[test]
    fn public_admission_rejects_before_native_commitment() -> TestResult {
        let limits = limits();
        let geometry = CandidateGeometry::new(1, &limits.geometry)?;
        let table = [BinaryField128::from_repr(1)];
        let mut scratch = CommitmentScratch::default();
        assert!(matches!(
            scratch.commit(request(&table, &geometry, &limits)),
            Err(CommitmentError::Admission(
                AdmissionError::UnapprovedProfile {
                    profile: PcsProfile::LigeritoNativeGf128ExtensionV2
                }
            ))
        ));
        assert_eq!(scratch.input.capacity(), 0);
        assert!(scratch.context.is_none());
        Ok(())
    }

    #[test]
    fn move_release_and_changed_input_preserve_unique_ownership() -> TestResult
    {
        let limits = limits();
        let geometry = CandidateGeometry::new(4, &limits.geometry)?;
        let table = [BinaryField128::from_repr(0); 4];
        let changed = [BinaryField128::from_repr(u128::MAX); 4];
        let mut scratch = CommitmentScratch::default();
        let state =
            scratch.commit_component(request(&table, &geometry, &limits))?;
        let identity = StateIdentity::from(&state);
        let root = identity.root;
        let input_pointer = identity.input;
        let capacity = state.retained.input.capacity();
        let moved = std::hint::black_box(state);
        assert_eq!(StateIdentity::from(&moved), identity);
        moved.release(&limits)?;
        assert_eq!(scratch.input.as_ptr(), input_pointer);
        assert_eq!(scratch.input.capacity(), capacity);
        assert!(scratch.input.is_empty());
        let reused =
            scratch.commit_component(request(&changed, &geometry, &limits))?;
        let mut fresh_scratch = CommitmentScratch::default();
        let fresh = fresh_scratch
            .commit_component(request(&changed, &geometry, &limits))?;
        assert_eq!(reused.retained.input.as_ptr(), input_pointer);
        assert_eq!(reused.root(), fresh.root());
        assert_ne!(reused.root(), root);
        assert_eq!(reused.retained.input, fresh.retained.input);
        assert_eq!(
            reused.retained.witness.tree.layers,
            fresh.retained.witness.tree.layers
        );
        Ok(())
    }

    #[test]
    fn invalid_attempt_clears_input_and_recovers_with_changed_values()
    -> TestResult {
        let limits = limits();
        let geometry = CandidateGeometry::new(4, &limits.geometry)?;
        let table = [BinaryField128::from_repr(1); 4];
        let mut scratch = CommitmentScratch::default();
        let state =
            scratch.commit_component(request(&table, &geometry, &limits))?;
        state.release(&limits)?;
        let pointer = scratch.input.as_ptr();
        assert!(matches!(
            scratch.commit_component(request(&table[..3], &geometry, &limits)),
            Err(CommitmentError::TableLength {
                expected: 4,
                actual: 3
            })
        ));
        assert!(scratch.input.is_empty());
        assert_eq!(scratch.input.as_ptr(), pointer);
        let changed = [BinaryField128::from_repr(1 << 127); 4];
        let recovered =
            scratch.commit_component(request(&changed, &geometry, &limits))?;
        let mut fresh_scratch = CommitmentScratch::default();
        let fresh = fresh_scratch
            .commit_component(request(&changed, &geometry, &limits))?;
        assert_eq!(recovered.root(), fresh.root());
        assert_eq!(recovered.retained.input, fresh.retained.input);
        assert_eq!(recovered.retained.input.as_ptr(), pointer);
        Ok(())
    }

    #[test]
    fn exact_budgets_succeed_and_each_tightened_cap_rejects() -> TestResult {
        let mut limits = limits();
        let geometry = CandidateGeometry::new(4, &limits.geometry)?;
        let context = CommitmentContext::new(
            PcsProfile::LigeritoNativeGf128ExtensionV2,
            &geometry,
        );
        let required = CommitmentResources::new(context, 4)?;
        limits.max_peak_bytes = required.peak_bytes;
        limits.max_retained_bytes = required.retained_bytes;
        limits.max_work_units = required.work_units;
        let table = [BinaryField128::from_repr(0); 4];
        let mut state_scratch = CommitmentScratch::default();
        let state = state_scratch
            .commit_component(request(&table, &geometry, &limits))?;
        assert_eq!(<[u8; 32]>::from(state.root()).len(), 32);
        for quantity in [
            CommitmentQuantity::PeakBytes,
            CommitmentQuantity::RetainedBytes,
            CommitmentQuantity::WorkUnits,
        ] {
            match quantity {
                CommitmentQuantity::PeakBytes => limits.max_peak_bytes -= 1,
                CommitmentQuantity::RetainedBytes => {
                    limits.max_retained_bytes -= 1;
                }
                CommitmentQuantity::WorkUnits => limits.max_work_units -= 1,
            }
            let mut scratch = CommitmentScratch::default();
            assert!(
                matches!(scratch.commit_component(request(&table, &geometry, &limits)), Err(CommitmentError::LimitExceeded { quantity: observed, actual, limit }) if observed == quantity && actual == limit + 1)
            );
            assert_eq!(scratch.input.capacity(), 0);
            assert!(scratch.context.is_none());
            limits.max_peak_bytes = required.peak_bytes;
            limits.max_retained_bytes = required.retained_bytes;
            limits.max_work_units = required.work_units;
        }
        Ok(())
    }

    #[test]
    fn reused_capacity_is_charged_before_conversion() -> TestResult {
        let mut limits = limits();
        let geometry = CandidateGeometry::new(4, &limits.geometry)?;
        let table = [BinaryField128::from_repr(1); 4];
        let mut scratch = CommitmentScratch::default();
        let state =
            scratch.commit_component(request(&table, &geometry, &limits))?;
        let context = state.retained.context;
        state.release(&limits)?;
        scratch.input.try_reserve_exact(64)?;
        limits.max_retained_bytes =
            CommitmentResources::new(context, 4)?.retained_bytes;
        assert!(matches!(
            scratch.commit_component(request(&table, &geometry, &limits)),
            Err(CommitmentError::LimitExceeded {
                quantity: CommitmentQuantity::RetainedBytes,
                ..
            })
        ));
        assert!(scratch.input.is_empty());
        assert!(scratch.input.capacity() >= 64);
        limits.max_retained_bytes = usize::MAX;
        let state =
            scratch.commit_component(request(&table, &geometry, &limits))?;
        assert_eq!(state.retained.input.len(), 4);
        assert!(state.retained.input.capacity() >= 64);
        Ok(())
    }

    #[test]
    fn incompatible_context_and_current_geometry_limits_reject() -> TestResult {
        let mut limits = limits();
        let geometry = CandidateGeometry::new(4, &limits.geometry)?;
        let scalar = CandidateGeometry::new(1, &limits.geometry)?;
        let table = [BinaryField128::from_repr(0); 4];
        let mut scratch = CommitmentScratch::default();
        let state =
            scratch.commit_component(request(&table, &geometry, &limits))?;
        state.release(&limits)?;
        assert!(matches!(
            scratch.commit_component(request(&table[..1], &scalar, &limits)),
            Err(CommitmentError::ContextMismatch)
        ));
        limits.geometry.max_packed_elements = 3;
        assert!(matches!(
            scratch.commit_component(request(&table, &geometry, &limits)),
            Err(CommitmentError::Parameters(ParameterError::LimitExceeded {
                quantity: crate::GeometryQuantity::PackedElements,
                actual: 4,
                limit: 3
            }))
        ));
        limits.geometry.max_packed_elements = 4;
        let recovered =
            scratch.commit_component(request(&table, &geometry, &limits))?;
        recovered.release(&limits)?;
        Ok(())
    }

    #[test]
    fn release_checks_current_caps_and_consumes_failed_state() -> TestResult {
        let mut limits = limits();
        let geometry = CandidateGeometry::new(4, &limits.geometry)?;
        let table = [BinaryField128::from_repr(1); 4];
        let mut scratch = CommitmentScratch::default();
        for quantity in [
            CommitmentQuantity::RetainedBytes,
            CommitmentQuantity::PeakBytes,
            CommitmentQuantity::WorkUnits,
        ] {
            let state = scratch
                .commit_component(request(&table, &geometry, &limits))?;
            match quantity {
                CommitmentQuantity::RetainedBytes => {
                    limits.max_retained_bytes = 0;
                }
                CommitmentQuantity::PeakBytes => limits.max_peak_bytes = 0,
                CommitmentQuantity::WorkUnits => limits.max_work_units = 0,
            }
            assert!(
                matches!(state.release(&limits), Err(CommitmentError::LimitExceeded { quantity: observed, .. }) if observed == quantity)
            );
            assert_eq!(scratch.input.capacity(), 0);
            limits.max_retained_bytes = usize::MAX;
            limits.max_peak_bytes = usize::MAX;
            limits.max_work_units = usize::MAX;
        }
        let recovered =
            scratch.commit_component(request(&table, &geometry, &limits))?;
        let mut fresh_scratch = CommitmentScratch::default();
        let fresh = fresh_scratch
            .commit_component(request(&table, &geometry, &limits))?;
        assert_eq!(recovered.root(), fresh.root());
        recovered.release(&limits)?;
        let dropped =
            scratch.commit_component(request(&table, &geometry, &limits))?;
        drop(dropped);
        assert_eq!(scratch.input.capacity(), 0);
        let after_drop =
            scratch.commit_component(request(&table, &geometry, &limits))?;
        assert_eq!(after_drop.root(), fresh.root());
        Ok(())
    }

    #[test]
    fn layout_and_size_checks_reject_before_allocating() -> TestResult {
        check_layout(true, 16, align_of::<u128>())?;
        for (little_endian, size, alignment) in [
            (false, 16, align_of::<u128>()),
            (true, 8, align_of::<u128>()),
            (true, 16, 1),
        ] {
            assert!(matches!(
                check_layout(little_endian, size, alignment),
                Err(CommitmentError::UnsupportedLayout)
            ));
        }
        assert!(matches!(
            bounded_size(u128::MAX, CommitmentQuantity::PeakBytes),
            Err(CommitmentError::SizeOverflow {
                quantity: CommitmentQuantity::PeakBytes
            })
        ));
        assert!(matches!(
            bounded_size(
                isize::MAX as u128 + 1,
                CommitmentQuantity::RetainedBytes
            ),
            Err(CommitmentError::SizeOverflow {
                quantity: CommitmentQuantity::RetainedBytes
            })
        ));
        let limits = limits();
        let geometry = CandidateGeometry::new(4, &limits.geometry)?;
        let context = CommitmentContext::new(
            PcsProfile::LigeritoNativeGf128ExtensionV2,
            &geometry,
        );
        assert!(matches!(
            CommitmentResources::new(context, usize::MAX),
            Err(CommitmentError::SizeOverflow { .. })
        ));
        Ok(())
    }
}
