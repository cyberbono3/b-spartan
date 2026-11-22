use std::mem::{align_of, size_of};

use b_spartan_core::BinaryField128;
use ligerito::data_structures::RecursiveLigeroWitness;
use ligerito::ligero::ligero_commit;
use ligerito_binary_fields::BinaryElem128;
use ligerito_merkle::Hash;
use ligerito_reed_solomon::ReedSolomon;

use crate::field::NativeValue;
use crate::opening::{
    OpeningError, OpeningProof, OpeningRequest, OpeningResources,
};
use crate::resources::{
    CommitmentContext, CommitmentResources, bounded_size, check_layout,
    check_limit, retained_field_bytes,
};
use crate::transcript::PcsTranscript;
use crate::{
    CandidateGeometry, CommitmentError, CommitmentLimits, CommitmentQuantity,
    CommitmentRoot, PcsProfile,
};

/// Caller-owned candidate geometry, table, profile and current limits.
#[derive(Clone, Copy)]
pub struct CommitmentRequest<'a> {
    pub profile: PcsProfile,
    pub geometry: &'a CandidateGeometry,
    pub table: &'a [BinaryField128],
    pub limits: &'a CommitmentLimits,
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
        let root = CommitmentRoot::from(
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
    pub fn open(
        self,
        request: &OpeningRequest<'_>,
        transcript: &mut b_spartan_core::Transcript,
    ) -> Result<OpeningProof, OpeningError> {
        request.profile.check_admission()?;
        self.open_component(request, transcript)
    }

    fn open_component(
        self,
        request: &OpeningRequest<'_>,
        transcript: &mut b_spartan_core::Transcript,
    ) -> Result<OpeningProof, OpeningError> {
        let mut budget = request.limits.budget();
        let mut transcript = PcsTranscript::new(
            transcript,
            &mut budget,
            &request.limits.transcript,
        )?;
        self.open_inner(request, &mut transcript)
    }

    fn open_inner(
        mut self,
        request: &OpeningRequest<'_>,
        transcript: &mut PcsTranscript<'_>,
    ) -> Result<OpeningProof, OpeningError> {
        let geometry = request.validate()?;
        if self.retained.context
            != CommitmentContext::new(request.profile, &geometry)
        {
            return Err(CommitmentError::ContextMismatch.into());
        }
        if self.retained.root != request.root {
            return Err(OpeningError::StateRoot);
        }
        check_limit(
            2 * self.retained.witness.tree.layers.len() + 2,
            request.limits.commitment.max_work_units,
            CommitmentQuantity::WorkUnits,
        )?;
        let retained = retained_bytes(
            self.retained.context,
            self.retained.input.capacity(),
            &self.retained.witness,
        )?;
        OpeningResources::new(&geometry, true, retained)?
            .check(request.limits, transcript)?;
        let mut input = self.retained.input;
        let result = crate::opening::prove(
            &mut input,
            self.retained.witness,
            request,
            transcript,
        );
        self.lease.released_input = Some(input);
        result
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
