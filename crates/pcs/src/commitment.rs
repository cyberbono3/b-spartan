use std::mem::{align_of, size_of};

use b_spartan_core::{BinaryField128, CodecBudget, CodecResource, Transcript};
use ligerito::data_structures::RecursiveLigeroWitness;
use ligerito::ligero::ligero_commit;
use ligerito_binary_fields::BinaryElem128;
use ligerito_merkle::Hash;
use ligerito_reed_solomon::ReedSolomon;

use crate::field::NativeValue;
use crate::opening::resource::{REQUEST_WORK, TranscriptResources, shape_work};
use crate::opening::{
    OpeningError, OpeningProof, OpeningRequest, OpeningResources,
};
use crate::resources::{
    CommitmentContext, CommitmentResources, bounded_size, check_capacity,
    check_layout, check_limit, retained_field_bytes,
};
use crate::transcript::PcsTranscript;
use crate::{
    CallerMemory, CandidateGeometry, CommitmentError, CommitmentLimits,
    CommitmentQuantity, CommitmentRoot, PcsProfile,
};

/// Caller-owned candidate geometry, table, profile and current limits.
#[derive(Clone, Copy)]
pub struct CommitmentRequest<'a> {
    pub caller_memory: CallerMemory,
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
    pub fn storage_bytes(&self) -> Result<usize, CommitmentError> {
        bounded_size(
            self.input.capacity() as u128 * size_of::<BinaryElem128>() as u128,
            CommitmentQuantity::RetainedBytes,
        )
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/pcs/README.md."
    )]
    pub fn commit(
        &mut self,
        request: CommitmentRequest<'_>,
        budget: &mut CodecBudget,
    ) -> Result<CommitmentState<'_>, CommitmentError> {
        request.profile.check_admission()?;
        self.commit_component(request, budget)
    }

    fn commit_component(
        &mut self,
        request: CommitmentRequest<'_>,
        budget: &mut CodecBudget,
    ) -> Result<CommitmentState<'_>, CommitmentError> {
        let previous_capacity = self.input.capacity();
        self.input.clear();
        let result = self.commit_inner(request, budget);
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
                if self.input.capacity() > previous_capacity {
                    self.input = Vec::new();
                }
                Err(error)
            }
        }
    }

    fn commit_inner(
        &mut self,
        request: CommitmentRequest<'_>,
        budget: &mut CodecBudget,
    ) -> Result<RetainedCommitment, CommitmentError> {
        budget.charge(CodecResource::Work, REQUEST_WORK)?;
        request.caller_memory.validate()?;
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
        let resources = CommitmentResources::new(
            context,
            self.input.capacity().max(context.elements),
        )?;
        let old = if self.input.capacity() < context.elements {
            self.input.capacity() * 16
        } else {
            0
        };
        check_commit_resources(&resources, request, old)?;
        self.reserve_input(context.elements, budget)?;
        let resources =
            CommitmentResources::new(context, self.input.capacity())?;
        check_commit_resources(&resources, request, 0)?;
        let native_allocation = bounded_size(
            4 * (resources.peak_bytes as u128
                - self.input.capacity() as u128 * 16),
            CommitmentQuantity::PeakBytes,
        )?;
        budget.charge(CodecResource::Allocation, native_allocation)?;
        budget.charge(CodecResource::Work, resources.work_units)?;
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
        budget.charge(CodecResource::Work, tree_work(context))?;
        let retained_bytes =
            retained_bytes(context, self.input.capacity(), &witness)?;
        check_limit(
            bounded_size(
                retained_bytes as u128
                    + request.caller_memory.retained_bytes as u128,
                CommitmentQuantity::RetainedBytes,
            )?,
            request.limits.max_retained_bytes,
            CommitmentQuantity::RetainedBytes,
        )?;
        let actual_peak = bounded_size(
            retained_bytes as u128 + request.caller_memory.live_bytes as u128,
            CommitmentQuantity::PeakBytes,
        )?;
        check_limit(
            actual_peak,
            request.limits.max_peak_bytes,
            CommitmentQuantity::PeakBytes,
        )?;
        self.context = Some(context);
        Ok(RetainedCommitment {
            context,
            root,
            input: std::mem::take(&mut self.input),
            witness,
        })
    }

    fn reserve_input(
        &mut self,
        elements: usize,
        budget: &mut CodecBudget,
    ) -> Result<(), CommitmentError> {
        let growing = self.input.capacity() < elements;
        let count = elements as u64;
        budget.reserve_capacity(&mut self.input, count, count)?;
        if growing {
            check_capacity(&self.input, elements)?;
        }
        Ok(())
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
        budget: &mut CodecBudget,
    ) -> Result<OpeningProof, OpeningError> {
        request.profile.check_admission()?;
        self.open_component(request, transcript, budget)
    }

    fn open_component(
        self,
        request: &OpeningRequest<'_>,
        transcript: &mut b_spartan_core::Transcript,
        budget: &mut CodecBudget,
    ) -> Result<OpeningProof, OpeningError> {
        let resources = self.prepare_opening(request, transcript, budget)?;
        let mut transcript =
            PcsTranscript::new(transcript, budget, &request.limits.transcript)?;
        resources.charge(&mut transcript)?;
        self.open_checked(request, &mut transcript)
    }

    fn prepare_opening(
        &self,
        request: &OpeningRequest<'_>,
        transcript: &Transcript,
        budget: &mut CodecBudget,
    ) -> Result<OpeningResources, OpeningError> {
        budget.charge(CodecResource::Work, REQUEST_WORK)?;
        let geometry = request.validate()?;
        if self.retained.context
            != CommitmentContext::new(request.profile, &geometry)
        {
            return Err(CommitmentError::ContextMismatch.into());
        }
        if self.retained.root != request.root {
            return Err(OpeningError::StateRoot);
        }
        let transcript = TranscriptResources::new(
            request.profile,
            &geometry,
            &transcript.allocation_snapshot(),
            request.limits,
        )?;
        let tree_work = tree_work(self.retained.context);
        check_limit(
            tree_work,
            request.limits.commitment.max_work_units,
            CommitmentQuantity::WorkUnits,
        )?;
        budget.charge(CodecResource::Work, tree_work)?;
        let retained = retained_bytes(
            self.retained.context,
            self.retained.input.capacity(),
            &self.retained.witness,
        )?;
        let resources = OpeningResources::new(&geometry, true, retained)?;
        resources.check_current(
            request.limits,
            request.caller_memory,
            &transcript,
            tree_work + shape_work(&geometry),
            0,
        )?;
        Ok(resources)
    }

    fn open_checked(
        mut self,
        request: &OpeningRequest<'_>,
        transcript: &mut PcsTranscript<'_>,
    ) -> Result<OpeningProof, OpeningError> {
        let mut input = self.retained.input;
        let original_capacity = input.capacity();
        let result = crate::opening::prove(
            &mut input,
            self.retained.witness,
            request,
            transcript,
        );
        let proof = match result {
            Ok(proof) => proof,
            Err(error) => {
                if input.capacity() <= original_capacity {
                    self.lease.released_input = Some(input);
                }
                return Err(error);
            }
        };
        transcript.charge(CodecResource::Work, shape_work(request.geometry))?;
        proof.validate_shape(request.geometry)?;
        let bytes =
            proof.retained_bytes()? as u128 + input.capacity() as u128 * 16;
        let retained = bounded_size(
            bytes + request.caller_memory.retained_bytes as u128,
            CommitmentQuantity::RetainedBytes,
        )?;
        check_limit(
            retained,
            request.limits.commitment.max_retained_bytes,
            CommitmentQuantity::RetainedBytes,
        )?;
        let peak = bounded_size(
            bytes
                + request.caller_memory.live_bytes as u128
                + transcript.buffer_bound(0)? as u128,
            CommitmentQuantity::PeakBytes,
        )?;
        check_limit(
            peak,
            request.limits.commitment.max_peak_bytes,
            CommitmentQuantity::PeakBytes,
        )?;
        self.lease.released_input = Some(input);
        Ok(proof)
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
    check_limit(
        witness.tree.layers.len(),
        context.encoded_rows.ilog2() as usize + 1,
        CommitmentQuantity::WorkUnits,
    )?;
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

fn tree_work(context: CommitmentContext) -> usize {
    64 * (2 * (context.encoded_rows.ilog2() as usize + 1) + 2)
}

fn check_commit_resources(
    resources: &CommitmentResources,
    request: CommitmentRequest<'_>,
    old_bytes: usize,
) -> Result<(), CommitmentError> {
    resources.check(request.limits)?;
    let peak = bounded_size(
        resources.peak_bytes as u128
            + request.caller_memory.live_bytes as u128
            + old_bytes as u128,
        CommitmentQuantity::PeakBytes,
    )?;
    let retained = bounded_size(
        resources.retained_bytes as u128
            + request.caller_memory.retained_bytes as u128,
        CommitmentQuantity::RetainedBytes,
    )?;
    let work = bounded_size(
        resources.work_units as u128
            + REQUEST_WORK as u128
            + tree_work(CommitmentContext::new(
                request.profile,
                request.geometry,
            )) as u128
            + request.geometry.packed_elements() as u128,
        CommitmentQuantity::WorkUnits,
    )?;
    check_limit(
        peak,
        request.limits.max_peak_bytes,
        CommitmentQuantity::PeakBytes,
    )?;
    check_limit(
        retained,
        request.limits.max_retained_bytes,
        CommitmentQuantity::RetainedBytes,
    )?;
    check_limit(
        work,
        request.limits.max_work_units,
        CommitmentQuantity::WorkUnits,
    )
}

/// Commit under checked candidate geometry without granting profile approval.
#[expect(
    clippy::missing_errors_doc,
    reason = "Contracts are in crates/pcs/README.md."
)]
pub fn commit_component<'scratch>(
    scratch: &'scratch mut CommitmentScratch,
    request: CommitmentRequest<'_>,
    budget: &mut CodecBudget,
) -> Result<CommitmentState<'scratch>, CommitmentError> {
    scratch.commit_component(request, budget)
}

/// Consume a real candidate commitment to open the exact expected packed claim.
#[expect(
    clippy::missing_errors_doc,
    reason = "Contracts are in crates/pcs/README.md."
)]
pub fn open_component(
    state: CommitmentState<'_>,
    request: &OpeningRequest<'_>,
    transcript: &mut Transcript,
    budget: &mut CodecBudget,
) -> Result<OpeningProof, OpeningError> {
    state.open_component(request, transcript, budget)
}
