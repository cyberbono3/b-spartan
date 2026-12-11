use b_spartan_core::{CodecBudget, LayoutError, PackedShape};
use b_spartan_pcs::{
    CallerMemory, CandidateGeometry, CommitmentError, CommitmentScratch,
    ParameterError, PcsProfile,
};
use thiserror::Error;

use crate::params::ProtocolVersion;
use crate::r1cs::{
    CircuitDigest, FrontendError, PackingMemory, Statement, WitnessBatch,
};
use crate::ring_switch::{RingError, RingLimits, RingScratch};
use crate::sumcheck::{ReductionScratch, SpartanError, SpartanLimits};

/// Current context and limits for workspace preparation, without profile approval.
pub struct WorkspaceRequest<'a> {
    pub statement: &'a Statement<'a>,
    pub version: ProtocolVersion,
    pub profile: PcsProfile,
    pub spartan: &'a SpartanLimits,
    pub ring: &'a RingLimits,
    pub caller_memory: CallerMemory,
}

/// A current workspace byte ceiling, separate from cumulative allocation charges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkspaceQuantity {
    PeakBytes,
    RetainedBytes,
}

/// Context, current-capacity and owner failures during workspace preparation.
#[derive(Debug, Error)]
pub enum WorkspaceError {
    #[error(
        "workspace context differs from the expected circuit, shape or profile"
    )]
    Context,
    #[error("workspace byte arithmetic overflow")]
    Overflow,
    #[error("retained caller memory {retained} exceeds live memory {live}")]
    CallerMemory { live: usize, retained: usize },
    #[error("{quantity:?} usage {actual} exceeds current limit {limit}")]
    Limit {
        quantity: WorkspaceQuantity,
        actual: usize,
        limit: usize,
    },
    #[error("frontend validation failed: {0}")]
    Frontend(#[from] FrontendError),
    #[error("layout validation failed: {0}")]
    Layout(#[from] LayoutError),
    #[error("PCS geometry validation failed: {0}")]
    Geometry(#[from] ParameterError),
    #[error("PCS storage validation failed: {0}")]
    Commitment(#[from] CommitmentError),
    #[error("Spartan storage validation failed: {0}")]
    Spartan(#[from] SpartanError),
    #[error("ring storage validation failed: {0}")]
    Ring(#[from] RingError),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Encoding {
    Tower128LsbBitsMsbPointsV1,
}

struct WorkspaceKey {
    circuit: CircuitDigest,
    shape: PackedShape,
    version: ProtocolVersion,
    profile: PcsProfile,
    encoding: Encoding,
    geometry: CandidateGeometry,
}

/// Reusable protocol and opaque native storage, with no retained proof or transcript.
pub struct ProverWorkspace {
    key: WorkspaceKey,
    packed: Vec<u8>,
    reduction: ReductionScratch,
    ring: RingScratch,
    pcs: CommitmentScratch,
}

pub(super) struct PreparedWorkspace<'a> {
    workspace: &'a mut ProverWorkspace,
}

pub(super) struct WorkspaceParts<'a> {
    pub(super) packed: &'a [u8],
    pub(super) packed_capacity: usize,
    pub(super) reduction: &'a mut ReductionScratch,
    pub(super) ring: &'a mut RingScratch,
    pub(super) pcs: &'a mut CommitmentScratch,
}

impl PreparedWorkspace<'_> {
    pub(super) fn parts(&mut self) -> WorkspaceParts<'_> {
        WorkspaceParts {
            packed: &self.workspace.packed,
            packed_capacity: self.workspace.packed.capacity(),
            reduction: &mut self.workspace.reduction,
            ring: &mut self.workspace.ring,
            pcs: &mut self.workspace.pcs,
        }
    }
}

impl Drop for PreparedWorkspace<'_> {
    fn drop(&mut self) {
        self.workspace.clear();
    }
}

impl WorkspaceParts<'_> {
    fn storage_bytes(&self) -> Result<usize, WorkspaceError> {
        size(
            size_of::<ProverWorkspace>() as u128
                + self.packed_capacity.max(self.packed.len()) as u128
                + self.reduction.storage_bytes()? as u128
                + self.ring.storage_bytes()? as u128
                + self.pcs.storage_bytes()? as u128,
        )
    }
}

impl ProverWorkspace {
    #[expect(
        clippy::missing_errors_doc,
        reason = "Workspace contracts are in crates/protocol/README.md."
    )]
    #[tracing::instrument(skip_all)]
    pub fn new(request: &WorkspaceRequest<'_>) -> Result<Self, WorkspaceError> {
        let workspace = Self {
            key: WorkspaceKey::new(request)?,
            packed: Vec::new(),
            reduction: ReductionScratch::default(),
            ring: RingScratch::default(),
            pcs: CommitmentScratch::default(),
        };
        request.check_memory(workspace.storage_bytes()?, 0)?;
        Ok(workspace)
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Workspace contracts are in crates/protocol/README.md."
    )]
    #[tracing::instrument(skip_all)]
    pub fn validate(
        &self,
        request: &WorkspaceRequest<'_>,
    ) -> Result<(), WorkspaceError> {
        self.key.check(request)?;
        request.check_memory(self.storage_bytes()?, 0)
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Workspace contracts are in crates/protocol/README.md."
    )]
    pub fn storage_bytes(&self) -> Result<usize, WorkspaceError> {
        size(
            size_of::<Self>() as u128
                + self.packed.capacity() as u128
                + self.reduction.storage_bytes()? as u128
                + self.ring.storage_bytes()? as u128
                + self.pcs.storage_bytes()? as u128,
        )
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Workspace contracts are in crates/protocol/README.md."
    )]
    #[tracing::instrument(skip_all)]
    pub fn prepare_witness(
        &mut self,
        request: &WorkspaceRequest<'_>,
        witness: &WitnessBatch<'_>,
        budget: &mut CodecBudget,
    ) -> Result<(), WorkspaceError> {
        self.prepare_call(request, witness, budget).map(drop)
    }

    pub(super) fn prepare_call<'a>(
        &'a mut self,
        request: &WorkspaceRequest<'_>,
        witness: &WitnessBatch<'_>,
        budget: &mut CodecBudget,
    ) -> Result<PreparedWorkspace<'a>, WorkspaceError> {
        let result = self.pack(request, witness, budget);
        if result.is_err() {
            self.clear();
        }
        result?;
        let mut prepared = PreparedWorkspace { workspace: self };
        request.check_memory(
            prepared.parts().storage_bytes()?,
            witness.packed().len(),
        )?;
        Ok(prepared)
    }

    fn pack(
        &mut self,
        request: &WorkspaceRequest<'_>,
        witness: &WitnessBatch<'_>,
        budget: &mut CodecBudget,
    ) -> Result<(), WorkspaceError> {
        self.validate(request)?;
        if !std::ptr::eq(witness.statement(), request.statement) {
            return Err(FrontendError::WitnessMismatch.into());
        }
        let stored = self.storage_bytes()?;
        request.check_memory(stored, witness.packed().len())?;
        let other = stored
            .checked_sub(self.packed.capacity())
            .ok_or(WorkspaceError::Overflow)?;
        let memory = request.packing_memory(other)?;
        witness.pack_private_table_with_memory(
            &mut self.packed,
            memory,
            &request.spartan.frontend,
            budget,
        )?;
        request.check_memory(self.storage_bytes()?, witness.packed().len())
    }

    fn clear(&mut self) {
        self.packed.clear();
        self.reduction.clear();
        self.ring.clear();
    }
}

impl WorkspaceKey {
    fn new(request: &WorkspaceRequest<'_>) -> Result<Self, WorkspaceError> {
        request.statement.binding_len(&request.spartan.frontend)?;
        request.ring.check_pcs_limits()?;
        let shape = PackedShape::new(
            *request.statement.shape().original(),
            &request.ring.layout,
        )?;
        let geometry = CandidateGeometry::new(
            shape.dimensions().packed_elements,
            &request.ring.pcs.commitment.geometry,
        )?;
        Ok(Self {
            circuit: request.statement.circuit().digest(),
            shape,
            version: request.version,
            profile: request.profile,
            encoding: Encoding::Tower128LsbBitsMsbPointsV1,
            geometry,
        })
    }

    fn check(
        &self,
        request: &WorkspaceRequest<'_>,
    ) -> Result<(), WorkspaceError> {
        let current = Self::new(request)?;
        if self.circuit != current.circuit
            || self.shape.original() != current.shape.original()
            || self.shape.dimensions() != current.shape.dimensions()
            || self.version != current.version
            || self.profile != current.profile
            || self.encoding != current.encoding
            || self.geometry.levels() != current.geometry.levels()
            || self.geometry.terminal_elements()
                != current.geometry.terminal_elements()
        {
            return Err(WorkspaceError::Context);
        }
        Ok(())
    }
}

impl WorkspaceRequest<'_> {
    fn statement_bytes(&self) -> Result<usize, WorkspaceError> {
        size(
            self.statement.circuit().storage_bytes()? as u128
                + self.statement.public_bits().len() as u128
                + self.statement.batch_identity().as_bytes().len() as u128
                + size_of::<Self>() as u128
                + size_of::<Statement<'_>>() as u128,
        )
    }

    fn check_memory(
        &self,
        stored: usize,
        witness: usize,
    ) -> Result<(), WorkspaceError> {
        let memory = self.caller_memory;
        if memory.retained_bytes > memory.live_bytes {
            return Err(WorkspaceError::CallerMemory {
                live: memory.live_bytes,
                retained: memory.retained_bytes,
            });
        }
        let owned =
            self.statement_bytes()? as u128 + stored as u128 + witness as u128;
        bound(
            size(owned + memory.live_bytes as u128)?,
            self.spartan.max_peak_bytes.min(self.ring.max_peak_bytes),
            WorkspaceQuantity::PeakBytes,
        )?;
        bound(
            size(owned + memory.retained_bytes as u128)?,
            self.spartan
                .max_retained_bytes
                .min(self.ring.max_retained_bytes),
            WorkspaceQuantity::RetainedBytes,
        )
    }

    fn packing_memory(
        &self,
        other: usize,
    ) -> Result<PackingMemory, WorkspaceError> {
        Ok(PackingMemory {
            other_bytes: size(
                other as u128
                    + self.caller_memory.live_bytes as u128
                    + size_of::<Self>() as u128
                    + size_of::<Statement<'_>>() as u128,
            )?,
            max_live_bytes: self
                .spartan
                .max_peak_bytes
                .min(self.ring.max_peak_bytes)
                .min(self.spartan.max_retained_bytes)
                .min(self.ring.max_retained_bytes),
        })
    }
}

fn size(bytes: u128) -> Result<usize, WorkspaceError> {
    let bytes = usize::try_from(bytes).map_err(|_| WorkspaceError::Overflow)?;
    isize::try_from(bytes).map_err(|_| WorkspaceError::Overflow)?;
    Ok(bytes)
}

fn bound(
    actual: usize,
    limit: usize,
    quantity: WorkspaceQuantity,
) -> Result<(), WorkspaceError> {
    if actual > limit {
        return Err(WorkspaceError::Limit {
            quantity,
            actual,
            limit,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use b_spartan_core::{
        BinaryField128 as F, CodecError, CodecLimits, LayoutLimits, Transcript,
        TranscriptFrameLimits, TranscriptLabel,
    };
    use b_spartan_pcs::{
        CommitmentLimits, GeometryLimits, OpeningLimits, TranscriptLimits,
    };
    use p3_challenger::CanSample;
    use p3_field::PrimeCharacteristicRing;

    use crate::r1cs::{
        Circuit, CircuitDimensions, CircuitInput, FrontendLimits, SparseEntry,
        StatementInput,
    };
    use crate::ring_switch::{
        RingClaim, RingCommitRequest, RingContext, RingOpening, RingRequest,
        bind_context, verify_ring_opening,
    };
    use crate::sumcheck::{
        SpartanProof, SpartanRequest, WitnessClaim, verify_reduction,
    };

    use super::*;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    struct Case {
        circuit: Circuit,
        spartan: SpartanLimits,
        ring: RingLimits,
        batch: usize,
    }

    struct Proof {
        root: b_spartan_pcs::CommitmentRoot,
        spartan: SpartanProof,
        claim: WitnessClaim,
        ring: RingOpening,
        transcript: Transcript,
    }

    impl Proof {
        fn overhead_bytes() -> TestResult<usize> {
            let fields = size_of::<RingOpening>() as u128
                + size_of::<SpartanProof>() as u128
                + size_of::<WitnessClaim>() as u128;
            Ok(size(
                (size_of::<Self>() as u128)
                    .checked_sub(fields)
                    .ok_or(WorkspaceError::Overflow)?,
            )?)
        }

        fn storage_bytes(&self) -> TestResult<usize> {
            Ok(size(
                self.ring.component_storage()? as u128
                    + self.spartan.codec_storage()? as u128
                    + self.claim.component_storage()? as u128
                    + self.transcript.allocation_bound(0)? as u128
                    + Self::overhead_bytes()? as u128,
            )?)
        }
    }

    fn budget() -> CodecBudget {
        CodecBudget::new(CodecLimits {
            bytes: 256 << 20,
            allocation: 1024 << 20,
            work: 1 << 40,
        })
    }

    fn layout() -> LayoutLimits {
        LayoutLimits {
            max_batch_size: 1024,
            max_rows: 4,
            max_input_wires: 1024,
            max_public_bits: 1024,
            max_private_bits: 128 << 10,
            max_table_elements: 256 << 10,
            max_table_bytes: 4 << 20,
        }
    }

    fn limits() -> (SpartanLimits, RingLimits) {
        let spartan = SpartanLimits {
            frontend: FrontendLimits {
                layout: layout(),
                max_raw_entries: 16,
                max_nonzeros: 16,
                max_circuit_bytes: 4096,
                max_batch_identity_bytes: 64,
                max_live_bytes: 512 << 20,
                max_work_units: 1 << 40,
            },
            max_peak_bytes: 512 << 20,
            max_retained_bytes: 256 << 20,
            max_work_units: 1 << 40,
            max_transcript_bytes: 2 << 20,
            frames: TranscriptFrameLimits {
                max_frame_bytes: 1 << 20,
                max_frame_capacity_bytes: 2 << 20,
            },
        };
        let ring = RingLimits {
            layout: layout(),
            pcs: OpeningLimits {
                commitment: CommitmentLimits {
                    geometry: GeometryLimits {
                        max_packed_elements: 1024,
                        max_row_width: 256,
                        max_encoded_rows: 4096,
                        max_tree_depth: 16,
                        max_allocation_bytes: 64 << 20,
                        max_work_units: 1 << 40,
                    },
                    max_peak_bytes: 512 << 20,
                    max_retained_bytes: 64 << 20,
                    max_work_units: 1 << 40,
                },
                transcript: TranscriptLimits {
                    max_frame_bytes: 1 << 20,
                    max_buffer_bytes: 2 << 20,
                    max_draws: 4096,
                },
            },
            max_peak_bytes: 512 << 20,
            max_retained_bytes: 256 << 20,
            max_work_units: 1 << 40,
            max_transcript_bytes: 2 << 20,
            frames: TranscriptFrameLimits {
                max_frame_bytes: 1 << 20,
                max_frame_capacity_bytes: 2 << 20,
            },
        };
        (spartan, ring)
    }

    impl Case {
        fn new(batch: usize, private: usize) -> TestResult<Self> {
            let (spartan, ring) = limits();
            let entries: [SparseEntry; 3] =
                core::array::from_fn(|column| SparseEntry {
                    column,
                    coefficient: 1,
                });
            let empty: &[SparseEntry] = &[];
            let row = if private == 0 { empty } else { &entries[2..3] };
            let output = if private == 0 { empty } else { &entries[1..2] };
            let circuit = Circuit::new(
                CircuitInput {
                    dimensions: CircuitDimensions {
                        rows: 1,
                        public_bits: 1,
                        private_bits: private,
                    },
                    matrices: [&[row], &[&entries[..1]], &[output]],
                },
                &spartan.frontend,
                &mut budget(),
            )?;
            Ok(Self {
                circuit,
                spartan,
                ring,
                batch,
            })
        }

        fn statement<'a>(
            &'a self,
            public: &'a [u8],
            identity: &'a [u8],
        ) -> TestResult<Statement<'a>> {
            Ok(Statement::new(
                &self.circuit,
                StatementInput {
                    batch_size: self.batch,
                    public_bits: public,
                    batch_identity: identity.into(),
                },
                &self.spartan.frontend,
                &mut budget(),
            )?)
        }

        fn request<'a>(
            &'a self,
            statement: &'a Statement<'a>,
        ) -> WorkspaceRequest<'a> {
            WorkspaceRequest {
                statement,
                version: ProtocolVersion::ResearchV1,
                profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
                spartan: &self.spartan,
                ring: &self.ring,
                caller_memory: memory(0),
            }
        }
    }

    fn memory(bytes: usize) -> CallerMemory {
        CallerMemory {
            live_bytes: bytes,
            retained_bytes: bytes,
        }
    }

    fn bind(
        request: &WorkspaceRequest<'_>,
        context: &RingContext<'_>,
        root: b_spartan_pcs::CommitmentRoot,
        other: usize,
        transcript: &mut Transcript,
        shared: &mut CodecBudget,
    ) -> TestResult {
        let length =
            request.statement.binding_len(&request.spartan.frontend)?;
        let count = u64::try_from(length)?;
        let mut binding = shared.allocate(count, count)?;
        binding.resize(length, 0);
        request.statement.encode_binding_into(
            &mut binding,
            &request.spartan.frontend,
            shared,
        )?;
        transcript.append_message_budgeted(
            &TranscriptLabel::from(&b"g2/component/circuit"[..]),
            request.statement.circuit().digest().as_bytes(),
            &request.ring.frames,
            shared,
        )?;
        transcript.append_message_budgeted(
            &TranscriptLabel::from(&b"g2/component/statement"[..]),
            &binding,
            &request.ring.frames,
            shared,
        )?;
        bind_context(
            context,
            root,
            request.ring,
            memory(size(other as u128 + binding.capacity() as u128)?),
            transcript,
            shared,
        )?;
        Ok(())
    }

    fn prove(
        workspace: &mut ProverWorkspace,
        request: &WorkspaceRequest<'_>,
        private: &[u8],
    ) -> TestResult<Proof> {
        let mut shared = budget();
        let witness = WitnessBatch::new(
            request.statement,
            private,
            &request.spartan.frontend,
            &mut shared,
        )?;
        let mut call =
            workspace.prepare_call(request, &witness, &mut shared)?;
        let parts = call.parts();
        let context = RingContext::new(
            request.statement.shape(),
            request.profile,
            request.ring,
        )?;
        let mut transcript = Transcript::fresh_budgeted(&mut shared)?;
        let other = size(
            parts.packed_capacity as u128
                + parts.reduction.storage_bytes()? as u128
                + size_of::<ProverWorkspace>() as u128
                + request.statement_bytes()? as u128
                + private.len() as u128
                + request.caller_memory.live_bytes as u128,
        )?;
        let state = parts.ring.commit(
            &RingCommitRequest {
                context: &context,
                bits: parts.packed,
                limits: request.ring,
                caller_memory: memory(size(
                    other as u128 + transcript.allocation_bound(0)? as u128,
                )?),
            },
            parts.pcs,
            &mut shared,
        )?;
        let root = state.root();
        let native_and_tower = size(
            state.packing_storage_bytes() as u128
                + request.ring.pcs.commitment.max_retained_bytes as u128,
        )?;
        bind(
            request,
            &context,
            root,
            size(other as u128 + native_and_tower as u128)?,
            &mut transcript,
            &mut shared,
        )?;
        let reduction_other = size(
            parts.packed_capacity as u128
                + size_of::<ProverWorkspace>() as u128
                + native_and_tower as u128
                + request.caller_memory.live_bytes as u128,
        )?;
        let (spartan, claim) = parts
            .reduction
            .prove(
                &SpartanRequest {
                    statement: request.statement,
                    limits: request.spartan,
                    caller_memory: memory(reduction_other),
                },
                &witness,
                &mut transcript,
                &mut shared,
                Vec::new(),
            )?
            .into_parts();
        let ring_other = size(
            parts.packed_capacity as u128
                + parts.reduction.storage_bytes()? as u128
                + size_of::<ProverWorkspace>() as u128
                + request.statement_bytes()? as u128
                + private.len() as u128
                + request.caller_memory.live_bytes as u128
                + spartan.codec_storage()? as u128
                + claim.component_storage()? as u128,
        )?;
        let ring = state.open(
            &RingRequest {
                context: &context,
                root,
                claim: RingClaim::new(claim.point(), claim.value(), &context)?,
                limits: request.ring,
                caller_memory: memory(ring_other),
            },
            &mut transcript,
            &mut shared,
        )?;
        Ok(Proof {
            root,
            spartan,
            claim,
            ring,
            transcript,
        })
    }

    fn verify(
        proof: &mut Proof,
        request: &WorkspaceRequest<'_>,
        workspace_bytes: usize,
    ) -> TestResult {
        let mut shared = budget();
        let context = RingContext::new(
            request.statement.shape(),
            request.profile,
            request.ring,
        )?;
        let mut transcript = Transcript::fresh_budgeted(&mut shared)?;
        let external = size(
            request.caller_memory.live_bytes as u128
                + workspace_bytes as u128
                + proof.transcript.allocation_bound(0)? as u128
                + Proof::overhead_bytes()? as u128,
        )?;
        let held = size(
            external as u128
                + proof.ring.component_storage()? as u128
                + proof.spartan.codec_storage()? as u128
                + proof.claim.component_storage()? as u128
                + request.statement_bytes()? as u128,
        )?;
        bind(
            request,
            &context,
            proof.root,
            held,
            &mut transcript,
            &mut shared,
        )?;
        let claim = verify_reduction(
            &proof.spartan,
            &SpartanRequest {
                statement: request.statement,
                limits: request.spartan,
                caller_memory: memory(size(
                    external as u128
                        + proof.ring.component_storage()? as u128
                        + proof.claim.component_storage()? as u128,
                )?),
            },
            &mut transcript,
            &mut shared,
        )?;
        assert_eq!(claim.point(), proof.claim.point());
        assert_eq!(claim.value(), proof.claim.value());
        verify_ring_opening(
            &proof.ring,
            &RingRequest {
                context: &context,
                root: proof.root,
                claim: RingClaim::new(claim.point(), claim.value(), &context)?,
                limits: request.ring,
                caller_memory: memory(size(
                    external as u128
                        + proof.spartan.codec_storage()? as u128
                        + proof.claim.component_storage()? as u128
                        + claim.component_storage()? as u128
                        + request.statement_bytes()? as u128,
                )?),
            },
            &mut transcript,
            &mut shared,
        )?;
        let expected: F = proof.transcript.sample();
        let actual: F = transcript.sample();
        assert_eq!(actual, expected);
        Ok(())
    }

    #[test]
    fn workspace_reuses_changed_inputs_and_preserves_an_earlier_proof()
    -> TestResult {
        let case = Case::new(3, 3)?;
        let first = case.statement(&[1, 0, 1], b"first")?;
        let mut first_request = case.request(&first);
        let mut workspace = ProverWorkspace::new(&first_request)?;
        let mut earlier = prove(&mut workspace, &first_request, &[5, 2, 7])?;
        let capacity = workspace.storage_bytes()?;
        assert!(workspace.packed.is_empty());
        assert!(workspace.packed.capacity() >= 64);
        assert_eq!(workspace.pcs.storage_bytes()?, 0);
        let mut second_case = Case::new(3, 3)?;
        second_case.ring.pcs.commitment.max_retained_bytes = 128 << 20;
        let second = second_case.statement(&[0, 1, 0], b"second")?;
        let mut second_request = second_case.request(&second);
        second_request.caller_memory = memory(size(
            earlier.storage_bytes()? as u128
                + first_request.statement_bytes()? as u128,
        )?);
        let mut reused = prove(&mut workspace, &second_request, &[2, 3, 4])?;
        assert_eq!(workspace.storage_bytes()?, capacity);
        assert_ne!(earlier.root, reused.root);
        verify(&mut reused, &second_request, workspace.storage_bytes()?)?;
        let expected = (
            reused.root,
            reused.claim.point().to_vec(),
            reused.claim.value(),
        );
        let expected_bytes = size(
            std::mem::size_of_val(&expected) as u128
                + expected.1.capacity() as u128 * size_of::<F>() as u128,
        )?;
        drop(reused);
        let mut fresh_request = second_case.request(&second);
        fresh_request.caller_memory = memory(size(
            second_request.caller_memory.live_bytes as u128
                + workspace.storage_bytes()? as u128
                + expected_bytes as u128,
        )?);
        let mut fresh = ProverWorkspace::new(&fresh_request)?;
        let mut control = prove(&mut fresh, &fresh_request, &[2, 3, 4])?;
        assert_eq!(expected.0, control.root);
        assert_eq!(expected.1, control.claim.point());
        assert_eq!(expected.2, control.claim.value());
        verify(&mut control, &fresh_request, fresh.storage_bytes()?)?;
        drop(control);
        first_request.caller_memory = memory(size(
            second_request.statement_bytes()? as u128 + expected_bytes as u128,
        )?);
        verify(
            &mut earlier,
            &first_request,
            size(
                workspace.storage_bytes()? as u128
                    + fresh.storage_bytes()? as u128,
            )?,
        )?;
        Ok(())
    }

    #[test]
    fn workspace_packing_failure_clears_length_and_recovers() -> TestResult {
        let case = Case::new(3, 3)?;
        let statement = case.statement(&[1, 0, 1], b"packing")?;
        let request = case.request(&statement);
        let witness = WitnessBatch::new(
            &statement,
            &[5, 2, 7],
            &case.spartan.frontend,
            &mut budget(),
        )?;
        let mut workspace = ProverWorkspace::new(&request)?;
        let mut exhausted = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 0,
            work: 1024,
        });
        assert!(matches!(
            workspace.prepare_witness(&request, &witness, &mut exhausted),
            Err(WorkspaceError::Frontend(FrontendError::Budget(
                CodecError::ResourceLimit { .. }
            )))
        ));
        assert!(workspace.packed.is_empty());
        workspace.prepare_witness(&request, &witness, &mut budget())?;
        let mut expected = [0; 64];
        expected[0] = 5;
        expected[16] = 2;
        expected[32] = 7;
        {
            let mut call =
                workspace.prepare_call(&request, &witness, &mut budget())?;
            assert_eq!(call.parts().packed, expected);
        }
        let capacity = workspace.packed.capacity();
        assert!(matches!(
            workspace.prepare_witness(&request, &witness, &mut exhausted),
            Err(WorkspaceError::Frontend(FrontendError::Budget(
                CodecError::Failed
            )))
        ));
        assert!(workspace.packed.is_empty());
        assert_eq!(workspace.packed.capacity(), capacity);
        workspace.prepare_witness(&request, &witness, &mut budget())?;
        {
            let mut call =
                workspace.prepare_call(&request, &witness, &mut budget())?;
            assert_eq!(call.parts().packed, expected);
        }
        Ok(())
    }

    #[test]
    fn workspace_rejects_different_original_shape_and_circuit() -> TestResult {
        let case = Case::new(3, 3)?;
        let statement = case.statement(&[1, 0, 1], b"key")?;
        let workspace = ProverWorkspace::new(&case.request(&statement))?;
        let four = Statement::new(
            &case.circuit,
            StatementInput {
                batch_size: 4,
                public_bits: &[1, 0, 1, 0],
                batch_identity: (&b"key"[..]).into(),
            },
            &case.spartan.frontend,
            &mut budget(),
        )?;
        assert_eq!(
            four.shape().dimensions().packed_elements,
            statement.shape().dimensions().packed_elements
        );
        assert!(matches!(
            workspace.validate(&case.request(&four)),
            Err(WorkspaceError::Context)
        ));
        let zero = Case::new(3, 0)?;
        let zero_statement = zero.statement(&[1, 0, 1], b"key")?;
        assert!(matches!(
            workspace.validate(&zero.request(&zero_statement)),
            Err(WorkspaceError::Context)
        ));
        let mut different = Case::new(3, 3)?;
        different.circuit = Circuit::new(
            CircuitInput {
                dimensions: CircuitDimensions {
                    rows: 1,
                    public_bits: 1,
                    private_bits: 3,
                },
                matrices: [&[&[]], &[&[]], &[&[]]],
            },
            &different.spartan.frontend,
            &mut budget(),
        )?;
        let different_statement = different.statement(&[1, 0, 1], b"key")?;
        assert_eq!(
            different_statement.shape().original(),
            statement.shape().original()
        );
        assert_eq!(
            different_statement.shape().dimensions(),
            statement.shape().dimensions()
        );
        assert_ne!(different.circuit.digest(), case.circuit.digest());
        assert!(matches!(
            workspace.validate(&different.request(&different_statement)),
            Err(WorkspaceError::Context)
        ));
        workspace.validate(&case.request(&statement))?;
        Ok(())
    }

    #[test]
    fn workspace_checks_retained_capacity_before_reuse() -> TestResult {
        let mut case = Case::new(3, 3)?;
        let mut workspace = {
            let statement = case.statement(&[1, 0, 1], b"limits")?;
            let request = case.request(&statement);
            let witness = WitnessBatch::new(
                &statement,
                &[5, 2, 7],
                &case.spartan.frontend,
                &mut budget(),
            )?;
            let mut workspace = ProverWorkspace::new(&request)?;
            workspace.prepare_witness(&request, &witness, &mut budget())?;
            workspace
        };
        let stored = workspace.storage_bytes()?;
        let input = {
            let statement = case.statement(&[1, 0, 1], b"limits")?;
            case.request(&statement).statement_bytes()?
        };
        case.spartan.max_retained_bytes = input + stored;
        {
            let statement = case.statement(&[1, 0, 1], b"limits")?;
            workspace.validate(&case.request(&statement))?;
        }
        case.spartan.max_retained_bytes -= 1;
        let statement = case.statement(&[1, 0, 1], b"limits")?;
        assert!(matches!(
            workspace.validate(&case.request(&statement)),
            Err(WorkspaceError::Limit {
                quantity: WorkspaceQuantity::RetainedBytes,
                ..
            })
        ));
        assert_eq!(workspace.storage_bytes()?, stored);
        workspace.clear();
        assert_eq!(workspace.storage_bytes()?, stored);
        Ok(())
    }

    #[test]
    fn separately_compatible_zero_private_workspace_resets_padding()
    -> TestResult {
        let case = Case::new(1, 0)?;
        let statement = case.statement(&[1], b"zero")?;
        let request = case.request(&statement);
        let mut workspace = ProverWorkspace::new(&request)?;
        let mut first = prove(&mut workspace, &request, &[])?;
        assert!(workspace.packed.is_empty());
        assert!(workspace.packed.capacity() >= 16);
        assert_eq!(first.claim.value(), F::ZERO);
        verify(&mut first, &request, workspace.storage_bytes()?)?;
        let root = first.root;
        drop(first);
        let mut second = prove(&mut workspace, &request, &[])?;
        assert_eq!(root, second.root);
        verify(&mut second, &request, workspace.storage_bytes()?)?;
        Ok(())
    }

    #[test]
    fn recursive_workspace_reclaims_native_input_and_reinitializes()
    -> TestResult {
        let case = Case::new(512, 3)?;
        let public = vec![1; 512];
        let private = vec![5; 512];
        let statement = case.statement(&public, b"recursive")?;
        let request = case.request(&statement);
        let mut workspace = ProverWorkspace::new(&request)?;
        let mut first = prove(&mut workspace, &request, &private)?;
        assert!(workspace.pcs.storage_bytes()? >= 8192);
        let stored = workspace.storage_bytes()?;
        let held = size(stored as u128 + private.capacity() as u128)?;
        verify(&mut first, &request, held)?;
        let root = first.root;
        drop(first);
        let mut second = prove(&mut workspace, &request, &private)?;
        assert_eq!(workspace.storage_bytes()?, stored);
        assert_eq!(root, second.root);
        verify(&mut second, &request, held)?;
        Ok(())
    }

    #[test]
    fn workspace_rejects_bad_memory_and_current_geometry_without_allocating()
    -> TestResult {
        let case = Case::new(3, 3)?;
        let statement = case.statement(&[1, 0, 1], b"policy")?;
        let mut request = case.request(&statement);
        request.caller_memory = CallerMemory {
            live_bytes: 0,
            retained_bytes: 1,
        };
        assert!(matches!(
            ProverWorkspace::new(&request),
            Err(WorkspaceError::CallerMemory {
                live: 0,
                retained: 1
            })
        ));
        request.caller_memory = memory(0);
        let workspace = ProverWorkspace::new(&request)?;
        let stored = workspace.storage_bytes()?;
        let (_, mut ring) = limits();
        ring.pcs.commitment.geometry.max_packed_elements = 2;
        request.ring = &ring;
        assert!(matches!(
            workspace.validate(&request),
            Err(WorkspaceError::Geometry(ParameterError::LimitExceeded {
                quantity: b_spartan_pcs::GeometryQuantity::PackedElements,
                ..
            }))
        ));
        assert_eq!(workspace.storage_bytes()?, stored);
        assert!(matches!(size(u128::MAX), Err(WorkspaceError::Overflow)));
        Ok(())
    }

    #[test]
    fn checked_lease_clears_active_storage_after_a_later_failure() -> TestResult
    {
        let case = Case::new(3, 3)?;
        let statement = case.statement(&[1, 0, 1], b"lease")?;
        let request = case.request(&statement);
        let witness = WitnessBatch::new(
            &statement,
            &[5, 2, 7],
            &case.spartan.frontend,
            &mut budget(),
        )?;
        let mut workspace = ProverWorkspace::new(&request)?;
        {
            let mut call =
                workspace.prepare_call(&request, &witness, &mut budget())?;
            let parts = call.parts();
            assert_eq!(parts.packed.len(), 64);
            let mut transcript = Transcript::fresh();
            let mut exhausted = CodecBudget::new(CodecLimits {
                bytes: 0,
                allocation: 0,
                work: 0,
            });
            assert!(matches!(
                parts.reduction.prove(
                    &SpartanRequest {
                        statement: &statement,
                        limits: &case.spartan,
                        caller_memory: memory(parts.packed_capacity)
                    },
                    &witness,
                    &mut transcript,
                    &mut exhausted,
                    Vec::new()
                ),
                Err(SpartanError::Budget(CodecError::ResourceLimit { .. }))
            ));
        }
        assert!(workspace.packed.is_empty());
        assert_eq!(workspace.reduction.storage_bytes()?, 0);
        let mut recovered = prove(&mut workspace, &request, &[5, 2, 7])?;
        verify(&mut recovered, &request, workspace.storage_bytes()?)?;
        Ok(())
    }
}
