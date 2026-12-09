use super::super::*;
use super::oracle::Oracle;
use crate::r1cs::{SparseEntry, WitnessBatch};
use crate::sumcheck::prove_reduction;

pub(super) const IDENTITY: &[u8] = b"spai-001/nonzero-continuous/v1";
pub(super) const PRIVATE: [u8; 3] = [0x03, 0x06, 0x01];
const PUBLIC: [u8; 6] = [1, 0, 0, 1, 0, 1];

pub(super) struct FixedCase {
    circuit: Circuit,
    spartan: SpartanLimits,
    ring: RingLimits,
}

fn small_layout() -> LayoutLimits {
    LayoutLimits {
        max_batch_size: 4,
        max_rows: 4,
        max_input_wires: 6,
        max_public_bits: 6,
        max_private_bits: 9,
        max_table_elements: 1024,
        max_table_bytes: 16_384,
    }
}

impl FixedCase {
    pub(super) fn new(shared: &mut CodecBudget) -> TestResult<Self> {
        let mut spartan = spartan_limits(4)?;
        spartan.frontend.layout = small_layout();
        spartan.frontend.max_raw_entries = 11;
        spartan.frontend.max_nonzeros = 11;
        let mut ring = ring_limits(4)?;
        ring.layout = small_layout();
        ring.pcs.commitment.geometry.max_row_width = 1;
        ring.pcs.commitment.geometry.max_tree_depth = 4;
        let entries: [SparseEntry; 6] =
            core::array::from_fn(|column| SparseEntry {
                column,
                coefficient: 1,
            });
        let circuit = Circuit::new(
            CircuitInput {
                dimensions: CircuitDimensions {
                    rows: 3,
                    public_bits: 2,
                    private_bits: 3,
                },
                matrices: [
                    &[&entries[3..4], &entries[3..5], &entries[4..5]],
                    &[&entries[4..5], &entries[0..1], &entries[0..2]],
                    &[&entries[1..2], &entries[2..3], &entries[5..6]],
                ],
            },
            &spartan.frontend,
            shared,
        )?;
        Ok(Self {
            circuit,
            spartan,
            ring,
        })
    }

    pub(super) fn statement<'a>(
        &'a self,
        shared: &mut CodecBudget,
    ) -> TestResult<Statement<'a>> {
        Ok(Statement::new(
            &self.circuit,
            StatementInput {
                batch_size: 3,
                public_bits: &PUBLIC,
                batch_identity: BatchIdentity::from(IDENTITY),
            },
            &self.spartan.frontend,
            shared,
        )?)
    }

    pub(super) fn request<'a>(
        &'a self,
        statement: &'a Statement<'a>,
        extra: usize,
    ) -> TestResult<EnvelopeRequest<'a>> {
        let live = size(EXTERNAL_BYTES as u128 + extra as u128)?;
        Ok(EnvelopeRequest {
            version: EnvelopeVersion::Pr5ComponentV1,
            statement,
            spartan: &self.spartan,
            ring: &self.ring,
            profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
            caller: CallerMemory {
                live_bytes: live,
                retained_bytes: live,
            },
        })
    }

    pub(super) fn witness<'a>(
        &'a self,
        statement: &'a Statement<'a>,
        shared: &mut CodecBudget,
    ) -> TestResult<WitnessBatch<'a>> {
        Ok(WitnessBatch::new(
            statement,
            &PRIVATE,
            &self.spartan.frontend,
            shared,
        )?)
    }

    pub(super) fn packed(
        &self,
        witness: &WitnessBatch<'_>,
        shared: &mut CodecBudget,
    ) -> TestResult<Vec<u8>> {
        let packed =
            witness.pack_private_table(&self.spartan.frontend, shared)?;
        let mut expected = [0; 64];
        expected[0] = 3;
        expected[16] = 6;
        expected[32] = 1;
        assert_eq!(packed, expected);
        Ok(packed)
    }

    pub(super) fn prove(
        &self,
        statement: &Statement<'_>,
        shared: &mut CodecBudget,
    ) -> TestResult<Proven> {
        let witness = self.witness(statement, shared)?;
        let bits = self.packed(&witness, shared)?;
        let request = self.request(statement, bits.capacity())?;
        let mut transcript = Transcript::fresh();
        let context = Prepared::new(
            &request,
            &transcript.allocation_snapshot(),
            0,
            shared,
        )?;
        assert_geometry(&context)?;
        let mut scratch = CommitmentScratch::default();
        let state = commit_packed(
            &RingCommitRequest {
                context: &context.ring,
                bits: &bits,
                limits: &self.ring,
                caller_memory: context.memory(request.statement_storage()?)?,
            },
            &mut scratch,
            shared,
        )?;
        let root = state.root();
        let retained = size(PCS_RETAINED as u128 + 64)?;
        context.bind(root, retained, &mut transcript, shared)?;
        let spartan = prove_reduction(
            &context.spartan_request(retained)?,
            &witness,
            &mut transcript,
            shared,
        )?;
        let suspended =
            size(retained as u128 + transcript.allocation_bound(0)? as u128)?;
        let claim = claim_replay(&context, root, &spartan, suspended)?;
        assert_eq!(claim.point().len(), 9);
        assert_eq!(claim.value(), Oracle::new().witness(claim.point()));
        let ring = prove_ring_opening(
            state,
            &context.ring_request(root, &claim, spartan.codec_storage()?)?,
            &mut transcript,
            shared,
        )?;
        Ok(Proven {
            envelope: Envelope {
                allocation: transcript.allocation_snapshot(),
                root,
                spartan,
                claim,
                ring,
            },
            transcript,
        })
    }
}

fn claim_replay(
    context: &Prepared<'_>,
    root: CommitmentRoot,
    proof: &SpartanProof,
    suspended: usize,
) -> TestResult<WitnessClaim> {
    let mut verifier = Transcript::fresh();
    let mut shared = budget()?;
    context.bind(
        root,
        size(suspended as u128 + proof.codec_storage()? as u128)?,
        &mut verifier,
        &mut shared,
    )?;
    Ok(verify_reduction(
        proof,
        &context.spartan_request(suspended)?,
        &mut verifier,
        &mut shared,
    )?)
}

fn assert_geometry(context: &Prepared<'_>) -> TestResult {
    use b_spartan_pcs::{CandidateGeometry, PcsBranch};
    let geometry = CandidateGeometry::new(
        context
            .request
            .statement
            .shape()
            .dimensions()
            .packed_elements,
        &context.request.ring.pcs.commitment.geometry,
    )?;
    assert_eq!(geometry.branch(), PcsBranch::Direct);
    assert_eq!(geometry.packed_elements(), 4);
    assert_eq!(geometry.terminal_elements(), 4);
    assert_eq!(geometry.levels()[0].row_count, 4);
    assert_eq!(geometry.levels()[0].row_width, 1);
    assert_eq!(geometry.levels()[0].encoded_rows, 16);
    Ok(())
}
