use b_spartan_core::CodecResource;
mod context;
mod error;
mod wire;

use b_spartan_core::{CodecBudget, Transcript, TranscriptAllocation};
use b_spartan_pcs::{CallerMemory, CommitmentRoot, PcsProfile};

use crate::r1cs::Statement;
use crate::ring_switch::{
    RingClaim, RingContext, RingLimits, RingOpening, RingRequest,
};
use crate::sumcheck::{
    SpartanLimits, SpartanProof, SpartanRequest, WitnessClaim, verify_reduction,
};

use EnvelopeQuantity as Quantity;
use context::Prepared;
pub use error::{EnvelopeError, EnvelopeQuantity};
use error::{bound, size};

struct Envelope {
    allocation: TranscriptAllocation,
    root: CommitmentRoot,
    spartan: SpartanProof,
    claim: WitnessClaim,
    ring: RingOpening,
}

/// Component byte version, independent of runtime application admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvelopeVersion {
    Pr5ComponentV1,
}

impl From<EnvelopeVersion> for u32 {
    fn from(version: EnvelopeVersion) -> Self {
        match version {
            EnvelopeVersion::Pr5ComponentV1 => 1,
        }
    }
}

/// Current caller authority for aggregate component verification.
pub struct EnvelopeRequest<'a> {
    pub version: EnvelopeVersion,
    pub statement: &'a Statement<'a>,
    pub spartan: &'a SpartanLimits,
    pub ring: &'a RingLimits,
    pub profile: PcsProfile,
    pub caller: CallerMemory,
}

impl EnvelopeRequest<'_> {
    fn check_memory(&self, additional: usize) -> Result<(), EnvelopeError> {
        if self.caller.retained_bytes > self.caller.live_bytes {
            return Err(EnvelopeError::CallerMemory);
        }
        bound(
            size(self.caller.live_bytes as u128 + additional as u128)?,
            self.spartan.max_peak_bytes.min(self.ring.max_peak_bytes),
            Quantity::Peak,
        )?;
        bound(
            size(self.caller.retained_bytes as u128 + additional as u128)?,
            self.spartan
                .max_retained_bytes
                .min(self.ring.max_retained_bytes),
            Quantity::Retained,
        )
    }

    fn statement_storage(&self) -> Result<usize, EnvelopeError> {
        size(
            self.statement.circuit().storage_bytes()? as u128
                + self.statement.public_bits().len() as u128
                + self.statement.batch_identity().as_bytes().len() as u128
                + size_of::<Self>() as u128,
        )
    }
}

impl Prepared<'_> {
    fn spartan_request(
        &self,
        extra: usize,
    ) -> Result<SpartanRequest<'_>, EnvelopeError> {
        Ok(SpartanRequest {
            statement: self.request.statement,
            limits: self.request.spartan,
            caller_memory: self.memory(extra)?,
        })
    }

    fn ring_request<'a>(
        &'a self,
        root: CommitmentRoot,
        claim: &'a WitnessClaim,
        extra: usize,
    ) -> Result<RingRequest<'a>, EnvelopeError> {
        Ok(RingRequest {
            context: &self.ring,
            root,
            claim: RingClaim::new(claim.point(), claim.value(), &self.ring)?,
            limits: self.request.ring,
            caller_memory: self.memory(size(
                extra as u128
                    + self.request.statement_storage()? as u128
                    + claim_storage(claim)? as u128,
            )?)?,
        })
    }

    fn memory(&self, extra: usize) -> Result<CallerMemory, EnvelopeError> {
        let extra = extra as u128 + self.header.capacity() as u128;
        Ok(CallerMemory {
            live_bytes: size(self.request.caller.live_bytes as u128 + extra)?,
            retained_bytes: size(
                self.request.caller.retained_bytes as u128 + extra,
            )?,
        })
    }
}

#[expect(
    clippy::missing_errors_doc,
    reason = "Component verification contracts are in crates/protocol/README.md."
)]
#[tracing::instrument(skip_all)]
pub fn verify_envelope_bytes(
    input: &[u8],
    request: &EnvelopeRequest<'_>,
    budget: &mut CodecBudget,
) -> Result<(), EnvelopeError> {
    let (envelope, transcript) =
        Envelope::decode_and_verify(input, request, budget)?;
    drop((
        envelope.allocation,
        envelope.root,
        envelope.spartan,
        envelope.claim,
        envelope.ring,
        transcript,
    ));
    Ok(())
}

fn claim_storage(claim: &WitnessClaim) -> Result<usize, EnvelopeError> {
    Ok(claim.component_storage()?)
}

#[cfg(all(test, feature = "prover"))]
#[path = "../testing/envelope.rs"]
mod tests;
