use super::{
    CodecBudget, CodecResource, CommitmentRoot, EnvelopeError, EnvelopeRequest,
    Quantity, RingContext, Transcript, bound, size,
};
use crate::ring_switch::bind_context;
use b_spartan_core::{
    CodecWriter, TranscriptAllocation, TranscriptError, TranscriptFrameSize,
    TranscriptLabel, TranscriptWork,
};

const CONTEXT_LABEL: &[u8] = b"protocol/pr5-component/context";

pub(super) struct Prepared<'a> {
    pub(super) request: &'a EnvelopeRequest<'a>,
    pub(super) ring: RingContext<'a>,
    pub(super) header: Vec<u8>,
}

impl<'a> Prepared<'a> {
    pub(super) fn new(
        request: &'a EnvelopeRequest<'a>,
        transcript: &TranscriptAllocation,
        other_live: usize,
        budget: &mut CodecBudget,
    ) -> Result<Self, EnvelopeError> {
        budget.charge(CodecResource::Work, 0)?;
        let ring = RingContext::new(
            request.statement.shape(),
            request.profile,
            request.ring,
        )?;
        let binding =
            request.statement.binding_len(&request.spartan.frontend)?;
        let length = size(40 + binding as u128)?;
        let frame = TranscriptFrameSize::new(CONTEXT_LABEL.len(), length)?;
        check_frame(frame.frame_bytes(), request)?;
        request.observation_work(&frame)?;
        let engine = request
            .transcript_allocation(transcript, frame.observed_bytes()?)?;
        bound(
            size(2 * length as u128 + 2)?,
            request
                .spartan
                .max_work_units
                .min(request.ring.max_work_units),
            Quantity::Work,
        )?;
        let capacity = size(2 * length as u128)?;
        request.check_memory(size(
            request.statement_storage()? as u128
                + capacity as u128
                + engine as u128
                + other_live as u128
                + request.ring.frames.max_frame_capacity_bytes as u128,
        )?)?;
        let count =
            u64::try_from(length).map_err(|_| EnvelopeError::Overflow)?;
        let mut header = budget.allocate::<u8>(count, count)?;
        bound(header.capacity(), capacity, Quantity::Capacity)?;
        header.resize(length, 0);
        let (fixed, binding) = header.split_at_mut(40);
        let mut writer = CodecWriter::new(fixed, budget);
        writer.write_u32(u32::from(request.version))?;
        writer.write_u32(0)?;
        writer.write_digest(request.statement.circuit().digest().as_bytes())?;
        writer.finish()?;
        request.statement.encode_binding_into(
            binding,
            &request.spartan.frontend,
            budget,
        )?;
        Ok(Self {
            request,
            ring,
            header,
        })
    }

    pub(super) fn bind(
        &self,
        root: CommitmentRoot,
        extra: usize,
        transcript: &mut Transcript,
        budget: &mut CodecBudget,
    ) -> Result<(), EnvelopeError> {
        let frame =
            TranscriptFrameSize::new(CONTEXT_LABEL.len(), self.header.len())?;
        let observed = frame.observed_bytes()?;
        let engine = self.request.transcript_allocation(
            &transcript.allocation_snapshot(),
            observed,
        )?;
        self.request.check_memory(size(
            self.request.statement_storage()? as u128
                + self.header.capacity() as u128
                + extra as u128
                + engine as u128
                + self.request.ring.frames.max_frame_capacity_bytes as u128,
        )?)?;
        let observation = self.request.observation_work(&frame)?;
        budget.charge(CodecResource::Bytes, observed)?;
        budget.charge(CodecResource::Work, observation)?;
        budget.charge(CodecResource::Allocation, size(2 * engine as u128)?)?;
        transcript.append_message_budgeted(
            &TranscriptLabel::from(CONTEXT_LABEL),
            &self.header,
            &self.request.ring.frames,
            budget,
        )?;
        let extra =
            size(extra as u128 + self.request.statement_storage()? as u128)?;
        bind_context(
            &self.ring,
            root,
            self.request.ring,
            self.memory(extra)?,
            transcript,
            budget,
        )?;
        Ok(())
    }
}

impl EnvelopeRequest<'_> {
    pub(super) fn start_transcript(
        &self,
        other_live: usize,
        budget: &mut CodecBudget,
    ) -> Result<Transcript, EnvelopeError> {
        budget.charge(CodecResource::Work, 0)?;
        let observed = Transcript::initial_observation_bytes();
        let engine = Transcript::initial_allocation_bound()?;
        bound(
            engine,
            self.ring
                .max_transcript_bytes
                .min(self.spartan.max_transcript_bytes),
            Quantity::Transcript,
        )?;
        let work = size(TranscriptWork::observe(observed as u128)?)?;
        bound(
            work,
            self.spartan.max_work_units.min(self.ring.max_work_units),
            Quantity::Work,
        )?;
        self.check_memory(size(
            self.statement_storage()? as u128
                + other_live as u128
                + engine as u128,
        )?)?;
        budget.charge(CodecResource::Bytes, observed)?;
        budget.charge(CodecResource::Work, work)?;
        budget.charge(CodecResource::Allocation, size(2 * engine as u128)?)?;
        Ok(Transcript::fresh())
    }

    fn observation_work(
        &self,
        frame: &TranscriptFrameSize,
    ) -> Result<usize, EnvelopeError> {
        let observation =
            size(TranscriptWork::observe(frame.observed_bytes()? as u128)?)?;
        let work = size(observation as u128 + 2 * frame.frame_bytes() as u128)?;
        bound(
            work,
            self.spartan.max_work_units.min(self.ring.max_work_units),
            Quantity::Work,
        )?;
        Ok(observation)
    }

    fn transcript_allocation(
        &self,
        transcript: &TranscriptAllocation,
        observed: usize,
    ) -> Result<usize, EnvelopeError> {
        let engine = transcript.allocation_bound(observed)?;
        bound(
            engine,
            self.ring
                .max_transcript_bytes
                .min(self.spartan.max_transcript_bytes),
            Quantity::Transcript,
        )?;
        Ok(engine)
    }
}

fn check_frame(
    length: usize,
    request: &EnvelopeRequest<'_>,
) -> Result<(), EnvelopeError> {
    if length > request.ring.frames.max_frame_bytes {
        return Err(TranscriptError::FrameLimit {
            length,
            limit: request.ring.frames.max_frame_bytes,
        }
        .into());
    }
    if length > request.ring.frames.max_frame_capacity_bytes {
        return Err(TranscriptError::FrameCapacity {
            capacity: length,
            limit: request.ring.frames.max_frame_capacity_bytes,
        }
        .into());
    }
    Ok(())
}
