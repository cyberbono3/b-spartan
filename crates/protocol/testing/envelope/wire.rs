use super::{
    CodecBudget, Envelope, EnvelopeError, EnvelopeRequest, Prepared, Quantity,
    SpartanProof, Transcript, bound, claim_storage, size, verify_reduction,
};
use crate::ring_switch::decode_and_verify;
use b_spartan_core::{CodecReader, CodecWriter, TranscriptAllocation};

impl Envelope {
    pub(super) fn encode(
        &self,
        request: &EnvelopeRequest<'_>,
        budget: &mut CodecBudget,
    ) -> Result<Vec<u8>, EnvelopeError> {
        let transcript = &self.allocation;
        let context = self.prepare(request, transcript, budget)?;
        let spartan = self.spartan.codec_storage()?;
        let prefix = prefix_length(&context, budget)?;
        let suffix = self.ring.encoded_len(
            &context.ring_request(self.root, &self.claim, spartan)?,
            transcript,
            budget,
        )?;
        let length = size(prefix as u128 + suffix as u128)?;
        let maximum = size(2 * length as u128)?;
        request.check_memory(size(
            request.statement_storage()? as u128
                + context.header.capacity() as u128
                + self.storage()? as u128
                + transcript.allocation_bound(0)? as u128
                + maximum as u128,
        )?)?;
        let count =
            u64::try_from(length).map_err(|_| EnvelopeError::Overflow)?;
        let mut output = budget.allocate::<u8>(count, count)?;
        bound(output.capacity(), maximum, Quantity::Capacity)?;
        output.resize(length, 0);
        let capacity = output.capacity();
        let (prefix_output, suffix_output) = output.split_at_mut(prefix);
        self.encode_prefix(
            &context,
            transcript,
            prefix_output,
            capacity,
            budget,
        )?;
        self.ring.encode_into(
            &context.ring_request(
                self.root,
                &self.claim,
                size(spartan as u128 + capacity as u128)?,
            )?,
            transcript,
            suffix_output,
            budget,
        )?;
        Ok(output)
    }

    fn encode_prefix(
        &self,
        context: &Prepared<'_>,
        transcript: &TranscriptAllocation,
        output: &mut [u8],
        capacity: usize,
        budget: &mut CodecBudget,
    ) -> Result<(), EnvelopeError> {
        let other = size(
            self.ring.component_storage()? as u128
                + claim_storage(&self.claim)? as u128
                + transcript.allocation_bound(0)? as u128
                + capacity
                    .checked_sub(output.len())
                    .ok_or(EnvelopeError::Overflow)? as u128,
        )?;
        let request = context.spartan_request(other)?;
        let mut writer = CodecWriter::new(output, budget);
        writer.write_bytes(&context.header)?;
        writer.write_digest(&self.root.into())?;
        self.spartan.encode_to(&mut writer, &request)?;
        writer.finish()?;
        Ok(())
    }

    pub(super) fn decode_and_verify(
        input: &[u8],
        request: &EnvelopeRequest<'_>,
        budget: &mut CodecBudget,
    ) -> Result<(Self, Transcript), EnvelopeError> {
        let mut transcript = Transcript::fresh();
        let context = Prepared::new(
            request,
            &transcript.allocation_snapshot(),
            input.len(),
            budget,
        )?;
        let span = prefix_length(&context, budget)?;
        let (prefix, suffix) = input.split_at(span.min(input.len()));
        request.check_memory(size(
            request.statement_storage()? as u128
                + context.header.capacity() as u128
                + input.len() as u128
                + transcript.allocation_bound(0)? as u128,
        )?)?;
        let extra = size(
            suffix.len() as u128 + transcript.allocation_bound(0)? as u128,
        )?;
        let mut reader = CodecReader::new(prefix, budget);
        if reader.read_bytes(context.header.len())? != context.header {
            return Err(EnvelopeError::Context);
        }
        let root = reader.read_digest()?.into();
        let spartan = SpartanProof::decode_from(
            &mut reader,
            &context.spartan_request(extra)?,
        )?;
        reader.finish()?;
        let stored = spartan.codec_storage()?;
        context.bind(
            root,
            size(input.len() as u128 + stored as u128)?,
            &mut transcript,
            budget,
        )?;
        let claim = verify_reduction(
            &spartan,
            &context.spartan_request(input.len())?,
            &mut transcript,
            budget,
        )?;
        let ring = decode_and_verify(
            suffix,
            &context.ring_request(
                root,
                &claim,
                size(input.len() as u128 + stored as u128)?,
            )?,
            &mut transcript,
            budget,
        )?;
        Ok((
            Self {
                allocation: transcript.allocation_snapshot(),
                root,
                spartan,
                claim,
                ring,
            },
            transcript,
        ))
    }
}

fn prefix_length(
    context: &Prepared<'_>,
    budget: &mut CodecBudget,
) -> Result<usize, EnvelopeError> {
    let spartan =
        SpartanProof::encoded_len_for(&context.spartan_request(0)?, budget)?;
    size(context.header.len() as u128 + 32 + spartan as u128)
}
