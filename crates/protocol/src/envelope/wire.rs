use super::{
    CodecBudget, Envelope, EnvelopeError, EnvelopeRequest, Prepared,
    SpartanProof, Transcript, size, verify_reduction,
};
use crate::ring_switch::decode_and_verify;
use b_spartan_core::CodecReader;

impl Envelope {
    pub(super) fn decode_and_verify(
        input: &[u8],
        request: &EnvelopeRequest<'_>,
        budget: &mut CodecBudget,
    ) -> Result<(Self, Transcript), EnvelopeError> {
        let mut transcript = request.start_transcript(input.len(), budget)?;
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

pub(super) fn prefix_length(
    context: &Prepared<'_>,
    budget: &mut CodecBudget,
) -> Result<usize, EnvelopeError> {
    let spartan =
        SpartanProof::encoded_len_for(&context.spartan_request(0)?, budget)?;
    size(context.header.len() as u128 + 32 + spartan as u128)
}
