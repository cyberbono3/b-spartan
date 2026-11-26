use b_spartan_core::{
    BinaryField128, CodecBudget, CodecReader, CodecResource, CodecWriter,
    PackedClaim, Transcript, TranscriptAllocation,
};
use p3_sumcheck::SumcheckData;
use p3_sumcheck::ring_switch::bits::{BitRingSwitchProof, BitTensor};

use super::context::{check_limit, check_memory, size};
use super::resource::RingCosts;
use super::{
    RingCodecError, RingError, RingOpening, RingQuantity, RingRequest,
    check_current_memory, finish_opening, pcs_request, ring_storage,
    run_verify_ring, validate_opening,
};

impl RingOpening {
    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/protocol/README.md."
    )]
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn encoded_len(
        &self,
        request: &RingRequest<'_>,
        allocation: &TranscriptAllocation,
        budget: &mut CodecBudget,
    ) -> Result<usize, RingCodecError> {
        budget.charge(CodecResource::Work, 0)?;
        let costs = validate_opening(self, request)?;
        let storage = self.storage(&costs)?;
        let retained = size(storage as u128 + self.pcs_ceiling as u128)?;
        check_current_memory(request, allocation, retained, 0)?;
        let claim = PackedClaim::new(
            self.outgoing.as_view(),
            self.value,
            request.context.shape,
        )
        .map_err(RingError::from)?;
        let pcs_request = pcs_request(request, &claim, storage)?;
        let suffix = b_spartan_pcs::component::encoded_len(
            &self.pcs,
            &pcs_request,
            allocation,
            budget,
        )?;
        let length = size(costs.prefix_span() as u128 + suffix as u128)?;
        check_current_memory(
            request,
            allocation,
            retained,
            size(2 * length as u128)?,
        )?;
        Ok(length)
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/protocol/README.md."
    )]
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn encode_into(
        &self,
        request: &RingRequest<'_>,
        allocation: &TranscriptAllocation,
        output: &mut [u8],
        budget: &mut CodecBudget,
    ) -> Result<(), RingCodecError> {
        budget.charge(CodecResource::Work, 0)?;
        let costs = validate_opening(self, request)?;
        check_memory(
            request.caller_memory,
            size(costs.point_bytes as u128 + output.len() as u128)?,
        )?;
        let storage = self.storage(&costs)?;
        check_current_memory(
            request,
            allocation,
            size(storage as u128 + self.pcs_ceiling as u128)?,
            0,
        )?;
        let claim = PackedClaim::new(
            self.outgoing.as_view(),
            self.value,
            request.context.shape,
        )
        .map_err(RingError::from)?;
        let pcs_request = pcs_request(request, &claim, storage)?;
        let mut writer = CodecWriter::new(output, budget);
        write_prefix(&self.ring, &mut writer)?;
        b_spartan_pcs::component::encode_into(
            &self.pcs,
            &pcs_request,
            allocation,
            &mut writer,
        )?;
        writer.finish()?;
        Ok(())
    }
}

#[expect(
    clippy::missing_errors_doc,
    reason = "Contracts are in crates/protocol/README.md."
)]
#[tracing::instrument(level = "debug", skip_all)]
pub fn decode_and_verify(
    input: &[u8],
    request: &RingRequest<'_>,
    transcript: &mut Transcript,
    budget: &mut CodecBudget,
) -> Result<RingOpening, RingCodecError> {
    budget.charge(CodecResource::Work, 0)?;
    request.validate()?;
    let costs = RingCosts::new(request.context.variables(), request.rounds())
        .map_err(RingError::from)?;
    let maximum = costs
        .envelope_max(&request.context.geometry)
        .map_err(RingError::from)?;
    check_limit(input.len(), maximum, RingQuantity::Capacity)?;
    check_memory(
        request.caller_memory,
        size(costs.point_bytes as u128 + input.len() as u128)?,
    )?;
    check_current_memory(
        request,
        &transcript.allocation_snapshot(),
        size(4096 + 64 * request.rounds() as u128)?,
        0,
    )?;
    let (prefix, suffix) = input.split_at(input.len().min(costs.prefix_span()));
    let ring = read_prefix(prefix, request.rounds(), budget)?;
    let storage = ring_storage(&ring)?;
    let (outgoing, value) =
        run_verify_ring(&ring, request, storage, transcript, budget)?;
    let storage = size(storage as u128 + costs.outgoing_bytes as u128)?;
    check_current_memory(
        request,
        &transcript.allocation_snapshot(),
        size(
            storage as u128
                + request.limits.pcs.commitment.max_retained_bytes as u128,
        )?,
        0,
    )?;
    let claim =
        PackedClaim::new(outgoing.as_view(), value, request.context.shape)
            .map_err(RingError::from)?;
    let pcs_request = pcs_request(request, &claim, storage)?;
    let pcs = {
        let mut reader = CodecReader::new(suffix, budget);
        let pcs = b_spartan_pcs::component::decode_from(
            &mut reader,
            &pcs_request,
            transcript,
        )?;
        reader.finish()?;
        pcs
    };
    b_spartan_pcs::component::verify(&pcs, &pcs_request, transcript, budget)
        .map_err(RingError::from)?;
    Ok(finish_opening(
        ring, pcs, outgoing, value, request, transcript,
    )?)
}

fn read_prefix(
    input: &[u8],
    rounds: usize,
    budget: &mut CodecBudget,
) -> Result<BitRingSwitchProof<BinaryField128>, RingCodecError> {
    let mut reader = CodecReader::new(input, budget);
    let actual = reader.read_u32()?;
    if actual != 1 {
        return Err(RingCodecError::Revision { actual });
    }
    let mut rows = reader.allocate(128, 128, 16)?;
    check_limit(rows.capacity(), 256, RingQuantity::Capacity)?;
    for _ in 0..128 {
        rows.push(reader.read_field()?);
    }
    let count = u64::try_from(rounds).map_err(|_| RingError::Overflow)?;
    let mut polynomial_evaluations = reader.allocate(count, count, 32)?;
    check_limit(
        polynomial_evaluations.capacity(),
        size(2 * rounds as u128)?,
        RingQuantity::Capacity,
    )?;
    for _ in 0..rounds {
        polynomial_evaluations
            .push([reader.read_field()?, reader.read_field()?]);
    }
    let final_eval = reader.read_field()?;
    reader.finish()?;
    Ok(BitRingSwitchProof {
        tensor: BitTensor::try_from(rows)?,
        successor: None,
        sumcheck: SumcheckData {
            polynomial_evaluations,
            pow_witnesses: Vec::new(),
        },
        final_eval,
    })
}

fn write_prefix(
    proof: &BitRingSwitchProof<BinaryField128>,
    writer: &mut CodecWriter<'_, '_>,
) -> Result<(), RingCodecError> {
    writer.write_u32(1)?;
    for &row in proof.tensor.rows() {
        writer.write_field(row)?;
    }
    for &[constant, quadratic] in &proof.sumcheck.polynomial_evaluations {
        writer.write_field(constant)?;
        writer.write_field(quadratic)?;
    }
    writer.write_field(proof.final_eval)?;
    Ok(())
}

#[cfg(test)]
#[path = "../../testing/ring_switch/wire.rs"]
mod tests;
