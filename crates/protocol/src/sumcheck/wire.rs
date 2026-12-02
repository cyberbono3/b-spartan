#[cfg(test)]
use b_spartan_core::CodecWriter;
use b_spartan_core::{BinaryField128, CodecBudget, CodecReader, CodecResource};

use super::resources::{input_storage, limit, size};
use super::types::RoundProof;
use super::{
    SpartanError, SpartanProof, SpartanQuantity, SpartanRequest, WitnessClaim,
};

impl WitnessClaim {
    pub(crate) fn component_storage(&self) -> Result<usize, SpartanError> {
        #[cfg(test)]
        let stages = self
            .component_stages()
            .map_or(Ok(0), super::types::StagePoints::storage_bound)?;
        #[cfg(not(test))]
        let stages = 0_usize;
        size(
            size_of::<Self>() as u128
                + self.point.capacity() as u128
                    * size_of::<BinaryField128>() as u128
                + stages as u128,
        )
    }
}

impl SpartanProof {
    pub(crate) fn encoded_len_for(
        request: &SpartanRequest<'_>,
        budget: &mut CodecBudget,
    ) -> Result<usize, SpartanError> {
        budget.charge(CodecResource::Work, 0)?;
        limit(1, request.limits.max_work_units, SpartanQuantity::WorkUnits)?;
        budget.charge(CodecResource::Work, 1)?;
        Ok(WireShape::new(request)?.bytes)
    }

    #[cfg(test)]
    pub(crate) fn encoded_len(
        &self,
        request: &SpartanRequest<'_>,
        budget: &mut CodecBudget,
    ) -> Result<usize, SpartanError> {
        budget.charge(CodecResource::Work, 0)?;
        let shape = WireShape::new(request)?;
        shape.check_work(0, request)?;
        budget.charge(CodecResource::Work, shape.validation_work)?;
        self.validate(request)?;
        check_memory(request, self.storage()?, 0)?;
        Ok(shape.bytes)
    }

    pub(crate) fn codec_storage(&self) -> Result<usize, SpartanError> {
        self.storage()
    }

    #[cfg(test)]
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn encode_to(
        &self,
        writer: &mut CodecWriter<'_, '_>,
        request: &SpartanRequest<'_>,
    ) -> Result<(), SpartanError> {
        writer.charge_work(0)?;
        let shape = WireShape::new(request)?;
        shape.check_work(shape.bytes, request)?;
        writer.charge_work(shape.validation_work)?;
        self.validate(request)?;
        check_memory(request, self.storage()?, writer.buffer_len())?;
        write_rounds(&self.outer, writer)?;
        for value in self.triple {
            writer.write_field(value)?;
        }
        write_rounds(&self.inner, writer)?;
        writer.write_field(self.witness)?;
        Ok(())
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn decode_from(
        reader: &mut CodecReader<'_, '_>,
        request: &SpartanRequest<'_>,
    ) -> Result<Self, SpartanError> {
        reader.charge_work(0)?;
        let shape = WireShape::new(request)?;
        let allocation_work = shape.outer.max(1) as u128
            + shape.inner.max(1) as u128
            + 3 * shape.outer as u128
            + 2 * shape.inner as u128;
        shape.check_work(
            size(shape.bytes as u128 + allocation_work)?,
            request,
        )?;
        check_memory(request, shape.storage_bound()?, reader.buffer_len())?;
        reader.charge_work(shape.validation_work)?;
        let proof = Self {
            outer: read_rounds(reader, shape.outer, 3)?,
            triple: [
                reader.read_field()?,
                reader.read_field()?,
                reader.read_field()?,
            ],
            inner: read_rounds(reader, shape.inner, 2)?,
            witness: reader.read_field()?,
        };
        check_memory(request, proof.storage()?, reader.buffer_len())?;
        Ok(proof)
    }
}

struct WireShape {
    outer: usize,
    inner: usize,
    bytes: usize,
    validation_work: usize,
}

impl WireShape {
    fn new(request: &SpartanRequest<'_>) -> Result<Self, SpartanError> {
        request.statement.binding_len(&request.limits.frontend)?;
        let memory = request.caller_memory;
        if memory.retained_bytes > memory.live_bytes {
            return Err(SpartanError::CallerMemory {
                live: memory.live_bytes,
                retained: memory.retained_bytes,
            });
        }
        let dimensions = request.statement.shape().dimensions();
        let outer = dimensions.outer_rounds as usize;
        let inner = dimensions.d_y as usize;
        Ok(Self {
            outer,
            inner,
            bytes: size(16 * (6 + 3 * outer as u128 + 2 * inner as u128))?,
            validation_work: size(8 + 2 * (outer as u128 + inner as u128))?,
        })
    }

    fn storage_bound(&self) -> Result<usize, SpartanError> {
        let rounds = self.outer as u128 + self.inner as u128;
        let fields = 3 * self.outer as u128 + 2 * self.inner as u128;
        size(
            size_of::<SpartanProof>() as u128
                + 2 * rounds * size_of::<Vec<BinaryField128>>() as u128
                + 32 * fields,
        )
    }

    fn check_work(
        &self,
        extra: usize,
        request: &SpartanRequest<'_>,
    ) -> Result<(), SpartanError> {
        limit(
            size(self.validation_work as u128 + extra as u128)?,
            request.limits.max_work_units,
            SpartanQuantity::WorkUnits,
        )
    }
}

fn check_memory(
    request: &SpartanRequest<'_>,
    proof_bytes: usize,
    buffer_bytes: usize,
) -> Result<(), SpartanError> {
    let inputs = input_storage(request)?;
    limit(
        size(
            inputs
                + request.caller_memory.live_bytes as u128
                + proof_bytes as u128
                + buffer_bytes as u128,
        )?,
        request.limits.max_peak_bytes,
        SpartanQuantity::PeakBytes,
    )?;
    limit(
        size(
            inputs
                + request.caller_memory.retained_bytes as u128
                + proof_bytes as u128,
        )?,
        request.limits.max_retained_bytes,
        SpartanQuantity::RetainedBytes,
    )
}

#[cfg(test)]
fn write_rounds(
    proof: &RoundProof,
    writer: &mut CodecWriter<'_, '_>,
) -> Result<(), SpartanError> {
    writer.write_field(proof.claimed_sum)?;
    for round in &proof.round_polys {
        for &value in round {
            writer.write_field(value)?;
        }
    }
    Ok(())
}

fn read_rounds(
    reader: &mut CodecReader<'_, '_>,
    rounds: usize,
    width: usize,
) -> Result<RoundProof, SpartanError> {
    let claimed_sum = reader.read_field()?;
    let count = u64::try_from(rounds).map_err(|_| SpartanError::Overflow)?;
    let wire_width = size(width as u128 * 16)?;
    let mut round_polys = reader.allocate(count, count, wire_width)?;
    limit(
        round_polys.capacity(),
        size(2 * rounds as u128)?,
        SpartanQuantity::Capacity,
    )?;
    let count = u64::try_from(width).map_err(|_| SpartanError::Overflow)?;
    for _ in 0..rounds {
        let mut values = reader.allocate(count, count, 16)?;
        limit(
            values.capacity(),
            size(2 * width as u128)?,
            SpartanQuantity::Capacity,
        )?;
        for _ in 0..width {
            values.push(reader.read_field()?);
        }
        round_polys.push(values);
    }
    Ok(RoundProof {
        claimed_sum,
        round_polys,
        pow_witnesses: Vec::new(),
    })
}

#[cfg(test)]
#[path = "../../testing/sumcheck/wire.rs"]
mod tests;
