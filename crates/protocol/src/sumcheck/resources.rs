use b_spartan_core::{
    CodecBudget, CodecResource, Transcript, TranscriptFrameSize, TranscriptWork,
};

#[cfg(feature = "prover")]
use super::scratch::ScratchPlan;
use super::transcript::Message;
use super::{SpartanError, SpartanPart, SpartanQuantity, SpartanRequest};

#[derive(Clone, Copy)]
pub(super) enum Operation {
    #[cfg(feature = "prover")]
    Prove {
        witness_bytes: usize,
        scratch: ScratchPlan,
    },
    Verify {
        proof_bytes: usize,
    },
}

#[derive(Clone, Copy)]
pub(super) enum Output {
    None,
    #[cfg(feature = "prover")]
    Claim {
        point_capacity: usize,
    },
}

pub(super) fn size(value: u128) -> Result<usize, SpartanError> {
    let value = usize::try_from(value).map_err(|_| SpartanError::Overflow)?;
    isize::try_from(value).map_err(|_| SpartanError::Overflow)?;
    Ok(value)
}

pub(super) fn buffer<T>(
    length: usize,
    mut output: Vec<T>,
) -> Result<Vec<T>, SpartanError> {
    let bytes = size(length as u128 * size_of::<T>() as u128)?;
    output.clear();
    output
        .try_reserve_exact(length)
        .map_err(|source| SpartanError::Allocation { bytes, source })?;
    let maximum = size(length as u128 * 2)?;
    if output.capacity() > maximum {
        return Err(SpartanError::Capacity {
            actual: output.capacity(),
            limit: maximum,
        });
    }
    Ok(output)
}

pub(super) fn count(
    actual: usize,
    expected: usize,
    part: SpartanPart,
) -> Result<(), SpartanError> {
    if actual != expected {
        return Err(SpartanError::Count {
            part,
            expected,
            actual,
        });
    }
    Ok(())
}

pub(super) fn limit(
    actual: usize,
    ceiling: usize,
    quantity: SpartanQuantity,
) -> Result<(), SpartanError> {
    if actual > ceiling {
        return Err(SpartanError::Limit {
            quantity,
            actual,
            limit: ceiling,
        });
    }
    Ok(())
}

pub(super) fn input_storage(
    request: &SpartanRequest<'_>,
) -> Result<u128, SpartanError> {
    let statement = request.statement;
    Ok(statement.circuit().storage_bytes()? as u128
        + statement.public_bits().len() as u128
        + statement.batch_identity().as_bytes().len() as u128
        + size_of::<SpartanRequest<'_>>() as u128
        + size_of::<super::SpartanLimits>() as u128
        + size_of::<crate::r1cs::Statement<'_>>() as u128)
}

pub(super) fn prepare(
    request: &SpartanRequest<'_>,
    operation: Operation,
    output: Output,
    transcript: &Transcript,
    budget: &mut CodecBudget,
) -> Result<(), SpartanError> {
    request.statement.binding_len(&request.limits.frontend)?;
    #[cfg(feature = "prover")]
    if let Operation::Prove { witness_bytes, .. } = operation {
        let statement = request.statement;
        let actual = size(
            statement.circuit().storage_bytes()? as u128
                + statement.public_bits().len() as u128
                + statement.batch_identity().as_bytes().len() as u128
                + witness_bytes as u128,
        )?;
        let ceiling = request.limits.frontend.max_live_bytes;
        if actual > ceiling {
            return Err(crate::r1cs::FrontendError::Limit {
                quantity: crate::r1cs::FrontendQuantity::LiveBytes,
                actual,
                limit: ceiling,
            }
            .into());
        }
    }
    let memory = request.caller_memory;
    if memory.retained_bytes > memory.live_bytes {
        return Err(SpartanError::CallerMemory {
            live: memory.live_bytes,
            retained: memory.retained_bytes,
        });
    }
    let costs = Costs::new(request, operation)?;
    #[cfg(feature = "prover")]
    let costs = costs.with_output(output, request)?;
    #[cfg(not(feature = "prover"))]
    let Output::None = output;
    let observed = observation_bytes(request)?;
    let engine = transcript.allocation_bound(observed)?;
    limit(
        engine,
        request.limits.max_transcript_bytes,
        SpartanQuantity::TranscriptBytes,
    )?;
    let statement = request.statement;
    let inputs = input_storage(request)?;
    limit(
        size(inputs + memory.live_bytes as u128 + costs.live + engine as u128)?,
        request.limits.max_peak_bytes,
        SpartanQuantity::PeakBytes,
    )?;
    limit(
        size(
            inputs
                + memory.retained_bytes as u128
                + costs.retained
                + engine as u128,
        )?,
        request.limits.max_retained_bytes,
        SpartanQuantity::RetainedBytes,
    )?;
    let d = statement.shape().dimensions();
    let draws = 2 * u128::from(d.outer_rounds) + u128::from(d.d_y) + 1;
    let work = size(
        costs.work
            + TranscriptWork::observe(observed as u128)?
            + draws
                * TranscriptWork::draw(engine as u128 + observed as u128 + 32)?,
    )?;
    limit(
        size(work as u128 + costs.reservation_work as u128)?,
        request.limits.max_work_units,
        SpartanQuantity::WorkUnits,
    )?;
    budget.charge(CodecResource::Work, work)?;
    budget.charge(
        CodecResource::Allocation,
        size(costs.allocation + 2 * engine as u128)?,
    )?;
    Ok(())
}

struct Costs {
    live: u128,
    retained: u128,
    allocation: u128,
    work: u128,
    reservation_work: usize,
}

impl Costs {
    fn new(
        request: &SpartanRequest<'_>,
        operation: Operation,
    ) -> Result<Self, SpartanError> {
        match operation {
            #[cfg(feature = "prover")]
            Operation::Prove {
                witness_bytes,
                scratch,
            } => Self::prover(request, witness_bytes, scratch),
            Operation::Verify { proof_bytes } => {
                Self::verifier(request, proof_bytes)
            }
        }
    }

    #[cfg(feature = "prover")]
    fn prover(
        request: &SpartanRequest<'_>,
        witness_bytes: usize,
        scratch: ScratchPlan,
    ) -> Result<Self, SpartanError> {
        let statement = request.statement;
        let dimensions = statement.shape().dimensions();
        let batch = dimensions.batch_size as u128;
        let rows = dimensions.rows as u128;
        let columns = dimensions.columns as u128;
        let nonzeros = statement.circuit().nonzeros() as u128;
        let rounds =
            u128::from(dimensions.outer_rounds) + u128::from(dimensions.d_y);
        let common = 4096 * (rounds + 1);
        let equality = batch * rows + 2 * (rows + batch + columns);
        let work = batch * nonzeros
            + batch * rows
            + batch * columns
            + nonzeros
            + rows
            + columns
            + batch;
        let live = witness_bytes as u128
            + common
            + 128 * equality
            + scratch.peak_bytes as u128;
        let allocation = 4 * common + 256 * equality;
        size(live)?;
        size(allocation)?;
        Ok(Self {
            live,
            retained: witness_bytes as u128
                + 256
                + 128 * (rounds + 1)
                + scratch.retained_bytes as u128,
            allocation,
            work: 512 * (work + rounds + 1) + 64 * common,
            reservation_work: scratch.reservation_work,
        })
    }

    fn verifier(
        request: &SpartanRequest<'_>,
        proof_bytes: usize,
    ) -> Result<Self, SpartanError> {
        let statement = request.statement;
        let dimensions = statement.shape().dimensions();
        let batch = dimensions.batch_size as u128;
        let rows = dimensions.rows as u128;
        let columns = dimensions.columns as u128;
        let nonzeros = statement.circuit().nonzeros() as u128;
        let rounds =
            u128::from(dimensions.outer_rounds) + u128::from(dimensions.d_y);
        let common = 4096 * (rounds + 1);
        let fields = 8 * (rows + columns + batch);
        let work = nonzeros
            + rows
            + columns
            + batch
            + statement.public_bits().len() as u128;
        let live = proof_bytes as u128 + common + 32 * fields;
        let allocation = 4 * common + 64 * fields;
        size(live)?;
        size(allocation)?;
        Ok(Self {
            live,
            retained: proof_bytes as u128 + 256 + 128 * (rounds + 1),
            allocation,
            work: 512 * (work + rounds + 1) + 64 * common,
            reservation_work: 0,
        })
    }

    #[cfg(feature = "prover")]
    fn with_output(
        self,
        output: Output,
        request: &SpartanRequest<'_>,
    ) -> Result<Self, SpartanError> {
        match output {
            Output::None => Ok(self),
            Output::Claim { point_capacity } => {
                self.with_claim(request, point_capacity)
            }
        }
    }

    #[cfg(feature = "prover")]
    fn with_claim(
        mut self,
        request: &SpartanRequest<'_>,
        capacity: usize,
    ) -> Result<Self, SpartanError> {
        let dimensions = request.statement.shape().dimensions();
        let length = size(
            (u128::from(dimensions.d_t) + u128::from(dimensions.d_y))
                .checked_sub(1)
                .ok_or(SpartanError::Overflow)?,
        )?;
        let maximum = size(2 * length as u128)?;
        if capacity > maximum {
            return Err(SpartanError::Capacity {
                actual: capacity,
                limit: maximum,
            });
        }
        let growth = capacity < length;
        let retained_capacity = if growth { maximum } else { capacity };
        let retained = size_of::<super::WitnessClaim>() as u128
            + 16 * retained_capacity as u128;
        #[cfg(test)]
        let retained = retained
            + 32 * (u128::from(dimensions.outer_rounds)
                + u128::from(dimensions.d_y));
        let allocation = if growth {
            16 * retained_capacity as u128
        } else {
            0
        };
        let previous = if growth { 16 * capacity as u128 } else { 0 };
        self.live += retained + previous;
        self.retained += retained;
        self.allocation += allocation;
        self.work += length as u128 + capacity as u128;
        size(self.live)?;
        size(self.retained)?;
        size(self.allocation)?;
        size(self.work)?;
        Ok(self)
    }
}

fn observation_bytes(
    request: &SpartanRequest<'_>,
) -> Result<usize, SpartanError> {
    let d = request.statement.shape().dimensions();
    let mut bytes =
        288 + 48 * u128::from(d.outer_rounds) + 32 * u128::from(d.d_y);
    for (message, payload) in [
        (Message::Tau, 0),
        (Message::Outer, 0),
        (Message::Triple, 48),
        (Message::Rho, 0),
        (Message::Inner, 0),
        (Message::Witness, 16),
    ] {
        let frame = TranscriptFrameSize::new(message.label().len(), payload)?;
        limit(
            frame.frame_bytes(),
            request.limits.frames.max_frame_bytes,
            SpartanQuantity::TranscriptBytes,
        )?;
        limit(
            size(2 * frame.frame_bytes() as u128)?,
            request.limits.frames.max_frame_capacity_bytes,
            SpartanQuantity::Capacity,
        )?;
        bytes += frame.observed_bytes()? as u128;
    }
    size(bytes)
}

#[cfg(test)]
#[path = "../../testing/sumcheck/resources.rs"]
mod tests;
