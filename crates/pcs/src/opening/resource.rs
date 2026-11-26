use b_spartan_core::{Transcript, TranscriptAllocation, TranscriptWork};

use super::{
    LevelOpening, OpeningError, OpeningLimits, OpeningRequest,
    OpeningResources, OpeningWireVersion,
};
use crate::resources::{bounded_size, check_limit};
use crate::schedule::QUERIES;
use crate::transcript::{
    PcsTranscriptError, QUERY_ATTEMPTS, QUERY_WORK_BOUND, TranscriptFrameSize,
};
use crate::{
    CallerMemory, CandidateGeometry, CommitmentQuantity, PcsBranch, PcsProfile,
};

pub(crate) const REQUEST_WORK: usize = 256;

#[derive(Clone, Copy)]
pub(super) enum OpeningOperation {
    Decode,
    Length,
    Encode,
    Verify,
}

pub(super) struct OpeningPreflight<'a> {
    geometry: CandidateGeometry,
    limits: &'a OpeningLimits,
    caller: CallerMemory,
    transcript: TranscriptResources,
    bounds: ProofBounds,
}

struct ProofBounds {
    storage: usize,
    wire: usize,
    fields: usize,
    shape: usize,
    reservations: usize,
}

pub(crate) struct TranscriptResources {
    pub(super) buffer: usize,
    pub(super) overlap: usize,
    pub(super) work: usize,
}

impl OpeningRequest<'_> {
    pub(super) fn preflight(
        &self,
        transcript: &Transcript,
        operation: OpeningOperation,
    ) -> Result<OpeningPreflight<'_>, OpeningError> {
        self.preflight_allocation(&transcript.allocation_snapshot(), operation)
    }

    pub(super) fn preflight_allocation(
        &self,
        allocation: &TranscriptAllocation,
        operation: OpeningOperation,
    ) -> Result<OpeningPreflight<'_>, OpeningError> {
        let geometry = self.validate()?;
        let bounds = ProofBounds::new(&geometry)?;
        let transcript = TranscriptResources::new(
            self.profile,
            &geometry,
            allocation,
            self.limits,
        )?;
        let preflight = OpeningPreflight {
            geometry,
            limits: self.limits,
            caller: self.caller_memory,
            transcript,
            bounds,
        };
        preflight.check_storage(preflight.bounds.storage)?;
        let work = preflight.operation_work(operation)?;
        preflight.check_work(work)?;
        Ok(preflight)
    }
}

impl OpeningPreflight<'_> {
    pub(super) const fn geometry(&self) -> &CandidateGeometry {
        &self.geometry
    }
    pub(super) const fn requested_proof_bytes(&self) -> usize {
        self.bounds.storage
    }
    pub(super) const fn shape_work(&self) -> usize {
        self.bounds.shape
    }
    pub(super) fn check_storage(
        &self,
        bytes: usize,
    ) -> Result<(), OpeningError> {
        self.check_output(bytes, 0)
    }

    pub(super) fn check_output(
        &self,
        proof_bytes: usize,
        prospective_output: usize,
    ) -> Result<(), OpeningError> {
        OpeningResources::new(&self.geometry, false, proof_bytes)?.check_memory(
            self.limits,
            self.caller,
            &self.transcript,
            prospective_output,
        )
    }

    pub(super) fn check_work(&self, work: usize) -> Result<(), OpeningError> {
        Ok(check_limit(
            work,
            self.limits.commitment.max_work_units,
            CommitmentQuantity::WorkUnits,
        )?)
    }

    fn operation_work(
        &self,
        operation: OpeningOperation,
    ) -> Result<usize, OpeningError> {
        let base = REQUEST_WORK as u128 + self.bounds.shape as u128;
        let codec = self.bounds.wire as u128 + 128 * self.bounds.fields as u128;
        let work = match operation {
            OpeningOperation::Decode => {
                (base + codec + self.bounds.reservations as u128)
                    .max(self.verification_work(base)?)
            }
            OpeningOperation::Length => base,
            OpeningOperation::Encode => base + codec,
            OpeningOperation::Verify => self.verification_work(base)?,
        };
        size(work, CommitmentQuantity::WorkUnits)
    }

    fn verification_work(&self, base: u128) -> Result<u128, OpeningError> {
        Ok(base
            + OpeningResources::new(&self.geometry, false, 0)?.work as u128
            + self.transcript.work as u128)
    }
}

impl ProofBounds {
    fn new(geometry: &CandidateGeometry) -> Result<Self, OpeningError> {
        if geometry.branch() == PcsBranch::Direct {
            let fields = geometry.packed_elements();
            return Ok(Self {
                storage: fields * 16,
                wire: 16 + fields * 16,
                fields,
                shape: 64,
                reservations: fields,
            });
        }
        let levels = geometry.levels().len() as u128;
        let terminal = geometry.terminal_elements() as u128;
        let mut storage =
            levels * size_of::<LevelOpening>() as u128 + 16 * terminal;
        let mut wire = 16 + 32 * (levels - 1) + 8 * levels + 16 * terminal;
        let mut fields = terminal;
        let mut reservations = levels + terminal;
        for level in geometry.levels() {
            let q = level.queries as u128;
            let c = u128::from(level.fold_variables);
            let row_fields = q * level.row_width as u128;
            let siblings = q * u128::from(level.tree_depth);
            storage += 48 * c
                + q * size_of::<Vec<super::BinaryElem128>>() as u128
                + 16 * row_fields
                + 32 * siblings;
            fields += 3 * c + row_fields;
            wire += 48 * c + 16 * row_fields + 32 * siblings;
            reservations += c + q + row_fields + siblings.max(1);
        }
        Ok(Self {
            storage: size(storage, CommitmentQuantity::RetainedBytes)?,
            wire: size(wire, CommitmentQuantity::PeakBytes)?,
            fields: size(fields, CommitmentQuantity::WorkUnits)?,
            shape: shape_work(geometry),
            reservations: size(reservations, CommitmentQuantity::WorkUnits)?,
        })
    }
}

pub(super) fn maximum_encoded_len(
    geometry: &CandidateGeometry,
    wire_version: OpeningWireVersion,
) -> Result<usize, OpeningError> {
    match wire_version {
        OpeningWireVersion::V1 => Ok(ProofBounds::new(geometry)?.wire),
    }
}

impl TranscriptResources {
    pub(crate) fn new(
        profile: PcsProfile,
        geometry: &CandidateGeometry,
        allocation: &TranscriptAllocation,
        limits: &OpeningLimits,
    ) -> Result<Self, OpeningError> {
        let initial = allocation
            .allocation_bound(0)
            .map_err(PcsTranscriptError::from)?;
        let buffer = allocation
            .allocation_bound(8192)
            .map_err(PcsTranscriptError::from)?;
        for required in [initial, buffer] {
            if required > limits.transcript.max_buffer_bytes {
                return Err(PcsTranscriptError::BufferLimit {
                    required,
                    limit: limits.transcript.max_buffer_bytes,
                }
                .into());
            }
        }
        let recursive = geometry.branch() != PcsBranch::Direct;
        let levels = if recursive {
            geometry.levels().len()
        } else {
            0
        };
        let rounds: usize = geometry
            .levels()
            .iter()
            .map(|level| level.fold_variables as usize)
            .sum();
        let context = TranscriptFrameSize::context(
            profile,
            geometry.levels().len(),
            geometry.packed_elements().ilog2() as usize,
        )?;
        let level = TranscriptFrameSize::level()?;
        let terminal =
            TranscriptFrameSize::terminal(geometry.terminal_elements())?;
        let frames = [(&context, 1), (&level, levels), (&terminal, 1)];
        let (mut observed, frame_work) =
            frame_accounting(frames, limits.transcript.max_frame_bytes)?;
        let nonfinal = levels.saturating_sub(1);
        if recursive {
            observed += (32 * nonfinal + 16 * (3 * rounds + nonfinal)) as u128;
        }
        let minimum = if recursive {
            1 + rounds + 2 * nonfinal + QUERIES * levels
        } else {
            0
        };
        if minimum > limits.transcript.max_draws {
            return Err(PcsTranscriptError::DrawLimit {
                requested: minimum,
                limit: limits.transcript.max_draws,
            }
            .into());
        }
        let draws = if recursive {
            limits
                .transcript
                .max_draws
                .min(1 + rounds + 2 * nonfinal + QUERY_ATTEMPTS * levels)
        } else {
            0
        };
        let hash_input = initial as u128 + observed + 32;
        let work = TranscriptWork::observe(observed)
            .map_err(PcsTranscriptError::from)?
            + frame_work
            + levels as u128 * QUERY_WORK_BOUND as u128
            + draws as u128
                * TranscriptWork::draw(hash_input)
                    .map_err(PcsTranscriptError::from)?;
        let query = if recursive {
            2 * QUERIES * size_of::<usize>()
        } else {
            0
        };
        let overlap = (2 * context
            .payload_bytes()
            .max(terminal.payload_bytes())
            .max(level.payload_bytes())
            + 2 * context
                .frame_bytes()
                .max(terminal.frame_bytes())
                .max(level.frame_bytes())
            + query
            + 32)
            .max(16384);
        Ok(Self {
            buffer,
            overlap,
            work: size(work, CommitmentQuantity::WorkUnits)?,
        })
    }
}

fn frame_accounting(
    frames: [(&TranscriptFrameSize, usize); 3],
    max_frame_bytes: usize,
) -> Result<(u128, u128), PcsTranscriptError> {
    let mut observed = 0_u128;
    let mut work = 0_u128;
    for (frame, count) in frames {
        if count == 0 {
            continue;
        }
        frame.check_limit(max_frame_bytes)?;
        observed += (frame.observed_bytes()? * count) as u128;
        work += ((frame.payload_bytes() + frame.frame_bytes()) * count) as u128;
    }
    Ok((observed, work))
}

impl OpeningResources {
    #[cfg(feature = "prover")]
    pub(crate) fn check_current(
        &self,
        limits: &OpeningLimits,
        caller: CallerMemory,
        transcript: &TranscriptResources,
        metadata_work: usize,
        output: usize,
    ) -> Result<(), OpeningError> {
        self.check_memory(limits, caller, transcript, output)?;
        let work = size(
            REQUEST_WORK as u128
                + metadata_work as u128
                + self.work as u128
                + transcript.work as u128,
            CommitmentQuantity::WorkUnits,
        )?;
        check_limit(
            work,
            limits.commitment.max_work_units,
            CommitmentQuantity::WorkUnits,
        )?;
        Ok(())
    }

    fn check_memory(
        &self,
        limits: &OpeningLimits,
        caller: CallerMemory,
        transcript: &TranscriptResources,
        output: usize,
    ) -> Result<(), OpeningError> {
        let peak = size(
            self.peak as u128
                + caller.live_bytes as u128
                + transcript.buffer as u128
                + transcript.overlap as u128
                + output as u128,
            CommitmentQuantity::PeakBytes,
        )?;
        let retained = size(
            self.retained as u128
                + caller.retained_bytes as u128
                + output as u128,
            CommitmentQuantity::RetainedBytes,
        )?;
        check_limit(
            peak,
            limits.commitment.max_peak_bytes,
            CommitmentQuantity::PeakBytes,
        )?;
        check_limit(
            retained,
            limits.commitment.max_retained_bytes,
            CommitmentQuantity::RetainedBytes,
        )?;
        Ok(())
    }
}

pub(crate) fn shape_work(geometry: &CandidateGeometry) -> usize {
    if geometry.branch() == PcsBranch::Direct {
        return 64;
    }
    64 * (1
        + geometry.levels().len()
        + geometry
            .levels()
            .iter()
            .map(|level| level.queries)
            .sum::<usize>())
}

fn size(
    value: u128,
    quantity: CommitmentQuantity,
) -> Result<usize, OpeningError> {
    Ok(bounded_size(value, quantity)?)
}
