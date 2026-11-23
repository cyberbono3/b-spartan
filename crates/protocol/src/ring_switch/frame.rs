use b_spartan_core::{
    CodecBudget, CodecResource, TowerBytes, Transcript, TranscriptError,
    TranscriptFrameLimits, TranscriptFrameSize, TranscriptLabel,
    TranscriptWork,
};
use b_spartan_pcs::{CallerMemory, CommitmentRoot, PcsBranch, PcsProfile};

use super::context::{check_limit, check_memory, size};
use super::{RingContext, RingError, RingLimits, RingQuantity, RingRequest};

const CONTEXT_LABEL: &[u8] = b"ring/component/context";
const ENTRY_LABEL: &[u8] = b"ring/component/entry";

struct ContextNumbers {
    fields: [u64; 16],
    levels: [[u64; 7]; 3],
    level_count: usize,
}

impl TryFrom<&RingContext<'_>> for ContextNumbers {
    type Error = RingError;

    fn try_from(context: &RingContext<'_>) -> Result<Self, Self::Error> {
        let original = context.shape.original();
        let dimensions = context.shape.dimensions();
        let word =
            |value| u64::try_from(value).map_err(|_| RingError::Overflow);
        let branch = match context.geometry.branch() {
            PcsBranch::Direct => 0,
            PcsBranch::SmallRecursive => 1,
            PcsBranch::LargeRecursive => 2,
        };
        let mut numbers = Self {
            fields: [
                word(original.batch_size)?,
                word(original.rows)?,
                word(original.public_bits)?,
                word(original.private_bits)?,
                word(dimensions.batch_size)?,
                word(dimensions.rows)?,
                word(dimensions.half_width)?,
                word(dimensions.columns)?,
                word(dimensions.packed_elements)?,
                u64::from(dimensions.d_t),
                u64::from(dimensions.d_x),
                u64::from(dimensions.d_y),
                u64::from(dimensions.n_p),
                branch,
                word(context.geometry.terminal_elements())?,
                word(context.geometry.levels().len())?,
            ],
            levels: [[0; 7]; 3],
            level_count: context.geometry.levels().len(),
        };
        for (output, level) in
            numbers.levels.iter_mut().zip(context.geometry.levels())
        {
            *output = [
                word(level.input_elements)?,
                word(level.row_count)?,
                word(level.row_width)?,
                u64::from(level.fold_variables),
                word(level.encoded_rows)?,
                u64::from(level.tree_depth),
                word(level.queries)?,
            ];
        }
        Ok(numbers)
    }
}

impl ContextNumbers {
    fn append_to(&self, payload: &mut Vec<u8>) {
        let levels = self.levels[..self.level_count].iter().flatten();
        for word in self.fields.iter().chain(levels) {
            payload.extend_from_slice(&word.to_le_bytes());
        }
    }
}

#[tracing::instrument(skip_all)]
#[expect(
    clippy::missing_errors_doc,
    reason = "Contracts are in crates/protocol/README.md."
)]
pub fn bind_context(
    context: &RingContext<'_>,
    root: CommitmentRoot,
    limits: &RingLimits,
    caller_memory: CallerMemory,
    transcript: &mut Transcript,
    budget: &mut CodecBudget,
) -> Result<(), RingError> {
    budget.charge(CodecResource::Work, 0)?;
    context.validate(limits)?;
    check_memory(caller_memory, 0)?;
    let numbers = ContextNumbers::try_from(context)?;
    let identifiers = identifiers(context.profile);
    let mut identifier_lengths = [0_u32; 5];
    for (length, identifier) in identifier_lengths.iter_mut().zip(identifiers) {
        *length =
            u32::try_from(identifier.len()).map_err(|_| RingError::Overflow)?;
    }
    let payload_bytes = size(322 + 56 * numbers.level_count as u128)?;
    let payload_capacity = size(2 * payload_bytes as u128)?;
    let frame = TranscriptFrameSize::new(CONTEXT_LABEL.len(), payload_bytes)?;
    let frame_bytes = frame.frame_bytes();
    let capacity = frame_capacity(frame_bytes, limits)?;
    let observed = frame.observed_bytes()?;
    let engine = transcript.allocation_bound(observed)?;
    check_limit(
        engine,
        limits.max_transcript_bytes,
        RingQuantity::TranscriptBytes,
    )?;
    let peak = size(
        caller_memory.live_bytes as u128
            + engine as u128
            + payload_capacity as u128
            + capacity as u128,
    )?;
    check_limit(peak, limits.max_peak_bytes, RingQuantity::PeakBytes)?;
    let retained = size(caller_memory.retained_bytes as u128 + engine as u128)?;
    check_limit(
        retained,
        limits.max_retained_bytes,
        RingQuantity::RetainedBytes,
    )?;
    let copies = size(payload_bytes as u128 + frame_bytes as u128)?;
    let observation_work = TranscriptWork::observe(observed as u128)?;
    let work = size(observation_work + 2 * copies as u128)?;
    check_limit(work, limits.max_work_units, RingQuantity::WorkUnits)?;
    let count =
        u64::try_from(payload_bytes).map_err(|_| RingError::Overflow)?;
    budget.charge(CodecResource::Bytes, observed)?;
    budget.charge(
        CodecResource::Work,
        size(observation_work + copies as u128)?,
    )?;
    budget.charge(CodecResource::Allocation, size(2 * engine as u128)?)?;
    let mut payload = budget.allocate::<u8>(count, count)?;
    check_limit(payload.capacity(), payload_capacity, RingQuantity::Capacity)?;
    for (length, identifier) in identifier_lengths.into_iter().zip(identifiers)
    {
        payload.extend_from_slice(&length.to_le_bytes());
        payload.extend_from_slice(identifier);
    }
    payload.extend_from_slice(&1_u32.to_le_bytes());
    numbers.append_to(&mut payload);
    payload.extend_from_slice(&<[u8; 32]>::from(root));
    transcript.append_message_budgeted(
        &TranscriptLabel::from(CONTEXT_LABEL),
        &payload,
        &TranscriptFrameLimits {
            max_frame_bytes: limits.frames.max_frame_bytes,
            max_frame_capacity_bytes: capacity,
        },
        budget,
    )?;
    Ok(())
}

#[tracing::instrument(skip_all)]
pub(super) fn append_entry(
    request: &RingRequest<'_>,
    transcript: &mut Transcript,
    budget: &mut CodecBudget,
) -> Result<(), RingError> {
    let capacity = frame_capacity(80, request.limits)?;
    let mut payload = [0; 48];
    payload[..32].copy_from_slice(&<[u8; 32]>::from(request.root));
    payload[32..].copy_from_slice(&<[u8; 16]>::from(TowerBytes::from(
        request.claim.value,
    )));
    transcript.append_message_budgeted(
        &TranscriptLabel::from(ENTRY_LABEL),
        &payload,
        &TranscriptFrameLimits {
            max_frame_bytes: request.limits.frames.max_frame_bytes,
            max_frame_capacity_bytes: capacity,
        },
        budget,
    )?;
    Ok(())
}

pub(super) fn frame_capacity(
    frame_bytes: usize,
    limits: &RingLimits,
) -> Result<usize, RingError> {
    if frame_bytes > limits.frames.max_frame_bytes {
        return Err(TranscriptError::FrameLimit {
            length: frame_bytes,
            limit: limits.frames.max_frame_bytes,
        }
        .into());
    }
    let capacity = size(2 * frame_bytes as u128)?
        .min(limits.frames.max_frame_capacity_bytes);
    if capacity < frame_bytes {
        return Err(TranscriptError::FrameCapacity {
            capacity: frame_bytes,
            limit: capacity,
        }
        .into());
    }
    Ok(capacity)
}

fn identifiers(profile: PcsProfile) -> [&'static [u8]; 5] {
    let profile = match profile {
        PcsProfile::LigeritoNativeGf128ExtensionV2 => {
            b"ligerito-native-gf128-extension-v2".as_slice()
        }
    };
    [
        b"ring-s6-component-v1",
        b"binary-spartan/research-v1",
        profile,
        b"row-major/point-msb/pack-lsb128-v1",
        b"tower128-ghash-native-v1",
    ]
}

#[cfg(test)]
#[path = "../../testing/ring_switch/frame.rs"]
mod tests;
