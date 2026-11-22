use b_spartan_core::{
    BinaryField128, CodecBudget, CodecError, CodecResource, TowerBytes,
    Transcript, TranscriptError, TranscriptFrameLimits, TranscriptLabel,
};
use ligerito_binary_fields::BinaryElem128;
use p3_challenger::{CanObserve, CanSample};
use p3_symmetric::Hash;
use thiserror::Error;

use crate::field::NativeValue;
use crate::opening::OpeningRequest;
use crate::schedule::QUERIES as QUERY_COUNT;
use crate::{CommitmentRoot, LevelGeometry, PcsBranch, PcsProfile};

const QUERY_ATTEMPTS: usize = 4096;
const CONTEXT_LABEL: &[u8] = b"pcs/opening/context";
const LEVEL_LABEL: &[u8] = b"pcs/opening/level";
const TERMINAL_LABEL: &[u8] = b"pcs/opening/terminal";

/// Current frame, inherited-buffer and full-field draw limits.
pub struct TranscriptLimits {
    pub max_frame_bytes: usize,
    pub max_buffer_bytes: usize,
    pub max_draws: usize,
}

/// Framing, shared-budget, sampling and transcript capacity failures.
#[derive(Debug, Error)]
pub enum PcsTranscriptError {
    #[error(transparent)]
    Core(#[from] TranscriptError),
    #[error(transparent)]
    Budget(#[from] CodecError),
    #[error("transcript accounting arithmetic overflows")]
    SizeOverflow,
    #[error("transcript buffer bound {required} exceeds limit {limit}")]
    BufferLimit { required: usize, limit: usize },
    #[error("transcript draw {requested} exceeds limit {limit}")]
    DrawLimit { requested: usize, limit: usize },
    #[error("query count {queries} is invalid for domain {domain}")]
    QueryDomain { domain: usize, queries: usize },
    #[error("only {found} of {requested} distinct queries after {draws} draws")]
    QueryExhausted {
        requested: usize,
        found: usize,
        draws: usize,
    },
    #[cfg(test)]
    #[error("injected transcript callback failure at call {ordinal}")]
    Injected { ordinal: usize },
}

pub(crate) struct PcsTranscript<'a> {
    core: &'a mut Transcript,
    budget: &'a mut CodecBudget,
    limits: &'a TranscriptLimits,
    draws: usize,
    hash_input_bound: usize,
    output_accounted: bool,
    #[cfg(test)]
    pub(crate) probe: TranscriptProbe,
}

impl<'a> PcsTranscript<'a> {
    #[cfg(test)]
    pub(crate) const fn core(&self) -> &Transcript {
        self.core
    }
    pub(crate) fn new(
        core: &'a mut Transcript,
        budget: &'a mut CodecBudget,
        limits: &'a TranscriptLimits,
    ) -> Result<Self, PcsTranscriptError> {
        let hash_input_bound = core.allocation_bound(0)?;
        check_buffer(hash_input_bound, limits)?;
        budget.charge(CodecResource::Work, 0)?;
        Ok(Self {
            core,
            budget,
            limits,
            draws: 0,
            hash_input_bound,
            output_accounted: false,
            #[cfg(test)]
            probe: TranscriptProbe::default(),
        })
    }

    pub(crate) fn charge(
        &mut self,
        resource: CodecResource,
        amount: usize,
    ) -> Result<(), PcsTranscriptError> {
        Ok(self.budget.charge(resource, amount)?)
    }

    pub(crate) fn buffer_bound(
        &self,
        additional: usize,
    ) -> Result<usize, PcsTranscriptError> {
        let bound = self.core.allocation_bound(additional)?;
        check_buffer(bound, self.limits)?;
        Ok(bound)
    }

    pub(crate) fn context(
        &mut self,
        request: &OpeningRequest<'_>,
    ) -> Result<(), PcsTranscriptError> {
        #[cfg(test)]
        self.callback(TranscriptCall::Context)?;
        let identifiers = context_identifiers(request.profile);
        let point = request.claim.point().into_slice();
        let length = context_length(
            &identifiers,
            request.geometry.levels().len(),
            point.len(),
        )?;
        let mut payload = self.begin_frame(CONTEXT_LABEL, length)?;
        for identifier in identifiers {
            let count = u32::try_from(identifier.len())
                .map_err(|_| PcsTranscriptError::SizeOverflow)?;
            payload.extend_from_slice(&count.to_le_bytes());
            payload.extend_from_slice(identifier);
        }
        let branch: u64 = match request.geometry.branch() {
            PcsBranch::Direct => 0,
            PcsBranch::SmallRecursive => 1,
            PcsBranch::LargeRecursive => 2,
        };
        payload.extend_from_slice(&branch.to_le_bytes());
        append_size(&mut payload, request.geometry.packed_elements())?;
        append_size(&mut payload, request.geometry.terminal_elements())?;
        append_size(&mut payload, request.geometry.levels().len())?;
        for level in request.geometry.levels() {
            append_level(&mut payload, level)?;
        }
        payload.extend_from_slice(&<[u8; 32]>::from(request.root));
        append_size(&mut payload, point.len())?;
        for &coordinate in point {
            payload.extend_from_slice(&<[u8; 16]>::from(TowerBytes::from(
                coordinate,
            )));
        }
        payload.extend_from_slice(&<[u8; 16]>::from(TowerBytes::from(
            request.claim.value(),
        )));
        self.finish_frame(CONTEXT_LABEL, &payload)
    }

    pub(crate) fn level(
        &mut self,
        index: usize,
        level: &LevelGeometry,
    ) -> Result<(), PcsTranscriptError> {
        #[cfg(test)]
        self.callback(TranscriptCall::Level)?;
        let mut payload = self.begin_frame(LEVEL_LABEL, 64)?;
        append_size(&mut payload, index)?;
        append_level(&mut payload, level)?;
        self.finish_frame(LEVEL_LABEL, &payload)
    }

    pub(crate) fn root(
        &mut self,
        root: CommitmentRoot,
    ) -> Result<(), PcsTranscriptError> {
        #[cfg(test)]
        self.callback(TranscriptCall::Root)?;
        self.prepare_observation(32)?;
        let digest =
            Hash::<BinaryField128, u8, 32>::from(<[u8; 32]>::from(root));
        self.core.observe(digest);
        Ok(())
    }

    pub(crate) fn terminal(
        &mut self,
        values: &[BinaryElem128],
    ) -> Result<(), PcsTranscriptError> {
        #[cfg(test)]
        self.callback(TranscriptCall::Terminal)?;
        let length = values
            .len()
            .checked_mul(16)
            .and_then(|bytes| bytes.checked_add(8))
            .ok_or(PcsTranscriptError::SizeOverflow)?;
        let mut payload = self.begin_frame(TERMINAL_LABEL, length)?;
        append_size(&mut payload, values.len())?;
        for &value in values {
            let tower = BinaryField128::from(NativeValue::from(value));
            payload
                .extend_from_slice(&<[u8; 16]>::from(TowerBytes::from(tower)));
        }
        self.finish_frame(TERMINAL_LABEL, &payload)
    }

    pub(crate) fn field(
        &mut self,
        value: BinaryElem128,
    ) -> Result<(), PcsTranscriptError> {
        #[cfg(test)]
        self.callback(TranscriptCall::Field)?;
        self.prepare_observation(16)?;
        self.core
            .observe(BinaryField128::from(NativeValue::from(value)));
        Ok(())
    }

    pub(crate) fn challenge(
        &mut self,
    ) -> Result<BinaryElem128, PcsTranscriptError> {
        Ok(BinaryElem128::from(NativeValue::from(self.draw()?)))
    }

    pub(crate) fn queries(
        &mut self,
        level: &LevelGeometry,
    ) -> Result<Vec<usize>, PcsTranscriptError> {
        #[cfg(test)]
        self.callback(TranscriptCall::Queries)?;
        let domain = level.encoded_rows;
        if level.queries != QUERY_COUNT
            || !domain.is_power_of_two()
            || !(512..=1 << 22).contains(&domain)
        {
            return Err(PcsTranscriptError::QueryDomain {
                domain,
                queries: level.queries,
            });
        }
        let count = u64::try_from(QUERY_COUNT)
            .map_err(|_| PcsTranscriptError::SizeOverflow)?;
        let mut queries = self.budget.allocate::<usize>(count, count)?;
        let capacity = queries
            .capacity()
            .checked_mul(size_of::<usize>())
            .ok_or(PcsTranscriptError::SizeOverflow)?;
        check_capacity(capacity, QUERY_COUNT * size_of::<usize>())?;
        for _ in 0..QUERY_ATTEMPTS {
            self.charge(CodecResource::Work, QUERY_COUNT)?;
            let bytes = <[u8; 16]>::from(TowerBytes::from(self.draw()?));
            let candidate =
                u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            let query = usize::try_from(candidate)
                .map_err(|_| PcsTranscriptError::SizeOverflow)?
                & (domain - 1);
            if !queries.contains(&query) {
                queries.push(query);
            }
            if queries.len() == QUERY_COUNT {
                self.charge(CodecResource::Work, QUERY_COUNT * QUERY_COUNT)?;
                queries.sort_unstable();
                return Ok(queries);
            }
        }
        Err(PcsTranscriptError::QueryExhausted {
            requested: QUERY_COUNT,
            found: queries.len(),
            draws: QUERY_ATTEMPTS,
        })
    }

    fn draw(&mut self) -> Result<BinaryField128, PcsTranscriptError> {
        #[cfg(test)]
        self.callback(TranscriptCall::Challenge)?;
        self.buffer_bound(0)?;
        let requested = self
            .draws
            .checked_add(1)
            .ok_or(PcsTranscriptError::SizeOverflow)?;
        if requested > self.limits.max_draws {
            return Err(PcsTranscriptError::DrawLimit {
                requested,
                limit: self.limits.max_draws,
            });
        }
        let work = self
            .hash_input_bound
            .checked_add(1)
            .and_then(|bytes| bytes.checked_mul(64))
            .and_then(|bytes| bytes.checked_add(512))
            .ok_or(PcsTranscriptError::SizeOverflow)?;
        self.charge(CodecResource::Work, work)?;
        self.charge(CodecResource::Bytes, 16)?;
        if !self.output_accounted {
            self.charge(CodecResource::Allocation, 32)?;
            self.output_accounted = true;
        }
        self.draws = requested;
        self.hash_input_bound = 32;
        let value = self.core.sample();
        #[cfg(test)]
        let value = self.probe.script.pop_front().unwrap_or(value);
        #[cfg(test)]
        self.probe.samples.push(value);
        Ok(value)
    }

    fn begin_frame(
        &mut self,
        label: &[u8],
        payload_bytes: usize,
    ) -> Result<Vec<u8>, PcsTranscriptError> {
        let frame_bytes = payload_bytes
            .checked_add(label.len())
            .and_then(|bytes| bytes.checked_add(12))
            .ok_or(PcsTranscriptError::SizeOverflow)?;
        if frame_bytes > self.limits.max_frame_bytes {
            return Err(TranscriptError::FrameLimit {
                length: frame_bytes,
                limit: self.limits.max_frame_bytes,
            }
            .into());
        }
        let padded_chunks = (frame_bytes / 16)
            .checked_add(usize::from(frame_bytes % 16 != 0))
            .ok_or(PcsTranscriptError::SizeOverflow)?;
        let observed = padded_chunks
            .checked_add(1)
            .and_then(|chunks| chunks.checked_mul(16))
            .ok_or(PcsTranscriptError::SizeOverflow)?;
        self.prepare_observation(observed)?;
        let count = u64::try_from(payload_bytes)
            .map_err(|_| PcsTranscriptError::SizeOverflow)?;
        let payload = self.budget.allocate(count, count)?;
        check_capacity(payload.capacity(), payload_bytes)?;
        Ok(payload)
    }

    fn finish_frame(
        &mut self,
        label: &[u8],
        payload: &[u8],
    ) -> Result<(), PcsTranscriptError> {
        let frame_bytes = payload
            .len()
            .checked_add(label.len())
            .and_then(|n| n.checked_add(12))
            .ok_or(PcsTranscriptError::SizeOverflow)?;
        let capacity = frame_bytes
            .checked_mul(2)
            .ok_or(PcsTranscriptError::SizeOverflow)?;
        Ok(self.core.append_message_budgeted(
            &TranscriptLabel::from(label),
            payload,
            &TranscriptFrameLimits {
                max_frame_bytes: self.limits.max_frame_bytes,
                max_frame_capacity_bytes: capacity,
            },
            self.budget,
        )?)
    }

    fn prepare_observation(
        &mut self,
        bytes: usize,
    ) -> Result<(), PcsTranscriptError> {
        let current = self.buffer_bound(0)?;
        let projected = self.buffer_bound(bytes)?;
        let next_input = self
            .hash_input_bound
            .checked_add(bytes)
            .ok_or(PcsTranscriptError::SizeOverflow)?;
        let work = bytes
            .checked_mul(32)
            .ok_or(PcsTranscriptError::SizeOverflow)?;
        self.charge(CodecResource::Work, work)?;
        self.charge(CodecResource::Bytes, bytes)?;
        if projected > current {
            let growth = projected
                .checked_mul(2)
                .ok_or(PcsTranscriptError::SizeOverflow)?;
            self.charge(CodecResource::Allocation, growth)?;
        }
        self.hash_input_bound = next_input;
        Ok(())
    }

    #[cfg(test)]
    fn callback(
        &mut self,
        call: TranscriptCall,
    ) -> Result<(), PcsTranscriptError> {
        self.probe.calls.push(call);
        let occurrence = self
            .probe
            .calls
            .iter()
            .filter(|&&seen| seen == call)
            .count();
        if self.probe.failure == Some((call, occurrence)) {
            return Err(PcsTranscriptError::Injected {
                ordinal: self.probe.calls.len(),
            });
        }
        Ok(())
    }
}

fn check_capacity(
    capacity: usize,
    requested: usize,
) -> Result<(), PcsTranscriptError> {
    let limit = requested
        .checked_mul(2)
        .ok_or(PcsTranscriptError::SizeOverflow)?;
    if capacity > limit {
        return Err(PcsTranscriptError::BufferLimit {
            required: capacity,
            limit,
        });
    }
    Ok(())
}

fn check_buffer(
    bound: usize,
    limits: &TranscriptLimits,
) -> Result<(), PcsTranscriptError> {
    if bound > limits.max_buffer_bytes {
        return Err(PcsTranscriptError::BufferLimit {
            required: bound,
            limit: limits.max_buffer_bytes,
        });
    }
    Ok(())
}

fn context_identifiers(profile: PcsProfile) -> [&'static [u8]; 5] {
    let profile = match profile {
        PcsProfile::LigeritoNativeGf128ExtensionV2 => {
            b"ligerito-native-gf128-extension-v2".as_slice()
        }
    };
    [
        b"pcs-s3-opening-v1",
        b"binary-spartan/research-v1",
        profile,
        b"row-major/point-msb/pack-lsb128-v1",
        b"tower128-ghash-native-v1",
    ]
}

fn context_length(
    identifiers: &[&[u8]; 5],
    levels: usize,
    coordinates: usize,
) -> Result<usize, PcsTranscriptError> {
    let fixed = 4 * 8 + 32 + 8 + 16;
    let levels = levels
        .checked_mul(7 * 8)
        .ok_or(PcsTranscriptError::SizeOverflow)?;
    let coordinates = coordinates
        .checked_mul(16)
        .ok_or(PcsTranscriptError::SizeOverflow)?;
    let mut length = levels
        .checked_add(coordinates)
        .and_then(|bytes| bytes.checked_add(fixed))
        .ok_or(PcsTranscriptError::SizeOverflow)?;
    for identifier in identifiers {
        length = length
            .checked_add(4)
            .and_then(|bytes| bytes.checked_add(identifier.len()))
            .ok_or(PcsTranscriptError::SizeOverflow)?;
    }
    Ok(length)
}

fn append_size(
    payload: &mut Vec<u8>,
    value: usize,
) -> Result<(), PcsTranscriptError> {
    let value =
        u64::try_from(value).map_err(|_| PcsTranscriptError::SizeOverflow)?;
    payload.extend_from_slice(&value.to_le_bytes());
    Ok(())
}

fn append_level(
    payload: &mut Vec<u8>,
    level: &LevelGeometry,
) -> Result<(), PcsTranscriptError> {
    for value in [
        level.input_elements,
        level.row_count,
        level.row_width,
        level.fold_variables as usize,
        level.encoded_rows,
        level.tree_depth as usize,
        level.queries,
    ] {
        append_size(payload, value)?;
    }
    Ok(())
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TranscriptCall {
    Context,
    Level,
    Root,
    Terminal,
    Field,
    Challenge,
    Queries,
}

#[cfg(test)]
#[derive(Default)]
pub(crate) struct TranscriptProbe {
    pub(crate) calls: Vec<TranscriptCall>,
    pub(crate) failure: Option<(TranscriptCall, usize)>,
    pub(crate) script: std::collections::VecDeque<BinaryField128>,
    pub(crate) samples: Vec<BinaryField128>,
}
