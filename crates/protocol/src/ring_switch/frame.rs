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
mod tests {
    use b_spartan_core::{
        BinaryField128, CodecBudget, CodecError, CodecLimits, CodecResource,
        LayoutLimits, OriginalDimensions, PackedShape, Transcript,
        TranscriptError, TranscriptFrameLimits, TranscriptLabel,
    };
    use b_spartan_pcs::{
        CallerMemory, CommitmentLimits, CommitmentRoot, GeometryLimits,
        OpeningLimits, PcsProfile, TranscriptLimits,
    };
    use p3_challenger::CanSample;
    use p3_field::PrimeCharacteristicRing;

    use super::super::{
        RingClaim, RingContext, RingError, RingLimits, RingQuantity,
        RingRequest,
    };
    use super::{append_entry, bind_context, frame_capacity};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn limits() -> RingLimits {
        RingLimits {
            layout: LayoutLimits {
                max_batch_size: 512,
                max_rows: 1,
                max_input_wires: 257,
                max_public_bits: 128,
                max_private_bits: 128,
                max_table_elements: 1 << 17,
                max_table_bytes: 1 << 21,
            },
            pcs: OpeningLimits {
                commitment: CommitmentLimits {
                    geometry: GeometryLimits {
                        max_packed_elements: 512,
                        max_row_width: 256,
                        max_encoded_rows: 2048,
                        max_tree_depth: 11,
                        max_allocation_bytes: 1 << 24,
                        max_work_units: 1 << 30,
                    },
                    max_peak_bytes: 1 << 24,
                    max_retained_bytes: 1 << 24,
                    max_work_units: 1 << 30,
                },
                transcript: TranscriptLimits {
                    max_frame_bytes: 4096,
                    max_buffer_bytes: 1 << 20,
                    max_draws: 10000,
                },
            },
            max_peak_bytes: 1 << 20,
            max_retained_bytes: 1 << 20,
            max_work_units: 1 << 20,
            max_transcript_bytes: 1 << 20,
            frames: TranscriptFrameLimits {
                max_frame_bytes: 524,
                max_frame_capacity_bytes: 1048,
            },
        }
    }

    #[test]
    fn context_prelude_matches_literal_scalar_frame() -> TestResult {
        let limits = limits();
        let shape = PackedShape::new(
            OriginalDimensions {
                batch_size: 1,
                rows: 1,
                public_bits: 0,
                private_bits: 0,
            },
            &limits.layout,
        )?;
        let context = RingContext::new(
            &shape,
            PcsProfile::LigeritoNativeGf128ExtensionV2,
            &limits,
        )?;
        let root = CommitmentRoot::from([0x3a; 32]);
        let mut literal = b"\x14\0\0\0ring-s6-component-v1\
            \x1a\0\0\0binary-spartan/research-v1\
            \x22\0\0\0ligerito-native-gf128-extension-v2\
            \x22\0\0\0row-major/point-msb/pack-lsb128-v1\
            \x18\0\0\0tower128-ghash-native-v1"
            .to_vec();
        literal.extend_from_slice(&1_u32.to_le_bytes());
        for value in [
            1_u64, 1, 0, 0, 1, 1, 128, 256, 1, 0, 0, 8, 0, 0, 1, 1, 1, 1, 1, 0,
            4, 2, 0,
        ] {
            literal.extend_from_slice(&value.to_le_bytes());
        }
        literal.extend_from_slice(&[0x3a; 32]);
        assert_eq!(literal.len(), 378);
        let mut control = Transcript::fresh();
        control.append_message(
            &TranscriptLabel::from(b"ring/component/context".as_slice()),
            &literal,
            412,
        )?;
        let mut transcript = Transcript::fresh();
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 432,
            allocation: 1 << 20,
            work: 15404,
        });
        bind_context(
            &context,
            root,
            &limits,
            CallerMemory {
                live_bytes: 0,
                retained_bytes: 0,
            },
            &mut transcript,
            &mut budget,
        )?;
        assert_eq!(transcript.allocation_bound(0)?, 1520);
        assert_eq!(
            CanSample::<BinaryField128>::sample_array::<3>(&mut transcript),
            CanSample::<BinaryField128>::sample_array::<3>(&mut control)
        );
        assert!(matches!(
            budget.charge(CodecResource::Bytes, 1),
            Err(CodecError::ResourceLimit {
                resource: CodecResource::Bytes,
                requested: 1,
                remaining: 0
            })
        ));
        Ok(())
    }

    #[test]
    fn entry_frame_binds_root_and_value_without_phase_debits() -> TestResult {
        let limits = limits();
        let shape = PackedShape::new(
            OriginalDimensions {
                batch_size: 1,
                rows: 1,
                public_bits: 0,
                private_bits: 0,
            },
            &limits.layout,
        )?;
        let context = RingContext::new(
            &shape,
            PcsProfile::LigeritoNativeGf128ExtensionV2,
            &limits,
        )?;
        let point = [BinaryField128::ZERO; 7];
        let request = RingRequest {
            context: &context,
            root: CommitmentRoot::from([0x5b; 32]),
            claim: RingClaim::new(&point, BinaryField128::ONE, &context)?,
            limits: &limits,
            caller_memory: CallerMemory {
                live_bytes: 112,
                retained_bytes: 112,
            },
        };
        let mut literal = [0_u8; 48];
        literal[..32].fill(0x5b);
        literal[32] = 1;
        let mut control = Transcript::fresh();
        control.append_message(
            &TranscriptLabel::from(b"ring/component/entry".as_slice()),
            &literal,
            80,
        )?;
        let mut transcript = Transcript::fresh();
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 0,
            allocation: 160,
            work: 80,
        });
        append_entry(&request, &mut transcript, &mut budget)?;
        assert_eq!(
            CanSample::<BinaryField128>::sample_array::<3>(&mut transcript),
            CanSample::<BinaryField128>::sample_array::<3>(&mut control)
        );
        assert!(matches!(
            budget.charge(CodecResource::Work, 1),
            Err(CodecError::ResourceLimit {
                resource: CodecResource::Work,
                requested: 1,
                remaining: 0
            })
        ));
        Ok(())
    }

    #[test]
    fn current_limits_reject_before_observation_and_budget_debits() -> TestResult
    {
        let initial = limits();
        let shape = PackedShape::new(
            OriginalDimensions {
                batch_size: 1,
                rows: 1,
                public_bits: 0,
                private_bits: 0,
            },
            &initial.layout,
        )?;
        let context = RingContext::new(
            &shape,
            PcsProfile::LigeritoNativeGf128ExtensionV2,
            &initial,
        )?;
        let cases = [
            (
                RingLimits {
                    max_transcript_bytes: 1519,
                    ..limits()
                },
                RingQuantity::TranscriptBytes,
                1520,
            ),
            (
                RingLimits {
                    max_peak_bytes: 3099,
                    ..limits()
                },
                RingQuantity::PeakBytes,
                3100,
            ),
            (
                RingLimits {
                    max_retained_bytes: 1519,
                    ..limits()
                },
                RingQuantity::RetainedBytes,
                1520,
            ),
            (
                RingLimits {
                    max_work_units: 15403,
                    ..limits()
                },
                RingQuantity::WorkUnits,
                15404,
            ),
        ];
        for (limits, expected, required) in cases {
            let mut transcript = Transcript::fresh();
            let mut control = Transcript::fresh();
            let mut budget = CodecBudget::new(CodecLimits {
                bytes: 0,
                allocation: 0,
                work: 0,
            });
            assert!(
                matches!(bind_context(&context, CommitmentRoot::from([7; 32]), &limits,
                CallerMemory { live_bytes: 0, retained_bytes: 0 }, &mut transcript, &mut budget),
                Err(RingError::Limit { quantity, actual, limit })
                    if quantity == expected && actual == required && limit == required - 1)
            );
            assert_eq!(
                CanSample::<BinaryField128>::sample_array::<3>(&mut transcript),
                CanSample::<BinaryField128>::sample_array::<3>(&mut control)
            );
            budget.charge(CodecResource::Work, 0)?;
        }
        Ok(())
    }

    #[test]
    fn frame_bounds_require_both_current_limits() -> TestResult {
        let mut limits = limits();
        limits.frames.max_frame_bytes = 411;
        assert!(matches!(
            frame_capacity(412, &limits),
            Err(RingError::Transcript(TranscriptError::FrameLimit {
                length: 412,
                limit: 411
            }))
        ));
        limits.frames.max_frame_bytes = 412;
        limits.frames.max_frame_capacity_bytes = 411;
        assert!(matches!(
            frame_capacity(412, &limits),
            Err(RingError::Transcript(TranscriptError::FrameCapacity {
                capacity: 412,
                limit: 411
            }))
        ));
        limits.frames.max_frame_capacity_bytes = 600;
        assert_eq!(frame_capacity(412, &limits)?, 600);
        limits.frames.max_frame_capacity_bytes = 1000;
        assert_eq!(frame_capacity(412, &limits)?, 824);
        limits.frames.max_frame_bytes = usize::MAX;
        limits.frames.max_frame_capacity_bytes = usize::MAX;
        assert!(matches!(
            frame_capacity(usize::MAX, &limits),
            Err(RingError::Overflow)
        ));
        Ok(())
    }
}
