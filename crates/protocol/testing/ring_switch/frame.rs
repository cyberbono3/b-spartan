use b_spartan_core::{
    BinaryField128, CodecBudget, CodecError, CodecLimits, CodecResource,
    LayoutLimits, OriginalDimensions, PackedShape, Transcript, TranscriptError,
    TranscriptFrameLimits, TranscriptLabel,
};
use b_spartan_pcs::{
    CallerMemory, CommitmentLimits, CommitmentRoot, GeometryLimits,
    OpeningLimits, PcsProfile, TranscriptLimits,
};
use p3_challenger::CanSample;
use p3_field::PrimeCharacteristicRing;

use super::super::{
    RingClaim, RingContext, RingError, RingLimits, RingQuantity, RingRequest,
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
        1_u64, 1, 0, 0, 1, 1, 128, 256, 1, 0, 0, 8, 0, 0, 1, 1, 1, 1, 1, 0, 4,
        2, 0,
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
fn current_limits_reject_before_observation_and_budget_debits() -> TestResult {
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
