use p3_challenger::fs::TranscriptField;
use p3_challenger::{CanObserve, CanSample, CanSampleBits, GrindingChallenger};
use p3_field::PrimeCharacteristicRing;
use p3_symmetric::Hash;

use super::{
    Transcript, TranscriptError, TranscriptFrameLimits, TranscriptLabel,
    check_frame_capacity, frame_lengths,
};
use crate::{
    BinaryField128, CodecBudget, CodecError, CodecLimits, CodecResource,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn framing_lengths_reject_overflow_before_allocation() -> TestResult {
    assert_eq!(frame_lengths(1, 17, 30)?, (1, 17, 30));
    assert!(matches!(
        frame_lengths(0, usize::MAX, usize::MAX),
        Err(TranscriptError::LengthOverflow)
    ));
    if let Ok(too_long) = usize::try_from(u64::from(u32::MAX) + 1) {
        assert!(matches!(
            frame_lengths(too_long, 0, usize::MAX),
            Err(TranscriptError::LabelLength { length }) if length == too_long
        ));
    }
    Ok(())
}

fn buffer_state(transcript: &Transcript) -> (Option<usize>, usize) {
    (
        transcript.buffers.pending_bytes,
        transcript.buffers.high_water_bytes,
    )
}

#[test]
fn accounting_tracks_every_observation_and_chaining_digest() -> TestResult {
    let mut transcript = Transcript::fresh();
    assert_eq!(buffer_state(&transcript), (Some(64), 64));
    transcript.observe(BinaryField128::ONE);
    assert_eq!(buffer_state(&transcript), (Some(80), 80));
    transcript.observe(Hash::<BinaryField128, u8, 32>::from([7; 32]));
    assert_eq!(buffer_state(&transcript), (Some(112), 112));
    transcript.append_message(
        &TranscriptLabel::from(b"".as_slice()),
        &[],
        12,
    )?;
    assert_eq!(buffer_state(&transcript), (Some(144), 144));
    let _first = CanSample::<BinaryField128>::sample(&mut transcript);
    assert_eq!(buffer_state(&transcript), (Some(32), 144));
    let _second = CanSample::<BinaryField128>::sample(&mut transcript);
    assert_eq!(buffer_state(&transcript), (Some(32), 144));
    let _third = CanSample::<BinaryField128>::sample(&mut transcript);
    assert_eq!(buffer_state(&transcript), (Some(32), 144));
    transcript.observe(BinaryField128::ZERO);
    assert_eq!(buffer_state(&transcript), (Some(48), 144));
    assert_eq!(transcript.allocation_bound(0)?, 464);
    let _after_observation =
        CanSample::<BinaryField128>::sample(&mut transcript);
    assert_eq!(buffer_state(&transcript), (Some(32), 144));
    Ok(())
}

#[test]
fn rejected_frame_keeps_accounting_and_partial_output() -> TestResult {
    let mut transcript = Transcript::fresh();
    let _first = CanSample::<BinaryField128>::sample(&mut transcript);
    let before = buffer_state(&transcript);
    assert!(matches!(
        transcript.append_message(
            &TranscriptLabel::from(b"a".as_slice()),
            &[2],
            13
        ),
        Err(TranscriptError::FrameLimit {
            length: 14,
            limit: 13
        })
    ));
    assert_eq!(buffer_state(&transcript), before);
    assert_eq!(transcript.allocation_bound(0)?, 224);
    Ok(())
}

#[test]
fn bound_checks_add_multiply_output_and_platform_overflow() -> TestResult {
    let mut transcript = Transcript::fresh();
    assert!(matches!(
        transcript.allocation_bound(usize::MAX),
        Err(TranscriptError::AccountingOverflow)
    ));
    assert_eq!(transcript.allocation_bound(0)?, 224);
    transcript.buffers.pending_bytes = Some(0);
    transcript.buffers.high_water_bytes = usize::MAX / 3 + 1;
    assert!(matches!(
        transcript.allocation_bound(0),
        Err(TranscriptError::AccountingOverflow)
    ));
    transcript.buffers.high_water_bytes = usize::MAX / 3;
    assert!(matches!(
        transcript.allocation_bound(0),
        Err(TranscriptError::AccountingOverflow)
    ));
    let platform_max = usize::try_from(isize::MAX)?;
    transcript.buffers.high_water_bytes = (platform_max - 32) / 3;
    assert!(transcript.allocation_bound(0)? <= platform_max);
    transcript.buffers.high_water_bytes += 1;
    assert!(matches!(
        transcript.allocation_bound(0),
        Err(TranscriptError::AccountingOverflow)
    ));
    Ok(())
}

#[test]
#[expect(clippy::unnecessary_wraps, reason = "Repository tests return Result.")]
fn observation_overflow_stays_poisoned_after_samples() -> TestResult {
    let mut transcript = Transcript::fresh();
    transcript.buffers.record_observation(usize::MAX);
    assert!(matches!(
        transcript.allocation_bound(0),
        Err(TranscriptError::AccountingOverflow)
    ));
    {
        let mut challenger = transcript.borrow_challenger();
        let _bits = challenger.sample_bits(0);
        let _field = CanSample::<BinaryField128>::sample(&mut challenger);
        challenger.observe(BinaryField128::ONE);
        assert_eq!(challenger.grind(0), BinaryField128::ZERO);
    }
    assert_eq!(transcript.buffers.pending_bytes, None);
    assert!(matches!(
        transcript.allocation_bound(0),
        Err(TranscriptError::AccountingOverflow)
    ));
    Ok(())
}

#[test]
fn budgeted_frame_matches_literal_and_existing_observations() -> TestResult {
    let mut budgeted = Transcript::fresh();
    let mut existing = Transcript::fresh();
    let mut literal = Transcript::fresh();
    let mut budget = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 14,
        work: 14,
    });
    let label = TranscriptLabel::from(b"a".as_slice());
    budgeted.append_message_budgeted(
        &label,
        &[2],
        &TranscriptFrameLimits {
            max_frame_bytes: 14,
            max_frame_capacity_bytes: 14,
        },
        &mut budget,
    )?;
    existing.append_message(&label, &[2], 14)?;
    BinaryField128::observe_seed(
        &mut literal,
        &[1, 0, 0, 0, b'a', 1, 0, 0, 0, 0, 0, 0, 0, 2],
    );
    assert_eq!(buffer_state(&budgeted), buffer_state(&literal));
    for _ in 0..3 {
        let expected = CanSample::<BinaryField128>::sample(&mut literal);
        assert_eq!(
            CanSample::<BinaryField128>::sample(&mut budgeted),
            expected
        );
        assert_eq!(
            CanSample::<BinaryField128>::sample(&mut existing),
            expected
        );
    }
    assert!(matches!(
        budget.charge(CodecResource::Allocation, 1),
        Err(CodecError::ResourceLimit {
            resource: CodecResource::Allocation,
            requested: 1,
            remaining: 0,
        })
    ));
    Ok(())
}

#[test]
fn budgeted_empty_frame_preserves_length_observation() -> TestResult {
    let mut transcript = Transcript::fresh();
    let mut literal = Transcript::fresh();
    let mut budget = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 12,
        work: 12,
    });
    transcript.append_message_budgeted(
        &TranscriptLabel::from(b"".as_slice()),
        &[],
        &TranscriptFrameLimits {
            max_frame_bytes: 12,
            max_frame_capacity_bytes: 12,
        },
        &mut budget,
    )?;
    BinaryField128::observe_seed(&mut literal, &[0; 12]);
    assert_eq!(buffer_state(&transcript), (Some(96), 96));
    assert_eq!(
        CanSample::<BinaryField128>::sample(&mut transcript),
        CanSample::<BinaryField128>::sample(&mut literal)
    );
    budget.charge(CodecResource::Work, 0)?;
    Ok(())
}

#[test]
fn budgeted_frame_limits_reject_before_charges_or_observation() -> TestResult {
    let mut transcript = Transcript::fresh();
    let before = buffer_state(&transcript);
    let mut budget = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 0,
        work: 0,
    });
    let label = TranscriptLabel::from(b"a".as_slice());
    assert!(matches!(
        transcript.append_message_budgeted(
            &label,
            &[2],
            &TranscriptFrameLimits {
                max_frame_bytes: 13,
                max_frame_capacity_bytes: 14,
            },
            &mut budget,
        ),
        Err(TranscriptError::FrameLimit {
            length: 14,
            limit: 13
        })
    ));
    assert!(matches!(
        transcript.append_message_budgeted(
            &label,
            &[2],
            &TranscriptFrameLimits {
                max_frame_bytes: 14,
                max_frame_capacity_bytes: 13,
            },
            &mut budget,
        ),
        Err(TranscriptError::FrameCapacity {
            capacity: 14,
            limit: 13
        })
    ));
    assert_eq!(buffer_state(&transcript), before);
    budget.charge(CodecResource::Work, 0)?;
    budget.charge(CodecResource::Allocation, 0)?;
    Ok(())
}

#[test]
fn budgeted_frame_failure_preserves_source_and_transcript() -> TestResult {
    let mut transcript = Transcript::fresh();
    let mut control = Transcript::fresh();
    let before = buffer_state(&transcript);
    let mut budget = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 13,
        work: 14,
    });
    let limits = TranscriptFrameLimits {
        max_frame_bytes: 14,
        max_frame_capacity_bytes: 14,
    };
    let label = TranscriptLabel::from(b"a".as_slice());
    let failure =
        transcript.append_message_budgeted(&label, &[2], &limits, &mut budget);
    assert!(matches!(
        failure,
        Err(TranscriptError::Budget(CodecError::ResourceLimit {
            resource: CodecResource::Allocation,
            requested: 14,
            remaining: 13,
        }))
    ));
    if let Err(error) = failure {
        assert!(std::error::Error::source(&error).is_some());
    }
    assert!(matches!(
        transcript.append_message_budgeted(&label, &[2], &limits, &mut budget),
        Err(TranscriptError::Budget(CodecError::Failed))
    ));
    assert_eq!(buffer_state(&transcript), before);
    assert_eq!(
        CanSample::<BinaryField128>::sample(&mut transcript),
        CanSample::<BinaryField128>::sample(&mut control)
    );
    let mut fresh_budget = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 14,
        work: 14,
    });
    let mut fresh = Transcript::fresh();
    fresh.append_message_budgeted(&label, &[2], &limits, &mut fresh_budget)?;
    Ok(())
}

#[test]
fn frame_capacity_checks_use_returned_capacity() -> TestResult {
    let mut frame = Vec::<u8>::new();
    frame.try_reserve_exact(32)?;
    check_frame_capacity(frame.capacity(), frame.capacity())?;
    assert!(matches!(
        check_frame_capacity(frame.capacity(), frame.capacity() - 1),
        Err(TranscriptError::FrameCapacity { capacity, limit })
            if capacity == frame.capacity() && limit == frame.capacity() - 1
    ));
    assert_eq!(frame.len(), 0);
    Ok(())
}
