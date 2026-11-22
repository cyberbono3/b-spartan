use p3_challenger::{CanObserve, CanSample};
use p3_field::PrimeCharacteristicRing;
use p3_symmetric::Hash;

use super::{Transcript, TranscriptError, TranscriptLabel, frame_lengths};
use crate::BinaryField128;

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

fn buffer_state(transcript: &Transcript) -> (Option<usize>, usize, bool) {
    (
        transcript.buffers.pending_bytes,
        transcript.buffers.high_water_bytes,
        transcript.buffers.output_half_remaining,
    )
}

#[test]
fn accounting_tracks_every_observation_and_digest_half() -> TestResult {
    let mut transcript = Transcript::fresh();
    assert_eq!(buffer_state(&transcript), (Some(64), 64, false));
    transcript.observe(BinaryField128::ONE);
    assert_eq!(buffer_state(&transcript), (Some(80), 80, false));
    transcript.observe(Hash::<BinaryField128, u8, 32>::from([7; 32]));
    assert_eq!(buffer_state(&transcript), (Some(112), 112, false));
    transcript.append_message(
        &TranscriptLabel::from(b"".as_slice()),
        &[],
        12,
    )?;
    assert_eq!(buffer_state(&transcript), (Some(144), 144, false));
    let _first = CanSample::<BinaryField128>::sample(&mut transcript);
    assert_eq!(buffer_state(&transcript), (Some(32), 144, true));
    let _second = CanSample::<BinaryField128>::sample(&mut transcript);
    assert_eq!(buffer_state(&transcript), (Some(32), 144, false));
    let _third = CanSample::<BinaryField128>::sample(&mut transcript);
    assert_eq!(buffer_state(&transcript), (Some(32), 144, true));
    transcript.observe(BinaryField128::ZERO);
    assert_eq!(buffer_state(&transcript), (Some(48), 144, false));
    assert_eq!(transcript.allocation_bound(0)?, 464);
    let _after_observation =
        CanSample::<BinaryField128>::sample(&mut transcript);
    assert_eq!(buffer_state(&transcript), (Some(32), 144, true));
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
    transcript.buffers.record_sample();
    transcript.buffers.record_sample();
    transcript.buffers.record_observation(16);
    assert_eq!(transcript.buffers.pending_bytes, None);
    assert!(matches!(
        transcript.allocation_bound(0),
        Err(TranscriptError::AccountingOverflow)
    ));
    Ok(())
}
