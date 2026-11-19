use super::{TranscriptError, frame_lengths};

#[test]
fn framing_lengths_reject_overflow_before_allocation()
-> Result<(), Box<dyn std::error::Error>> {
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
