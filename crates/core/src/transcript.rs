use std::collections::TryReserveError;

use p3_binary_field::BinaryChallenger;
use p3_challenger::fs::TranscriptField;
use p3_challenger::{CanObserve, CanSample, HashChallenger};
use p3_keccak::Keccak256Hash;
use p3_symmetric::Hash;
use thiserror::Error;

use crate::BinaryField128;

/// One exclusively owned, provisional Fiat–Shamir engine shared by borrowed drivers.
pub struct Transcript {
    engine:
        BinaryChallenger<BinaryField128, HashChallenger<u8, Keccak256Hash, 32>>,
}

/// An application message label, distinct from its payload bytes.
pub struct TranscriptLabel<'a>(&'a [u8]);

impl<'a> From<&'a [u8]> for TranscriptLabel<'a> {
    fn from(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }
}

/// Framing failures that occur before the transcript is changed.
#[derive(Debug, Error)]
pub enum TranscriptError {
    #[error("transcript label length {length} exceeds u32")]
    LabelLength { length: usize },
    #[error("transcript payload length {length} exceeds u64")]
    PayloadLength { length: usize },
    #[error("transcript frame length overflow")]
    LengthOverflow,
    #[error("transcript frame length {length} exceeds limit {limit}")]
    FrameLimit { length: usize, limit: usize },
    #[error("could not reserve {bytes} transcript frame bytes")]
    Allocation {
        bytes: usize,
        #[source]
        source: TryReserveError,
    },
}

impl Transcript {
    #[must_use]
    pub fn fresh() -> Self {
        let mut engine =
            BinaryChallenger::from_hasher(Vec::new(), Keccak256Hash);
        BinaryField128::observe_seed(
            &mut engine,
            b"binary-spartan/fiat-shamir/core-1-s3-v1",
        );
        Self { engine }
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Error contracts are in crates/core/README.md per the comment policy."
    )]
    pub fn append_message(
        &mut self,
        label: &TranscriptLabel<'_>,
        payload: &[u8],
        max_frame_bytes: usize,
    ) -> Result<(), TranscriptError> {
        let (label_length, payload_length, length) =
            frame_lengths(label.0.len(), payload.len(), max_frame_bytes)?;
        let mut frame = Vec::new();
        frame.try_reserve_exact(length).map_err(|source| {
            TranscriptError::Allocation {
                bytes: length,
                source,
            }
        })?;
        frame.extend_from_slice(&label_length.to_le_bytes());
        frame.extend_from_slice(label.0);
        frame.extend_from_slice(&payload_length.to_le_bytes());
        frame.extend_from_slice(payload);
        BinaryField128::observe_seed(&mut self.engine, &frame);
        Ok(())
    }
}

fn frame_lengths(
    label_length: usize,
    payload_length: usize,
    limit: usize,
) -> Result<(u32, u64, usize), TranscriptError> {
    let label = u32::try_from(label_length).map_err(|_| {
        TranscriptError::LabelLength {
            length: label_length,
        }
    })?;
    let payload = u64::try_from(payload_length).map_err(|_| {
        TranscriptError::PayloadLength {
            length: payload_length,
        }
    })?;
    let length = label_length
        .checked_add(payload_length)
        .and_then(|length| length.checked_add(12))
        .ok_or(TranscriptError::LengthOverflow)?;
    u64::try_from(length).map_err(|_| TranscriptError::LengthOverflow)?;
    if length > limit {
        return Err(TranscriptError::FrameLimit { length, limit });
    }
    Ok((label, payload, length))
}

impl CanObserve<BinaryField128> for Transcript {
    fn observe(&mut self, value: BinaryField128) {
        self.engine.observe(value);
    }
}

impl CanObserve<Hash<BinaryField128, u8, 32>> for Transcript {
    fn observe(&mut self, digest: Hash<BinaryField128, u8, 32>) {
        self.engine.observe(digest);
    }
}

impl CanSample<BinaryField128> for Transcript {
    fn sample(&mut self) -> BinaryField128 {
        self.engine.sample()
    }
}

#[cfg(test)]
mod tests {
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
}
