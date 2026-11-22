use std::collections::TryReserveError;

use p3_keccak::Keccak256Hash;
use p3_symmetric::CryptographicHasher;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ReferenceError {
    #[error("reference byte length overflow")]
    Overflow,
    #[error("reference buffer needs {required} bytes, exceeding {limit}")]
    Capacity { required: usize, limit: usize },
    #[error("reference allocation failed")]
    Allocation(#[from] TryReserveError),
}

pub struct ReferenceChallenger {
    pending: Vec<u8>,
    output: [u8; 32],
    available: usize,
    limit: usize,
}

impl ReferenceChallenger {
    #[expect(
        clippy::missing_errors_doc,
        reason = "Reference failures use the adjacent typed error contract."
    )]
    pub fn new(max_buffer_bytes: usize) -> Result<Self, ReferenceError> {
        let mut reference = Self {
            pending: Vec::new(),
            output: [0; 32],
            available: 0,
            limit: max_buffer_bytes,
        };
        reference.reserve(64)?;
        reference.pending.resize(64, 0);
        reference.pending[0] = 39;
        reference.pending[16..55]
            .copy_from_slice(b"binary-spartan/fiat-shamir/core-1-s3-v1");
        Ok(reference)
    }

    fn reserve(&mut self, additional: usize) -> Result<(), ReferenceError> {
        let required = self
            .pending
            .len()
            .checked_add(additional)
            .ok_or(ReferenceError::Overflow)?;
        if required > self.limit {
            return Err(ReferenceError::Capacity {
                required,
                limit: self.limit,
            });
        }
        self.pending.try_reserve_exact(additional)?;
        if self.pending.capacity() > self.limit {
            return Err(ReferenceError::Capacity {
                required: self.pending.capacity(),
                limit: self.limit,
            });
        }
        Ok(())
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Reference failures use the adjacent typed error contract."
    )]
    pub fn observe(&mut self, bytes: &[u8]) -> Result<(), ReferenceError> {
        self.reserve(bytes.len())?;
        self.available = 0;
        self.pending.extend_from_slice(bytes);
        Ok(())
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Reference failures use the adjacent typed error contract."
    )]
    pub fn frame(
        &mut self,
        label: &[u8],
        payload: &[u8],
    ) -> Result<(), ReferenceError> {
        let length = label
            .len()
            .checked_add(payload.len())
            .and_then(|n| n.checked_add(12))
            .ok_or(ReferenceError::Overflow)?;
        let padded = length
            .checked_next_multiple_of(16)
            .ok_or(ReferenceError::Overflow)?;
        self.reserve(padded.checked_add(16).ok_or(ReferenceError::Overflow)?)?;
        let label_len =
            u32::try_from(label.len()).map_err(|_| ReferenceError::Overflow)?;
        let payload_len = u64::try_from(payload.len())
            .map_err(|_| ReferenceError::Overflow)?;
        self.available = 0;
        self.pending
            .extend_from_slice(&(length as u128).to_le_bytes());
        self.pending.extend_from_slice(&label_len.to_le_bytes());
        self.pending.extend_from_slice(label);
        self.pending.extend_from_slice(&payload_len.to_le_bytes());
        self.pending.extend_from_slice(payload);
        self.pending.resize(self.pending.len() + padded - length, 0);
        Ok(())
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Reference failures use the adjacent typed error contract."
    )]
    pub fn sample(&mut self) -> Result<[u8; 16], ReferenceError> {
        if self.available == 0 {
            self.reserve(32_usize.saturating_sub(self.pending.len()))?;
            self.output = Keccak256Hash.hash_slice(&self.pending);
            self.pending.clear();
            self.pending.extend_from_slice(&self.output);
            self.available = 32;
        }
        let bytes = core::array::from_fn(|index| {
            self.output[self.available - 1 - index]
        });
        self.available -= 16;
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use b_spartan_core::{
        BinaryField128, TowerBytes, Transcript, TranscriptLabel,
    };
    use p3_challenger::{CanObserve, CanSample};

    #[test]
    fn observations_and_partial_outputs_match_core()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut core = Transcript::fresh();
        let mut reference = ReferenceChallenger::new(4096)?;
        for length in [0, 1, 15, 16, 17, 31, 32, 33] {
            let payload = vec![0xa7; length];
            core.append_message(
                &TranscriptLabel::from(b"reference".as_slice()),
                &payload,
                128,
            )?;
            reference.frame(b"reference", &payload)?;
            for _ in 0..3 {
                let expected: BinaryField128 = core.sample();
                assert_eq!(
                    reference.sample()?,
                    <[u8; 16]>::from(TowerBytes::from(expected))
                );
            }
            core.observe(BinaryField128::from(TowerBytes::from([0x39; 16])));
            reference.observe(&[0x39; 16])?;
        }
        Ok(())
    }

    #[test]
    fn rejected_observation_preserves_challenge_state()
    -> Result<(), Box<dyn std::error::Error>> {
        assert!(matches!(
            ReferenceChallenger::new(63),
            Err(ReferenceError::Capacity {
                required: 64,
                limit: 63
            })
        ));
        let mut actual = ReferenceChallenger::new(64)?;
        let mut control = ReferenceChallenger::new(64)?;
        assert!(matches!(
            actual.observe(&[1]),
            Err(ReferenceError::Capacity {
                required: 65,
                limit: 64
            })
        ));
        assert!(matches!(
            actual.frame(b"label", &[]),
            Err(ReferenceError::Capacity { .. })
        ));
        assert_eq!(actual.sample()?, control.sample()?);
        assert_eq!(actual.sample()?, control.sample()?);
        Ok(())
    }
}
