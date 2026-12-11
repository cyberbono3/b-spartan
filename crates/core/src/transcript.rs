use std::collections::TryReserveError;

use p3_binary_field::BinaryChallenger;
use p3_challenger::fs::TranscriptField;
use p3_challenger::{
    CanObserve, CanSample, CanSampleBits, FieldChallenger, GrindingChallenger,
    HashChallenger,
};
use p3_keccak::Keccak256Hash;
use p3_symmetric::Hash;
use thiserror::Error;

use crate::{BinaryField128, CodecBudget, CodecError, CodecResource};

const INITIAL_SEED: &[u8] = b"binary-spartan/fiat-shamir/core-1-s3-v1";
const INITIAL_OBSERVED_BYTES: usize =
    16 * (1 + INITIAL_SEED.len().div_ceil(16));

/// One exclusively owned, provisional Fiat–Shamir engine shared by borrowed drivers.
pub struct Transcript {
    engine:
        BinaryChallenger<BinaryField128, HashChallenger<u8, Keccak256Hash, 32>>,
    buffers: BufferAccounting,
}

struct BufferAccounting {
    pending_bytes: Option<usize>,
    high_water_bytes: usize,
}

/// Immutable buffer accounting captured from a transcript or derived for its fresh seed.
#[derive(Clone, Copy)]
pub struct TranscriptAllocation {
    pending_bytes: Option<usize>,
    high_water_bytes: usize,
}

impl TranscriptAllocation {
    #[expect(
        clippy::missing_errors_doc,
        reason = "Error contracts are in crates/core/README.md per the comment policy."
    )]
    pub fn allocation_bound(
        &self,
        additional_observation_bytes: usize,
    ) -> Result<usize, TranscriptError> {
        self.pending_bytes
            .and_then(|pending| {
                pending.checked_add(additional_observation_bytes)
            })
            .map(|pending| pending.max(self.high_water_bytes).max(32))
            .and_then(|high_water| high_water.checked_mul(3))
            .and_then(|input_peak| input_peak.checked_add(32))
            .filter(|bound| isize::try_from(*bound).is_ok())
            .ok_or(TranscriptError::AccountingOverflow)
    }
}

struct BorrowedChallenger<'a> {
    transcript: &'a mut Transcript,
}

impl BufferAccounting {
    fn record_observation(&mut self, bytes: usize) {
        self.pending_bytes = self
            .pending_bytes
            .and_then(|pending| pending.checked_add(bytes));
        if let Some(pending) = self.pending_bytes {
            self.high_water_bytes = self.high_water_bytes.max(pending);
        }
    }

    fn record_sample(&mut self) {
        self.pending_bytes = self.pending_bytes.map(|_| 32);
        self.high_water_bytes = self.high_water_bytes.max(32);
    }
}

/// An application message label, distinct from its payload bytes.
pub struct TranscriptLabel<'a>(&'a [u8]);

impl<'a> From<&'a [u8]> for TranscriptLabel<'a> {
    fn from(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }
}

/// Caller limits on serialized frame length and its actual reserved capacity.
pub struct TranscriptFrameLimits {
    pub max_frame_bytes: usize,
    pub max_frame_capacity_bytes: usize,
}

/// Checked application-frame lengths and the pinned seed-observation size.
pub struct TranscriptFrameSize {
    label: u32,
    payload: u64,
    frame: usize,
}

impl TranscriptFrameSize {
    #[expect(
        clippy::missing_errors_doc,
        reason = "Error contracts are in crates/core/README.md per the comment policy."
    )]
    pub fn new(
        label_length: usize,
        payload_length: usize,
    ) -> Result<Self, TranscriptError> {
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
        let frame = label_length
            .checked_add(payload_length)
            .and_then(|length| length.checked_add(12))
            .ok_or(TranscriptError::LengthOverflow)?;
        u64::try_from(frame).map_err(|_| TranscriptError::LengthOverflow)?;
        Ok(Self {
            label,
            payload,
            frame,
        })
    }

    #[must_use]
    pub const fn frame_bytes(&self) -> usize {
        self.frame
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Error contracts are in crates/core/README.md per the comment policy."
    )]
    pub fn observed_bytes(&self) -> Result<usize, TranscriptError> {
        self.frame
            .div_ceil(16)
            .checked_add(1)
            .and_then(|chunks| chunks.checked_mul(16))
            .ok_or(TranscriptError::LengthOverflow)
    }
}

/// Checked work bounds shared by borrowers of the pinned transcript engine.
pub struct TranscriptWork;

impl TranscriptWork {
    #[expect(
        clippy::missing_errors_doc,
        reason = "Error contracts are in crates/core/README.md per the comment policy."
    )]
    pub fn observe(bytes: u128) -> Result<u128, TranscriptError> {
        bytes.checked_mul(32).ok_or(TranscriptError::WorkOverflow)
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Error contracts are in crates/core/README.md per the comment policy."
    )]
    pub fn draw(hash_input_bound: u128) -> Result<u128, TranscriptError> {
        hash_input_bound
            .checked_add(1)
            .and_then(|bytes| bytes.checked_mul(64))
            .and_then(|work| work.checked_add(512))
            .ok_or(TranscriptError::WorkOverflow)
    }
}

/// Framing and resource-accounting failures owned by the transcript.
#[derive(Debug, Error)]
pub enum TranscriptError {
    #[error("transcript label length {length} exceeds u32")]
    LabelLength { length: usize },
    #[error("transcript payload length {length} exceeds u64")]
    PayloadLength { length: usize },
    #[error("transcript frame length overflow")]
    LengthOverflow,
    #[error("transcript buffer accounting overflow")]
    AccountingOverflow,
    #[error("transcript work accounting overflow")]
    WorkOverflow,
    #[error("transcript frame length {length} exceeds limit {limit}")]
    FrameLimit { length: usize, limit: usize },
    #[error("transcript frame capacity {capacity} exceeds limit {limit}")]
    FrameCapacity { capacity: usize, limit: usize },
    #[error("transcript budget failed: {0}")]
    Budget(#[from] CodecError),
    #[error("could not reserve {bytes} transcript frame bytes")]
    Allocation {
        bytes: usize,
        #[source]
        source: TryReserveError,
    },
}

impl Transcript {
    #[must_use]
    pub const fn fresh_allocation() -> TranscriptAllocation {
        TranscriptAllocation {
            pending_bytes: Some(INITIAL_OBSERVED_BYTES),
            high_water_bytes: INITIAL_OBSERVED_BYTES,
        }
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Error contracts are in crates/core/README.md per the comment policy."
    )]
    pub fn fresh_budgeted(
        budget: &mut CodecBudget,
    ) -> Result<Self, TranscriptError> {
        let allocation = Self::fresh_allocation().allocation_bound(0)?;
        let work = usize::try_from(TranscriptWork::observe(
            INITIAL_OBSERVED_BYTES as u128,
        )?)
        .map_err(|_| TranscriptError::WorkOverflow)?;
        budget.charge(CodecResource::Bytes, INITIAL_OBSERVED_BYTES)?;
        budget.charge(CodecResource::Work, work)?;
        budget.charge(CodecResource::Allocation, allocation)?;
        Ok(Self::fresh())
    }

    #[must_use]
    pub fn fresh() -> Self {
        let mut transcript = Self {
            engine: BinaryChallenger::from_hasher(Vec::new(), Keccak256Hash),
            buffers: BufferAccounting {
                pending_bytes: Some(0),
                high_water_bytes: 0,
            },
        };
        BinaryField128::observe_seed(&mut transcript, INITIAL_SEED);
        transcript
    }

    pub fn borrow_challenger(
        &mut self,
    ) -> impl FieldChallenger<BinaryField128>
    + GrindingChallenger<Witness = BinaryField128>
    + '_ {
        BorrowedChallenger { transcript: self }
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Error contracts are in crates/core/README.md per the comment policy."
    )]
    pub fn allocation_bound(
        &self,
        additional_observation_bytes: usize,
    ) -> Result<usize, TranscriptError> {
        self.allocation_snapshot()
            .allocation_bound(additional_observation_bytes)
    }

    #[must_use]
    pub const fn allocation_snapshot(&self) -> TranscriptAllocation {
        TranscriptAllocation {
            pending_bytes: self.buffers.pending_bytes,
            high_water_bytes: self.buffers.high_water_bytes,
        }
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
        self.observe_frame(
            label,
            payload,
            (label_length, payload_length),
            &mut frame,
        );
        Ok(())
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Error contracts are in crates/core/README.md per the comment policy."
    )]
    pub fn append_message_budgeted(
        &mut self,
        label: &TranscriptLabel<'_>,
        payload: &[u8],
        limits: &TranscriptFrameLimits,
        budget: &mut CodecBudget,
    ) -> Result<(), TranscriptError> {
        budget.charge(CodecResource::Work, 0)?;
        let (label_length, payload_length, length) = frame_lengths(
            label.0.len(),
            payload.len(),
            limits.max_frame_bytes,
        )?;
        check_frame_capacity(length, limits.max_frame_capacity_bytes)?;
        let count = u64::try_from(length)
            .map_err(|_| TranscriptError::LengthOverflow)?;
        let mut frame = budget.allocate::<u8>(count, count)?;
        check_frame_capacity(
            frame.capacity(),
            limits.max_frame_capacity_bytes,
        )?;
        self.observe_frame(
            label,
            payload,
            (label_length, payload_length),
            &mut frame,
        );
        Ok(())
    }

    fn observe_frame(
        &mut self,
        label: &TranscriptLabel<'_>,
        payload: &[u8],
        lengths: (u32, u64),
        frame: &mut Vec<u8>,
    ) {
        frame.extend_from_slice(&lengths.0.to_le_bytes());
        frame.extend_from_slice(label.0);
        frame.extend_from_slice(&lengths.1.to_le_bytes());
        frame.extend_from_slice(payload);
        BinaryField128::observe_seed(self, frame);
    }
}

fn check_frame_capacity(
    capacity: usize,
    limit: usize,
) -> Result<(), TranscriptError> {
    if capacity > limit {
        return Err(TranscriptError::FrameCapacity { capacity, limit });
    }
    Ok(())
}

fn frame_lengths(
    label_length: usize,
    payload_length: usize,
    limit: usize,
) -> Result<(u32, u64, usize), TranscriptError> {
    let frame = TranscriptFrameSize::new(label_length, payload_length)?;
    let length = frame.frame_bytes();
    if length > limit {
        return Err(TranscriptError::FrameLimit { length, limit });
    }
    Ok((frame.label, frame.payload, length))
}

impl CanObserve<BinaryField128> for Transcript {
    fn observe(&mut self, value: BinaryField128) {
        self.buffers.record_observation(16);
        self.engine.observe(value);
    }
}

impl CanObserve<Hash<BinaryField128, u8, 32>> for Transcript {
    fn observe(&mut self, digest: Hash<BinaryField128, u8, 32>) {
        self.buffers.record_observation(32);
        self.engine.observe(digest);
    }
}

impl CanSample<BinaryField128> for Transcript {
    fn sample(&mut self) -> BinaryField128 {
        self.buffers.record_sample();
        self.engine.sample()
    }
}

impl CanObserve<BinaryField128> for BorrowedChallenger<'_> {
    fn observe(&mut self, value: BinaryField128) {
        self.transcript.observe(value);
    }
}

impl CanSample<BinaryField128> for BorrowedChallenger<'_> {
    fn sample(&mut self) -> BinaryField128 {
        self.transcript.sample()
    }
}

impl CanSampleBits<usize> for BorrowedChallenger<'_> {
    fn sample_bits(&mut self, bits: usize) -> usize {
        let value = self.transcript.engine.sample_bits(bits);
        self.transcript.buffers.record_sample();
        value
    }
}

impl FieldChallenger<BinaryField128> for BorrowedChallenger<'_> {}

impl GrindingChallenger for BorrowedChallenger<'_> {
    type Witness = BinaryField128;

    fn grind(&mut self, bits: usize) -> Self::Witness {
        let witness = self.transcript.engine.grind(bits);
        if bits > 0 {
            self.transcript.buffers.record_observation(16);
            self.transcript.buffers.record_sample();
        }
        witness
    }

    fn supports_pow_bits(bits: usize) -> bool {
        bits <= 56 && bits < usize::BITS as usize
    }
}

#[cfg(test)]
#[path = "../tests/transcript/framing.rs"]
mod tests;

#[cfg(test)]
mod challenger_tests {
    use p3_challenger::{
        CanObserve, CanSample, CanSampleBits, GrindingChallenger,
    };
    use p3_field::PrimeCharacteristicRing;

    use super::{BorrowedChallenger, Transcript};
    use crate::BinaryField128;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn borrowed_sampler_preserves_mixed_native_stream() -> TestResult {
        let mut transcript = Transcript::fresh();
        let mut native = transcript.engine.clone();
        assert_eq!(
            transcript.borrow_challenger().sample_bits(17),
            native.sample_bits(17)
        );
        assert_eq!(transcript.buffers.pending_bytes, Some(32));
        assert_eq!(transcript.allocation_bound(64)?, 320);
        for _ in 0..2 {
            assert_eq!(
                CanSample::<BinaryField128>::sample(
                    &mut transcript.borrow_challenger()
                ),
                CanSample::<BinaryField128>::sample(&mut native)
            );
            assert_eq!(transcript.buffers.pending_bytes, Some(32));
            assert_eq!(transcript.allocation_bound(64)?, 320);
        }
        assert_eq!(
            CanSample::<BinaryField128>::sample(&mut transcript),
            CanSample::<BinaryField128>::sample(&mut native)
        );
        Ok(())
    }

    #[test]
    fn borrowed_observation_invalidates_remaining_output() -> TestResult {
        let mut transcript = Transcript::fresh();
        let mut native = transcript.engine.clone();
        assert_eq!(
            transcript.borrow_challenger().sample_bits(13),
            native.sample_bits(13)
        );
        transcript.borrow_challenger().observe(BinaryField128::ONE);
        native.observe(BinaryField128::ONE);
        assert_eq!(transcript.buffers.pending_bytes, Some(48));
        assert_eq!(transcript.allocation_bound(32)?, 272);
        assert_eq!(
            CanSample::<BinaryField128>::sample(
                &mut transcript.borrow_challenger()
            ),
            CanSample::<BinaryField128>::sample(&mut native)
        );
        assert_eq!(transcript.buffers.pending_bytes, Some(32));
        Ok(())
    }

    #[test]
    fn zero_bit_sample_consumes_native_bytes() -> TestResult {
        let mut transcript = Transcript::fresh();
        let mut native = transcript.engine.clone();
        let unconsumed =
            CanSample::<BinaryField128>::sample(&mut transcript.engine.clone());
        assert_eq!(transcript.borrow_challenger().sample_bits(0), 0);
        assert_eq!(native.sample_bits(0), 0);
        assert_eq!(transcript.buffers.pending_bytes, Some(32));
        assert_eq!(transcript.allocation_bound(64)?, 320);
        let next = CanSample::<BinaryField128>::sample(
            &mut transcript.borrow_challenger(),
        );
        assert_eq!(next, CanSample::<BinaryField128>::sample(&mut native));
        assert_ne!(next, unconsumed);
        Ok(())
    }

    #[test]
    fn zero_grinding_preserves_engine_and_accounting() -> TestResult {
        let mut transcript = Transcript::fresh();
        let mut native = transcript.engine.clone();
        assert_eq!(
            transcript.borrow_challenger().sample_bits(7),
            native.sample_bits(7)
        );
        let before = (
            transcript.buffers.pending_bytes,
            transcript.buffers.high_water_bytes,
            transcript.allocation_bound(64)?,
        );
        assert_eq!(
            transcript.borrow_challenger().grind(0),
            BinaryField128::ZERO
        );
        assert!(
            transcript
                .borrow_challenger()
                .check_witness(0, BinaryField128::ONE)
        );
        assert_eq!(
            (
                transcript.buffers.pending_bytes,
                transcript.buffers.high_water_bytes,
                transcript.allocation_bound(64)?,
            ),
            before
        );
        assert_eq!(
            CanSample::<BinaryField128>::sample(&mut transcript),
            CanSample::<BinaryField128>::sample(&mut native)
        );
        Ok(())
    }

    #[test]
    #[expect(
        clippy::unnecessary_wraps,
        reason = "Repository tests return Result."
    )]
    fn grinding_support_matches_native_counter_and_word_bounds() -> TestResult {
        for (bits, expected) in [
            (0, true),
            (1, true),
            (31, usize::BITS > 31),
            (32, usize::BITS > 32),
            (56, usize::BITS > 56),
            (57, false),
            (usize::MAX, false),
        ] {
            assert_eq!(BorrowedChallenger::supports_pow_bits(bits), expected);
        }
        Ok(())
    }
}

#[cfg(test)]
mod allocation_tests {
    use p3_challenger::{CanObserve, CanSample};
    use p3_field::PrimeCharacteristicRing;

    use super::{Transcript, TranscriptAllocation, TranscriptError};
    use crate::{
        BinaryField128, CodecBudget, CodecError, CodecLimits, CodecResource,
    };

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn fresh_prediction_matches_the_observed_seed() -> TestResult {
        const EXPECTED: TranscriptAllocation = Transcript::fresh_allocation();
        let transcript = Transcript::fresh();
        let actual = transcript.allocation_snapshot();
        assert_eq!(EXPECTED.pending_bytes, Some(64));
        assert_eq!(EXPECTED.high_water_bytes, 64);
        assert_eq!(EXPECTED.pending_bytes, actual.pending_bytes);
        assert_eq!(EXPECTED.high_water_bytes, actual.high_water_bytes);
        for additional in [0, 1, 32, 8192] {
            assert_eq!(
                EXPECTED.allocation_bound(additional)?,
                actual.allocation_bound(additional)?,
            );
        }
        Ok(())
    }

    #[test]
    fn budgeted_seed_preserves_stream_and_spends_each_allowance() -> TestResult
    {
        for resource in [
            CodecResource::Bytes,
            CodecResource::Work,
            CodecResource::Allocation,
        ] {
            let mut budget = CodecBudget::new(CodecLimits {
                bytes: 64,
                allocation: 224,
                work: 2048,
            });
            let mut transcript = Transcript::fresh_budgeted(&mut budget)?;
            let mut reference = Transcript::fresh();
            assert_eq!(
                CanSample::<BinaryField128>::sample_array::<4>(&mut transcript),
                CanSample::<BinaryField128>::sample_array::<4>(&mut reference),
            );
            assert!(matches!(
                budget.charge(resource, 1),
                Err(CodecError::ResourceLimit {
                    resource: actual,
                    requested: 1,
                    remaining: 0,
                }) if actual == resource
            ));
        }
        Ok(())
    }

    #[test]
    fn insufficient_seed_budget_latches_and_fresh_retry_succeeds() -> TestResult
    {
        for (bytes, allocation, work, resource) in [
            (63, 224, 2048, CodecResource::Bytes),
            (64, 223, 2048, CodecResource::Allocation),
            (64, 224, 2047, CodecResource::Work),
        ] {
            let mut budget = CodecBudget::new(CodecLimits {
                bytes,
                allocation,
                work,
            });
            assert!(matches!(
                Transcript::fresh_budgeted(&mut budget),
                Err(TranscriptError::Budget(CodecError::ResourceLimit {
                    resource: actual,
                    ..
                })) if actual == resource
            ));
            assert!(matches!(
                Transcript::fresh_budgeted(&mut budget),
                Err(TranscriptError::Budget(CodecError::Failed))
            ));
        }
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 64,
            allocation: 224,
            work: 2048,
        });
        let mut retry = Transcript::fresh_budgeted(&mut budget)?;
        assert_eq!(
            CanSample::<BinaryField128>::sample(&mut retry),
            CanSample::<BinaryField128>::sample(&mut Transcript::fresh()),
        );
        Ok(())
    }

    fn check_live_equivalence(transcript: &Transcript) -> TestResult {
        let allocation = transcript.allocation_snapshot();
        for additional in [0, 1, 32, 8192] {
            assert_eq!(
                allocation.allocation_bound(additional)?,
                transcript.allocation_bound(additional)?,
            );
        }
        Ok(())
    }

    #[test]
    fn completed_snapshot_keeps_pending_and_high_water_after_drop() -> TestResult
    {
        let mut transcript = Transcript::fresh();
        check_live_equivalence(&transcript)?;
        assert_eq!(transcript.allocation_snapshot().allocation_bound(0)?, 224);
        for _ in 0..128 {
            transcript.observe(BinaryField128::ONE);
        }
        check_live_equivalence(&transcript)?;
        let pending = transcript.allocation_snapshot();
        let _challenge = CanSample::<BinaryField128>::sample(&mut transcript);
        check_live_equivalence(&transcript)?;
        let completed = transcript.allocation_snapshot();
        drop(transcript);
        assert_eq!(pending.allocation_bound(0)?, 6368);
        assert_eq!(completed.allocation_bound(0)?, 6368);
        assert_eq!(pending.allocation_bound(8192)?, 30944);
        assert_eq!(completed.allocation_bound(8192)?, 24704);
        Ok(())
    }

    #[test]
    fn snapshot_preserves_overflow_and_does_not_change_prior_capture()
    -> TestResult {
        let mut transcript = Transcript::fresh();
        let valid = transcript.allocation_snapshot();
        transcript.buffers.record_observation(usize::MAX);
        let poisoned = transcript.allocation_snapshot();
        drop(transcript);
        assert_eq!(valid.allocation_bound(0)?, 224);
        assert!(matches!(
            valid.allocation_bound(usize::MAX),
            Err(TranscriptError::AccountingOverflow)
        ));
        assert!(matches!(
            poisoned.allocation_bound(0),
            Err(TranscriptError::AccountingOverflow)
        ));
        Ok(())
    }
}
