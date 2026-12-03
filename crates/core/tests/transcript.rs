use std::error::Error;

use b_spartan_core::{
    BinaryField128, Transcript, TranscriptError, TranscriptFrameSize,
    TranscriptLabel, TranscriptWork,
};
use p3_binary_field::{BinaryChallenger, TowerLevel};
use p3_challenger::fs::{
    DomainSeparator, FieldToFieldCodec, FieldUnit, Hierarchy, Interaction,
    InteractionPattern, Kind, Length, ProverState,
    TranscriptError as DriverError, VerifierState,
};
use p3_challenger::{CanObserve, CanSample};
use p3_field::PrimeCharacteristicRing;
use p3_keccak::Keccak256Hash;
use p3_symmetric::{CryptographicHasher, Hash};

type TestResult = Result<(), Box<dyn Error>>;
type Field = BinaryField128;
type Codec = FieldToFieldCodec<Field>;

fn initial_observations() -> Vec<u8> {
    let mut bytes = vec![0; 64];
    bytes[0] = 39;
    bytes[16..55].copy_from_slice(b"binary-spartan/fiat-shamir/core-1-s3-v1");
    bytes
}

fn expected_challenges(observations: &[u8]) -> [Field; 3] {
    let first = Keccak256Hash.hash_slice(observations);
    let second = Keccak256Hash.hash_slice(&first);
    [
        Field::from_le_bytes(core::array::from_fn(|i| first[31 - i])),
        Field::from_le_bytes(core::array::from_fn(|i| first[15 - i])),
        Field::from_le_bytes(core::array::from_fn(|i| second[31 - i])),
    ]
}

#[test]
#[expect(clippy::unnecessary_wraps, reason = "Repository tests return Result.")]
fn fresh_state_matches_the_domain_and_reverse_hash_extraction() -> TestResult {
    assert_eq!(
        Keccak256Hash.hash_slice(&[]),
        [
            0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d,
            0xb2, 0xdc, 0xc7, 0x03, 0xc0, 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82,
            0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
        ]
    );
    let expected = expected_challenges(&initial_observations());
    let mut transcript = Transcript::fresh();
    assert_eq!(CanSample::<Field>::sample(&mut transcript), expected[0]);
    assert_eq!(
        CanSample::<Field>::sample_array::<2>(&mut transcript),
        [expected[1], expected[2]]
    );
    assert_eq!(
        CanSample::<Field>::sample_array::<3>(&mut Transcript::fresh()),
        expected
    );
    Ok(())
}

#[test]
fn initialization_projection_matches_the_actual_engine() -> TestResult {
    let observed = initial_observations();
    assert_eq!(Transcript::initial_observation_bytes(), observed.len());
    assert_eq!(Transcript::initial_allocation_bound()?, 224);
    let mut transcript = Transcript::fresh();
    assert_eq!(
        Transcript::initial_allocation_bound()?,
        transcript.allocation_bound(0)?
    );
    assert_eq!(
        CanSample::<Field>::sample_array::<3>(&mut transcript),
        expected_challenges(&observed)
    );
    Ok(())
}

#[test]
fn payload_and_label_boundaries_match_hand_derived_observations() -> TestResult
{
    let payload = [0xa5; 33];
    for (length, frame_length, observed_length) in [
        (0_u8, 13, 32),
        (1, 14, 32),
        (2, 15, 32),
        (3, 16, 32),
        (4, 17, 48),
        (15, 28, 48),
        (16, 29, 48),
        (17, 30, 48),
        (18, 31, 48),
        (19, 32, 48),
        (20, 33, 64),
        (31, 44, 64),
        (32, 45, 64),
        (33, 46, 64),
    ] {
        let mut transcript = Transcript::fresh();
        transcript.append_message(
            &TranscriptLabel::from(b"t".as_slice()),
            &payload[..usize::from(length)],
            usize::from(frame_length),
        )?;
        let mut frame_observations = vec![0; observed_length];
        frame_observations[0] = frame_length;
        frame_observations[16] = 1;
        frame_observations[20] = b't';
        frame_observations[21] = length;
        frame_observations[29..29 + usize::from(length)].fill(0xa5);
        let mut observations = initial_observations();
        observations.extend(frame_observations);
        assert_eq!(
            CanSample::<Field>::sample_array::<3>(&mut transcript),
            expected_challenges(&observations)
        );
    }
    let label = [b'l'; 33];
    for (length, frame_length, observed_length) in [
        (0_u8, 12, 32),
        (1, 13, 32),
        (15, 27, 48),
        (16, 28, 48),
        (17, 29, 48),
        (31, 43, 64),
        (32, 44, 64),
        (33, 45, 64),
    ] {
        let mut transcript = Transcript::fresh();
        transcript.append_message(
            &TranscriptLabel::from(&label[..usize::from(length)]),
            &[],
            usize::from(frame_length),
        )?;
        let mut frame_observations = vec![0; observed_length];
        frame_observations[0] = frame_length;
        frame_observations[16] = length;
        frame_observations[20..20 + usize::from(length)].fill(b'l');
        let mut observations = initial_observations();
        observations.extend(frame_observations);
        assert_eq!(
            CanSample::<Field>::sample_array::<3>(&mut transcript),
            expected_challenges(&observations)
        );
    }
    Ok(())
}

#[test]
fn frame_size_checks_padding_and_overflow() -> TestResult {
    for (payload, frame_bytes, observed_bytes) in
        [(0, 12, 32), (4, 16, 32), (5, 17, 48)]
    {
        let frame = TranscriptFrameSize::new(0, payload)?;
        assert_eq!(frame.frame_bytes(), frame_bytes);
        assert_eq!(frame.observed_bytes()?, observed_bytes);
    }
    assert!(matches!(
        TranscriptFrameSize::new(0, usize::MAX),
        Err(TranscriptError::LengthOverflow)
    ));
    if let Ok(too_long) = usize::try_from(u64::from(u32::MAX) + 1) {
        assert!(matches!(
            TranscriptFrameSize::new(too_long, 0),
            Err(TranscriptError::LabelLength { length }) if length == too_long
        ));
    }
    let frame = TranscriptFrameSize::new(0, usize::MAX - 12)?;
    assert_eq!(frame.frame_bytes(), usize::MAX);
    assert!(matches!(
        frame.observed_bytes(),
        Err(TranscriptError::LengthOverflow)
    ));
    Ok(())
}

#[test]
fn transcript_work_matches_literal_bounds_and_wide_limits() -> TestResult {
    for (bytes, expected) in [(0, 0), (1, 32), (16, 512), (432, 13_824)] {
        assert_eq!(TranscriptWork::observe(bytes)?, expected);
    }
    for (input, expected) in [(0, 576), (32, 2624), (496, 32_320)] {
        assert_eq!(TranscriptWork::draw(input)?, expected);
    }
    let observation_limit = u128::MAX / 32;
    assert_eq!(TranscriptWork::observe(observation_limit)?, u128::MAX - 31);
    assert!(matches!(
        TranscriptWork::observe(observation_limit + 1),
        Err(TranscriptError::WorkOverflow)
    ));
    let draw_limit = (u128::MAX - 512) / 64 - 1;
    assert_eq!(TranscriptWork::draw(draw_limit)?, u128::MAX - 63);
    for input in [draw_limit + 1, u128::MAX - 1, u128::MAX] {
        assert!(matches!(
            TranscriptWork::draw(input),
            Err(TranscriptError::WorkOverflow)
        ));
    }
    Ok(())
}

#[test]
fn framing_distinguishes_empty_absent_and_prefix_related_messages() -> TestResult
{
    let cases: [(&[u8], &[u8], [u8; 32]); 5] = [
        (
            b"",
            b"",
            [
                12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
        ),
        (
            b"a",
            b"bc",
            [
                15, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0,
                b'a', 2, 0, 0, 0, 0, 0, 0, 0, b'b', b'c', 0,
            ],
        ),
        (
            b"ab",
            b"c",
            [
                15, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0,
                b'a', b'b', 1, 0, 0, 0, 0, 0, 0, 0, b'c', 0,
            ],
        ),
        (
            b"a",
            b"",
            [
                13, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0,
                b'a', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
        ),
        (
            b"a\0",
            b"",
            [
                14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0,
                b'a', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
        ),
    ];
    let absent = CanSample::<Field>::sample(&mut Transcript::fresh());
    let mut challenges = Vec::new();
    for (label, payload, frame_observations) in cases {
        let mut transcript = Transcript::fresh();
        transcript.append_message(
            &TranscriptLabel::from(label),
            payload,
            15,
        )?;
        let mut observations = initial_observations();
        observations.extend(frame_observations);
        let actual = CanSample::<Field>::sample_array::<3>(&mut transcript);
        assert_eq!(actual, expected_challenges(&observations));
        assert_ne!(actual[0], absent);
        challenges.push(actual[0]);
    }
    assert_ne!(challenges[1], challenges[2]);
    assert_ne!(challenges[3], challenges[4]);
    Ok(())
}

#[test]
#[expect(clippy::unnecessary_wraps, reason = "Repository tests return Result.")]
fn fields_and_digests_preserve_their_distinct_observation_paths() -> TestResult
{
    let digest =
        core::array::from_fn::<_, 32, _>(|i| [0x12, 0x34, 0x56, 0x78][i % 4]);
    for bytes in [
        [0; 16],
        [0xff; 16],
        [
            0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0xef, 0xcd, 0xab,
            0x89, 0x67, 0x45, 0x23, 0x81,
        ],
    ] {
        let mut transcript = Transcript::fresh();
        transcript.observe(Field::from_le_bytes(bytes));
        transcript.observe(Hash::<Field, u8, 32>::from(digest));
        let mut observations = initial_observations();
        observations.extend(bytes);
        observations.extend(digest);
        assert_eq!(
            CanSample::<Field>::sample_array::<3>(&mut transcript),
            expected_challenges(&observations)
        );
    }
    Ok(())
}

#[test]
fn a_framed_observation_invalidates_partial_output() -> TestResult {
    let mut transcript = Transcript::fresh();
    let first_digest = Keccak256Hash.hash_slice(&initial_observations());
    assert_eq!(
        CanSample::<Field>::sample(&mut transcript),
        expected_challenges(&initial_observations())[0]
    );
    transcript.append_message(
        &TranscriptLabel::from(b"".as_slice()),
        &[],
        12,
    )?;
    let mut observations = first_digest.to_vec();
    observations.extend([
        12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0,
    ]);
    assert_eq!(
        CanSample::<Field>::sample_array::<3>(&mut transcript),
        expected_challenges(&observations)
    );
    Ok(())
}

#[test]
fn frame_limit_failure_leaves_buffered_output_unchanged() -> TestResult {
    let mut transcript = Transcript::fresh();
    let expected = expected_challenges(&initial_observations());
    assert_eq!(CanSample::<Field>::sample(&mut transcript), expected[0]);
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
    assert!(matches!(
        transcript.append_message(
            &TranscriptLabel::from(b"".as_slice()),
            &[],
            11
        ),
        Err(TranscriptError::FrameLimit {
            length: 12,
            limit: 11
        })
    ));
    assert_eq!(
        CanSample::<Field>::sample_array::<2>(&mut transcript),
        [expected[1], expected[2]]
    );
    transcript.append_message(
        &TranscriptLabel::from(b"a".as_slice()),
        &[2],
        14,
    )?;
    let first_digest = Keccak256Hash.hash_slice(&initial_observations());
    let mut observations = Keccak256Hash.hash_slice(&first_digest).to_vec();
    observations.extend([
        14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, b'a', 1,
        0, 0, 0, 0, 0, 0, 0, 2, 0, 0,
    ]);
    assert_eq!(
        CanSample::<Field>::sample_array::<3>(&mut transcript),
        expected_challenges(&observations)
    );
    Ok(())
}

fn driver_domain() -> Result<DomainSeparator<FieldUnit<Field>>, DriverError> {
    let pattern = InteractionPattern::new(vec![
        Interaction::algebra::<Field, Field>(
            Hierarchy::Atomic,
            Kind::Message,
            "message",
            Length::Scalar,
        ),
        Interaction::algebra::<Field, Field>(
            Hierarchy::Atomic,
            Kind::Challenge,
            "challenge",
            Length::Scalar,
        ),
    ])?;
    Ok(DomainSeparator::new(1, b"core-s3-contract", pattern))
}

#[test]
fn real_p3_drivers_borrow_and_advance_the_original_state() -> TestResult {
    let domain = driver_domain()?;
    let value = Field::from_repr(0x8123_4567_89ab_cdef_fedc_ba98_7654_3210);
    let mut prover_transcript = Transcript::fresh();
    let mut prover = ProverState::new(&mut prover_transcript, &domain);
    assert_eq!(
        prover
            .add_scalar::<Field, Codec>("message", &value)
            .into_inner(),
        value
    );
    let challenge = prover
        .challenge_scalar::<Field, Codec>("challenge")
        .into_inner();
    let proof = prover.finalize();
    assert_eq!(proof, value.to_repr().to_be_bytes());
    let mut driver_observations = [0; 128];
    driver_observations[0] = 101;
    driver_observations[16] = 1;
    driver_observations[17..33].copy_from_slice(b"core-s3-contract");
    driver_observations[79] = 16;
    driver_observations[80..112]
        .copy_from_slice(&domain.pattern().pattern_hash());
    driver_observations[116] = 0x80;
    let mut observations = initial_observations();
    observations.extend(driver_observations);
    observations.extend(value.to_repr().to_le_bytes());
    let expected = expected_challenges(&observations);
    assert_eq!(challenge, expected[0]);
    let mut verifier_transcript = Transcript::fresh();
    let mut verifier =
        VerifierState::new(&mut verifier_transcript, &domain, &proof);
    assert_eq!(
        verifier
            .next_scalar::<Field, Codec>("message")?
            .into_inner(),
        value
    );
    assert_eq!(
        verifier
            .challenge_scalar::<Field, Codec>("challenge")
            .into_inner(),
        challenge
    );
    verifier.finalize()?;
    let continued =
        CanSample::<Field>::sample_array::<3>(&mut prover_transcript);
    assert_eq!(continued[..2], expected[1..]);
    assert_eq!(
        continued,
        CanSample::<Field>::sample_array::<3>(&mut verifier_transcript)
    );
    assert_ne!(continued, expected_challenges(&initial_observations()));
    Ok(())
}

#[test]
fn real_p3_driver_rejects_truncated_and_trailing_wire_bytes() -> TestResult {
    let domain = driver_domain()?;
    for length in [0, 15] {
        let proof = [0; 16];
        let mut transcript = Transcript::fresh();
        let mut verifier =
            VerifierState::new(&mut transcript, &domain, &proof[..length]);
        assert!(matches!(
            verifier.next_scalar::<Field, Codec>("message"),
            Err(DriverError::BadProofShape { .. })
        ));
    }
    let mut transcript = Transcript::fresh();
    let mut verifier = VerifierState::new(&mut transcript, &domain, &[0; 17]);
    assert_eq!(
        verifier
            .next_scalar::<Field, Codec>("message")?
            .into_inner(),
        Field::ZERO
    );
    let challenge = verifier.challenge_scalar::<Field, Codec>("challenge");
    assert!(matches!(
        verifier.finalize(),
        Err(DriverError::BadProofShape { .. })
    ));
    let mut accepted_transcript = Transcript::fresh();
    let mut accepted =
        VerifierState::new(&mut accepted_transcript, &domain, &[0; 16]);
    assert_eq!(
        accepted
            .next_scalar::<Field, Codec>("message")?
            .into_inner(),
        Field::ZERO
    );
    assert_eq!(
        accepted.challenge_scalar::<Field, Codec>("challenge"),
        challenge
    );
    accepted.finalize()?;
    Ok(())
}

struct ZeroBytes;

impl CanSample<u8> for ZeroBytes {
    fn sample(&mut self) -> u8 {
        0
    }
}

#[test]
#[expect(clippy::unnecessary_wraps, reason = "Repository tests return Result.")]
fn selected_binary_sampler_accepts_a_zero_byte_stream() -> TestResult {
    let mut sampler = BinaryChallenger::<Field, _>::new(ZeroBytes);
    assert_eq!(CanSample::<Field>::sample(&mut sampler), Field::ZERO);
    Ok(())
}

#[test]
fn allocation_queries_preserve_independent_challenge_vectors() -> TestResult {
    let mut transcript = Transcript::fresh();
    for (additional, bound) in [(0, 224), (16, 272), (32, 320), (4096, 12_512)]
    {
        assert_eq!(transcript.allocation_bound(additional)?, bound);
    }
    assert!(matches!(
        transcript.allocation_bound(usize::MAX),
        Err(TranscriptError::AccountingOverflow)
    ));
    assert_eq!(
        CanSample::<Field>::sample_array::<3>(&mut transcript),
        expected_challenges(&initial_observations())
    );
    assert_eq!(transcript.allocation_bound(0)?, 224);
    assert_eq!(transcript.allocation_bound(16)?, 224);
    assert_eq!(transcript.allocation_bound(32)?, 224);
    assert_eq!(transcript.allocation_bound(48)?, 272);
    Ok(())
}

#[test]
fn allocation_bound_keeps_inherited_capacity_after_a_flush() -> TestResult {
    let mut transcript = Transcript::fresh();
    let digest = [0x35; 32];
    let mut observations = initial_observations();
    for _ in 0..256 {
        transcript.observe(Hash::<Field, u8, 32>::from(digest));
        observations.extend(digest);
    }
    let before = transcript.allocation_bound(0)?;
    assert_eq!(before, 24_800);
    assert_eq!(transcript.allocation_bound(32)?, 24_896);
    assert_eq!(
        CanSample::<Field>::sample_array::<3>(&mut transcript),
        expected_challenges(&observations)
    );
    assert_eq!(transcript.allocation_bound(0)?, before);
    assert_eq!(transcript.allocation_bound(32)?, before);
    Ok(())
}
