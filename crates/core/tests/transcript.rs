use std::error::Error;

use b_spartan_core::{
    BinaryField128, TowerBytes, Transcript, TranscriptError,
    TranscriptFrameSize, TranscriptLabel, TranscriptWork,
};
use p3_binary_field::{BinaryChallenger, TowerLevel};
use p3_challenger::fs::{
    DomainSeparator, FieldToFieldCodec, FieldUnit, Hierarchy, Interaction,
    InteractionPattern, Kind, Length, ProverState,
    TranscriptError as DriverError, TranscriptField, VerifierState,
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

fn sample_representations<const N: usize>(
    transcript: &mut Transcript,
) -> [u128; N] {
    CanSample::<Field>::sample_array::<N>(transcript).map(TowerLevel::to_repr)
}

#[test]
#[expect(clippy::unnecessary_wraps, reason = "Repository tests return Result.")]
fn independent_fresh_transcript_vector() -> TestResult {
    assert_eq!(
        sample_representations::<4>(&mut Transcript::fresh()),
        [
            0x51f7_7e06_ce5a_75cd_af70_6d22_1246_bbf8,
            0x460d_ad3d_fa30_a58f_3338_4e77_3f2b_fa07,
            0x8c4d_f75a_eedb_c652_2e9f_5c98_e244_3e31,
            0xfaed_6a3e_3502_91c9_c3be_2c6e_c843_81e5,
        ]
    );
    Ok(())
}

struct FramingVector<'a> {
    label: &'a [u8],
    payload: &'a [u8],
    expected: [u128; 3],
}

#[test]
fn independent_empty_and_prefix_frame_vectors() -> TestResult {
    let vectors = [
        FramingVector {
            label: b"",
            payload: b"",
            expected: [
                0xa52f_7e94_a219_2085_5c4d_2d0c_ad2a_71f3,
                0xaa8d_4dce_3488_57be_b727_a66c_5a99_0898,
                0x4b4a_3a79_c7f0_7df7_0df9_de3b_686d_8a43,
            ],
        },
        FramingVector {
            label: b"Q",
            payload: b"\x00\xff\x01",
            expected: [
                0x71e5_33ce_b398_2565_0c2e_ac6e_3f14_e9c9,
                0xdd23_afc5_6393_0fd3_c1e7_0981_28d7_669a,
                0x9307_2545_9c3f_42cf_682a_2c8b_8042_c55e,
            ],
        },
        FramingVector {
            label: b"a",
            payload: b"bc",
            expected: [
                0xd7cf_1e60_1bb6_e667_2d6e_f14e_16ca_083f,
                0x413f_be84_8720_efdf_4839_8a92_e1bd_2b34,
                0x9508_5ea2_03b4_401d_c0db_3bd2_41b6_8346,
            ],
        },
        FramingVector {
            label: b"ab",
            payload: b"c",
            expected: [
                0x753c_e3fc_d0ae_a6ee_5c13_334c_232f_8118,
                0x6a83_a6b9_27da_f4af_53cd_4bde_5dab_bea6,
                0x7c74_6a8a_b0b7_5ede_aa95_e81a_5168_c04f,
            ],
        },
    ];
    for vector in vectors {
        let mut transcript = Transcript::fresh();
        transcript.append_message(
            &TranscriptLabel::from(vector.label),
            vector.payload,
            16,
        )?;
        assert_eq!(
            sample_representations::<3>(&mut transcript),
            vector.expected
        );
    }
    Ok(())
}

#[test]
fn independent_frame_chunk_boundary_vectors() -> TestResult {
    let payload = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
        20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34,
    ];
    for (length, expected) in [
        (
            0,
            [
                0x4f1d_65e6_a316_9498_d5ee_a15d_f521_8877,
                0x1bca_4a98_a747_7c7e_3556_ed5d_443b_bba6,
                0x0757_9846_8b23_4a8c_e323_7933_06f6_83f2,
            ],
        ),
        (
            2,
            [
                0x87cf_1f36_3caf_f842_ff43_7211_ccfd_aec6,
                0xec2c_bf81_88ee_083d_f761_b535_ab0a_8bf6,
                0xd2d8_cdf9_e03f_876f_aef0_7d60_d828_9fab,
            ],
        ),
        (
            3,
            [
                0xb410_3266_8957_5ba0_21f2_1c68_85e3_811b,
                0x8535_8857_28ef_3ace_872b_086d_8127_8733,
                0xf5c9_80bf_971a_edd5_bbe6_16c9_195c_f4f9,
            ],
        ),
        (
            4,
            [
                0x0407_3cb4_a147_5d8c_81cb_8436_35e8_e1aa,
                0x0fe1_d06d_2fb7_2fde_db5a_6b62_ab32_c8a5,
                0xacd6_1995_ab4e_2ffc_5e5d_351b_ca59_dd14,
            ],
        ),
        (
            18,
            [
                0xa5f0_dd6f_af68_9c4f_2106_9615_d791_e14f,
                0x23e1_b207_d5cd_b09e_d3e4_d489_c24d_fb20,
                0x8900_d347_7ae4_64c8_f9c1_4a0f_c46c_8020,
            ],
        ),
        (
            19,
            [
                0x1b57_093d_a0dd_c047_37c0_9240_a59e_499f,
                0x2b99_14ae_92b4_43ed_a860_9bc5_fbe9_973e,
                0x5a52_fee8_1546_97f8_be50_bc81_0dc8_d10a,
            ],
        ),
        (
            20,
            [
                0xa753_c94d_816f_7820_eb5d_c763_9683_3791,
                0xdcc7_2be4_dd35_8606_ebb6_16ff_5537_1111,
                0x8dc7_5648_27ca_ed79_8384_5c6b_9c49_2afa,
            ],
        ),
        (
            35,
            [
                0xdc26_b975_a138_5a81_920e_f4f1_1bd2_e746,
                0xd06b_59a3_87d2_8a30_62a6_5412_1fcf_a8eb,
                0x4965_950d_1728_d068_2dd4_bc0d_ee8b_79c9,
            ],
        ),
    ] {
        let mut transcript = Transcript::fresh();
        transcript.append_message(
            &TranscriptLabel::from(b"q".as_slice()),
            &payload[..length],
            48,
        )?;
        assert_eq!(sample_representations::<3>(&mut transcript), expected);
    }
    Ok(())
}

#[test]
fn independent_field_and_digest_vectors() -> TestResult {
    let field_bytes = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    let field = Field::from(TowerBytes::from(field_bytes));
    assert_eq!(<[u8; 16]>::from(TowerBytes::from(field)), field_bytes);
    let mut typed = Vec::new();
    typed.try_reserve_exact(16)?;
    Field::encode(&field, &mut typed);
    assert_eq!(
        typed,
        [15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0]
    );
    let mut transcript = Transcript::fresh();
    transcript.observe(field);
    assert_eq!(
        sample_representations::<3>(&mut transcript),
        [
            0x0b15_44e9_53b7_cc9a_1253_fd76_5e18_7628,
            0xa3d7_6792_412b_eab0_d41f_6293_05cc_0152,
            0xcd07_8ea3_bb5a_2843_70c6_2f80_ef61_79a8,
        ]
    );
    let digest = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
        20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
    ];
    let mut transcript = Transcript::fresh();
    transcript.observe(Hash::<Field, u8, 32>::from(digest));
    assert_eq!(
        sample_representations::<3>(&mut transcript),
        [
            0x564d_fa9b_0033_cbe7_09af_8d32_7f9d_9981,
            0x0206_a1b9_678c_af33_b7b8_8b66_68f8_1f3f,
            0x7507_b3f5_93ad_f108_3251_5c7a_e07a_6521,
        ]
    );
    Ok(())
}

#[test]
fn independent_mixed_observations_invalidate_cached_output() -> TestResult {
    let mut transcript = Transcript::fresh();
    assert_eq!(
        sample_representations::<1>(&mut transcript),
        [0x51f7_7e06_ce5a_75cd_af70_6d22_1246_bbf8,]
    );
    transcript.observe(Field::from(TowerBytes::from([
        16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
    ])));
    assert_eq!(
        sample_representations::<2>(&mut transcript),
        [
            0x0e40_7f04_8c68_5374_8602_c9c2_0802_bda9,
            0xde6e_9e6a_5cf1_746f_76a8_2176_cc57_b05a,
        ]
    );
    transcript.observe(Hash::<Field, u8, 32>::from([
        128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141,
        142, 143, 144, 145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 155,
        156, 157, 158, 159,
    ]));
    assert_eq!(
        sample_representations::<1>(&mut transcript),
        [0xf801_a7ca_1ec3_b44b_431c_3906_7ea3_4158,]
    );
    transcript.append_message(
        &TranscriptLabel::from(b"Q".as_slice()),
        &[0, 255, 1],
        16,
    )?;
    assert_eq!(
        sample_representations::<3>(&mut transcript),
        [
            0x4031_ad55_ebc0_6a8a_2cc9_477b_b166_4a66,
            0x1af5_9cd8_bb36_84de_6cc4_3ef2_3358_0ad9,
            0xbc19_0264_e39b_5f07_aa6c_cb7a_c553_938a,
        ]
    );
    Ok(())
}
