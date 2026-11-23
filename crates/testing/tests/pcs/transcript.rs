use std::error::Error;

use b_spartan_core::{CodecLimits, PackedClaim};
use p3_multilinear_util::point::PointView;

use super::*;
use crate::CandidateGeometry;
use crate::opening::tests::{limits as opening_limits, shape};

type TestResult = Result<(), Box<dyn Error>>;

impl PcsTranscript<'_> {
    pub(crate) fn resources(&mut self) -> (&Transcript, &mut CodecBudget) {
        (self.core, self.budget)
    }
}

fn limits() -> TranscriptLimits {
    TranscriptLimits {
        max_frame_bytes: 1 << 20,
        max_buffer_bytes: 4 << 20,
        max_draws: 16_384,
    }
}

fn budget() -> CodecBudget {
    CodecBudget::new(CodecLimits {
        bytes: usize::MAX,
        allocation: usize::MAX,
        work: usize::MAX,
    })
}

fn tower(value: u128) -> BinaryField128 {
    TowerBytes::from(value.to_le_bytes()).into()
}

fn query_level() -> LevelGeometry {
    LevelGeometry {
        input_elements: 256,
        row_count: 128,
        row_width: 2,
        fold_variables: 1,
        encoded_rows: 512,
        tree_depth: 9,
        queries: 160,
    }
}

#[test]
fn context_and_direct_observations_match_hand_written_payloads() -> TestResult {
    let opening_limits = opening_limits();
    let geometry =
        CandidateGeometry::new(1, &opening_limits.commitment.geometry)?;
    let shape = shape(0)?;
    let claim = PackedClaim::new(PointView::new(&[]), tower(7), &shape)?;
    let root = CommitmentRoot::from([0x33; 32]);
    let request = OpeningRequest {
        caller_memory: crate::CallerMemory {
            live_bytes: 0,
            retained_bytes: 0,
        },
        wire_version: crate::OpeningWireVersion::V1,
        profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
        geometry: &geometry,
        root,
        claim: &claim,
        limits: &opening_limits,
    };
    let mut core = Transcript::fresh();
    let mut shared = budget();
    let limits = limits();
    let mut transcript = PcsTranscript::new(&mut core, &mut shared, &limits)?;
    transcript.context(&request)?;
    transcript.terminal(&[NativeValue::from(tower(7)).into()])?;
    assert_eq!(transcript.draws, 0);
    assert_eq!(
        transcript.probe.calls,
        [TranscriptCall::Context, TranscriptCall::Terminal]
    );
    let actual = transcript.challenge()?;

    let mut expected = Transcript::fresh();
    let mut payload = b"\x11\0\0\0pcs-s3-opening-v1\x1a\0\0\0binary-spartan/research-v1\x22\0\0\0ligerito-native-gf128-extension-v2\x22\0\0\0row-major/point-msb/pack-lsb128-v1\x18\0\0\0tower128-ghash-native-v1".to_vec();
    for value in [0_u64, 1, 1, 1, 1, 1, 1, 0, 4, 2, 0] {
        payload.extend_from_slice(&value.to_le_bytes());
    }
    payload.extend_from_slice(&[0x33; 32]);
    payload.extend_from_slice(&0_u64.to_le_bytes());
    payload.extend_from_slice(&7_u128.to_le_bytes());
    assert_eq!(payload.len(), 299);
    expected.append_message(
        &TranscriptLabel::from(b"pcs/opening/context".as_slice()),
        &payload,
        330,
    )?;
    let mut terminal = 1_u64.to_le_bytes().to_vec();
    terminal.extend_from_slice(&7_u128.to_le_bytes());
    expected.append_message(
        &TranscriptLabel::from(b"pcs/opening/terminal".as_slice()),
        &terminal,
        56,
    )?;
    assert_eq!(
        actual,
        BinaryElem128::from(NativeValue::from(expected.sample()))
    );
    Ok(())
}

#[test]
fn level_digest_and_fields_use_the_selected_core_paths() -> TestResult {
    let level = query_level();
    let mut core = Transcript::fresh();
    let mut shared = budget();
    let limits = limits();
    let mut transcript = PcsTranscript::new(&mut core, &mut shared, &limits)?;
    transcript.level(1, &level)?;
    transcript.root(CommitmentRoot::from([0x54; 32]))?;
    transcript.field(NativeValue::from(tower(0x89)).into())?;
    let actual = transcript.challenge()?;
    let mut expected = Transcript::fresh();
    let mut payload = Vec::new();
    for value in [1_u64, 256, 128, 2, 1, 512, 9, 160] {
        payload.extend_from_slice(&value.to_le_bytes());
    }
    expected.append_message(
        &TranscriptLabel::from(b"pcs/opening/level".as_slice()),
        &payload,
        93,
    )?;
    expected.observe(Hash::<BinaryField128, u8, 32>::from([0x54; 32]));
    expected.observe(tower(0x89));
    assert_eq!(
        actual,
        BinaryElem128::from(NativeValue::from(expected.sample()))
    );
    assert_eq!(
        transcript.probe.calls,
        [
            TranscriptCall::Level,
            TranscriptCall::Root,
            TranscriptCall::Field,
            TranscriptCall::Challenge
        ]
    );
    Ok(())
}

#[test]
fn query_sampling_masks_tower_bytes_consumes_duplicates_and_sorts() -> TestResult
{
    let mut core = Transcript::fresh();
    let mut shared = budget();
    let limits = limits();
    let mut transcript = PcsTranscript::new(&mut core, &mut shared, &limits)?;
    transcript.probe.script.push_back(tower(159));
    transcript.probe.script.extend(
        (0_u128..160)
            .rev()
            .map(|value| tower(value | (1 << 127) | (1 << 32))),
    );
    assert_eq!(
        transcript.queries(&query_level())?,
        (0..160).collect::<Vec<_>>()
    );
    assert_eq!(transcript.draws, 161);
    assert!(transcript.probe.script.is_empty());
    let actual = transcript.challenge()?;
    let mut expected = Transcript::fresh();
    for _ in 0..161 {
        let _consumed = CanSample::<BinaryField128>::sample(&mut expected);
    }
    assert_eq!(
        actual,
        BinaryElem128::from(NativeValue::from(expected.sample()))
    );
    Ok(())
}

#[test]
fn query_sampling_succeeds_on_last_draw_and_exhausts_without_restart()
-> TestResult {
    let limits = limits();
    let mut core = Transcript::fresh();
    let mut shared = budget();
    let mut transcript = PcsTranscript::new(&mut core, &mut shared, &limits)?;
    transcript
        .probe
        .script
        .extend(std::iter::repeat_n(tower(0), 3937));
    transcript.probe.script.extend((1..160).map(tower));
    assert_eq!(
        transcript.queries(&query_level())?,
        (0..160).collect::<Vec<_>>()
    );
    assert_eq!(transcript.draws, 4096);
    assert!(transcript.probe.script.is_empty());

    let mut core = Transcript::fresh();
    let mut shared = budget();
    let mut transcript = PcsTranscript::new(&mut core, &mut shared, &limits)?;
    transcript
        .probe
        .script
        .extend(std::iter::repeat_n(tower(0), 4097));
    assert!(matches!(
        transcript.queries(&query_level()),
        Err(PcsTranscriptError::QueryExhausted {
            requested: 160,
            found: 1,
            draws: 4096,
        })
    ));
    assert_eq!(transcript.draws, 4096);
    assert_eq!(transcript.probe.script.len(), 1);
    assert_eq!(transcript.probe.calls.len(), 4097);
    Ok(())
}

#[test]
fn invalid_query_domains_fail_before_draws_or_core_changes() -> TestResult {
    let limits = limits();
    for (domain, count) in [
        (0, 160),
        (256, 160),
        (128, 160),
        (511, 160),
        (1 << 23, 160),
        (512, 159),
        (512, 161),
    ] {
        let mut core = Transcript::fresh();
        let mut shared = budget();
        let mut transcript =
            PcsTranscript::new(&mut core, &mut shared, &limits)?;
        let mut level = query_level();
        level.encoded_rows = domain;
        level.queries = count;
        assert!(
            matches!(transcript.queries(&level), Err(PcsTranscriptError::QueryDomain { domain: rejected_domain, queries }) if rejected_domain == domain && queries == count)
        );
        assert_eq!(transcript.draws, 0);
        assert_eq!(transcript.probe.calls, [TranscriptCall::Queries]);
        let mut expected = Transcript::fresh();
        assert_eq!(
            CanSample::<BinaryField128>::sample(&mut core),
            expected.sample()
        );
    }
    Ok(())
}

#[test]
fn caller_draw_and_shared_byte_caps_reject_before_sampling() -> TestResult {
    let mut limits = limits();
    limits.max_draws = 0;
    let mut core = Transcript::fresh();
    let mut shared = budget();
    let mut transcript = PcsTranscript::new(&mut core, &mut shared, &limits)?;
    assert!(matches!(
        transcript.challenge(),
        Err(PcsTranscriptError::DrawLimit {
            requested: 1,
            limit: 0
        })
    ));
    assert_eq!(transcript.draws, 0);
    assert_eq!(transcript.probe.calls, [TranscriptCall::Challenge]);

    limits.max_draws = 1;
    let mut shared = CodecBudget::new(CodecLimits {
        bytes: 15,
        allocation: usize::MAX,
        work: usize::MAX,
    });
    let mut transcript = PcsTranscript::new(&mut core, &mut shared, &limits)?;
    assert!(matches!(
        transcript.challenge(),
        Err(PcsTranscriptError::Budget(CodecError::ResourceLimit {
            resource: CodecResource::Bytes,
            requested: 16,
            remaining: 15
        }))
    ));
    assert_eq!(transcript.draws, 0);
    assert!(matches!(
        transcript.charge(CodecResource::Work, 0),
        Err(PcsTranscriptError::Budget(CodecError::Failed))
    ));
    let mut expected = Transcript::fresh();
    assert_eq!(
        CanSample::<BinaryField128>::sample(&mut core),
        expected.sample()
    );
    Ok(())
}

#[test]
fn shared_work_and_first_output_caps_reject_before_sampling() -> TestResult {
    let limits = limits();
    for (resource, work, allocation, requested, remaining) in [
        (CodecResource::Work, 14_911, usize::MAX, 14_912, 14_911),
        (CodecResource::Allocation, usize::MAX, 31, 32, 31),
    ] {
        let mut core = Transcript::fresh();
        let mut shared = CodecBudget::new(CodecLimits {
            bytes: usize::MAX,
            allocation,
            work,
        });
        let mut transcript =
            PcsTranscript::new(&mut core, &mut shared, &limits)?;
        let input_bound = transcript.hash_input_bound;
        assert!(matches!(
            transcript.challenge(),
            Err(PcsTranscriptError::Budget(CodecError::ResourceLimit {
                resource: actual_resource,
                requested: actual_requested,
                remaining: actual_remaining,
            })) if actual_resource == resource
                && actual_requested == requested
                && actual_remaining == remaining
        ));
        assert_eq!(transcript.draws, 0);
        assert!(!transcript.output_accounted);
        assert_eq!(transcript.hash_input_bound, input_bound);
        assert_eq!(transcript.probe.calls, [TranscriptCall::Challenge]);
        assert!(matches!(
            transcript.charge(CodecResource::Work, 0),
            Err(PcsTranscriptError::Budget(CodecError::Failed))
        ));
        assert_eq!(
            CanSample::<BinaryField128>::sample(&mut core),
            CanSample::<BinaryField128>::sample(&mut Transcript::fresh())
        );
    }
    Ok(())
}

#[test]
fn shared_work_and_growth_caps_reject_before_field_observation() -> TestResult {
    let limits = limits();
    for (resource, work, allocation, requested, remaining) in [
        (CodecResource::Work, 511, usize::MAX, 512, 511),
        (CodecResource::Allocation, usize::MAX, 543, 544, 543),
    ] {
        let mut core = Transcript::fresh();
        let mut shared = CodecBudget::new(CodecLimits {
            bytes: usize::MAX,
            allocation,
            work,
        });
        let mut transcript =
            PcsTranscript::new(&mut core, &mut shared, &limits)?;
        let input_bound = transcript.hash_input_bound;
        assert!(matches!(
            transcript.field(NativeValue::from(tower(9)).into()),
            Err(PcsTranscriptError::Budget(CodecError::ResourceLimit {
                resource: actual_resource,
                requested: actual_requested,
                remaining: actual_remaining,
            })) if actual_resource == resource
                && actual_requested == requested
                && actual_remaining == remaining
        ));
        assert_eq!(transcript.hash_input_bound, input_bound);
        assert_eq!(transcript.probe.calls, [TranscriptCall::Field]);
        assert!(matches!(
            transcript.charge(CodecResource::Work, 0),
            Err(PcsTranscriptError::Budget(CodecError::Failed))
        ));
        assert_eq!(
            CanSample::<BinaryField128>::sample(&mut core),
            CanSample::<BinaryField128>::sample(&mut Transcript::fresh())
        );
    }
    Ok(())
}

#[test]
fn inherited_capacity_and_frame_failures_leave_core_unchanged() -> TestResult {
    let mut limits = limits();
    let mut core = Transcript::fresh();
    let mut expected = Transcript::fresh();
    for _ in 0..128 {
        let digest = Hash::<BinaryField128, u8, 32>::from([0x39; 32]);
        core.observe(digest);
        expected.observe(digest);
    }
    assert_eq!(
        CanSample::<BinaryField128>::sample(&mut core),
        expected.sample()
    );
    let bound = core.allocation_bound(0)?;
    limits.max_buffer_bytes = bound - 1;
    let mut shared = budget();
    assert!(
        matches!(PcsTranscript::new(&mut core, &mut shared, &limits), Err(PcsTranscriptError::BufferLimit { required, limit }) if required == bound && limit == bound - 1)
    );
    limits.max_buffer_bytes = bound;
    limits.max_frame_bytes = 92;
    let mut transcript = PcsTranscript::new(&mut core, &mut shared, &limits)?;
    assert!(matches!(
        transcript.level(0, &query_level()),
        Err(PcsTranscriptError::Core(TranscriptError::FrameLimit {
            length: 93,
            limit: 92
        }))
    ));
    assert_eq!(transcript.probe.calls, [TranscriptCall::Level]);
    assert_eq!(
        CanSample::<BinaryField128>::sample(&mut core),
        expected.sample()
    );
    Ok(())
}

#[test]
fn injected_callbacks_fail_before_their_protected_operation() -> TestResult {
    let limits = limits();
    let mut core = Transcript::fresh();
    let mut shared = budget();
    let mut transcript = PcsTranscript::new(&mut core, &mut shared, &limits)?;
    transcript.probe.failure = Some((TranscriptCall::Challenge, 2));
    let _accepted = transcript.challenge()?;
    assert!(matches!(
        transcript.challenge(),
        Err(PcsTranscriptError::Injected { ordinal: 2 })
    ));
    assert_eq!(transcript.draws, 1);
    assert_eq!(transcript.probe.calls.len(), 2);
    let mut expected = Transcript::fresh();
    let _first = CanSample::<BinaryField128>::sample(&mut expected);
    assert_eq!(
        CanSample::<BinaryField128>::sample(&mut core),
        expected.sample()
    );
    Ok(())
}

#[test]
fn accounting_overflow_is_structured_and_precedes_core_calls() -> TestResult {
    let limits = limits();
    let mut core = Transcript::fresh();
    let mut shared = budget();
    let mut transcript = PcsTranscript::new(&mut core, &mut shared, &limits)?;
    assert!(matches!(
        transcript.buffer_bound(usize::MAX),
        Err(PcsTranscriptError::Core(
            TranscriptError::AccountingOverflow
        ))
    ));
    assert!(matches!(
        transcript.begin_frame(b"x", usize::MAX),
        Err(PcsTranscriptError::SizeOverflow)
    ));
    assert!(matches!(
        context_length(
            &context_identifiers(PcsProfile::LigeritoNativeGf128ExtensionV2),
            usize::MAX,
            0
        ),
        Err(PcsTranscriptError::SizeOverflow)
    ));
    assert!(matches!(
        context_length(
            &context_identifiers(PcsProfile::LigeritoNativeGf128ExtensionV2),
            0,
            usize::MAX
        ),
        Err(PcsTranscriptError::SizeOverflow)
    ));
    transcript.draws = usize::MAX;
    assert!(matches!(
        transcript.challenge(),
        Err(PcsTranscriptError::SizeOverflow)
    ));
    transcript.draws = 0;
    transcript.hash_input_bound = usize::MAX;
    assert!(matches!(
        transcript.challenge(),
        Err(PcsTranscriptError::SizeOverflow)
    ));
    assert!(matches!(
        transcript.field(NativeValue::from(tower(1)).into()),
        Err(PcsTranscriptError::SizeOverflow)
    ));
    let mut expected = Transcript::fresh();
    assert_eq!(
        CanSample::<BinaryField128>::sample(&mut core),
        expected.sample()
    );
    Ok(())
}

#[test]
fn context_sizing_rejects_aggregate_and_identifier_overflow() -> TestResult {
    let identifiers =
        context_identifiers(PcsProfile::LigeritoNativeGf128ExtensionV2);
    assert_eq!(context_length(&identifiers, 1, 0)?, 299);
    for (levels, coordinates) in
        [(usize::MAX / 56, 1), (0, (usize::MAX - 88) / 16)]
    {
        assert!(matches!(
            context_length(&identifiers, levels, coordinates),
            Err(PcsTranscriptError::SizeOverflow)
        ));
    }
    Ok(())
}

#[test]
fn terminal_frame_limit_preserves_state_for_a_valid_retry() -> TestResult {
    let mut limits = limits();
    limits.max_frame_bytes = 55;
    let mut core = Transcript::fresh();
    let mut shared = budget();
    let values = [NativeValue::from(tower(7)).into()];
    let mut transcript = PcsTranscript::new(&mut core, &mut shared, &limits)?;
    assert!(matches!(
        transcript.terminal(&values),
        Err(PcsTranscriptError::Core(TranscriptError::FrameLimit {
            length: 56,
            limit: 55,
        }))
    ));
    assert_eq!(transcript.probe.calls, [TranscriptCall::Terminal]);
    limits.max_frame_bytes = 56;
    let mut transcript = PcsTranscript::new(&mut core, &mut shared, &limits)?;
    transcript.terminal(&values)?;
    let mut payload = 1_u64.to_le_bytes().to_vec();
    payload.extend_from_slice(&7_u128.to_le_bytes());
    let mut expected = Transcript::fresh();
    expected.append_message(
        &TranscriptLabel::from(b"pcs/opening/terminal".as_slice()),
        &payload,
        56,
    )?;
    assert_eq!(
        CanSample::<BinaryField128>::sample(&mut core),
        expected.sample()
    );
    Ok(())
}
