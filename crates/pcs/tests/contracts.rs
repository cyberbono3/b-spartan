mod support;

use b_spartan_core::{
    BinaryField128, CodecBudget, CodecError, CodecLimits, CodecReader,
    CodecResource, CodecWriter, Transcript, TranscriptLabel,
};
use b_spartan_pcs::{
    AdmissionError, CallerMemory, CandidateGeometry, CommitmentError,
    CommitmentQuantity, CommitmentRoot, GeometryQuantity, OpeningCodecError,
    OpeningError, OpeningHeaderField, OpeningProof, ParameterError,
    PcsTranscriptError, component,
};
use p3_challenger::CanSample;

use support::{
    ONE_ROOT, TestResult, ZERO_ROOT, budget, claim, decode, field, limits,
    request, scalar_bytes, scalar_root,
};

#[test]
fn codec_work_limits_cover_the_executed_operation_with_inherited_transcript()
-> TestResult {
    let mut limits = limits();
    let geometry = CandidateGeometry::new(1, &limits.commitment.geometry)?;
    let claim = claim(&[], 0)?;
    let bytes = scalar_bytes(0);
    let proof = decode(
        &bytes,
        &request(&geometry, &claim, &limits),
        &Transcript::fresh(),
        &mut budget(),
    )?;
    let mut transcript = Transcript::fresh();
    transcript.append_message(
        &TranscriptLabel::from(b"pcs-codec-work".as_slice()),
        &[7; 1024],
        1050,
    )?;
    limits.commitment.max_work_units = 480;
    let request = request(&geometry, &claim, &limits);
    let mut shared = budget();
    assert_eq!(
        component::encoded_len(&proof, &request, &transcript, &mut shared)?,
        32
    );
    let mut output = [0; 32];
    let mut writer = CodecWriter::new(&mut output, &mut shared);
    component::encode_into(&proof, &request, &transcript, &mut writer)?;
    writer.finish()?;
    assert_eq!(output, bytes);
    let mut fresh_budget = budget();
    let mut reader = CodecReader::new(&bytes, &mut fresh_budget);
    assert!(matches!(
        component::decode_from(&mut reader, &request, &transcript),
        Err(OpeningCodecError::Opening(OpeningError::Commitment(
            CommitmentError::LimitExceeded {
                quantity: CommitmentQuantity::WorkUnits,
                limit: 480,
                ..
            }
        )))
    ));
    assert_eq!(reader.read_bytes(32)?, bytes);
    reader.finish()?;
    Ok(())
}

#[test]
fn scalar_roots_and_canonical_bytes_verify_through_the_dependency() -> TestResult
{
    let limits = limits();
    let geometry = CandidateGeometry::new(1, &limits.commitment.geometry)?;
    for (value, root) in [(0_u128, ZERO_ROOT), (1, ONE_ROOT)] {
        assert_eq!(scalar_root(value.to_le_bytes()), root);
        let claim = claim(&[], value)?;
        let mut request = request(&geometry, &claim, &limits);
        request.root = CommitmentRoot::from(root);
        let bytes = scalar_bytes(value);
        let mut transcript = Transcript::fresh();
        let mut budget = budget();
        let proof = decode(&bytes, &request, &transcript, &mut budget)?;
        assert_eq!(
            component::encoded_len(&proof, &request, &transcript, &mut budget)?,
            32
        );
        let mut encoded = [0; 32];
        let mut writer = CodecWriter::new(&mut encoded, &mut budget);
        component::encode_into(&proof, &request, &transcript, &mut writer)?;
        writer.finish()?;
        assert_eq!(encoded, bytes);
        component::verify(&proof, &request, &mut transcript, &mut budget)?;
    }
    Ok(())
}

#[test]
fn two_element_direct_opening_accepts_a_non_boolean_point() -> TestResult {
    let limits = limits();
    let geometry = CandidateGeometry::new(2, &limits.commitment.geometry)?;
    let point = [field(2)];
    let claim = claim(&point, 3)?;
    let mut request = request(&geometry, &claim, &limits);
    let mut children = [0; 64];
    children[..32].copy_from_slice(&ONE_ROOT);
    children[32..].copy_from_slice(&ONE_ROOT);
    request.root = CommitmentRoot::from(*blake3::hash(&children).as_bytes());
    let mut bytes = [0; 48];
    bytes[0] = 1;
    bytes[4] = 1;
    bytes[16] = 1;
    let mut transcript = Transcript::fresh();
    let mut budget = budget();
    let proof = decode(&bytes, &request, &transcript, &mut budget)?;
    assert_eq!(
        component::encoded_len(&proof, &request, &transcript, &mut budget)?,
        48
    );
    let mut output = [0; 48];
    let mut writer = CodecWriter::new(&mut output, &mut budget);
    component::encode_into(&proof, &request, &transcript, &mut writer)?;
    writer.finish()?;
    assert_eq!(output, bytes);
    component::verify(&proof, &request, &mut transcript, &mut budget)?;
    Ok(())
}

#[test]
fn direct_boundary_table_uses_all_256_revealed_fields() -> TestResult {
    let limits = limits();
    let geometry = CandidateGeometry::new(256, &limits.commitment.geometry)?;
    let point = [field(u128::MAX); 8];
    let claim = claim(&point, 0)?;
    let mut request = request(&geometry, &claim, &limits);
    let mut root = ZERO_ROOT;
    for _ in 0..8 {
        let mut children = [0; 64];
        children[..32].copy_from_slice(&root);
        children[32..].copy_from_slice(&root);
        root = *blake3::hash(&children).as_bytes();
    }
    request.root = CommitmentRoot::from(root);
    let mut bytes = [0; 4112];
    bytes[0] = 1;
    bytes[4] = 1;
    let mut transcript = Transcript::fresh();
    let mut budget = budget();
    let proof = decode(&bytes, &request, &transcript, &mut budget)?;
    assert_eq!(
        component::encoded_len(&proof, &request, &transcript, &mut budget)?,
        4112
    );
    let mut output = [0; 4112];
    let mut writer = CodecWriter::new(&mut output, &mut budget);
    component::encode_into(&proof, &request, &transcript, &mut writer)?;
    writer.finish()?;
    assert_eq!(output, bytes);
    component::verify(&proof, &request, &mut transcript, &mut budget)?;
    Ok(())
}

#[test]
fn every_tower_basis_bit_and_full_width_patterns_roundtrip() -> TestResult {
    let limits = limits();
    let geometry = CandidateGeometry::new(1, &limits.commitment.geometry)?;
    let patterns = (0..128).map(|bit| 1_u128 << bit).chain([
        0,
        u128::MAX,
        0x0123_4567_89ab_cdef_fedc_ba98_7654_3210,
        0x8000_0000_0000_0001_8877_6655_4433_2211,
    ]);
    for value in patterns {
        let claim = claim(&[], value)?;
        let request = request(&geometry, &claim, &limits);
        let transcript = Transcript::fresh();
        let mut budget = budget();
        let input = scalar_bytes(value);
        let proof = decode(&input, &request, &transcript, &mut budget)?;
        let mut output = [0; 32];
        let mut writer = CodecWriter::new(&mut output, &mut budget);
        component::encode_into(&proof, &request, &transcript, &mut writer)?;
        writer.finish()?;
        assert_eq!(output, input);
    }
    Ok(())
}

#[test]
fn header_words_reject_unknown_and_mismatched_values() -> TestResult {
    let limits = limits();
    let geometry = CandidateGeometry::new(1, &limits.commitment.geometry)?;
    let claim = claim(&[], 0)?;
    let request = request(&geometry, &claim, &limits);
    for (offset, field, expected, actual) in [
        (0, OpeningHeaderField::Revision, 1, 0_u32),
        (0, OpeningHeaderField::Revision, 1, 2),
        (4, OpeningHeaderField::Profile, 1, 0),
        (4, OpeningHeaderField::Profile, 1, u32::MAX),
        (8, OpeningHeaderField::Branch, 0, 1),
        (8, OpeningHeaderField::Branch, 0, 2),
        (8, OpeningHeaderField::Branch, 0, 3),
        (12, OpeningHeaderField::Flags, 0, 1),
    ] {
        let mut bytes = scalar_bytes(0);
        bytes[offset..offset + 4].copy_from_slice(&actual.to_le_bytes());
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 32,
            allocation: 0,
            work: 1024,
        });
        let transcript = Transcript::fresh();
        assert!(matches!(
            decode(&bytes, &request, &transcript, &mut budget),
            Err(OpeningCodecError::Header {
                field: observed, expected: wanted, actual: received,
            }) if observed == field && wanted == expected && received == actual
        ));
    }
    Ok(())
}

#[test]
fn every_scalar_prefix_rejects_before_materialization() -> TestResult {
    let limits = limits();
    let geometry = CandidateGeometry::new(1, &limits.commitment.geometry)?;
    let claim = claim(&[], 0)?;
    let request = request(&geometry, &claim, &limits);
    let bytes = scalar_bytes(0);
    for cut in 0..bytes.len() {
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 32,
            allocation: 0,
            work: 1024,
        });
        assert!(matches!(
            decode(&bytes[..cut], &request, &Transcript::fresh(), &mut budget),
            Err(OpeningCodecError::Codec(CodecError::Truncated { .. }))
        ));
    }
    Ok(())
}

#[test]
fn nested_decoder_leaves_suffix_for_the_outer_owner() -> TestResult {
    let limits = limits();
    let geometry = CandidateGeometry::new(1, &limits.commitment.geometry)?;
    let claim = claim(&[], 0)?;
    let request = request(&geometry, &claim, &limits);
    let mut bytes = [0; 36];
    bytes[..32].copy_from_slice(&scalar_bytes(0));
    bytes[32..].copy_from_slice(&0x1234_5678_u32.to_le_bytes());
    let mut budget = budget();
    let mut reader = CodecReader::new(&bytes, &mut budget);
    let proof =
        component::decode_from(&mut reader, &request, &Transcript::fresh())?;
    assert_eq!(reader.read_u32()?, 0x1234_5678);
    reader.finish()?;
    component::verify(&proof, &request, &mut Transcript::fresh(), &mut budget)?;
    Ok(())
}

#[test]
fn enclosing_eof_failure_poisoning_reaches_verification() -> TestResult {
    let limits = limits();
    let geometry = CandidateGeometry::new(1, &limits.commitment.geometry)?;
    let claim = claim(&[], 0)?;
    let request = request(&geometry, &claim, &limits);
    let mut bytes = [0; 33];
    bytes[..32].copy_from_slice(&scalar_bytes(0));
    let mut budget = budget();
    let mut reader = CodecReader::new(&bytes, &mut budget);
    let proof =
        component::decode_from(&mut reader, &request, &Transcript::fresh())?;
    assert!(matches!(
        reader.finish(),
        Err(CodecError::TrailingBytes { remaining: 1 })
    ));
    assert!(matches!(
        component::verify(
            &proof,
            &request,
            &mut Transcript::fresh(),
            &mut budget
        ),
        Err(OpeningError::Codec(CodecError::Failed))
    ));
    Ok(())
}

#[test]
fn decoded_proof_cannot_reset_exhausted_work_for_verification() -> TestResult {
    let limits = limits();
    let geometry = CandidateGeometry::new(1, &limits.commitment.geometry)?;
    let claim = claim(&[], 0)?;
    let request = request(&geometry, &claim, &limits);
    let mut budget = CodecBudget::new(CodecLimits {
        bytes: 32,
        allocation: 16,
        work: 481,
    });
    let proof = decode(
        &scalar_bytes(0),
        &request,
        &Transcript::fresh(),
        &mut budget,
    )?;
    assert!(matches!(
        component::verify(
            &proof,
            &request,
            &mut Transcript::fresh(),
            &mut budget
        ),
        Err(OpeningError::Codec(CodecError::ResourceLimit {
            resource: CodecResource::Work,
            requested: 256,
            remaining: 0,
        }))
    ));
    assert!(matches!(
        budget.charge(CodecResource::Work, 0),
        Err(CodecError::Failed)
    ));
    Ok(())
}

#[test]
fn nested_components_share_allocation_and_retained_ceilings() -> TestResult {
    let mut first_limits = limits();
    first_limits.commitment.max_retained_bytes = 1024;
    let second_limits = limits();
    let geometry =
        CandidateGeometry::new(1, &first_limits.commitment.geometry)?;
    let claim = claim(&[], 0)?;
    let first_request = request(&geometry, &claim, &first_limits);
    let mut second_request = request(&geometry, &claim, &second_limits);
    second_request.caller_memory.live_bytes += 1024;
    second_request.caller_memory.retained_bytes = 1024;
    let mut bytes = [0; 64];
    bytes[..32].copy_from_slice(&scalar_bytes(0));
    bytes[32..].copy_from_slice(&scalar_bytes(0));
    let mut budget = CodecBudget::new(CodecLimits {
        bytes: 64,
        allocation: 32,
        work: 962,
    });
    let transcript = Transcript::fresh();
    let mut reader = CodecReader::new(&bytes, &mut budget);
    let _first =
        component::decode_from(&mut reader, &first_request, &transcript)?;
    let _second =
        component::decode_from(&mut reader, &second_request, &transcript)?;
    reader.finish()?;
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
fn individually_fitting_components_exhaust_the_shared_allocation() -> TestResult
{
    let mut first_limits = limits();
    first_limits.commitment.max_retained_bytes = 1024;
    let second_limits = limits();
    let geometry =
        CandidateGeometry::new(1, &first_limits.commitment.geometry)?;
    let claim = claim(&[], 0)?;
    let first_request = request(&geometry, &claim, &first_limits);
    let mut second_request = request(&geometry, &claim, &second_limits);
    second_request.caller_memory.live_bytes += 1024;
    second_request.caller_memory.retained_bytes = 1024;
    let mut bytes = [0; 64];
    bytes[..32].copy_from_slice(&scalar_bytes(0));
    bytes[32..].copy_from_slice(&scalar_bytes(0));
    let mut budget = CodecBudget::new(CodecLimits {
        bytes: 64,
        allocation: 31,
        work: 962,
    });
    let transcript = Transcript::fresh();
    let mut reader = CodecReader::new(&bytes, &mut budget);
    let _first =
        component::decode_from(&mut reader, &first_request, &transcript)?;
    assert!(matches!(
        component::decode_from(&mut reader, &second_request, &transcript),
        Err(OpeningCodecError::Codec(CodecError::ResourceLimit {
            resource: CodecResource::Allocation,
            requested: 16,
            remaining: 15,
        }))
    ));
    assert!(matches!(reader.finish(), Err(CodecError::Failed)));
    Ok(())
}

#[test]
fn geometry_created_under_looser_caps_is_rechecked_before_bytes() -> TestResult
{
    let old = limits();
    let geometry = CandidateGeometry::new(1, &old.commitment.geometry)?;
    let mut tightened = limits();
    tightened.commitment.geometry.max_packed_elements = 0;
    let claim = claim(&[], 0)?;
    let request = request(&geometry, &claim, &tightened);
    let bytes = scalar_bytes(0);
    let mut budget = budget();
    let mut reader = CodecReader::new(&bytes, &mut budget);
    assert!(matches!(
        component::decode_from(&mut reader, &request, &Transcript::fresh()),
        Err(OpeningCodecError::Opening(OpeningError::Parameters(
            ParameterError::LimitExceeded {
                quantity: GeometryQuantity::PackedElements,
                actual: 1,
                limit: 0,
            }
        )))
    ));
    assert_eq!(reader.read_bytes(32)?, bytes);
    reader.finish()?;
    Ok(())
}

#[test]
fn a_valid_claim_for_a_different_dimension_rejects_before_bytes() -> TestResult
{
    let limits = limits();
    let geometry = CandidateGeometry::new(1, &limits.commitment.geometry)?;
    let point = [field(0)];
    let claim = claim(&point, 0)?;
    let request = request(&geometry, &claim, &limits);
    let bytes = scalar_bytes(0);
    let mut budget = budget();
    let mut reader = CodecReader::new(&bytes, &mut budget);
    assert!(matches!(
        component::decode_from(&mut reader, &request, &Transcript::fresh()),
        Err(OpeningCodecError::Opening(OpeningError::PointLength {
            expected: 0,
            actual: 1
        }))
    ));
    assert_eq!(reader.read_bytes(32)?, bytes);
    reader.finish()?;
    Ok(())
}

#[test]
fn current_peak_and_retained_caps_precede_payload_reading() -> TestResult {
    for quantity in [
        CommitmentQuantity::PeakBytes,
        CommitmentQuantity::RetainedBytes,
    ] {
        let mut limits = limits();
        let geometry = CandidateGeometry::new(1, &limits.commitment.geometry)?;
        match quantity {
            CommitmentQuantity::PeakBytes => {
                limits.commitment.max_peak_bytes = 1;
            }
            CommitmentQuantity::RetainedBytes => {
                limits.commitment.max_retained_bytes = 1;
            }
            CommitmentQuantity::WorkUnits => {
                return Err("unexpected test quantity".into());
            }
        }
        let claim = claim(&[], 0)?;
        let request = request(&geometry, &claim, &limits);
        let bytes = scalar_bytes(0);
        let mut budget = budget();
        let mut reader = CodecReader::new(&bytes, &mut budget);
        assert!(matches!(
            component::decode_from(&mut reader, &request, &Transcript::fresh()),
            Err(OpeningCodecError::Opening(OpeningError::Commitment(
                CommitmentError::LimitExceeded { quantity: observed, actual, limit: 1 }
            ))) if observed == quantity && actual > 1
        ));
        assert_eq!(reader.read_bytes(32)?, bytes);
        reader.finish()?;
    }
    Ok(())
}

#[test]
fn caller_buffer_and_retained_metadata_cannot_understate_known_storage()
-> TestResult {
    let limits = limits();
    let geometry = CandidateGeometry::new(1, &limits.commitment.geometry)?;
    let claim = claim(&[], 0)?;
    let mut request = request(&geometry, &claim, &limits);
    request.caller_memory = CallerMemory {
        live_bytes: 31,
        retained_bytes: 0,
    };
    assert!(matches!(
        decode(
            &scalar_bytes(0),
            &request,
            &Transcript::fresh(),
            &mut budget()
        ),
        Err(OpeningCodecError::CallerBuffer {
            required: 32,
            reported: 31
        })
    ));
    request.caller_memory.retained_bytes = 32;
    assert!(matches!(
        decode(
            &scalar_bytes(0),
            &request,
            &Transcript::fresh(),
            &mut budget()
        ),
        Err(OpeningCodecError::Opening(OpeningError::Commitment(
            CommitmentError::CallerMemory {
                live_bytes: 31,
                retained_bytes: 32
            }
        )))
    ));
    Ok(())
}

#[test]
fn readonly_transcript_buffer_limit_is_checked_before_bytes() -> TestResult {
    let mut limits = limits();
    let geometry = CandidateGeometry::new(1, &limits.commitment.geometry)?;
    let claim = claim(&[], 0)?;
    let mut transcript = Transcript::fresh();
    let bound = transcript.allocation_bound(8192)?;
    limits.transcript.max_buffer_bytes = bound - 1;
    let request = request(&geometry, &claim, &limits);
    let bytes = scalar_bytes(0);
    let mut budget = budget();
    let mut reader = CodecReader::new(&bytes, &mut budget);
    assert!(matches!(
        component::decode_from(&mut reader, &request, &transcript),
        Err(OpeningCodecError::Opening(OpeningError::Transcript(
            PcsTranscriptError::BufferLimit { required, limit }
        ))) if required == bound && limit == bound - 1
    ));
    assert_eq!(reader.read_bytes(32)?, bytes);
    reader.finish()?;
    assert_eq!(
        CanSample::<BinaryField128>::sample(&mut transcript),
        CanSample::<BinaryField128>::sample(&mut Transcript::fresh())
    );
    Ok(())
}

#[test]
fn inherited_transcript_storage_counts_toward_current_peak() -> TestResult {
    let mut limits = limits();
    limits.commitment.max_peak_bytes = 1 << 18;
    let geometry = CandidateGeometry::new(1, &limits.commitment.geometry)?;
    let claim = claim(&[], 0)?;
    let request = request(&geometry, &claim, &limits);
    let bytes = scalar_bytes(0);
    let fresh_proof =
        decode(&bytes, &request, &Transcript::fresh(), &mut budget())?;
    drop(fresh_proof);
    let mut transcript = Transcript::fresh();
    let mut inherited = Vec::new();
    inherited.try_reserve_exact(131_072)?;
    inherited.resize(131_072, 0);
    transcript.append_message(
        &TranscriptLabel::from(b"inherited".as_slice()),
        &inherited,
        131_093,
    )?;
    drop(inherited);
    let before = transcript.allocation_bound(0)?;
    let mut budget = budget();
    let mut reader = CodecReader::new(&bytes, &mut budget);
    assert!(matches!(
        component::decode_from(&mut reader, &request, &transcript),
        Err(OpeningCodecError::Opening(OpeningError::Commitment(
            CommitmentError::LimitExceeded {
                quantity: CommitmentQuantity::PeakBytes, actual, limit: 262_144,
            }
        ))) if actual > 262_144
    ));
    assert_eq!(reader.read_bytes(32)?, bytes);
    reader.finish()?;
    assert_eq!(transcript.allocation_bound(0)?, before);
    Ok(())
}

#[test]
fn ordinary_decode_admission_precedes_cursor_and_budget() -> TestResult {
    let limits = limits();
    let geometry = CandidateGeometry::new(1, &limits.commitment.geometry)?;
    let claim = claim(&[], 0)?;
    let request = request(&geometry, &claim, &limits);
    let bytes = scalar_bytes(0);
    let mut budget = CodecBudget::new(CodecLimits {
        bytes: 32,
        allocation: 0,
        work: 32,
    });
    let mut reader = CodecReader::new(&bytes, &mut budget);
    assert!(matches!(
        OpeningProof::decode_from(&mut reader, &request, &Transcript::fresh()),
        Err(OpeningCodecError::Opening(OpeningError::Admission(
            AdmissionError::UnapprovedProfile { .. }
        )))
    ));
    assert_eq!(reader.read_bytes(32)?, bytes);
    reader.finish()?;
    Ok(())
}

#[test]
fn ordinary_typed_operations_keep_component_success_unapproved() -> TestResult {
    let limits = limits();
    let geometry = CandidateGeometry::new(1, &limits.commitment.geometry)?;
    let claim = claim(&[], 0)?;
    let request = request(&geometry, &claim, &limits);
    let mut transcript = Transcript::fresh();
    let proof = decode(&scalar_bytes(0), &request, &transcript, &mut budget())?;
    let mut blocked = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 0,
        work: 0,
    });
    assert!(matches!(
        proof.verify(&request, &mut transcript, &mut blocked),
        Err(OpeningError::Admission(
            AdmissionError::UnapprovedProfile { .. }
        ))
    ));
    assert!(matches!(
        proof.encoded_len(&request, &transcript, &mut blocked),
        Err(OpeningCodecError::Opening(OpeningError::Admission(
            AdmissionError::UnapprovedProfile { .. }
        )))
    ));
    let mut output = [9; 32];
    {
        let mut writer = CodecWriter::new(&mut output, &mut blocked);
        assert!(matches!(
            proof.encode_into(&request, &transcript, &mut writer),
            Err(OpeningCodecError::Opening(OpeningError::Admission(
                AdmissionError::UnapprovedProfile { .. }
            )))
        ));
    }
    assert_eq!(output, [9; 32]);
    blocked.charge(CodecResource::Work, 0)?;
    assert_eq!(
        CanSample::<BinaryField128>::sample(&mut transcript),
        CanSample::<BinaryField128>::sample(&mut Transcript::fresh())
    );
    Ok(())
}
