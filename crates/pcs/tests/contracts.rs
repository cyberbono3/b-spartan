mod support;

use b_spartan_core::{
    BinaryField128, CodecBudget, CodecError, CodecLimits, CodecReader,
    CodecResource, CodecWriter, LayoutLimits, OriginalDimensions, PackedClaim,
    PackedShape, TowerBytes, Transcript, TranscriptError, TranscriptLabel,
};
use b_spartan_pcs::{
    AdmissionError, CallerMemory, CandidateGeometry, CommitmentError,
    CommitmentQuantity, CommitmentRoot, GeometryLimits, GeometryQuantity,
    OpeningCodecError, OpeningError, OpeningHeaderField, OpeningLimits,
    OpeningProof, OpeningRequest, OpeningWireVersion, ParameterError,
    PcsTranscriptError, component,
};
use p3_challenger::CanSample;
use p3_multilinear_util::point::PointView;

use support::{
    ONE_ROOT, TestResult, ZERO_ROOT, budget, claim, decode, field, limits,
    request, scalar_bytes, scalar_root,
};

fn wire_geometry(variables: u32) -> TestResult<CandidateGeometry> {
    let elements = 1_usize
        .checked_shl(variables)
        .ok_or(CodecError::SizeOverflow)?;
    Ok(CandidateGeometry::new(
        elements,
        &GeometryLimits {
            max_packed_elements: 1 << 28,
            max_row_width: 256,
            max_encoded_rows: 1 << 30,
            max_tree_depth: 30,
            max_allocation_bytes: usize::MAX,
            max_work_units: usize::MAX,
        },
    )?)
}

#[test]
fn maximum_encoded_length_matches_direct_fixture_lengths() -> TestResult {
    for (variables, fixture_bytes) in [
        (
            0,
            include_bytes!("fixtures/opening-v1/proofs/000.bin").len(),
        ),
        (
            1,
            include_bytes!("fixtures/opening-v1/proofs/003.bin").len(),
        ),
        (
            8,
            include_bytes!("fixtures/opening-v1/proofs/006.bin").len(),
        ),
    ] {
        assert_eq!(
            component::maximum_encoded_len(
                &wire_geometry(variables)?,
                OpeningWireVersion::V1,
            )?,
            fixture_bytes
        );
    }
    Ok(())
}

#[test]
fn maximum_encoded_length_bounds_recursive_fixture_lengths() -> TestResult {
    for (variables, expected, fixture_bytes) in [
        (
            9,
            109_728,
            include_bytes!("fixtures/opening-v1/proofs/009.bin").len(),
        ),
        (
            16,
            760_304,
            include_bytes!("fixtures/opening-v1/proofs/012.bin").len(),
        ),
        (
            17,
            772_592,
            include_bytes!("fixtures/opening-v1/proofs/015.bin").len(),
        ),
    ] {
        let maximum = component::maximum_encoded_len(
            &wire_geometry(variables)?,
            OpeningWireVersion::V1,
        )?;
        assert_eq!(maximum, expected);
        assert!(fixture_bytes < maximum);
    }
    Ok(())
}

#[cfg(target_pointer_width = "64")]
#[test]
fn maximum_encoded_length_covers_largest_candidate() -> TestResult {
    assert_eq!(
        component::maximum_encoded_len(
            &wire_geometry(28)?,
            OpeningWireVersion::V1,
        )?,
        1_592_360
    );
    Ok(())
}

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
        component::encoded_len(
            &proof,
            &request,
            &transcript.allocation_snapshot(),
            &mut shared
        )?,
        32
    );
    let mut output = [0; 32];
    let mut writer = CodecWriter::new(&mut output, &mut shared);
    component::encode_into(
        &proof,
        &request,
        &transcript.allocation_snapshot(),
        &mut writer,
    )?;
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
            component::encoded_len(
                &proof,
                &request,
                &transcript.allocation_snapshot(),
                &mut budget
            )?,
            32
        );
        let mut encoded = [0; 32];
        let mut writer = CodecWriter::new(&mut encoded, &mut budget);
        component::encode_into(
            &proof,
            &request,
            &transcript.allocation_snapshot(),
            &mut writer,
        )?;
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
        component::encoded_len(
            &proof,
            &request,
            &transcript.allocation_snapshot(),
            &mut budget
        )?,
        48
    );
    let mut output = [0; 48];
    let mut writer = CodecWriter::new(&mut output, &mut budget);
    component::encode_into(
        &proof,
        &request,
        &transcript.allocation_snapshot(),
        &mut writer,
    )?;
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
        component::encoded_len(
            &proof,
            &request,
            &transcript.allocation_snapshot(),
            &mut budget
        )?,
        4112
    );
    let mut output = [0; 4112];
    let mut writer = CodecWriter::new(&mut output, &mut budget);
    component::encode_into(
        &proof,
        &request,
        &transcript.allocation_snapshot(),
        &mut writer,
    )?;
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
        component::encode_into(
            &proof,
            &request,
            &transcript.allocation_snapshot(),
            &mut writer,
        )?;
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
fn readonly_transcript_frame_limit_rejects_before_bytes() -> TestResult {
    let mut limits = limits();
    let geometry = CandidateGeometry::new(1, &limits.commitment.geometry)?;
    let claim = claim(&[], 0)?;
    let bytes = scalar_bytes(0);
    let accepted_request = request(&geometry, &claim, &limits);
    let mut transcript = Transcript::fresh();
    let proof = decode(&bytes, &accepted_request, &transcript, &mut budget())?;
    component::verify(
        &proof,
        &accepted_request,
        &mut transcript,
        &mut budget(),
    )?;
    limits.transcript.max_frame_bytes = 329;
    let request = request(&geometry, &claim, &limits);
    let mut transcript = Transcript::fresh();
    let mut budget = budget();
    let mut reader = CodecReader::new(&bytes, &mut budget);
    assert!(matches!(
        component::decode_from(&mut reader, &request, &transcript),
        Err(OpeningCodecError::Opening(OpeningError::Transcript(
            PcsTranscriptError::Core(TranscriptError::FrameLimit {
                length: 330,
                limit: 329,
            })
        )))
    ));
    assert_eq!(reader.read_bytes(32)?, bytes);
    reader.finish()?;
    assert_eq!(
        CanSample::<BinaryField128>::sample(&mut transcript),
        CanSample::<BinaryField128>::sample(&mut Transcript::fresh())
    );
    Ok(())
}

struct RecursiveTranscriptFixture {
    limits: OpeningLimits,
    geometry: CandidateGeometry,
    shape: PackedShape,
    point: [BinaryField128; 9],
    value: BinaryField128,
    root: CommitmentRoot,
}

impl RecursiveTranscriptFixture {
    const BYTES: &[u8] = include_bytes!("fixtures/opening-v1/proofs/010.bin");

    fn new() -> TestResult<Self> {
        let mut limits = limits();
        limits.commitment.geometry.max_packed_elements = 512;
        limits.commitment.geometry.max_row_width = 2;
        limits.commitment.max_work_units = usize::MAX;
        limits.transcript.max_draws = 16_384;
        let geometry =
            CandidateGeometry::new(512, &limits.commitment.geometry)?;
        let shape = PackedShape::new(
            OriginalDimensions {
                batch_size: 512,
                rows: 1,
                public_bits: 0,
                private_bits: 0,
            },
            &LayoutLimits {
                max_batch_size: 512,
                max_rows: 1,
                max_input_wires: 1,
                max_public_bits: 0,
                max_private_bits: 0,
                max_table_elements: 131_072,
                max_table_bytes: 2_097_152,
            },
        )?;
        Ok(Self {
            limits,
            geometry,
            shape,
            point: [1, 0, 1, 0, 1, 0, 1, 0, 1].map(field),
            value: field(0x1084_5039_93e4_8b7b_24d0_f0d9_61a3_04cd),
            root: CommitmentRoot::from([
                0x58, 0x82, 0x66, 0x17, 0x6e, 0x1c, 0x1b, 0x7d, 0x94, 0xae,
                0xae, 0x53, 0x08, 0x18, 0x97, 0x55, 0x25, 0xff, 0xe1, 0x8f,
                0x11, 0x15, 0x70, 0xb7, 0xbc, 0x0b, 0x7e, 0xd0, 0x3a, 0x08,
                0xbe, 0x11,
            ]),
        })
    }

    fn claim(&self) -> TestResult<PackedClaim<'_>> {
        Ok(PackedClaim::new(
            PointView::new(&self.point),
            self.value,
            &self.shape,
        )?)
    }

    fn request<'a>(&'a self, claim: &'a PackedClaim<'a>) -> OpeningRequest<'a> {
        let mut request = request(&self.geometry, claim, &self.limits);
        request.root = self.root;
        request
    }

    fn accepted(&self) -> TestResult<OpeningProof> {
        let claim = self.claim()?;
        let request = self.request(&claim);
        let mut transcript = Transcript::fresh();
        let proof = decode(Self::BYTES, &request, &transcript, &mut budget())?;
        component::verify(&proof, &request, &mut transcript, &mut budget())?;
        Ok(proof)
    }

    fn context_payload(&self) -> Vec<u8> {
        let mut payload = b"\x11\0\0\0pcs-s3-opening-v1\x1a\0\0\0binary-spartan/research-v1\x22\0\0\0ligerito-native-gf128-extension-v2\x22\0\0\0row-major/point-msb/pack-lsb128-v1\x18\0\0\0tower128-ghash-native-v1".to_vec();
        for word in [
            1_u64, 512, 128, 2, 512, 256, 2, 1, 1024, 10, 160, 256, 128, 2, 1,
            512, 9, 160,
        ] {
            payload.extend_from_slice(&word.to_le_bytes());
        }
        payload.extend_from_slice(&<[u8; 32]>::from(self.root));
        payload.extend_from_slice(&9_u64.to_le_bytes());
        for coordinate in self.point {
            payload.extend_from_slice(&<[u8; 16]>::from(TowerBytes::from(
                coordinate,
            )));
        }
        payload
            .extend_from_slice(&<[u8; 16]>::from(TowerBytes::from(self.value)));
        payload
    }
}

#[test]
fn recursive_transcript_budget_failures_preserve_the_first_draw_boundary()
-> TestResult {
    let fixture = RecursiveTranscriptFixture::new()?;
    let proof = fixture.accepted()?;
    let claim = fixture.claim()?;
    let request = fixture.request(&claim);
    let payload = fixture.context_payload();
    assert_eq!(payload.len(), 499);
    for (resource, work, allocation, requested, remaining) in [
        (CodecResource::Work, 227_580_869, usize::MAX, 50_752, 0),
        (CodecResource::Allocation, usize::MAX, 1_782_532, 32, 31),
    ] {
        let mut shared = CodecBudget::new(CodecLimits {
            bytes: usize::MAX,
            allocation,
            work,
        });
        let mut transcript = Transcript::fresh();
        assert!(matches!(
            component::verify(&proof, &request, &mut transcript, &mut shared),
            Err(OpeningError::Transcript(PcsTranscriptError::Budget(
                CodecError::ResourceLimit {
                    resource: actual_resource,
                    requested: actual_requested,
                    remaining: actual_remaining,
                }
            ))) if actual_resource == resource
                && actual_requested == requested
                && actual_remaining == remaining
        ));
        assert!(matches!(
            shared.charge(CodecResource::Work, 0),
            Err(CodecError::Failed)
        ));
        let mut expected = Transcript::fresh();
        expected.append_message(
            &TranscriptLabel::from(b"pcs/opening/context".as_slice()),
            &payload,
            530,
        )?;
        assert_eq!(
            CanSample::<BinaryField128>::sample(&mut transcript),
            CanSample::<BinaryField128>::sample(&mut expected)
        );
    }
    Ok(())
}

#[test]
fn recursive_minimum_draw_limit_rejects_before_bytes() -> TestResult {
    let mut fixture = RecursiveTranscriptFixture::new()?;
    drop(fixture.accepted()?);
    fixture.limits.transcript.max_draws = 324;
    let claim = fixture.claim()?;
    let request = fixture.request(&claim);
    let mut shared = budget();
    let mut reader =
        CodecReader::new(RecursiveTranscriptFixture::BYTES, &mut shared);
    assert!(matches!(
        component::decode_from(&mut reader, &request, &Transcript::fresh()),
        Err(OpeningCodecError::Opening(OpeningError::Transcript(
            PcsTranscriptError::DrawLimit {
                requested: 325,
                limit: 324,
            }
        )))
    ));
    assert_eq!(
        reader.read_bytes(RecursiveTranscriptFixture::BYTES.len())?,
        RecursiveTranscriptFixture::BYTES
    );
    reader.finish()?;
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
        proof.encoded_len(
            &request,
            &transcript.allocation_snapshot(),
            &mut blocked
        ),
        Err(OpeningCodecError::Opening(OpeningError::Admission(
            AdmissionError::UnapprovedProfile { .. }
        )))
    ));
    let mut output = [9; 32];
    {
        let mut writer = CodecWriter::new(&mut output, &mut blocked);
        assert!(matches!(
            proof.encode_into(
                &request,
                &transcript.allocation_snapshot(),
                &mut writer
            ),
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
