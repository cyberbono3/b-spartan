use b_spartan_core::{
    BinaryField128, CodecBudget, CodecLimits, CodecReader, LayoutLimits,
    OriginalDimensions, PackedClaim, PackedShape, TowerBytes, Transcript,
};
use b_spartan_pcs::{
    CallerMemory, CandidateGeometry, CommitmentLimits, CommitmentRoot,
    GeometryLimits, OpeningCodecError, OpeningLimits, OpeningProof,
    OpeningRequest, OpeningWireVersion, PcsProfile, TranscriptLimits,
    component,
};
use p3_multilinear_util::point::PointView;
use sha2::{Digest, Sha256};

pub(super) type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

pub(super) const ZERO_ROOT: [u8; 32] = [
    0xe1, 0x0d, 0xa0, 0x17, 0x6e, 0x85, 0x67, 0xb7, 0x1f, 0x25, 0x61, 0x5b,
    0x31, 0x20, 0xe0, 0x60, 0xad, 0x8f, 0xb0, 0x8d, 0x61, 0x83, 0x7b, 0x4f,
    0xe3, 0xf2, 0x7f, 0x5d, 0xd2, 0x0f, 0x2e, 0x2f,
];
pub(super) const ONE_ROOT: [u8; 32] = [
    0x93, 0xf4, 0x13, 0x0a, 0x14, 0xe9, 0x76, 0x2e, 0xca, 0xeb, 0x13, 0x83,
    0xdb, 0xb5, 0x7d, 0x8f, 0x68, 0x78, 0x88, 0xe3, 0x6a, 0xd7, 0xcd, 0x35,
    0xf4, 0xb9, 0xd8, 0x80, 0x5d, 0x21, 0xbb, 0xab,
];

pub(super) fn limits() -> OpeningLimits {
    OpeningLimits {
        commitment: CommitmentLimits {
            geometry: GeometryLimits {
                max_packed_elements: 256,
                max_row_width: 1,
                max_encoded_rows: 1024,
                max_tree_depth: 10,
                max_allocation_bytes: 1 << 20,
                max_work_units: 1 << 20,
            },
            max_peak_bytes: 1 << 26,
            max_retained_bytes: 1 << 22,
            max_work_units: 1 << 30,
        },
        transcript: TranscriptLimits {
            max_frame_bytes: 8192,
            max_buffer_bytes: 1 << 22,
            max_draws: 0,
        },
    }
}

pub(super) fn budget() -> CodecBudget {
    CodecBudget::new(CodecLimits {
        bytes: 1 << 20,
        allocation: 1 << 26,
        work: 1 << 30,
    })
}

pub(super) fn field(bits: u128) -> BinaryField128 {
    TowerBytes::from(bits.to_le_bytes()).into()
}

pub(super) fn claim(
    point: &[BinaryField128],
    value: u128,
) -> TestResult<PackedClaim<'_>> {
    let batch_size = 1_usize
        .checked_shl(u32::try_from(point.len())?)
        .ok_or("test point dimension overflow")?;
    let shape = PackedShape::new(
        OriginalDimensions {
            batch_size,
            rows: 1,
            public_bits: 0,
            private_bits: 0,
        },
        &LayoutLimits {
            max_batch_size: 256,
            max_rows: 1,
            max_input_wires: 1,
            max_public_bits: 0,
            max_private_bits: 0,
            max_table_elements: 65536,
            max_table_bytes: 1_048_576,
        },
    )?;
    Ok(PackedClaim::new(
        PointView::new(point),
        field(value),
        &shape,
    )?)
}

pub(super) fn request<'a>(
    geometry: &'a CandidateGeometry,
    claim: &'a PackedClaim<'a>,
    limits: &'a OpeningLimits,
) -> OpeningRequest<'a> {
    OpeningRequest {
        wire_version: OpeningWireVersion::V1,
        caller_memory: CallerMemory {
            live_bytes: 32768,
            retained_bytes: 0,
        },
        profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
        geometry,
        root: CommitmentRoot::from(ZERO_ROOT),
        claim,
        limits,
    }
}

pub(super) fn scalar_bytes(value: u128) -> [u8; 32] {
    let mut bytes = [0; 32];
    bytes[0] = 1;
    bytes[4] = 1;
    bytes[16..].copy_from_slice(&value.to_le_bytes());
    bytes
}

pub(super) fn scalar_root(native: [u8; 16]) -> [u8; 32] {
    let mut row = [0; 20];
    row[0] = 1;
    row[4..].copy_from_slice(&native);
    let leaf = blake3::hash(&Sha256::digest(row));
    let mut pair = [0; 64];
    pair[..32].copy_from_slice(leaf.as_bytes());
    pair[32..].copy_from_slice(leaf.as_bytes());
    let parent = blake3::hash(&pair);
    pair[..32].copy_from_slice(parent.as_bytes());
    pair[32..].copy_from_slice(parent.as_bytes());
    *blake3::hash(&pair).as_bytes()
}

pub(super) fn decode(
    bytes: &[u8],
    request: &OpeningRequest<'_>,
    transcript: &Transcript,
    budget: &mut CodecBudget,
) -> Result<OpeningProof, OpeningCodecError> {
    let mut reader = CodecReader::new(bytes, budget);
    let proof = component::decode_from(&mut reader, request, transcript)?;
    reader.finish()?;
    Ok(proof)
}
