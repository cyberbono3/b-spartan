use b_spartan_core::{
    CodecBudget, CodecError, CodecReader, CodecWriter, TowerBytes, Transcript,
    TranscriptAllocation,
};
use ligerito_binary_fields::BinaryElem128;
use ligerito_merkle::BatchedMerkleProof;
use thiserror::Error;

use super::resource::{OpeningOperation, OpeningPreflight, REQUEST_WORK};
use super::{
    DirectOpening, LevelOpening, OpeningError, OpeningProof, OpeningRequest,
    RecursiveOpening,
};
use crate::field::NativeValue;
use crate::{CandidateGeometry, CommitmentRoot, OpeningWireVersion, PcsBranch};

/// The fixed header word that differs from the trusted component context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpeningHeaderField {
    Revision,
    Profile,
    Branch,
    Flags,
}

/// Canonical component bytes, trusted context and shared resource failures.
#[derive(Debug, Error)]
pub enum OpeningCodecError {
    #[error(transparent)]
    Opening(#[from] OpeningError),
    #[error(transparent)]
    Codec(#[from] CodecError),
    #[error("{field:?} header word {actual} differs from expected {expected}")]
    Header {
        field: OpeningHeaderField,
        expected: u32,
        actual: u32,
    },
    #[error("caller reports {reported} buffer bytes, fewer than {required}")]
    CallerBuffer { required: usize, reported: usize },
}

#[derive(Clone, Copy, Default)]
struct LevelBytes<'input> {
    rounds: &'input [u8],
    next_root: Option<CommitmentRoot>,
    rows: &'input [u8],
    siblings: &'input [u8],
}

struct OpeningBytes<'input> {
    levels: [LevelBytes<'input>; 3],
    terminal: &'input [u8],
}

struct Materializer<'cursor, 'input, 'budget, 'limits> {
    reader: &'cursor mut CodecReader<'input, 'budget>,
    preflight: &'cursor OpeningPreflight<'limits>,
    storage: usize,
}

#[expect(
    clippy::missing_errors_doc,
    reason = "Contracts are in crates/pcs/README.md."
)]
pub fn maximum_encoded_len(
    geometry: &CandidateGeometry,
    wire_version: OpeningWireVersion,
) -> Result<usize, OpeningError> {
    super::resource::maximum_encoded_len(geometry, wire_version)
}

#[cfg(test)]
std::thread_local! {
    static DECODE_ACTIVITY: std::cell::Cell<(bool, bool)> =
        const { std::cell::Cell::new((false, false)) };
}

impl OpeningProof {
    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/pcs/README.md."
    )]
    pub fn decode_from(
        reader: &mut CodecReader<'_, '_>,
        request: &OpeningRequest<'_>,
        transcript: &Transcript,
    ) -> Result<Self, OpeningCodecError> {
        request
            .profile
            .check_admission()
            .map_err(OpeningError::from)?;
        decode_from(reader, request, transcript)
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/pcs/README.md."
    )]
    pub fn encoded_len(
        &self,
        request: &OpeningRequest<'_>,
        allocation: &TranscriptAllocation,
        budget: &mut CodecBudget,
    ) -> Result<usize, OpeningCodecError> {
        request
            .profile
            .check_admission()
            .map_err(OpeningError::from)?;
        encoded_len(self, request, allocation, budget)
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "Contracts are in crates/pcs/README.md."
    )]
    pub fn encode_into(
        &self,
        request: &OpeningRequest<'_>,
        allocation: &TranscriptAllocation,
        writer: &mut CodecWriter<'_, '_>,
    ) -> Result<(), OpeningCodecError> {
        request
            .profile
            .check_admission()
            .map_err(OpeningError::from)?;
        encode_into(self, request, allocation, writer)
    }
}

/// Decodes one candidate component, leaving enclosing input completion to its owner.
#[expect(
    clippy::missing_errors_doc,
    reason = "Contracts are in crates/pcs/README.md."
)]
pub fn decode_from(
    reader: &mut CodecReader<'_, '_>,
    request: &OpeningRequest<'_>,
    transcript: &Transcript,
) -> Result<OpeningProof, OpeningCodecError> {
    reader.charge_work(REQUEST_WORK)?;
    let preflight = request.preflight(transcript, OpeningOperation::Decode)?;
    check_buffer(reader.buffer_len(), request.caller_memory.live_bytes)?;
    reader.charge_work(preflight.shape_work())?;
    read_header(reader, request)?;
    let bytes = scan(reader, preflight.geometry())?;
    let mut materializer = Materializer {
        reader,
        storage: preflight.requested_proof_bytes(),
        preflight: &preflight,
    };
    let proof = materializer.proof(&bytes)?;
    proof.validate_shape(preflight.geometry())?;
    preflight.check_storage(proof.retained_bytes()?)?;
    Ok(proof)
}

/// Admits a candidate component and a bounded prospective output allocation.
#[expect(
    clippy::missing_errors_doc,
    reason = "Contracts are in crates/pcs/README.md."
)]
pub fn encoded_len(
    proof: &OpeningProof,
    request: &OpeningRequest<'_>,
    allocation: &TranscriptAllocation,
    budget: &mut CodecBudget,
) -> Result<usize, OpeningCodecError> {
    budget.charge(b_spartan_core::CodecResource::Work, REQUEST_WORK)?;
    let preflight =
        request.preflight_allocation(allocation, OpeningOperation::Length)?;
    budget
        .charge(b_spartan_core::CodecResource::Work, preflight.shape_work())?;
    let (length, storage) = inspect(proof, &preflight)?;
    preflight.check_output(storage, product(length, 2)?)?;
    Ok(length)
}

/// Writes one validated candidate component through the caller's shared budget.
#[expect(
    clippy::missing_errors_doc,
    reason = "Contracts are in crates/pcs/README.md."
)]
pub fn encode_into(
    proof: &OpeningProof,
    request: &OpeningRequest<'_>,
    allocation: &TranscriptAllocation,
    writer: &mut CodecWriter<'_, '_>,
) -> Result<(), OpeningCodecError> {
    writer.charge_work(REQUEST_WORK)?;
    let preflight =
        request.preflight_allocation(allocation, OpeningOperation::Encode)?;
    check_buffer(writer.buffer_len(), request.caller_memory.live_bytes)?;
    writer.charge_work(preflight.shape_work())?;
    inspect(proof, &preflight)?;
    for (_, value) in header(request) {
        writer.write_u32(value)?;
    }
    match proof {
        OpeningProof::Direct(proof) => write_fields(writer, &proof.table)?,
        OpeningProof::Recursive(proof) => {
            for level in &proof.levels {
                write_level(writer, level)?;
            }
            write_fields(writer, &proof.terminal)?;
        }
    }
    Ok(())
}

fn header(request: &OpeningRequest<'_>) -> [(OpeningHeaderField, u32); 4] {
    let revision = match request.wire_version {
        OpeningWireVersion::V1 => 1,
    };
    let branch = match request.geometry.branch() {
        PcsBranch::Direct => 0,
        PcsBranch::SmallRecursive => 1,
        PcsBranch::LargeRecursive => 2,
    };
    [
        (OpeningHeaderField::Revision, revision),
        (OpeningHeaderField::Profile, 1),
        (OpeningHeaderField::Branch, branch),
        (OpeningHeaderField::Flags, 0),
    ]
}

fn read_header(
    reader: &mut CodecReader<'_, '_>,
    request: &OpeningRequest<'_>,
) -> Result<(), OpeningCodecError> {
    for (field, expected) in header(request) {
        let actual = reader.read_u32()?;
        if actual != expected {
            return Err(OpeningCodecError::Header {
                field,
                expected,
                actual,
            });
        }
    }
    Ok(())
}

fn scan<'input>(
    reader: &mut CodecReader<'input, '_>,
    geometry: &CandidateGeometry,
) -> Result<OpeningBytes<'input>, OpeningCodecError> {
    match geometry.branch() {
        PcsBranch::Direct => Ok(OpeningBytes {
            levels: [LevelBytes::default(); 3],
            terminal: reader
                .read_bytes(product(geometry.packed_elements(), 16)?)?,
        }),
        PcsBranch::SmallRecursive | PcsBranch::LargeRecursive => {
            let mut levels = [LevelBytes::default(); 3];
            let count = geometry.levels().len();
            for (index, (view, level)) in
                levels.iter_mut().zip(geometry.levels()).enumerate()
            {
                view.rounds = reader
                    .read_bytes(product(level.fold_variables as usize, 48)?)?;
                if index + 1 < count {
                    view.next_root =
                        Some(CommitmentRoot::from(reader.read_digest()?));
                }
                view.rows = reader.read_bytes(product(
                    product(level.queries, level.row_width)?,
                    16,
                )?)?;
                view.siblings =
                    read_siblings(reader, level.queries, level.tree_depth)?;
            }
            let terminal = reader
                .read_bytes(product(geometry.terminal_elements(), 16)?)?;
            Ok(OpeningBytes { levels, terminal })
        }
    }
}

fn read_siblings<'input>(
    reader: &mut CodecReader<'input, '_>,
    queries: usize,
    depth: u32,
) -> Result<&'input [u8], OpeningCodecError> {
    let count = reader.read_u64()?;
    let maximum = u64::try_from(product(queries, depth as usize)?)
        .map_err(|_| CodecError::SizeOverflow)?;
    if count > maximum {
        return Err(CodecError::CountLimit { count, maximum }.into());
    }
    let count = usize::try_from(count)
        .map_err(|_| CodecError::CountOverflow { count })?;
    Ok(reader.read_bytes(product(count, 32)?)?)
}

impl Materializer<'_, '_, '_, '_> {
    fn allocate<T>(
        &mut self,
        count: usize,
    ) -> Result<Vec<T>, OpeningCodecError> {
        let wire_count =
            u64::try_from(count).map_err(|_| CodecError::SizeOverflow)?;
        #[cfg(test)]
        DECODE_ACTIVITY.with(|activity| activity.set((true, activity.get().1)));
        let values: Vec<T> = self.reader.allocate(wire_count, wire_count, 0)?;
        let excess = values
            .capacity()
            .checked_sub(count)
            .ok_or(CodecError::SizeOverflow)?;
        self.storage = sum(self.storage, product(excess, size_of::<T>())?)?;
        self.preflight.check_storage(self.storage)?;
        Ok(values)
    }

    fn fields(
        &mut self,
        bytes: &[u8],
    ) -> Result<Vec<BinaryElem128>, OpeningCodecError> {
        let chunks = bytes.as_chunks::<16>().0;
        let mut values = self.allocate(chunks.len())?;
        self.reader.charge_work(product(chunks.len(), 128)?)?;
        #[cfg(test)]
        DECODE_ACTIVITY.with(|activity| activity.set((activity.get().0, true)));
        values.extend(chunks.iter().map(|raw| {
            BinaryElem128::from(NativeValue::from(
                b_spartan_core::BinaryField128::from(TowerBytes::from(*raw)),
            ))
        }));
        Ok(values)
    }

    fn proof(
        &mut self,
        bytes: &OpeningBytes<'_>,
    ) -> Result<OpeningProof, OpeningCodecError> {
        let preflight = self.preflight;
        let geometry = preflight.geometry();
        match geometry.branch() {
            PcsBranch::Direct => Ok(OpeningProof::Direct(DirectOpening {
                table: self.fields(bytes.terminal)?,
            })),
            PcsBranch::SmallRecursive | PcsBranch::LargeRecursive => {
                let mut output = self.allocate(geometry.levels().len())?;
                for (view, level) in bytes.levels.iter().zip(geometry.levels())
                {
                    output.push(self.level(view, level.row_width)?);
                }
                Ok(OpeningProof::Recursive(RecursiveOpening {
                    levels: output,
                    terminal: self.fields(bytes.terminal)?,
                }))
            }
        }
    }

    fn level(
        &mut self,
        bytes: &LevelBytes<'_>,
        width: usize,
    ) -> Result<LevelOpening, OpeningCodecError> {
        let chunks = bytes.rounds.as_chunks::<48>().0;
        let mut rounds = self.allocate(chunks.len())?;
        self.reader.charge_work(product(chunks.len(), 384)?)?;
        #[cfg(test)]
        DECODE_ACTIVITY.with(|activity| activity.set((activity.get().0, true)));
        for chunk in chunks {
            let values = chunk.as_chunks::<16>().0;
            let [a, b, c] = core::array::from_fn(|index| {
                BinaryElem128::from(NativeValue::from(
                    b_spartan_core::BinaryField128::from(TowerBytes::from(
                        values[index],
                    )),
                ))
            });
            rounds.push((a, b, c));
        }
        let row_bytes = product(width, 16)?;
        let mut rows = self.allocate(bytes.rows.len() / row_bytes)?;
        for row in bytes.rows.chunks_exact(row_bytes) {
            rows.push(self.fields(row)?);
        }
        let chunks = bytes.siblings.as_chunks::<32>().0;
        let mut siblings = self.allocate(chunks.len())?;
        siblings.extend_from_slice(chunks);
        Ok(LevelOpening {
            rounds,
            next_root: bytes.next_root,
            rows,
            authentication: BatchedMerkleProof { siblings },
        })
    }
}

fn inspect(
    proof: &OpeningProof,
    preflight: &OpeningPreflight<'_>,
) -> Result<(usize, usize), OpeningCodecError> {
    proof.validate_shape(preflight.geometry())?;
    let storage = proof.retained_bytes()?;
    preflight.check_storage(storage)?;
    let length = match proof {
        OpeningProof::Direct(proof) => {
            sum(16, product(proof.table.len(), 16)?)?
        }
        OpeningProof::Recursive(proof) => {
            let mut length = sum(16, product(proof.terminal.len(), 16)?)?;
            for level in &proof.levels {
                length = sum(length, level_length(level)?)?;
            }
            length
        }
    };
    Ok((length, storage))
}

fn level_length(level: &LevelOpening) -> Result<usize, CodecError> {
    let mut bytes = sum(product(level.rounds.len(), 48)?, 8)?;
    bytes = sum(bytes, product(usize::from(level.next_root.is_some()), 32)?)?;
    bytes = sum(bytes, product(level.authentication.siblings.len(), 32)?)?;
    for row in &level.rows {
        bytes = sum(bytes, product(row.len(), 16)?)?;
    }
    Ok(bytes)
}

fn write_level(
    writer: &mut CodecWriter<'_, '_>,
    level: &LevelOpening,
) -> Result<(), OpeningCodecError> {
    for &(a, b, c) in &level.rounds {
        write_fields(writer, &[a, b, c])?;
    }
    if let Some(root) = level.next_root {
        writer.write_digest(&<[u8; 32]>::from(root))?;
    }
    for row in &level.rows {
        write_fields(writer, row)?;
    }
    writer.write_u64(
        u64::try_from(level.authentication.siblings.len())
            .map_err(|_| CodecError::SizeOverflow)?,
    )?;
    for sibling in &level.authentication.siblings {
        writer.write_digest(sibling)?;
    }
    Ok(())
}

fn write_fields(
    writer: &mut CodecWriter<'_, '_>,
    fields: &[BinaryElem128],
) -> Result<(), OpeningCodecError> {
    writer.charge_work(product(fields.len(), 128)?)?;
    for &field in fields {
        writer.write_field(NativeValue::from(field).into())?;
    }
    Ok(())
}

fn check_buffer(
    required: usize,
    reported: usize,
) -> Result<(), OpeningCodecError> {
    if reported < required {
        return Err(OpeningCodecError::CallerBuffer { required, reported });
    }
    Ok(())
}

fn sum(left: usize, right: usize) -> Result<usize, CodecError> {
    left.checked_add(right).ok_or(CodecError::SizeOverflow)
}

fn product(left: usize, right: usize) -> Result<usize, CodecError> {
    left.checked_mul(right).ok_or(CodecError::SizeOverflow)
}

#[cfg(test)]
mod tests {
    use b_spartan_core::{
        BinaryField128, CodecBudget, CodecLimits, CodecReader, LayoutLimits,
        OriginalDimensions, PackedClaim, PackedShape, TowerBytes, Transcript,
    };
    use p3_challenger::CanSample;
    use p3_multilinear_util::point::PointView;

    use super::super::{
        OpeningError, OpeningLimits, OpeningProof, OpeningRequest,
        OpeningWireVersion, verify_component,
    };
    use super::{DECODE_ACTIVITY, OpeningCodecError, decode_from};
    use crate::{
        CallerMemory, CandidateGeometry, CommitmentError, CommitmentLimits,
        CommitmentQuantity, CommitmentRoot, GeometryLimits, PcsProfile,
        TranscriptLimits,
    };

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    struct ScalarFixture {
        geometry: CandidateGeometry,
        claim: PackedClaim<'static>,
        limits: OpeningLimits,
        bytes: [u8; 32],
    }

    impl ScalarFixture {
        fn new() -> TestResult<Self> {
            let limits = OpeningLimits {
                commitment: CommitmentLimits {
                    geometry: GeometryLimits {
                        max_packed_elements: 1,
                        max_row_width: 1,
                        max_encoded_rows: 4,
                        max_tree_depth: 2,
                        max_allocation_bytes: 4096,
                        max_work_units: 4096,
                    },
                    max_peak_bytes: 1 << 20,
                    max_retained_bytes: 4096,
                    max_work_units: 1 << 24,
                },
                transcript: TranscriptLimits {
                    max_frame_bytes: 512,
                    max_buffer_bytes: 1 << 16,
                    max_draws: 0,
                },
            };
            let geometry =
                CandidateGeometry::new(1, &limits.commitment.geometry)?;
            let shape = PackedShape::new(
                OriginalDimensions {
                    batch_size: 1,
                    rows: 1,
                    public_bits: 0,
                    private_bits: 0,
                },
                &LayoutLimits {
                    max_batch_size: 1,
                    max_rows: 1,
                    max_input_wires: 1,
                    max_public_bits: 0,
                    max_private_bits: 0,
                    max_table_elements: 256,
                    max_table_bytes: 4096,
                },
            )?;
            let claim = PackedClaim::new(
                PointView::new(&[]),
                TowerBytes::from([0; 16]).into(),
                &shape,
            )?;
            let mut bytes = [0; 32];
            bytes[0] = 1;
            bytes[4] = 1;
            Ok(Self {
                geometry,
                claim,
                limits,
                bytes,
            })
        }

        fn request(&self) -> OpeningRequest<'_> {
            OpeningRequest {
                wire_version: OpeningWireVersion::V1,
                caller_memory: CallerMemory {
                    live_bytes: 64,
                    retained_bytes: 0,
                },
                profile: PcsProfile::LigeritoNativeGf128ExtensionV2,
                geometry: &self.geometry,
                root: CommitmentRoot::from([
                    0xe1, 0x0d, 0xa0, 0x17, 0x6e, 0x85, 0x67, 0xb7, 0x1f, 0x25,
                    0x61, 0x5b, 0x31, 0x20, 0xe0, 0x60, 0xad, 0x8f, 0xb0, 0x8d,
                    0x61, 0x83, 0x7b, 0x4f, 0xe3, 0xf2, 0x7f, 0x5d, 0xd2, 0x0f,
                    0x2e, 0x2f,
                ]),
                claim: &self.claim,
                limits: &self.limits,
            }
        }

        fn decode(
            &self,
            bytes: &[u8],
            transcript: &Transcript,
            budget: &mut CodecBudget,
        ) -> Result<OpeningProof, OpeningCodecError> {
            let mut reader = CodecReader::new(bytes, budget);
            let proof = decode_from(&mut reader, &self.request(), transcript)?;
            reader.finish()?;
            Ok(proof)
        }
    }

    fn budget() -> CodecBudget {
        CodecBudget::new(CodecLimits {
            bytes: 8192,
            allocation: 1 << 20,
            work: 1 << 25,
        })
    }

    #[test]
    fn scalar_control_materializes_and_passes_the_native_verifier() -> TestResult
    {
        let fixture = ScalarFixture::new()?;
        let mut transcript = Transcript::fresh();
        let mut budget = budget();
        DECODE_ACTIVITY.set((false, false));
        let proof = fixture.decode(&fixture.bytes, &transcript, &mut budget)?;
        assert_eq!(DECODE_ACTIVITY.get(), (true, true));
        let mut adapter = crate::transcript::PcsTranscript::new(
            &mut transcript,
            &mut budget,
            &fixture.limits.transcript,
        )?;
        proof.verify_inner(&fixture.request(), &mut adapter)?;
        Ok(())
    }

    #[test]
    fn all_scalar_prefixes_stop_before_allocation_or_conversion() -> TestResult
    {
        let fixture = ScalarFixture::new()?;
        for cut in 0..fixture.bytes.len() {
            let mut transcript = Transcript::fresh();
            DECODE_ACTIVITY.set((false, false));
            assert!(matches!(
                fixture.decode(
                    &fixture.bytes[..cut],
                    &transcript,
                    &mut budget()
                ),
                Err(OpeningCodecError::Codec(
                    b_spartan_core::CodecError::Truncated { .. }
                ))
            ));
            assert_eq!(DECODE_ACTIVITY.get(), (false, false));
            assert_eq!(
                CanSample::<BinaryField128>::sample(&mut transcript),
                CanSample::<BinaryField128>::sample(&mut Transcript::fresh())
            );
        }
        Ok(())
    }

    #[test]
    fn tightened_current_peak_stops_before_allocation_or_conversion()
    -> TestResult {
        let mut fixture = ScalarFixture::new()?;
        let mut transcript = Transcript::fresh();
        let mut ample = budget();
        let control =
            fixture.decode(&fixture.bytes, &transcript, &mut ample)?;
        verify_component(
            &control,
            &fixture.request(),
            &mut transcript,
            &mut ample,
        )?;
        drop(control);
        fixture.limits.commitment.max_peak_bytes = 1;
        let mut transcript = Transcript::fresh();
        DECODE_ACTIVITY.set((false, false));
        assert!(matches!(
            fixture.decode(&fixture.bytes, &transcript, &mut budget()),
            Err(OpeningCodecError::Opening(OpeningError::Commitment(
                CommitmentError::LimitExceeded {
                    quantity: CommitmentQuantity::PeakBytes, actual, limit: 1,
                }
            ))) if actual > 1
        ));
        assert_eq!(DECODE_ACTIVITY.get(), (false, false));
        assert_eq!(
            CanSample::<BinaryField128>::sample(&mut transcript),
            CanSample::<BinaryField128>::sample(&mut Transcript::fresh())
        );
        Ok(())
    }
}
