use std::fs::{File, OpenOptions};
use std::io::{Cursor, ErrorKind, Write};
use std::path::Path;

use b_spartan_core::{CryptographicHasher, Keccak256Hash, TowerBytes};
use b_spartan_pcs::{CandidateGeometry, OpeningWireVersion, component};

use super::*;
use crate::r1cs::{SparseEntry, WitnessBatch};
use crate::sumcheck::prove_reduction;

const SEED: u64 = 0x0d01_2026_1202;
const AG18_CAPTURE_BYTES: usize = 1_049_014;
const AG18_METADATA_BYTES: usize = 16 << 10;
const CASES: [(u32, Variant); 10] = [
    (0, Variant::Main),
    (1, Variant::Main),
    (8, Variant::Main),
    (9, Variant::Main),
    (16, Variant::Main),
    (17, Variant::Main),
    (9, Variant::Circuit),
    (9, Variant::Public),
    (9, Variant::Identity),
    (9, Variant::Order),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Variant {
    Main,
    Circuit,
    Public,
    Identity,
    Order,
}

impl Variant {
    const fn suffix(self) -> &'static str {
        match self {
            Self::Main => "",
            Self::Circuit => "-circuit",
            Self::Public => "-public",
            Self::Identity => "-identity",
            Self::Order => "-order",
        }
    }
}

struct Portable {
    case: Case,
    variant: Variant,
    identity: Vec<u8>,
    bits: Vec<u8>,
}

impl Portable {
    fn check_relation(&self) {
        assert_eq!(self.bits.len(), self.case.elements * 16);
        assert_eq!(self.case.public.len(), self.case.elements);
        let constant = u8::from(self.variant == Variant::Circuit);
        for (row, &public) in
            self.bits.as_chunks::<16>().0.iter().zip(&self.case.public)
        {
            assert_eq!((row[0] & 1) ^ public ^ constant, 0);
        }
    }
    fn new(variables: u32, variant: Variant) -> TestResult<Self> {
        let elements = 1_usize
            .checked_shl(variables)
            .ok_or(EnvelopeError::Overflow)?;
        bound(elements, 1 << 17, Quantity::Capacity)?;
        let mut spartan = spartan_limits(elements)?;
        spartan.max_peak_bytes = 12_usize << 30;
        Self::construct(variables, variant, spartan)
    }

    fn raw_n18() -> TestResult<Self> {
        let mut spartan = spartan_limits(1 << 18)?;
        spartan.max_peak_bytes = 24_usize << 30;
        Self::construct(18, Variant::Main, spartan)
    }

    fn construct(
        variables: u32,
        variant: Variant,
        spartan: SpartanLimits,
    ) -> TestResult<Self> {
        let elements = 1_usize
            .checked_shl(variables)
            .ok_or(EnvelopeError::Overflow)?;
        let a = [SparseEntry {
            column: 2,
            coefficient: 1,
        }];
        let b = [SparseEntry {
            column: 0,
            coefficient: 1,
        }];
        let c = [SparseEntry {
            column: 1,
            coefficient: 1,
        }];
        let alternative = [b[0], c[0]];
        let c = if variant == Variant::Circuit {
            alternative.as_slice()
        } else {
            c.as_slice()
        };
        let circuit = Circuit::new(
            CircuitInput {
                dimensions: CircuitDimensions {
                    rows: 1,
                    public_bits: 1,
                    private_bits: 128,
                },
                matrices: [&[&a], &[&b], &[c]],
            },
            &spartan.frontend,
            &mut generation_budget(),
        )?;
        let public = (0..elements)
            .map(|t| {
                let t = assignment(t, variant);
                u8::from(t % 2 == 1) ^ u8::from(variant == Variant::Public)
            })
            .collect();
        let mut identity =
            format!("pr49-aggregate-portable-v1/n{variables}").into_bytes();
        if variant == Variant::Identity {
            identity.extend_from_slice(b"/identity-alt");
        }
        Ok(Self {
            case: Case {
                elements,
                circuit,
                public,
                spartan,
                ring: ring_limits(elements)?,
            },
            variant,
            identity,
            bits: private_bits(elements, variant)?,
        })
    }

    fn prove(&self, statement: &Statement<'_>) -> TestResult<Proven> {
        self.prove_with_budget(statement, &mut generation_budget())
    }

    fn prove_with_budget(
        &self,
        statement: &Statement<'_>,
        budget: &mut CodecBudget,
    ) -> TestResult<Proven> {
        self.check_relation();
        let request = self.case.request(statement, self.bits.capacity())?;
        let context = Prepared::new(
            &request,
            &Transcript::fresh_allocation(),
            0,
            budget,
        )?;
        let mut transcript = Transcript::fresh_budgeted(budget)?;
        let witness = WitnessBatch::new(
            statement,
            &self.bits,
            &self.case.spartan.frontend,
            budget,
        )?;
        let mut scratch = CommitmentScratch::default();
        let state = commit_packed(
            &RingCommitRequest {
                context: &context.ring,
                bits: &self.bits,
                limits: &self.case.ring,
                caller_memory: context.memory(request.statement_storage()?)?,
            },
            &mut scratch,
            budget,
        )?;
        let root = state.root();
        let state_bytes = size(PCS_RETAINED as u128 + self.bits.len() as u128)?;
        context.bind(root, state_bytes, &mut transcript, budget)?;
        let spartan = prove_reduction(
            &context.spartan_request(state_bytes)?,
            &witness,
            &mut transcript,
            budget,
        )?;
        let claim = verified_claim(&context, root, &spartan, state_bytes)?;
        assert_eq!(claim.value(), self.evaluate(claim.point()));
        let ring = prove_ring_opening(
            state,
            &context.ring_request(root, &claim, spartan.codec_storage()?)?,
            &mut transcript,
            budget,
        )?;
        Ok(Proven {
            envelope: Envelope {
                allocation: transcript.allocation_snapshot(),
                root,
                spartan,
                claim,
                ring,
            },
            transcript,
        })
    }

    fn evaluate(&self, point: &[F]) -> F {
        let n = self.case.elements.ilog2() as usize;
        assert_eq!(point.len(), n + 7);
        let (batch, columns) = point.split_at(n);
        let mut value = F::ZERO;
        for column in 0..128 {
            let mut bit = column_value(batch, column, self.variant);
            if self.variant == Variant::Order {
                let delta = private_bit(0, column, Variant::Main)
                    ^ private_bit(1, column, Variant::Main);
                bit += F::from_bool(delta != 0)
                    * (weight(batch, 0) + weight(batch, 1));
            }
            value += weight(columns, column) * bit;
        }
        value
    }
}

fn verified_claim(
    context: &Prepared<'_>,
    root: CommitmentRoot,
    proof: &SpartanProof,
    live: usize,
) -> TestResult<WitnessClaim> {
    let mut budget = generation_budget();
    let mut verifier = Transcript::fresh_budgeted(&mut budget)?;
    context.bind(root, live, &mut verifier, &mut budget)?;
    Ok(verify_reduction(
        proof,
        &context.spartan_request(live)?,
        &mut verifier,
        &mut budget,
    )?)
}

fn generation_budget() -> CodecBudget {
    CodecBudget::new(CodecLimits {
        bytes: 256 << 20,
        allocation: 32_usize << 30,
        work: 1_000_000_000_000,
    })
}

fn raw_n18_budget() -> CodecBudget {
    CodecBudget::new(CodecLimits {
        bytes: 256 << 20,
        allocation: 64_usize << 30,
        work: 1_000_000_000_000,
    })
}

fn raw_n18_maximum_bytes(request: &EnvelopeRequest<'_>) -> TestResult<usize> {
    let elements = request.statement.shape().dimensions().packed_elements;
    assert_eq!(elements, 1 << 18);
    let geometry = CandidateGeometry::new(
        elements,
        &request.ring.pcs.commitment.geometry,
    )?;
    let pcs =
        component::maximum_encoded_len(&geometry, OpeningWireVersion::V1)?;
    let spartan = SpartanProof::encoded_len_for(
        &SpartanRequest {
            statement: request.statement,
            limits: request.spartan,
            caller_memory: request.caller,
        },
        &mut generation_budget(),
    )?;
    let binding = request.statement.binding_len(&request.spartan.frontend)?;
    Ok(size(
        40 + binding as u128
            + 32
            + spartan as u128
            + 2068
            + 32 * 18
            + pcs as u128,
    )?)
}

fn main_packed_value(point: &[F]) -> F {
    let mut value = F::ZERO;
    for column in 0..128 {
        let mut bytes = [0_u8; 16];
        bytes[column / 8] = 1 << (column % 8);
        let basis = F::from(TowerBytes::from(bytes));
        value += basis * column_value(point, column, Variant::Main);
    }
    value
}

fn assignment(index: usize, variant: Variant) -> usize {
    if variant == Variant::Order && index < 2 {
        index ^ 1
    } else {
        index
    }
}

fn private_bit(instance: usize, column: usize, variant: Variant) -> u8 {
    if column == 0 {
        return u8::from(instance % 2 == 1)
            ^ u8::from(matches!(variant, Variant::Circuit | Variant::Public));
    }
    u8::from(
        ((instance >> (column % 18)) as u64 ^ (SEED >> (column % 40))) & 1 != 0,
    )
}

fn private_bits(elements: usize, variant: Variant) -> TestResult<Vec<u8>> {
    let length = size(16 * elements as u128)?;
    let mut bits = Vec::new();
    bits.try_reserve_exact(length)?;
    bits.resize(length, 0);
    for (instance, row) in bits.as_chunks_mut::<16>().0.iter_mut().enumerate() {
        let instance = assignment(instance, variant);
        for column in 0..128 {
            row[column / 8] |=
                private_bit(instance, column, variant) << (column % 8);
        }
    }
    Ok(bits)
}

fn column_value(batch: &[F], column: usize, variant: Variant) -> F {
    let bit_index = if column == 0 { 0 } else { column % 18 };
    let variable = batch
        .len()
        .checked_sub(bit_index + 1)
        .map_or(F::ZERO, |index| batch[index]);
    let constant = if column == 0 {
        matches!(variant, Variant::Circuit | Variant::Public)
    } else {
        (SEED >> (column % 40)) & 1 != 0
    };
    variable + F::from_bool(constant)
}

fn weight(point: &[F], index: usize) -> F {
    point
        .iter()
        .enumerate()
        .map(|(coordinate, &value)| {
            if index & (1 << (point.len() - coordinate - 1)) == 0 {
                F::ONE + value
            } else {
                value
            }
        })
        .product()
}

#[test]
#[ignore = "Requires source-bound capture review, resource admission and explicit staging directory."]
fn generate_portable_aggregate_v1() -> TestResult {
    let directory = std::env::var_os("B_SPARTAN_AGGREGATE_CAPTURE_DIR")
        .ok_or(std::io::Error::from(ErrorKind::InvalidInput))?;
    let directory = Path::new(&directory);
    let source = std::env::var("B_SPARTAN_AGGREGATE_SOURCE_SHA256")?;
    assert_eq!(source.len(), 64);
    assert!(
        source
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    );
    std::fs::create_dir(directory)?;
    let mut manifest = create(directory, "manifest.tsv")?;
    writeln!(manifest, "aggregate-v1\t0xd0120261202\t10")?;
    let mut provenance = create(directory, "capture.tsv")?;
    writeln!(provenance, "source-sha256\t{source}")?;
    let mut bytes_total = 0_usize;
    for (variables, variant) in CASES {
        bytes_total = bytes_total
            .checked_add(capture(
                directory,
                &mut manifest,
                &mut provenance,
                variables,
                variant,
            )?)
            .ok_or(EnvelopeError::Overflow)?;
        bound(bytes_total, 16 << 20, Quantity::Capacity)?;
    }
    manifest.sync_all()?;
    provenance.sync_all()?;
    let mut complete = create(directory, "COMPLETE")?;
    writeln!(complete, "aggregate-v1\t10\t{bytes_total}\t{source}")?;
    complete.sync_all()?;
    Ok(())
}

#[test]
#[ignore = "Requires source-bound resource admission before capture calibration."]
fn calibrate_portable_aggregate_v1() -> TestResult {
    let portable = Portable::new(9, Variant::Main)?;
    let statement = portable
        .case
        .statement(&portable.case.public, &portable.identity)?;
    let request = portable
        .case
        .request(&statement, portable.bits.capacity())?;
    let proven = portable.prove(&statement)?;
    let bytes = proven.envelope.encode(&request, &mut generation_budget())?;
    verify_envelope_bytes(&bytes, &request, &mut generation_budget())?;
    bound(bytes.len(), 1 << 20, Quantity::Capacity)?;
    Ok(())
}

#[test]
#[ignore = "Requires separate source-bound n18 RSS/time admission and raw-observer qualification."]
fn raw_n18_aggregate_matches_independent_mles_and_replays() -> TestResult {
    let portable = Portable::raw_n18()?;
    let statement = portable
        .case
        .statement(&portable.case.public, &portable.identity)?;
    let request = portable
        .case
        .request(&statement, portable.bits.capacity())?;
    let maximum = raw_n18_maximum_bytes(&request)?;
    assert_eq!(maximum, 1_049_014);
    let mut proven =
        portable.prove_with_budget(&statement, &mut raw_n18_budget())?;
    assert_eq!(
        proven.envelope.claim.value(),
        portable.evaluate(proven.envelope.claim.point())
    );
    assert_eq!(
        proven.envelope.ring.outgoing_value(),
        main_packed_value(proven.envelope.ring.outgoing_point().into_slice())
    );
    let bytes = proven.envelope.encode(&request, &mut generation_budget())?;
    bound(bytes.len(), maximum, Quantity::Capacity)?;
    let mut typed =
        proven.envelope.verify(&request, &mut generation_budget())?;
    let (decoded, mut replay) = Envelope::decode_and_verify(
        &bytes,
        &request,
        &mut generation_budget(),
    )?;
    assert_eq!(decoded.encode(&request, &mut generation_budget())?, bytes);
    assert_eq!(decoded.claim.point(), proven.envelope.claim.point());
    assert_eq!(decoded.claim.value(), proven.envelope.claim.value());
    assert_eq!(
        decoded.ring.outgoing_point().into_slice(),
        proven.envelope.ring.outgoing_point().into_slice()
    );
    assert_eq!(
        decoded.ring.outgoing_value(),
        proven.envelope.ring.outgoing_value()
    );
    compare_stages(&decoded.claim, &proven.envelope.claim)?;
    let mut checkpoints = [F::ZERO; 4];
    for checkpoint in &mut checkpoints {
        *checkpoint = proven.transcript.sample();
        assert_eq!(*checkpoint, typed.sample());
        assert_eq!(*checkpoint, replay.sample());
    }
    let capture = Ag18Capture {
        portable: &portable,
        envelope: &proven.envelope,
        bytes: &bytes,
        checkpoints: &checkpoints,
    };
    let directory = std::env::var_os("B_SPARTAN_AG18_IDENTITY_DIR");
    capture.write_optional(directory.as_deref().map(Path::new))?;
    Ok(())
}

struct Ag18Capture<'a> {
    portable: &'a Portable,
    envelope: &'a Envelope,
    bytes: &'a [u8],
    checkpoints: &'a [F; 4],
}

impl Ag18Capture<'_> {
    fn write_optional(&self, directory: Option<&Path>) -> TestResult {
        let Some(directory) = directory else {
            return Ok(());
        };
        check_identity_inputs(self.portable, self.bytes)?;
        let mut buffer = [0_u8; AG18_METADATA_BYTES];
        let mut output = Cursor::new(buffer.as_mut_slice());
        self.metadata(&mut output)?;
        let written = usize::try_from(output.position())?;
        std::fs::create_dir(directory)?;
        write_capture_file(
            directory,
            "envelope.bin",
            self.bytes,
            AG18_CAPTURE_BYTES,
        )?;
        write_capture_file(
            directory,
            "identity.tsv",
            &buffer[..written],
            AG18_METADATA_BYTES,
        )?;
        write_capture_file(directory, "COMPLETE", b"ag18-identity-v1\n", 32)
    }

    fn metadata(&self, output: &mut impl Write) -> TestResult {
        writeln!(output, "format\tag18-identity-v1")?;
        writeln!(output, "digest\tkeccak256")?;
        writeln!(output, "fields\ttower-le")?;
        writeln!(output, "packed-elements\t{}", self.portable.case.elements)?;
        write!(output, "root\t")?;
        hex(output, &<[u8; 32]>::from(self.envelope.root))?;
        output.write_all(b"\nbatch-identity\t")?;
        hex(output, &self.portable.identity)?;
        output.write_all(b"\n")?;
        for (name, bytes) in [
            ("public", self.portable.case.public.as_slice()),
            ("witness", self.portable.bits.as_slice()),
            ("envelope", self.bytes),
        ] {
            write!(output, "{name}\t{}\t", bytes.len())?;
            hex(output, &Keccak256Hash.hash_iter(bytes.iter().copied()))?;
            output.write_all(b"\n")?;
        }
        metadata(
            output,
            "claims",
            self.portable,
            self.envelope,
            self.checkpoints,
        )
    }
}

fn check_identity_inputs(portable: &Portable, bytes: &[u8]) -> TestResult {
    if portable.case.elements != 1 << 18
        || portable.case.public.len() != 1 << 18
        || portable.bits.len() != 1 << 22
    {
        return Err(EnvelopeError::Context.into());
    }
    bound(portable.identity.len(), 128, Quantity::Capacity)?;
    bound(bytes.len(), AG18_CAPTURE_BYTES, Quantity::Capacity)?;
    Ok(())
}

fn write_capture_file(
    directory: &Path,
    name: &str,
    bytes: &[u8],
    maximum: usize,
) -> TestResult {
    bound(bytes.len(), maximum, Quantity::Capacity)?;
    let mut output = create(directory, name)?;
    output.write_all(bytes)?;
    output.sync_all()?;
    Ok(())
}

fn capture(
    directory: &Path,
    manifest: &mut File,
    provenance: &mut File,
    variables: u32,
    variant: Variant,
) -> TestResult<usize> {
    let portable = Portable::new(variables, variant)?;
    let statement = portable
        .case
        .statement(&portable.case.public, &portable.identity)?;
    let request = portable
        .case
        .request(&statement, portable.bits.capacity())?;
    let mut proven = portable.prove(&statement)?;
    let bytes = proven.envelope.encode(&request, &mut generation_budget())?;
    bound(bytes.len(), 1 << 20, Quantity::Capacity)?;
    verify_envelope_bytes(&bytes, &request, &mut generation_budget())?;
    let mut verifier =
        proven.envelope.verify(&request, &mut generation_budget())?;
    let checkpoints: [F; 4] =
        core::array::from_fn(|_| proven.transcript.sample());
    for checkpoint in checkpoints {
        assert_eq!(checkpoint, verifier.sample());
    }
    let name = format!("n{variables:02}{}.bin", variant.suffix());
    let mut file = create(directory, &name)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    write!(manifest, "{name}\t{}\t", bytes.len())?;
    hex(manifest, &Keccak256Hash.hash_iter(bytes.iter().copied()))?;
    manifest.write_all(b"\t")?;
    hex(manifest, &<[u8; 32]>::from(proven.envelope.root))?;
    manifest.write_all(b"\n")?;
    metadata(provenance, &name, &portable, &proven.envelope, &checkpoints)?;
    Ok(bytes.len())
}

fn metadata(
    output: &mut impl Write,
    name: &str,
    portable: &Portable,
    envelope: &Envelope,
    checkpoints: &[F; 4],
) -> TestResult {
    write!(output, "{name}\t")?;
    hex(output, portable.case.circuit.digest().as_bytes())?;
    let stages = envelope
        .claim
        .component_stages()
        .ok_or(EnvelopeError::Claim)?;
    for values in [
        envelope.claim.point(),
        core::slice::from_ref(&envelope.claim.value()),
        stages.outer(),
        stages.inner(),
        envelope.ring.outgoing_point().into_slice(),
        core::slice::from_ref(&envelope.ring.outgoing_value()),
        checkpoints,
    ] {
        output.write_all(b"\t")?;
        fields(output, values)?;
    }
    output.write_all(b"\n")?;
    Ok(())
}

fn create(directory: &Path, name: &str) -> std::io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(directory.join(name))
}

fn fields(output: &mut impl Write, values: &[F]) -> std::io::Result<()> {
    if values.is_empty() {
        output.write_all(b"-")?;
    }
    for &value in values {
        hex(output, &<[u8; 16]>::from(TowerBytes::from(value)))?;
    }
    Ok(())
}

fn hex(output: &mut impl Write, bytes: &[u8]) -> std::io::Result<()> {
    for byte in bytes {
        write!(output, "{byte:02x}")?;
    }
    Ok(())
}

#[test]
fn portable_boolean_columns_match_independent_dense_mles() -> TestResult {
    for variant in [
        Variant::Main,
        Variant::Circuit,
        Variant::Public,
        Variant::Identity,
        Variant::Order,
    ] {
        let portable = Portable::new(1, variant)?;
        let mut point = Vec::new();
        for value in 3_u128..11 {
            point.push(F::from(TowerBytes::from(value.to_le_bytes())));
        }
        let mut dense: Vec<F> = portable
            .bits
            .iter()
            .flat_map(|byte| {
                (0..8).map(move |bit| F::from_bool(byte & (1 << bit) != 0))
            })
            .collect();
        for coordinate in point.iter().rev() {
            for index in 0..dense.len() / 2 {
                dense[index] = dense[2 * index]
                    + *coordinate * (dense[2 * index] + dense[2 * index + 1]);
            }
            dense.truncate(dense.len() / 2);
        }
        assert_eq!(dense, [portable.evaluate(&point)]);
        for (row, &public) in portable
            .bits
            .as_chunks::<16>()
            .0
            .iter()
            .zip(&portable.case.public)
        {
            let constant = u8::from(variant == Variant::Circuit);
            assert_eq!((row[0] & 1) ^ public ^ constant, 0);
        }
    }
    Ok(())
}

#[test]
fn portable_capture_keeps_its_n17_ceiling() -> TestResult {
    let error = Portable::new(18, Variant::Main)
        .err()
        .ok_or(EnvelopeError::Claim)?;
    assert!(matches!(
        error.downcast_ref::<EnvelopeError>(),
        Some(EnvelopeError::Limit { quantity: Quantity::Capacity, actual, limit })
            if *actual == 1 << 18 && *limit == 1 << 17
    ));
    Ok(())
}

#[test]
fn identity_capture_rejects_wrong_shapes_and_oversized_inputs() -> TestResult {
    let small = Portable::new(0, Variant::Main)?;
    let error = check_identity_inputs(&small, &[])
        .err()
        .ok_or(EnvelopeError::Claim)?;
    assert!(matches!(
        error.downcast_ref::<EnvelopeError>(),
        Some(EnvelopeError::Context)
    ));
    let mut portable = Portable::raw_n18()?;
    check_identity_inputs(&portable, &[])?;
    portable.identity.resize(129, 0);
    let error = check_identity_inputs(&portable, &[])
        .err()
        .ok_or(EnvelopeError::Claim)?;
    assert!(matches!(
        error.downcast_ref::<EnvelopeError>(),
        Some(EnvelopeError::Limit {
            quantity: Quantity::Capacity,
            actual: 129,
            limit: 128,
        })
    ));
    portable.identity.clear();
    let oversized = vec![0_u8; AG18_CAPTURE_BYTES + 1];
    let error = check_identity_inputs(&portable, &oversized)
        .err()
        .ok_or(EnvelopeError::Claim)?;
    assert!(matches!(
        error.downcast_ref::<EnvelopeError>(),
        Some(EnvelopeError::Limit { quantity: Quantity::Capacity, actual, limit })
            if *actual == AG18_CAPTURE_BYTES + 1 && *limit == AG18_CAPTURE_BYTES
    ));
    Ok(())
}

#[test]
fn identity_files_reject_excess_and_preserve_existing_bytes() -> TestResult {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let directory = std::env::temp_dir().join(format!(
        "b-spartan-ag18-identity-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir(&directory)?;
    let error = write_capture_file(&directory, "oversized", &[1, 2], 1)
        .err()
        .ok_or(EnvelopeError::Claim)?;
    assert!(matches!(
        error.downcast_ref::<EnvelopeError>(),
        Some(EnvelopeError::Limit {
            quantity: Quantity::Capacity,
            actual: 2,
            limit: 1,
        })
    ));
    assert!(!directory.join("oversized").exists());
    write_capture_file(&directory, "identity", &[1, 2], 2)?;
    let error = write_capture_file(&directory, "identity", &[3], 2)
        .err()
        .ok_or(EnvelopeError::Claim)?;
    assert!(matches!(
        error.downcast_ref::<std::io::Error>(),
        Some(error) if error.kind() == ErrorKind::AlreadyExists
    ));
    assert_eq!(std::fs::read(directory.join("identity"))?, [1, 2]);
    std::fs::remove_dir_all(directory)?;
    Ok(())
}

#[test]
fn main_packed_oracle_matches_dense_and_high_bit_inputs() -> TestResult {
    for variables in [1, 9] {
        let portable = Portable::new(variables, Variant::Main)?;
        let point: Vec<F> = (3_u128..3 + u128::from(variables))
            .map(|value| F::from(TowerBytes::from(value.to_le_bytes())))
            .collect();
        let mut dense: Vec<F> = portable
            .bits
            .as_chunks::<16>()
            .0
            .iter()
            .map(|&bytes| F::from(TowerBytes::from(bytes)))
            .collect();
        for coordinate in point.iter().rev() {
            for index in 0..dense.len() / 2 {
                dense[index] = dense[2 * index]
                    + *coordinate * (dense[2 * index] + dense[2 * index + 1]);
            }
            dense.truncate(dense.len() / 2);
        }
        assert_eq!(dense, [main_packed_value(&point)]);
    }
    for instance in [0, 1, 1 << 17, (1 << 18) - 1] {
        let point: [F; 18] = core::array::from_fn(|index| {
            F::from_bool(instance & (1 << (17 - index)) != 0)
        });
        let mut bytes = [0_u8; 16];
        for column in 0..128 {
            bytes[column / 8] |=
                private_bit(instance, column, Variant::Main) << (column % 8);
        }
        assert_eq!(main_packed_value(&point), F::from(TowerBytes::from(bytes)));
    }
    Ok(())
}
