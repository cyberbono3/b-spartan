use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::Path;

use b_spartan_core::{CryptographicHasher, Keccak256Hash, TowerBytes};

use super::*;
use crate::r1cs::{SparseEntry, WitnessBatch};
use crate::sumcheck::prove_reduction;

const SEED: u64 = 0x0d01_2026_1202;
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
        self.check_relation();
        let request = self.case.request(statement, self.bits.capacity())?;
        let mut budget = generation_budget();
        let mut transcript = Transcript::fresh();
        let context = Prepared::new(
            &request,
            &transcript.allocation_snapshot(),
            0,
            &mut budget,
        )?;
        let witness = WitnessBatch::new(
            statement,
            &self.bits,
            &self.case.spartan.frontend,
            &mut budget,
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
            &mut budget,
        )?;
        let root = state.root();
        let state_bytes = size(PCS_RETAINED as u128 + self.bits.len() as u128)?;
        context.bind(root, state_bytes, &mut transcript, &mut budget)?;
        let spartan = prove_reduction(
            &context.spartan_request(state_bytes)?,
            &witness,
            &mut transcript,
            &mut budget,
        )?;
        let claim = verified_claim(&context, root, &spartan, state_bytes)?;
        assert_eq!(claim.value(), self.evaluate(claim.point()));
        let ring = prove_ring_opening(
            state,
            &context.ring_request(root, &claim, spartan.codec_storage()?)?,
            &mut transcript,
            &mut budget,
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
    let mut verifier = Transcript::fresh();
    let mut budget = generation_budget();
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
    output: &mut File,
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

fn fields(output: &mut File, values: &[F]) -> std::io::Result<()> {
    if values.is_empty() {
        output.write_all(b"-")?;
    }
    for &value in values {
        hex(output, &<[u8; 16]>::from(TowerBytes::from(value)))?;
    }
    Ok(())
}

fn hex(output: &mut File, bytes: &[u8]) -> std::io::Result<()> {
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
