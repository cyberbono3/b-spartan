use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
use std::time::{Duration, Instant};

use b_spartan_core::{
    BinaryField128, ClaimError, CodecBudget, CodecError, CodecLimits,
    CodecResource, CryptographicHasher, Keccak256Hash, LayoutError,
    LayoutLimits, OriginalDimensions, PackedClaim, PackedShape, TowerBytes,
    Transcript,
};
use b_spartan_pcs::{
    CallerMemory, CandidateGeometry, CommitmentError, CommitmentLimits,
    CommitmentRequest, CommitmentRoot, CommitmentScratch, GeometryLimits,
    OpeningCodecError, OpeningError, OpeningLimits, OpeningRequest,
    OpeningWireVersion, ParameterError, PcsProfile, TranscriptLimits,
    component,
};
use p3_multilinear_util::{point::PointView, poly::Poly};
use thiserror::Error;

const PROFILE: PcsProfile = PcsProfile::LigeritoNativeGf128ExtensionV2;
const MAX_VARIABLES: u32 = 17;
const STRUCTURAL_BYTES: usize = 16_384;
const TABLE_DOMAIN: &[u8; 30] = b"b-spartan/pcs-example/table/v1";
const POINT_DOMAIN: &[u8; 30] = b"b-spartan/pcs-example/point/v1";
const HELP: &[u8] = b"Usage: ligerito --component [--num-variables N]\n\
       ligerito --help\n\
N is decimal, from 0 through 17 (default 9).\n\
Experimental non-ZK PCS component demonstration. Runtime profile unapproved.\n\
This is not a composed Boolean R1CS proof or a security claim.\n";

#[derive(Debug, Error)]
enum DemoError {
    #[error("explicit --component selection is required")]
    ComponentRequired,
    #[error("--help must be the only argument")]
    HelpMustBeStandalone,
    #[error("--component occurs more than once")]
    DuplicateComponent,
    #[error("--num-variables occurs more than once")]
    DuplicateDimension,
    #[error("--num-variables needs a decimal value")]
    MissingDimension,
    #[error("the dimension must contain one or two decimal digits")]
    InvalidDimension,
    #[error("dimension {variables} exceeds {MAX_VARIABLES}")]
    UnsupportedDimension { variables: u32 },
    #[error("unknown option or unexpected positional argument")]
    UnexpectedArgument,
    #[error("argument length {bytes} exceeds 32 bytes")]
    ArgumentLength { bytes: usize },
    #[error("more than three arguments were supplied")]
    ArgumentCount,
    #[error("example size arithmetic does not fit this platform")]
    SizeOverflow,
    #[error("table has {actual} entries; expected {expected}")]
    TableLength { expected: usize, actual: usize },
    #[error("point has {actual} coordinates; expected {expected}")]
    PointLength { expected: usize, actual: usize },
    #[error("checked shape and PCS geometry disagree")]
    ShapeMismatch,
    #[error("folding did not produce a constant polynomial")]
    Nonconstant,
    #[error("caller live bytes {actual} exceed current cap {limit}")]
    CurrentMemory { actual: usize, limit: usize },
    #[error("caller retained bytes {actual} exceed current cap {limit}")]
    CurrentRetained { actual: usize, limit: usize },
    #[error(transparent)]
    Layout(#[from] LayoutError),
    #[error(transparent)]
    Claim(#[from] ClaimError),
    #[error(transparent)]
    Codec(#[from] CodecError),
    #[error(transparent)]
    Parameters(#[from] ParameterError),
    #[error(transparent)]
    Commitment(#[from] CommitmentError),
    #[error(transparent)]
    Opening(#[from] OpeningError),
    #[error(transparent)]
    ProofLength(#[from] OpeningCodecError),
    #[error(transparent)]
    Output(#[from] io::Error),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Dimension(u32);

impl Dimension {
    fn new(variables: u32) -> Result<Self, DemoError> {
        if variables > MAX_VARIABLES {
            return Err(DemoError::UnsupportedDimension { variables });
        }
        Ok(Self(variables))
    }

    fn elements(self) -> Result<usize, DemoError> {
        power_of_two(self.0)
    }
}

impl TryFrom<&OsStr> for Dimension {
    type Error = DemoError;

    fn try_from(value: &OsStr) -> Result<Self, Self::Error> {
        let text = value.to_str().ok_or(DemoError::InvalidDimension)?;
        if text.is_empty()
            || text.len() > 2
            || !text.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(DemoError::InvalidDimension);
        }
        let variables =
            text.parse().map_err(|_| DemoError::InvalidDimension)?;
        Self::new(variables)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Help,
    Component(Dimension),
}

struct Arguments<I> {
    input: I,
    count: usize,
}

impl<I: Iterator<Item = OsString>> Arguments<I> {
    fn next(&mut self) -> Result<Option<OsString>, DemoError> {
        let Some(argument) = self.input.next() else {
            return Ok(None);
        };
        self.count += 1;
        if self.count > 3 {
            return Err(DemoError::ArgumentCount);
        }
        let bytes = argument.len();
        if bytes > 32 {
            return Err(DemoError::ArgumentLength { bytes });
        }
        Ok(Some(argument))
    }
}

impl Command {
    fn parse(input: impl Iterator<Item = OsString>) -> Result<Self, DemoError> {
        let mut arguments = Arguments { input, count: 0 };
        let mut component = false;
        let mut dimension = None;
        while let Some(argument) = arguments.next()? {
            match argument.to_str() {
                Some("--help") => {
                    if arguments.count != 1 || arguments.next()?.is_some() {
                        return Err(DemoError::HelpMustBeStandalone);
                    }
                    return Ok(Self::Help);
                }
                Some("--component") => {
                    if component {
                        return Err(DemoError::DuplicateComponent);
                    }
                    component = true;
                }
                Some("--num-variables") => {
                    if dimension.is_some() {
                        return Err(DemoError::DuplicateDimension);
                    }
                    let value =
                        arguments.next()?.ok_or(DemoError::MissingDimension)?;
                    dimension = Some(Dimension::try_from(value.as_os_str())?);
                }
                _ => return Err(DemoError::UnexpectedArgument),
            }
        }
        if !component {
            return Err(DemoError::ComponentRequired);
        }
        Ok(Self::Component(dimension.unwrap_or(Dimension(9))))
    }
}

struct Demo {
    dimension: Dimension,
    shape: PackedShape,
    geometry: CandidateGeometry,
    limits: OpeningLimits,
}

impl Demo {
    fn new(dimension: Dimension) -> Result<Self, DemoError> {
        let elements = dimension.elements()?;
        let limits = opening_limits(dimension)?;
        let geometry =
            CandidateGeometry::new(elements, &limits.commitment.geometry)?;
        let shape = PackedShape::new(
            OriginalDimensions {
                batch_size: elements,
                rows: 1,
                public_bits: 0,
                private_bits: 0,
            },
            &LayoutLimits {
                max_batch_size: power_of_two(MAX_VARIABLES)?,
                max_rows: 1,
                max_input_wires: 1,
                max_public_bits: 0,
                max_private_bits: 0,
                max_table_elements: power_of_two(25)?,
                max_table_bytes: power_of_two(29)?,
            },
        )?;
        if shape.dimensions().packed_elements != geometry.packed_elements()
            || shape.dimensions().n_p != dimension.0
        {
            return Err(DemoError::ShapeMismatch);
        }
        Ok(Self {
            dimension,
            shape,
            geometry,
            limits,
        })
    }

    fn table(
        &self,
        budget: &mut CodecBudget,
    ) -> Result<Vec<BinaryField128>, DemoError> {
        let count = self.geometry.packed_elements();
        self.memory(bytes_for(count)?, 0)?;
        budget.charge(CodecResource::Work, product(count, 256)?)?;
        let mut table =
            budget.allocate(u64_size(count)?, 1 << MAX_VARIABLES)?;
        self.memory(capacity_bytes(&table)?, 0)?;
        for index in 0..count {
            table.push(derived_value(TABLE_DOMAIN, u64_size(index)?));
        }
        Ok(table)
    }

    fn point(
        &self,
        table_bytes: usize,
        budget: &mut CodecBudget,
    ) -> Result<Vec<BinaryField128>, DemoError> {
        let count = usize::try_from(self.dimension.0)
            .map_err(|_| DemoError::SizeOverflow)?;
        self.check_overlap(table_bytes, bytes_for(count)?)?;
        budget.charge(CodecResource::Work, product(count, 256)?)?;
        let mut point =
            budget.allocate(u64_size(count)?, u64::from(MAX_VARIABLES))?;
        self.check_overlap(table_bytes, capacity_bytes(&point)?)?;
        for index in 0..count {
            let bytes = match index {
                0 => [0; 16],
                1 => 1_u128.to_le_bytes(),
                _ => {
                    let mut bytes: [u8; 16] = TowerBytes::from(derived_value(
                        POINT_DOMAIN,
                        u64_size(index)?,
                    ))
                    .into();
                    bytes[0] |= 2;
                    bytes
                }
            };
            point.push(BinaryField128::from(TowerBytes::from(bytes)));
        }
        Ok(point)
    }

    fn polynomial(
        &self,
        table: Vec<BinaryField128>,
    ) -> Result<Poly<BinaryField128>, DemoError> {
        let expected = self.geometry.packed_elements();
        let actual = table.len();
        if actual != expected || !actual.is_power_of_two() {
            return Err(DemoError::TableLength { expected, actual });
        }
        Ok(Poly::new(table))
    }

    fn memory(
        &self,
        table_bytes: usize,
        point_bytes: usize,
    ) -> Result<CallerMemory, DemoError> {
        let retained_bytes = sum(table_bytes, point_bytes)?;
        let live_bytes = sum(STRUCTURAL_BYTES, retained_bytes)?;
        let limit = self.limits.commitment.max_peak_bytes;
        if live_bytes > limit {
            return Err(DemoError::CurrentMemory {
                actual: live_bytes,
                limit,
            });
        }
        let limit = self.limits.commitment.max_retained_bytes;
        if retained_bytes > limit {
            return Err(DemoError::CurrentRetained {
                actual: retained_bytes,
                limit,
            });
        }
        Ok(CallerMemory {
            live_bytes,
            retained_bytes,
        })
    }

    fn check_overlap(
        &self,
        table_bytes: usize,
        point_bytes: usize,
    ) -> Result<(), DemoError> {
        let caller = self.memory(table_bytes, point_bytes)?;
        let actual =
            sum(caller.live_bytes, self.limits.commitment.max_retained_bytes)?;
        let limit = self.limits.commitment.max_peak_bytes;
        if actual > limit {
            return Err(DemoError::CurrentMemory { actual, limit });
        }
        Ok(())
    }

    fn commitment_request<'a>(
        &'a self,
        table: &'a [BinaryField128],
        table_bytes: usize,
    ) -> Result<CommitmentRequest<'a>, DemoError> {
        Ok(CommitmentRequest {
            caller_memory: self.memory(table_bytes, 0)?,
            profile: PROFILE,
            geometry: &self.geometry,
            table,
            limits: &self.limits.commitment,
        })
    }

    fn request<'a>(
        &'a self,
        root: CommitmentRoot,
        claim: &'a PackedClaim<'a>,
        point_bytes: usize,
    ) -> Result<OpeningRequest<'a>, DemoError> {
        Ok(OpeningRequest {
            wire_version: OpeningWireVersion::V1,
            caller_memory: self.memory(0, point_bytes)?,
            profile: PROFILE,
            geometry: &self.geometry,
            root,
            claim,
            limits: &self.limits,
        })
    }
}

fn power_of_two(exponent: u32) -> Result<usize, DemoError> {
    let value = 1_u64.checked_shl(exponent).ok_or(DemoError::SizeOverflow)?;
    usize::try_from(value).map_err(|_| DemoError::SizeOverflow)
}

fn sum(left: usize, right: usize) -> Result<usize, DemoError> {
    left.checked_add(right).ok_or(DemoError::SizeOverflow)
}

fn product(left: usize, right: usize) -> Result<usize, DemoError> {
    left.checked_mul(right).ok_or(DemoError::SizeOverflow)
}

fn u64_size(value: usize) -> Result<u64, DemoError> {
    u64::try_from(value).map_err(|_| DemoError::SizeOverflow)
}

fn bytes_for(elements: usize) -> Result<usize, DemoError> {
    product(elements, size_of::<BinaryField128>())
}

fn capacity_bytes(values: &Vec<BinaryField128>) -> Result<usize, DemoError> {
    bytes_for(values.capacity())
}

fn opening_limits(dimension: Dimension) -> Result<OpeningLimits, DemoError> {
    Ok(OpeningLimits {
        commitment: CommitmentLimits {
            geometry: GeometryLimits {
                max_packed_elements: power_of_two(MAX_VARIABLES)?,
                max_row_width: 256,
                max_encoded_rows: 2048,
                max_tree_depth: 11,
                max_allocation_bytes: power_of_two(24)?,
                max_work_units: power_of_two(20)?,
            },
            max_peak_bytes: power_of_two(27)?,
            max_retained_bytes: power_of_two(26)?,
            max_work_units: power_of_two(38)?,
        },
        transcript: TranscriptLimits {
            max_frame_bytes: 8192,
            max_buffer_bytes: 65_536,
            max_draws: if dimension.0 <= 8 { 0 } else { 16_384 },
        },
    })
}

fn attempt_budget() -> Result<CodecBudget, DemoError> {
    Ok(CodecBudget::new(CodecLimits {
        bytes: power_of_two(24)?,
        allocation: power_of_two(29)?,
        work: power_of_two(38)?,
    }))
}

fn derived_value(domain: &[u8; 30], index: u64) -> BinaryField128 {
    let mut message = [0; 39];
    message[..30].copy_from_slice(domain);
    message[31..].copy_from_slice(&index.to_le_bytes());
    let digest = Keccak256Hash.hash_slice(&message);
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&digest[..16]);
    TowerBytes::from(bytes).into()
}

fn evaluate(
    mut polynomial: Poly<BinaryField128>,
    point: &[BinaryField128],
    budget: &mut CodecBudget,
) -> Result<BinaryField128, DemoError> {
    let expected = polynomial.num_variables();
    if point.len() != expected {
        return Err(DemoError::PointLength {
            expected,
            actual: point.len(),
        });
    }
    let pairs = polynomial
        .num_evals()
        .checked_sub(1)
        .ok_or(DemoError::Nonconstant)?;
    budget.charge(CodecResource::Work, product(pairs, 3)?)?;
    for coordinate in point {
        polynomial.fix_prefix_var_mut(*coordinate);
    }
    polynomial.as_constant().ok_or(DemoError::Nonconstant)
}

struct VerifiedReport<'a> {
    demo: &'a Demo,
    commitment: Duration,
    opening: Duration,
    verification: Duration,
    proof_bytes: usize,
    caller_bytes: usize,
}

impl VerifiedReport<'_> {
    fn write(&self, output: &mut impl Write) -> Result<(), DemoError> {
        writeln!(
            output,
            "Experimental non-ZK PCS component; runtime profile unapproved."
        )?;
        writeln!(
            output,
            "No composed Boolean R1CS proof or security level is claimed."
        )?;
        writeln!(
            output,
            "Dimension: {}; P: {}; branch: {:?}",
            self.demo.dimension.0,
            self.demo.geometry.packed_elements(),
            self.demo.geometry.branch()
        )?;
        for (index, level) in self.demo.geometry.levels().iter().enumerate() {
            writeln!(
                output,
                "Level {index}: fold {}; distinct queries {}; encoded rows {}",
                level.fold_variables, level.queries, level.encoded_rows
            )?;
        }
        writeln!(
            output,
            "Terminal elements: {}",
            self.demo.geometry.terminal_elements()
        )?;
        writeln!(
            output,
            "Commitment: {:?}; opening: {:?}; verification: {:?}",
            self.commitment, self.opening, self.verification
        )?;
        writeln!(
            output,
            "Exact V1 component proof bytes: {} (excludes expected context)",
            self.proof_bytes
        )?;
        writeln!(
            output,
            "Verification caller storage: {} bytes (capacity plus structural allowance)",
            self.caller_bytes
        )?;
        writeln!(
            output,
            "Component verification succeeded against the original root."
        )?;
        output.flush()?;
        Ok(())
    }
}

fn write_help(output: &mut impl Write) -> Result<(), DemoError> {
    output.write_all(HELP)?;
    output.flush()?;
    Ok(())
}

fn main() -> Result<(), DemoError> {
    let command = Command::parse(std::env::args_os().skip(1))?;
    let Command::Component(dimension) = command else {
        return write_help(&mut io::stdout().lock());
    };
    let demo = Demo::new(dimension)?;
    let mut prover_budget = attempt_budget()?;
    let table = demo.table(&mut prover_budget)?;
    let table_bytes = capacity_bytes(&table)?;
    let polynomial = demo.polynomial(table)?;
    let mut scratch = CommitmentScratch::default();
    let commitment_request =
        demo.commitment_request(polynomial.as_slice(), table_bytes)?;
    let start = Instant::now();
    let state = component::commit(
        &mut scratch,
        commitment_request,
        &mut prover_budget,
    )?;
    let commitment = start.elapsed();
    let root = state.root();

    let point = demo.point(table_bytes, &mut prover_budget)?;
    let point_bytes = capacity_bytes(&point)?;
    let value = evaluate(polynomial, &point, &mut prover_budget)?;
    let claim = PackedClaim::new(PointView::new(&point), value, &demo.shape)?;
    let mut request = demo.request(root, &claim, point_bytes)?;
    let mut prover_transcript = Transcript::fresh();
    let start = Instant::now();
    let proof = component::open(
        state,
        &request,
        &mut prover_transcript,
        &mut prover_budget,
    )?;
    let opening = start.elapsed();
    drop(scratch);
    let proof_bytes = {
        let allocation = prover_transcript.allocation_snapshot();
        drop(prover_transcript);
        request.caller_memory = demo.memory(0, point_bytes)?;
        component::encoded_len(
            &proof,
            &request,
            &allocation,
            &mut prover_budget,
        )?
    };

    let mut verifier_transcript = Transcript::fresh();
    let mut verifier_budget = attempt_budget()?;
    request.caller_memory = demo.memory(0, point_bytes)?;
    let start = Instant::now();
    component::verify(
        &proof,
        &request,
        &mut verifier_transcript,
        &mut verifier_budget,
    )?;
    let verification = start.elapsed();
    VerifiedReport {
        demo: &demo,
        commitment,
        opening,
        verification,
        proof_bytes,
        caller_bytes: request.caller_memory.live_bytes,
    }
    .write(&mut io::stdout().lock())
}

#[cfg(test)]
#[path = "ligerito/tests/mod.rs"]
mod tests;
