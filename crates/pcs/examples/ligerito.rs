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
                max_batch_size: power_of_two(17)?,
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
                max_packed_elements: power_of_two(17)?,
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
    let commitment_request = CommitmentRequest {
        caller_memory: demo.memory(table_bytes, 0)?,
        profile: PROFILE,
        geometry: &demo.geometry,
        table: polynomial.as_slice(),
        limits: &demo.limits.commitment,
    };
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
    demo.check_overlap(table_bytes, point_bytes)?;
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
mod tests {
    use super::*;
    use b_spartan_pcs::{
        CommitmentQuantity, CommitmentRoot, PcsBranch, PcsTranscriptError,
    };

    type TestResult = Result<(), Box<dyn std::error::Error>>;
    fn evaluate_table(
        table: Vec<BinaryField128>,
        point: &[BinaryField128],
        setup: &Demo,
        budget: &mut CodecBudget,
    ) -> Result<BinaryField128, DemoError> {
        evaluate(setup.polynomial(table)?, point, budget)
    }

    fn parse(arguments: &[&str]) -> Result<Command, DemoError> {
        Command::parse(arguments.iter().map(OsString::from))
    }

    fn field(value: u128) -> BinaryField128 {
        TowerBytes::from(value.to_le_bytes()).into()
    }

    fn literal(value: &str) -> Result<BinaryField128, std::num::ParseIntError> {
        Ok(
            TowerBytes::from(u128::from_str_radix(value, 16)?.to_be_bytes())
                .into(),
        )
    }

    #[test]
    fn command_accepts_explicit_mode_help_and_option_order() -> TestResult {
        assert_eq!(parse(&["--help"])?, Command::Help);
        assert_eq!(parse(&["--component"])?, Command::Component(Dimension(9)));
        for arguments in [
            ["--component", "--num-variables", "0"],
            ["--num-variables", "0", "--component"],
        ] {
            assert_eq!(parse(&arguments)?, Command::Component(Dimension(0)));
        }
        assert_eq!(
            parse(&["--component", "--num-variables", "17"])?,
            Command::Component(Dimension(17))
        );
        Ok(())
    }

    #[test]
    fn command_rejects_missing_modes_and_duplicate_flags() -> TestResult {
        for args in [&[][..], &["--num-variables", "2"][..]] {
            assert!(matches!(parse(args), Err(DemoError::ComponentRequired)));
        }
        assert!(matches!(
            parse(&["--component", "--component"]),
            Err(DemoError::DuplicateComponent)
        ));
        assert!(matches!(
            parse(&["--num-variables", "2", "--num-variables", "3"]),
            Err(DemoError::DuplicateDimension)
        ));
        for args in [["--help", "extra"], ["--component", "--help"]] {
            assert!(matches!(
                parse(&args),
                Err(DemoError::HelpMustBeStandalone)
            ));
        }
        assert!(matches!(
            parse(&["--num-variables", "2", "--help"]),
            Err(DemoError::HelpMustBeStandalone)
        ));
        assert_eq!(parse(&["--component"])?, Command::Component(Dimension(9)));
        Ok(())
    }

    #[test]
    fn command_rejects_malformed_and_oversized_dimensions() -> TestResult {
        for value in ["", "-1", "+1", "x", "999", "1.0", " 1"] {
            assert!(matches!(
                parse(&["--component", "--num-variables", value]),
                Err(DemoError::InvalidDimension)
            ));
        }
        assert!(matches!(
            parse(&["--component", "--num-variables", "18"]),
            Err(DemoError::UnsupportedDimension { variables: 18 })
        ));
        assert!(matches!(
            parse(&["--component", "--num-variables"]),
            Err(DemoError::MissingDimension)
        ));
        for args in [&["unknown"][..], &["--component", "extra"][..]] {
            assert!(matches!(parse(args), Err(DemoError::UnexpectedArgument)));
        }
        assert!(matches!(
            parse(&["--component", "--num-variables", "1", "extra"]),
            Err(DemoError::ArgumentCount)
        ));
        assert!(matches!(
            parse(&["abcdefghijklmnopqrstuvwxyz0123456"]),
            Err(DemoError::ArgumentLength { bytes: 33 })
        ));
        assert!(matches!(
            Dimension::new(18),
            Err(DemoError::UnsupportedDimension { variables: 18 })
        ));
        assert_eq!(parse(&["--component"])?, Command::Component(Dimension(9)));
        Ok(())
    }

    #[test]
    fn command_bounds_iterator_reads() -> TestResult {
        let mut reads = 0;
        let arguments = std::iter::from_fn(|| {
            reads += 1;
            Some(OsString::from("--component"))
        });
        assert!(matches!(
            Command::parse(arguments),
            Err(DemoError::DuplicateComponent)
        ));
        assert_eq!(reads, 2);
        let mut arguments = ["--component", "--num-variables", "1"]
            .into_iter()
            .map(OsString::from)
            .chain(std::iter::repeat_with(|| OsString::from("extra")));
        assert!(matches!(
            Command::parse(&mut arguments),
            Err(DemoError::ArgumentCount)
        ));
        assert_eq!(arguments.next(), Some(OsString::from("extra")));
        assert_eq!(parse(&["--component"])?, Command::Component(Dimension(9)));
        Ok(())
    }

    #[test]
    fn table_hashes_match_independent_tower_byte_literals() -> TestResult {
        for (index, expected) in [
            (0, "31154f3c229d563c1cde2c4a5df8c3ff"),
            (1, "540b20ac0c7763d768f4b06eeb82042e"),
            (2, "941b4e374fb9426e7cf5d3240a4985ac"),
            (3, "1950e316c5ab57a50e138c0f2d04bc22"),
            (256, "af0e387b20b31841355d48a0336ba8e3"),
            (131_071, "c0553a3c7a31a8dccd7ebe9696e91ce5"),
        ] {
            assert_eq!(derived_value(TABLE_DOMAIN, index), literal(expected)?);
        }
        Ok(())
    }

    #[test]
    fn generators_preserve_prefixes_positions_and_scalar_shape() -> TestResult {
        let maximum = Demo::new(Dimension::new(17)?)?;
        let reference = maximum.table(&mut attempt_budget()?)?;
        let reference_point = maximum
            .point(capacity_bytes(&reference)?, &mut attempt_budget()?)?;
        for (index, expected) in [
            (0, "00000000000000000000000000000000"),
            (1, "01000000000000000000000000000000"),
            (2, "3f7821f0f2e2b14a997de922b4ef4015"),
            (8, "ff3c0682d5308ac577858c3a4455a797"),
            (16, "7e6b4cf9e1be90eee0517dee6289372a"),
        ] {
            assert_eq!(reference_point[index], literal(expected)?);
        }
        for dimension in [0, 1, 2, 3, 9, 17] {
            let setup = Demo::new(Dimension::new(dimension)?)?;
            let table = setup.table(&mut attempt_budget()?)?;
            let point =
                setup.point(capacity_bytes(&table)?, &mut attempt_budget()?)?;
            assert_eq!(table.len(), power_of_two(dimension)?);
            assert_eq!(table, reference[..table.len()]);
            assert_eq!(point.len(), usize::try_from(dimension)?);
            assert_eq!(point, reference_point[..point.len()]);
            assert!(dimension == 0 || table[0] != table[table.len() - 1]);
            assert!(
                point
                    .iter()
                    .skip(2)
                    .all(|value| *value != field(0) && *value != field(1))
            );
        }
        Ok(())
    }

    #[test]
    fn checked_shapes_select_exact_branch_boundaries() -> TestResult {
        for (dimension, branch, folds, terminal) in [
            (0, PcsBranch::Direct, &[0][..], 1),
            (1, PcsBranch::Direct, &[0][..], 2),
            (8, PcsBranch::Direct, &[0][..], 256),
            (9, PcsBranch::SmallRecursive, &[1, 1][..], 128),
            (16, PcsBranch::SmallRecursive, &[8, 1][..], 128),
            (17, PcsBranch::LargeRecursive, &[8, 1][..], 256),
        ] {
            let setup = Demo::new(Dimension::new(dimension)?)?;
            assert_eq!(
                setup.shape.dimensions().packed_elements,
                setup.geometry.packed_elements()
            );
            assert_eq!(setup.shape.dimensions().n_p, dimension);
            assert_eq!(setup.geometry.branch(), branch);
            assert_eq!(setup.geometry.terminal_elements(), terminal);
            let actual: Vec<_> = setup
                .geometry
                .levels()
                .iter()
                .map(|level| level.fold_variables)
                .collect();
            assert_eq!(actual, folds);
            let queries = if branch == PcsBranch::Direct { 0 } else { 160 };
            assert!(
                setup
                    .geometry
                    .levels()
                    .iter()
                    .all(|level| level.queries == queries)
            );
        }
        Ok(())
    }

    #[test]
    fn ordinary_folding_matches_hand_calculations_in_msb_order() -> TestResult {
        let scalar = Demo::new(Dimension::new(0)?)?;
        assert_eq!(
            evaluate_table(
                vec![field(7)],
                &[],
                &scalar,
                &mut attempt_budget()?
            )?,
            field(7)
        );
        let pair = Demo::new(Dimension::new(1)?)?;
        for coordinate in [field(0), field(1), field(2)] {
            assert_eq!(
                evaluate_table(
                    vec![field(3), field(5)],
                    &[coordinate],
                    &pair,
                    &mut attempt_budget()?
                )?,
                field(3) + coordinate * (field(3) + field(5))
            );
        }
        let four = Demo::new(Dimension::new(2)?)?;
        let table = vec![field(3), field(5), field(7), field(11)];
        assert_eq!(
            evaluate_table(
                table.clone(),
                &[field(1), field(0)],
                &four,
                &mut attempt_budget()?
            )?,
            field(7)
        );
        assert_eq!(
            evaluate_table(
                table.clone(),
                &[field(0), field(1)],
                &four,
                &mut attempt_budget()?
            )?,
            field(5)
        );
        let x = field(2);
        let y = field(3);
        let expected = (field(1) + x) * (field(1) + y) * field(3)
            + (field(1) + x) * y * field(5)
            + x * (field(1) + y) * field(7)
            + x * y * field(11);
        assert_eq!(
            evaluate_table(table, &[x, y], &four, &mut attempt_budget()?)?,
            expected
        );
        Ok(())
    }

    #[test]
    fn folding_rejects_dimensions_before_dependency_assertions() -> TestResult {
        let setup = Demo::new(Dimension::new(1)?)?;
        for table in [vec![], vec![field(1)], vec![field(1); 3]] {
            assert!(matches!(
                evaluate_table(
                    table,
                    &[field(0)],
                    &setup,
                    &mut attempt_budget()?
                ),
                Err(DemoError::TableLength { expected: 2, .. })
            ));
        }
        assert!(matches!(
            evaluate_table(
                vec![field(1); 2],
                &[],
                &setup,
                &mut attempt_budget()?
            ),
            Err(DemoError::PointLength {
                expected: 1,
                actual: 0
            })
        ));
        Ok(())
    }

    #[test]
    fn generators_charge_actual_allocations_exactly_once() -> TestResult {
        let setup = Demo::new(Dimension::new(3)?)?;
        let allowance = 4096;
        for point in [false, true] {
            let mut budget = CodecBudget::new(CodecLimits {
                bytes: 4096,
                allocation: allowance,
                work: 1 << 20,
            });
            let values = if point {
                setup.point(0, &mut budget)?
            } else {
                setup.table(&mut budget)?
            };
            let charged = capacity_bytes(&values)?;
            drop(values);
            budget.charge(
                CodecResource::Allocation,
                allowance
                    .checked_sub(charged)
                    .ok_or(DemoError::SizeOverflow)?,
            )?;
            assert!(matches!(
                budget.charge(CodecResource::Allocation, 1),
                Err(CodecError::ResourceLimit {
                    resource: CodecResource::Allocation,
                    requested: 1,
                    remaining: 0
                })
            ));
        }
        Ok(())
    }

    #[test]
    fn setup_work_and_allocation_exhaustion_persist() -> TestResult {
        let setup = Demo::new(Dimension::new(1)?)?;
        for resource in [CodecResource::Allocation, CodecResource::Work] {
            let mut budget = CodecBudget::new(CodecLimits {
                bytes: 4096,
                allocation: if resource == CodecResource::Allocation {
                    0
                } else {
                    4096
                },
                work: if resource == CodecResource::Work {
                    0
                } else {
                    1 << 20
                },
            });
            assert!(
                matches!(setup.table(&mut budget), Err(DemoError::Codec(CodecError::ResourceLimit { resource: actual, .. })) if actual == resource)
            );
            assert!(matches!(
                setup.table(&mut budget),
                Err(DemoError::Codec(CodecError::Failed))
            ));
            assert!(matches!(
                setup.point(0, &mut budget),
                Err(DemoError::Codec(CodecError::Failed))
            ));
        }
        let mut zero = CodecBudget::new(CodecLimits {
            bytes: 4096,
            allocation: 4096,
            work: 0,
        });
        assert!(matches!(
            evaluate_table(vec![field(1); 2], &[field(0)], &setup, &mut zero),
            Err(DemoError::Codec(CodecError::ResourceLimit {
                resource: CodecResource::Work,
                ..
            }))
        ));
        Ok(())
    }

    #[test]
    fn current_memory_limits_are_independent_of_cumulative_allowance()
    -> TestResult {
        let mut setup = Demo::new(Dimension::new(1)?)?;
        setup.limits.commitment.max_peak_bytes = STRUCTURAL_BYTES;
        assert!(matches!(
            setup.table(&mut attempt_budget()?),
            Err(DemoError::CurrentMemory { .. })
        ));
        setup.limits.commitment.max_peak_bytes = power_of_two(26)?;
        assert!(matches!(
            setup.point(32, &mut attempt_budget()?),
            Err(DemoError::CurrentMemory { .. })
        ));
        setup.limits.commitment.max_peak_bytes = power_of_two(27)?;
        setup.limits.commitment.max_retained_bytes = 0;
        assert!(matches!(
            setup.table(&mut attempt_budget()?),
            Err(DemoError::CurrentRetained {
                actual: 32,
                limit: 0
            })
        ));
        assert!(matches!(power_of_two(64), Err(DemoError::SizeOverflow)));
        assert!(matches!(
            bytes_for(usize::MAX),
            Err(DemoError::SizeOverflow)
        ));
        assert!(matches!(
            setup.memory(usize::MAX, 0),
            Err(DemoError::SizeOverflow)
        ));
        assert!(matches!(
            product(usize::MAX, 2),
            Err(DemoError::SizeOverflow)
        ));
        Ok(())
    }

    #[test]
    fn actual_direct_proof_rejects_changed_expected_context() -> TestResult {
        let setup = Demo::new(Dimension::new(1)?)?;
        let mut scratch = CommitmentScratch::default();
        let mut budget = attempt_budget()?;
        let table = [field(3), field(5)];
        let state = component::commit(
            &mut scratch,
            CommitmentRequest {
                caller_memory: setup.memory(32, 0)?,
                profile: PROFILE,
                geometry: &setup.geometry,
                table: &table,
                limits: &setup.limits.commitment,
            },
            &mut budget,
        )?;
        let root = state.root();
        let point = [field(0)];
        let claim = PackedClaim::new(
            PointView::new(point.as_slice()),
            field(3),
            &setup.shape,
        )?;
        let mut request = setup.request(root, &claim, 16)?;
        let mut transcript = Transcript::fresh();
        let proof =
            component::open(state, &request, &mut transcript, &mut budget)?;
        drop(scratch);
        let snapshot = transcript.allocation_snapshot();
        drop(transcript);
        assert_eq!(
            component::encoded_len(&proof, &request, &snapshot, &mut budget)?,
            48
        );
        component::verify(
            &proof,
            &request,
            &mut Transcript::fresh(),
            &mut attempt_budget()?,
        )?;
        request.root = CommitmentRoot::from([0; 32]);
        assert!(matches!(
            component::verify(
                &proof,
                &request,
                &mut Transcript::fresh(),
                &mut attempt_budget()?
            ),
            Err(OpeningError::DirectRoot)
        ));
        request.root = root;
        let wrong_value = PackedClaim::new(
            PointView::new(point.as_slice()),
            field(4),
            &setup.shape,
        )?;
        request.claim = &wrong_value;
        assert!(matches!(
            component::verify(
                &proof,
                &request,
                &mut Transcript::fresh(),
                &mut attempt_budget()?
            ),
            Err(OpeningError::DirectValue)
        ));
        let other_point = [field(1)];
        let wrong_point = PackedClaim::new(
            PointView::new(other_point.as_slice()),
            field(3),
            &setup.shape,
        )?;
        request.claim = &wrong_point;
        assert_eq!(table[1], field(5));
        assert_ne!(table[1], claim.value());
        assert!(matches!(
            component::verify(
                &proof,
                &request,
                &mut Transcript::fresh(),
                &mut attempt_budget()?
            ),
            Err(OpeningError::DirectValue)
        ));
        let correct_other = PackedClaim::new(
            PointView::new(other_point.as_slice()),
            field(5),
            &setup.shape,
        )?;
        request.claim = &correct_other;
        component::verify(
            &proof,
            &request,
            &mut Transcript::fresh(),
            &mut attempt_budget()?,
        )?;
        Ok(())
    }

    #[test]
    fn real_commit_and_open_enforce_current_limits_and_recover() -> TestResult {
        let mut setup = Demo::new(Dimension::new(0)?)?;
        let table = [field(3)];
        let mut scratch = CommitmentScratch::default();
        setup.limits.commitment.max_work_units = 0;
        assert!(matches!(
            component::commit(
                &mut scratch,
                CommitmentRequest {
                    caller_memory: setup.memory(16, 0)?,
                    profile: PROFILE,
                    geometry: &setup.geometry,
                    table: &table,
                    limits: &setup.limits.commitment,
                },
                &mut attempt_budget()?
            ),
            Err(CommitmentError::LimitExceeded {
                quantity: CommitmentQuantity::WorkUnits,
                ..
            })
        ));
        setup.limits.commitment.max_work_units = power_of_two(38)?;
        let mut budget = attempt_budget()?;
        let state = component::commit(
            &mut scratch,
            CommitmentRequest {
                caller_memory: setup.memory(16, 0)?,
                profile: PROFILE,
                geometry: &setup.geometry,
                table: &table,
                limits: &setup.limits.commitment,
            },
            &mut budget,
        )?;
        let claim =
            PackedClaim::new(PointView::new(&[][..]), field(3), &setup.shape)?;
        let root = state.root();
        setup.limits.transcript.max_buffer_bytes = 0;
        let request = OpeningRequest {
            wire_version: OpeningWireVersion::V1,
            caller_memory: setup.memory(0, 0)?,
            profile: PROFILE,
            geometry: &setup.geometry,
            root,
            claim: &claim,
            limits: &setup.limits,
        };
        assert!(matches!(
            component::open(
                state,
                &request,
                &mut Transcript::fresh(),
                &mut budget
            ),
            Err(OpeningError::Transcript(
                PcsTranscriptError::BufferLimit { .. }
            ))
        ));
        let state = component::commit(
            &mut scratch,
            CommitmentRequest {
                caller_memory: setup.memory(16, 0)?,
                profile: PROFILE,
                geometry: &setup.geometry,
                table: &table,
                limits: &setup.limits.commitment,
            },
            &mut attempt_budget()?,
        )?;
        assert_eq!(state.root(), root);
        state.release(&setup.limits.commitment)?;
        Ok(())
    }

    #[test]
    fn help_and_verified_report_propagate_output_errors() -> TestResult {
        let mut help_output = Vec::new();
        write_help(&mut help_output)?;
        let help = std::str::from_utf8(&help_output)?;
        assert!(help.contains("--component"));
        assert!(help.contains("Runtime profile unapproved"));
        let setup = Demo::new(Dimension::new(9)?)?;
        let report = VerifiedReport {
            demo: &setup,
            commitment: Duration::ZERO,
            opening: Duration::ZERO,
            verification: Duration::ZERO,
            proof_bytes: 123,
            caller_bytes: STRUCTURAL_BYTES,
        };
        let mut output = Vec::new();
        report.write(&mut output)?;
        let text = std::str::from_utf8(&output)?;
        assert!(text.contains("SmallRecursive"));
        assert!(text.contains("distinct queries 160"));
        assert!(text.contains("123 (excludes expected context)"));
        assert!(text.contains(
            "Component verification succeeded against the original root"
        ));
        assert!(
            matches!(report.write(&mut [].as_mut_slice()), Err(DemoError::Output(error)) if error.kind() == std::io::ErrorKind::WriteZero)
        );
        assert!(
            matches!(write_help(&mut [].as_mut_slice()), Err(DemoError::Output(error)) if error.kind() == std::io::ErrorKind::WriteZero)
        );
        assert!(
            matches!(report.write(&mut FlushFailure), Err(DemoError::Output(error)) if error.kind() == std::io::ErrorKind::BrokenPipe)
        );
        assert!(
            matches!(write_help(&mut FlushFailure), Err(DemoError::Output(error)) if error.kind() == std::io::ErrorKind::BrokenPipe)
        );
        Ok(())
    }

    struct FlushFailure;

    impl Write for FlushFailure {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }
}
