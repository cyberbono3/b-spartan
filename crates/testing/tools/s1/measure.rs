use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::command::{
    self, CommandError, CommandRecord, CommandRequest, SourceIdentity,
};

const MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Error)]
pub(crate) enum MeasurementError {
    #[error(transparent)]
    Command(#[from] CommandError),
    #[error("measurement I/O failed")]
    Io(#[from] std::io::Error),
    #[error("measurement JSON is invalid")]
    Json(#[from] serde_json::Error),
    #[error("measurement input is not UTF-8")]
    Utf8(#[from] std::string::FromUtf8Error),
    #[error("measurement input exceeds the byte limit: {path}")]
    InputLimit { path: PathBuf },
    #[error("command failed: {label}, exit {exit_code:?}")]
    CommandFailed {
        label: String,
        exit_code: Option<i32>,
    },
    #[error("measurement tool version is not qualified: {actual}")]
    ToolVersion { actual: String },
    #[error(
        "generic functions or owners require a separate coverage policy: {path}"
    )]
    GenericSource { path: PathBuf },
    #[error("RCA could not parse source: {path}")]
    SourceParse { path: PathBuf },
    #[error("function source position is invalid or ambiguous: {path}:{line}")]
    FunctionPosition { path: PathBuf, line: u64 },
    #[error("LLVM region has an invalid filename index")]
    RegionFile,
    #[error("function coverage is missing: {path}:{line}")]
    MissingCoverage { path: PathBuf, line: u64 },
    #[error(
        "LLVM source regions have incompatible topology or bounds: {path}:{line}"
    )]
    RegionTopology { path: PathBuf, line: u64 },
    #[error("cognitive complexity is invalid")]
    Complexity,
    #[error("region count cannot be represented exactly")]
    RegionCount,
    #[error("measurement source changed during execution")]
    SourceChanged,
    #[error("no Rust functions were measured")]
    Empty,
    #[error("{functions} functions exceeded the CRAP limit")]
    Threshold { functions: usize },
}

#[derive(Deserialize)]
struct CoverageDocument {
    data: Vec<CoverageUnit>,
}

#[derive(Deserialize)]
struct CoverageUnit {
    functions: Vec<CoverageInstance>,
}

#[derive(Deserialize)]
struct CoverageInstance {
    name: String,
    filenames: Vec<PathBuf>,
    regions: Vec<[u64; 8]>,
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum SpaceKind {
    Function,
    Closure,
    Impl,
    #[serde(other)]
    Other,
}

#[derive(Deserialize)]
struct RcaSpace {
    name: Option<String>,
    start_line: u64,
    end_line: u64,
    kind: SpaceKind,
    spaces: Vec<Self>,
    metrics: RcaMetrics,
}

#[derive(Deserialize)]
struct RcaMetrics {
    cognitive: Cognitive,
}

#[derive(Deserialize)]
struct Cognitive {
    sum: f64,
}

#[derive(Serialize)]
struct SourceFunction {
    name: String,
    start: u64,
    end: u64,
    complexity: f64,
    closures: Vec<SourceClosure>,
    excluded_named_functions: Vec<[u64; 2]>,
}

impl SourceFunction {
    fn new(
        path: &Path,
        space: &RcaSpace,
        name: String,
    ) -> Result<Self, MeasurementError> {
        if space.start_line == 0 || space.start_line > space.end_line {
            return Err(MeasurementError::FunctionPosition {
                path: path.to_owned(),
                line: space.start_line,
            });
        }
        let (closures, excluded_named_functions, excluded_complexity) =
            owned_closures(space);
        let complexity = space.metrics.cognitive.sum - excluded_complexity;
        if !complexity.is_finite() || complexity < 0.0 {
            return Err(MeasurementError::Complexity);
        }
        Ok(Self {
            name,
            start: space.start_line,
            end: space.end_line,
            complexity,
            closures,
            excluded_named_functions,
        })
    }
}

#[derive(Serialize)]
struct SourceClosure {
    start: u64,
    end: u64,
    complexity: f64,
}

#[derive(Clone, Serialize)]
struct RegionCount {
    span: [u64; 4],
    count: u64,
}

#[derive(Clone, Serialize)]
struct BinaryCopy {
    symbol: String,
    region_counts: Vec<RegionCount>,
}

type CoverageIndex = BTreeMap<(PathBuf, u64), Vec<BinaryCopy>>;

#[derive(Serialize)]
struct FunctionMeasurement {
    path: PathBuf,
    function: SourceFunction,
    regions: usize,
    covered_regions: usize,
    coverage: f64,
    crap: f64,
    status: Status,
    instances: Vec<Vec<BinaryCopy>>,
    uninstrumented_zero_complexity_closures: Vec<[u64; 2]>,
}

#[derive(Serialize, PartialEq)]
#[serde(rename_all = "UPPERCASE")]
enum Status {
    Pass,
    Fail,
}

#[derive(Serialize)]
struct MeasurementReport {
    schema: &'static str,
    status: Status,
    method: &'static str,
    limitations: &'static str,
    baseline: &'static str,
    sources: Vec<SourceIdentity>,
    commands: Vec<CommandRecord>,
    functions: Vec<FunctionMeasurement>,
    diagnostic: Option<String>,
}

pub(crate) fn run(root: &Path, output: &Path) -> Result<(), MeasurementError> {
    fs::create_dir_all(output)?;
    let sources = command::snapshot(root)?;
    let mut report = MeasurementReport {
        schema: "core-1/s1-measurement-v2",
        status: Status::Fail,
        method: "Named Rust functions own anonymous closures: RCA0.0.25 cognitive sum minus nested named-function sums; union all LLVM CodeRegions in owner span, excluding nested named functions; identical nongeneric binary copies union by coordinates. Closure spans/complexity and exact available counters retained. CRAP=C^2*(1-coverage)^3+C; cutoff15",
        limitations: "RCA does not expand macros or detect recursive-call complexity; review those constructs separately. Zero-complexity anonymous closures may lack standalone LLVM records: gaps are listed and receive no invented counters. Missing nonzero-complexity closure records reject. Type/const generic functions/owners reject; lifetime parameters have one codegen representation.",
        baseline: "All S1 functions are new; removed starter has no surviving function baseline.",
        sources,
        commands: Vec::new(),
        functions: Vec::new(),
        diagnostic: None,
    };
    let result = execute(root, output, &mut report);
    match &result {
        Ok(()) => report.status = Status::Pass,
        Err(error) => report.diagnostic = Some(error.to_string()),
    }
    command::write_bytes(
        &output.join("measurements.json"),
        &serde_json::to_vec_pretty(&report)?,
    )?;
    result
}

fn execute(
    root: &Path,
    output: &Path,
    report: &mut MeasurementReport,
) -> Result<(), MeasurementError> {
    checked_command(
        root,
        output,
        &mut report.commands,
        "measurement-lock",
        &["git", "ls-files", "--error-unmatch", "Cargo.lock"],
    )?;
    checked_command(
        root,
        output,
        &mut report.commands,
        "measurement-rustc-version",
        &["rustc", "--version", "--verbose"],
    )?;
    checked_command(
        root,
        output,
        &mut report.commands,
        "measurement-cargo-version",
        &["cargo", "--version"],
    )?;
    check_version(
        root,
        output,
        &mut report.commands,
        "measurement-rca-version",
        &["rust-code-analysis-cli", "--version"],
        "rust-code-analysis-cli 0.0.25",
    )?;
    check_version(
        root,
        output,
        &mut report.commands,
        "measurement-coverage-version",
        &["cargo", "llvm-cov", "--version"],
        "cargo-llvm-cov 0.6.8",
    )?;
    checked_command(
        root,
        output,
        &mut report.commands,
        "coverage",
        &[
            "cargo",
            "llvm-cov",
            "--workspace",
            "--all-features",
            "--locked",
            "--json",
            "--output-path",
            "target/s1-coverage.json",
        ],
    )?;
    let bytes = read_bounded(&root.join("target/s1-coverage.json"))?;
    command::write_bytes(&output.join("coverage.json"), &bytes)?;
    let coverage = coverage_index(root, &serde_json::from_slice(&bytes)?)?;
    for path in rust_sources(root)? {
        measure_file(root, output, &path, &coverage, report)?;
    }
    check_completion(root, report)
}

fn check_completion(
    root: &Path,
    report: &MeasurementReport,
) -> Result<(), MeasurementError> {
    if report.sources != command::snapshot(root)? {
        return Err(MeasurementError::SourceChanged);
    }
    if report.functions.is_empty() {
        return Err(MeasurementError::Empty);
    }
    let functions = report
        .functions
        .iter()
        .filter(|function| function.status == Status::Fail)
        .count();
    if functions != 0 {
        return Err(MeasurementError::Threshold { functions });
    }
    Ok(())
}

fn checked_command(
    root: &Path,
    output: &Path,
    commands: &mut Vec<CommandRecord>,
    label: &str,
    args: &[&str],
) -> Result<String, MeasurementError> {
    let record = command::run(root, output, CommandRequest::new(label, args))?;
    let status = record.exit_code;
    let stdout = record.stdout.clone();
    commands.push(record);
    if status != Some(0) {
        return Err(MeasurementError::CommandFailed {
            label: label.to_owned(),
            exit_code: status,
        });
    }
    Ok(stdout)
}

fn check_version(
    root: &Path,
    output: &Path,
    commands: &mut Vec<CommandRecord>,
    label: &str,
    args: &[&str],
    expected: &str,
) -> Result<(), MeasurementError> {
    let actual = checked_command(root, output, commands, label, args)?;
    if actual.trim() != expected {
        return Err(MeasurementError::ToolVersion { actual });
    }
    Ok(())
}

fn read_bounded(path: &Path) -> Result<Vec<u8>, MeasurementError> {
    if fs::metadata(path)?.len() > MAX_INPUT_BYTES {
        return Err(MeasurementError::InputLimit {
            path: path.to_owned(),
        });
    }
    Ok(command::read_bytes(path)?)
}

fn rust_sources(root: &Path) -> Result<Vec<PathBuf>, MeasurementError> {
    Ok(command::source_files(root)?
        .into_iter()
        .filter(|path| {
            path.extension().is_some_and(|extension| extension == "rs")
        })
        .collect())
}

fn measure_file(
    root: &Path,
    output: &Path,
    path: &Path,
    coverage: &CoverageIndex,
    report: &mut MeasurementReport,
) -> Result<(), MeasurementError> {
    let source = String::from_utf8(read_bounded(path)?)?;
    let path_text = path.to_string_lossy();
    let label = format!("complexity-{}", command::digest(path_text.as_bytes()));
    let parse = checked_command(
        root,
        output,
        &mut report.commands,
        &format!("{label}-parse"),
        &["rust-code-analysis-cli", "-p", &path_text, "-f", "error"],
    )?;
    if !parse.trim().is_empty() {
        return Err(MeasurementError::SourceParse {
            path: path.to_owned(),
        });
    }
    if source.trim().is_empty() {
        return Ok(());
    }
    let json = checked_command(
        root,
        output,
        &mut report.commands,
        &label,
        &[
            "rust-code-analysis-cli",
            "-m",
            "-p",
            &path_text,
            "-O",
            "json",
        ],
    )?;
    command::write_bytes(
        &output.join(format!("{label}.json")),
        json.as_bytes(),
    )?;
    let space: RcaSpace = serde_json::from_str(&json)?;
    reject_generics(path, &source, &space)?;
    for function in source_functions(path, &space)? {
        report
            .functions
            .push(measure_function(path, function, coverage)?);
    }
    Ok(())
}

fn reject_generics(
    path: &Path,
    source: &str,
    space: &RcaSpace,
) -> Result<(), MeasurementError> {
    let lines: Vec<_> = source.lines().collect();
    let mut pending = vec![space];
    while let Some(space) = pending.pop() {
        reject_generic_space(path, &lines, space)?;
        pending.extend(&space.spaces);
    }
    Ok(())
}

fn reject_generic_space(
    path: &Path,
    lines: &[&str],
    space: &RcaSpace,
) -> Result<(), MeasurementError> {
    if !matches!(space.kind, SpaceKind::Function | SpaceKind::Impl) {
        return Ok(());
    }
    if space.name.as_deref() == Some("<anonymous>") {
        return Ok(());
    }
    let invalid = || MeasurementError::FunctionPosition {
        path: path.to_owned(),
        line: space.start_line,
    };
    let index = usize::try_from(space.start_line)
        .map_err(|_| invalid())?
        .checked_sub(1)
        .ok_or_else(invalid)?;
    lines.get(index).ok_or_else(invalid)?;
    let declaration =
        declaration_header(lines, index, &space.kind).ok_or_else(invalid)?;
    let line = declaration.trim_start();
    let header = match space.kind {
        SpaceKind::Function => line.split('(').next().unwrap_or_default(),
        SpaceKind::Impl => {
            line.strip_prefix("impl").unwrap_or_default().trim_start()
        }
        SpaceKind::Closure | SpaceKind::Other => "",
    };
    if (space.kind == SpaceKind::Function || header.starts_with('<'))
        && has_type_parameters(header)
    {
        return Err(MeasurementError::GenericSource {
            path: path.to_owned(),
        });
    }
    Ok(())
}

fn declaration_header(
    lines: &[&str],
    index: usize,
    kind: &SpaceKind,
) -> Option<String> {
    let mut remaining = lines.iter().skip(index);
    let first = *remaining.next()?;
    let first = match kind {
        SpaceKind::Function => first.split_once("fn ")?.1,
        SpaceKind::Impl => first,
        SpaceKind::Closure | SpaceKind::Other => return None,
    };
    let delimiter = match kind {
        SpaceKind::Function => '(',
        SpaceKind::Impl => '{',
        SpaceKind::Closure | SpaceKind::Other => return None,
    };
    let mut header = String::new();
    for line in std::iter::once(first).chain(remaining.copied()) {
        if let Some((prefix, _)) = line.split_once(delimiter) {
            header.push_str(prefix);
            break;
        }
        header.push_str(line);
        header.push('\n');
    }
    Some(header)
}

fn has_type_parameters(header: &str) -> bool {
    let Some((_, parameters)) = header.split_once('<') else {
        return false;
    };
    let Some((parameters, _)) = parameters.split_once('>') else {
        return true;
    };
    parameters
        .split(',')
        .any(|parameter| !parameter.trim().starts_with('\''))
}

fn source_functions(
    path: &Path,
    space: &RcaSpace,
) -> Result<Vec<SourceFunction>, MeasurementError> {
    let mut pending = vec![(space, String::new())];
    let mut functions = Vec::new();
    let mut starts = BTreeSet::new();
    let mut anonymous = 0;
    while let Some((space, prefix)) = pending.pop() {
        let name = format!(
            "{prefix}::{}",
            space.name.as_deref().unwrap_or("anonymous")
        );
        if space.kind == SpaceKind::Closure
            || space.name.as_deref() == Some("<anonymous>")
        {
            anonymous += 1;
        }
        if space.kind == SpaceKind::Function
            && space.name.as_deref() != Some("<anonymous>")
        {
            if !starts.insert(space.start_line) {
                return Err(MeasurementError::FunctionPosition {
                    path: path.to_owned(),
                    line: space.start_line,
                });
            }
            functions.push(SourceFunction::new(path, space, name.clone())?);
        }
        pending.extend(space.spaces.iter().map(|child| (child, name.clone())));
    }
    if anonymous
        != functions
            .iter()
            .map(|function| function.closures.len())
            .sum::<usize>()
    {
        return Err(MeasurementError::FunctionPosition {
            path: path.to_owned(),
            line: space.start_line,
        });
    }
    Ok(functions)
}

fn owned_closures(
    space: &RcaSpace,
) -> (Vec<SourceClosure>, Vec<[u64; 2]>, f64) {
    let mut pending: Vec<_> = space.spaces.iter().collect();
    let mut closures = Vec::new();
    let mut excluded = Vec::new();
    let mut complexity = 0.0;
    while let Some(child) = pending.pop() {
        if child.kind == SpaceKind::Function
            && child.name.as_deref() != Some("<anonymous>")
        {
            excluded.push([child.start_line, child.end_line]);
            complexity += child.metrics.cognitive.sum;
        } else {
            if matches!(child.kind, SpaceKind::Function | SpaceKind::Closure) {
                closures.push(SourceClosure {
                    start: child.start_line,
                    end: child.end_line,
                    complexity: child.metrics.cognitive.sum
                        - child
                            .spaces
                            .iter()
                            .map(|nested| nested.metrics.cognitive.sum)
                            .sum::<f64>(),
                });
            }
            pending.extend(&child.spaces);
        }
    }
    (closures, excluded, complexity)
}

fn coverage_index(
    root: &Path,
    document: &CoverageDocument,
) -> Result<CoverageIndex, MeasurementError> {
    let mut index = BTreeMap::new();
    for unit in &document.data {
        for instance in &unit.functions {
            add_instance(root, instance, &mut index)?;
        }
    }
    Ok(index)
}

fn add_instance(
    root: &Path,
    instance: &CoverageInstance,
    index: &mut CoverageIndex,
) -> Result<(), MeasurementError> {
    let mut files: BTreeMap<PathBuf, Vec<RegionCount>> = BTreeMap::new();
    for region in instance.regions.iter().filter(|region| region[7] == 0) {
        let file_index = usize::try_from(region[5])
            .map_err(|_| MeasurementError::RegionFile)?;
        let path = instance
            .filenames
            .get(file_index)
            .ok_or(MeasurementError::RegionFile)?;
        let path = normalize_path(&root.join(path))?;
        if path.starts_with(root.join("crates")) {
            files.entry(path).or_default().push(RegionCount {
                span: [region[0], region[1], region[2], region[3]],
                count: region[4],
            });
        }
    }
    for (path, regions) in files {
        let start = regions
            .iter()
            .map(|region| region.span[0])
            .min()
            .ok_or(MeasurementError::RegionFile)?;
        index.entry((path, start)).or_default().push(BinaryCopy {
            symbol: instance.name.clone(),
            region_counts: regions,
        });
    }
    Ok(())
}

fn normalize_path(path: &Path) -> Result<PathBuf, MeasurementError> {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                if !normalized.pop() {
                    return Err(MeasurementError::RegionFile);
                }
            }
            Component::CurDir => {}
            Component::Normal(_)
            | Component::RootDir
            | Component::Prefix(_) => {
                normalized.push(component.as_os_str());
            }
        }
    }
    Ok(normalized)
}

fn measure_function(
    path: &Path,
    function: SourceFunction,
    index: &CoverageIndex,
) -> Result<FunctionMeasurement, MeasurementError> {
    let instances = function_instances(path, &function, index)?;
    let uninstrumented_zero_complexity_closures =
        closure_gaps(path, &function, index)?;
    let (regions, covered_regions) =
        function_coverage(path, &function, &instances)?;
    let coverage = f64::from(
        u32::try_from(covered_regions)
            .map_err(|_| MeasurementError::RegionCount)?,
    ) / f64::from(
        u32::try_from(regions).map_err(|_| MeasurementError::RegionCount)?,
    );
    let crap = function.complexity.powi(2) * (1.0 - coverage).powi(3)
        + function.complexity;
    Ok(FunctionMeasurement {
        path: path.to_owned(),
        function,
        regions,
        covered_regions,
        coverage,
        crap,
        status: if crap <= 15.0 {
            Status::Pass
        } else {
            Status::Fail
        },
        instances,
        uninstrumented_zero_complexity_closures,
    })
}

fn closure_gaps(
    path: &Path,
    function: &SourceFunction,
    index: &CoverageIndex,
) -> Result<Vec<[u64; 2]>, MeasurementError> {
    let mut gaps = Vec::new();
    for closure in &function.closures {
        let matching = index
            .range(
                (path.to_owned(), closure.start)
                    ..=(path.to_owned(), closure.end),
            )
            .any(|(_, copies)| {
                copies.iter().all(|copy| {
                    copy.region_counts.iter().map(|region| region.span[2]).max()
                        == Some(closure.end)
                })
            });
        if !matching {
            if closure.complexity > 0.0 {
                return Err(MeasurementError::MissingCoverage {
                    path: path.to_owned(),
                    line: closure.start,
                });
            }
            gaps.push([closure.start, closure.end]);
        }
    }
    Ok(gaps)
}

fn function_instances(
    path: &Path,
    function: &SourceFunction,
    index: &CoverageIndex,
) -> Result<Vec<Vec<BinaryCopy>>, MeasurementError> {
    let key = (path.to_owned(), function.start);
    if !index.contains_key(&key) {
        return Err(MeasurementError::MissingCoverage {
            path: path.to_owned(),
            line: function.start,
        });
    }
    Ok(index
        .range(key..=(path.to_owned(), function.end))
        .filter(|((_, start), _)| {
            !function
                .excluded_named_functions
                .iter()
                .any(|span| *start >= span[0] && *start <= span[1])
        })
        .map(|(_, copies)| copies)
        .cloned()
        .collect())
}

fn function_coverage(
    path: &Path,
    function: &SourceFunction,
    groups: &[Vec<BinaryCopy>],
) -> Result<(usize, usize), MeasurementError> {
    let mut regions = BTreeSet::new();
    let mut covered = BTreeSet::new();
    for copies in groups {
        source_coverage(path, function, copies)?;
        for copy in copies {
            for region in copy.region_counts.iter().filter(|region| {
                !function.excluded_named_functions.iter().any(|span| {
                    region.span[0] >= span[0] && region.span[2] <= span[1]
                })
            }) {
                regions.insert(region.span);
                if region.count > 0 {
                    covered.insert(region.span);
                }
            }
        }
    }
    Ok((regions.len(), covered.len()))
}

fn source_coverage(
    path: &Path,
    function: &SourceFunction,
    copies: &[BinaryCopy],
) -> Result<(usize, usize), MeasurementError> {
    let invalid = || MeasurementError::RegionTopology {
        path: path.to_owned(),
        line: function.start,
    };
    let first = copies.first().ok_or_else(invalid)?;
    let topology: BTreeSet<_> = first
        .region_counts
        .iter()
        .map(|region| region.span)
        .collect();
    if topology.is_empty() {
        return Err(invalid());
    }
    let mut covered = BTreeSet::new();
    for copy in copies {
        let spans: BTreeSet<_> = copy
            .region_counts
            .iter()
            .map(|region| region.span)
            .collect();
        if spans != topology {
            return Err(invalid());
        }
        for region in &copy.region_counts {
            if region.span[0] < function.start
                || region.span[2] > function.end
                || (region.span[0], region.span[1])
                    > (region.span[2], region.span[3])
                || region.span[1] == 0
                || region.span[3] == 0
            {
                return Err(invalid());
            }
            if region.count > 0 {
                covered.insert(region.span);
            }
        }
    }
    Ok((topology.len(), covered.len()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    fn function() -> SourceFunction {
        SourceFunction {
            name: "sample".to_owned(),
            start: 3,
            end: 5,
            complexity: 3.0,
            closures: Vec::new(),
            excluded_named_functions: Vec::new(),
        }
    }

    fn copy(count: u64) -> BinaryCopy {
        BinaryCopy {
            symbol: "sample".to_owned(),
            region_counts: vec![
                RegionCount {
                    span: [3, 1, 5, 2],
                    count,
                },
                RegionCount {
                    span: [4, 1, 4, 3],
                    count: 0,
                },
            ],
        }
    }

    #[test]
    fn duplicate_binary_regions_union_without_function_hit_inflation()
    -> Result<(), Box<dyn Error>> {
        let path = Path::new("crates/core/src/field.rs");
        assert_eq!(
            source_coverage(path, &function(), &[copy(0), copy(1)])?,
            (2, 1)
        );
        let index =
            BTreeMap::from([((path.to_owned(), 3), vec![copy(0), copy(1)])]);
        let measured = measure_function(path, function(), &index)?;
        assert_eq!(measured.coverage.to_bits(), 0.5_f64.to_bits());
        assert_eq!(measured.crap.to_bits(), 4.125_f64.to_bits());
        assert!(measured.status == Status::Pass);
        Ok(())
    }

    #[test]
    fn incompatible_or_missing_regions_fail_closed()
    -> Result<(), Box<dyn Error>> {
        let path = Path::new("sample.rs");
        let mut changed = copy(1);
        changed.region_counts.pop();
        assert!(matches!(
            source_coverage(path, &function(), &[copy(1), changed]),
            Err(MeasurementError::RegionTopology { .. })
        ));
        let mut outside = function();
        outside.end = 4;
        assert!(matches!(
            source_coverage(path, &outside, &[copy(1)]),
            Err(MeasurementError::RegionTopology { .. })
        ));
        assert!(matches!(
            measure_function(path, function(), &BTreeMap::new()),
            Err(MeasurementError::MissingCoverage { .. })
        ));
        assert!(matches!(
            source_coverage(path, &function(), &[]),
            Err(MeasurementError::RegionTopology { .. })
        ));
        let mut invalid_span = copy(1);
        invalid_span.region_counts[1].span = [4, 3, 4, 1];
        assert!(matches!(
            source_coverage(path, &function(), &[invalid_span]),
            Err(MeasurementError::RegionTopology { .. })
        ));
        let mut high = function();
        high.complexity = 16.0;
        let index = BTreeMap::from([((path.to_owned(), 3), vec![copy(1)])]);
        assert!(measure_function(path, high, &index)?.status == Status::Fail);
        Ok(())
    }

    #[test]
    fn typed_llvm_and_rca_inputs_preserve_function_boundaries()
    -> Result<(), Box<dyn Error>> {
        let llvm: CoverageDocument = serde_json::from_str(
            r#"{"data":[{"functions":[{"name":"sample","filenames":["crates/core/src/field.rs"],"regions":[[3,1,5,2,1,0,0,0],[4,1,4,3,0,0,0,0]]}]}]}"#,
        )?;
        let mut rca: RcaSpace = serde_json::from_str(
            r#"{"name":"sample","start_line":3,"end_line":5,"kind":"function","spaces":[],"metrics":{"cognitive":{"sum":3.0}}}"#,
        )?;
        let functions = source_functions(Path::new("sample.rs"), &rca)?;
        assert_eq!(functions.len(), 1);
        let index = coverage_index(Path::new("/workspace"), &llvm)?;
        assert_eq!(index.len(), 1);
        assert_eq!(
            source_coverage(
                Path::new("sample.rs"),
                &functions[0],
                &index[&(
                    PathBuf::from("/workspace/crates/core/src/field.rs"),
                    3
                )]
            )?,
            (2, 1)
        );
        rca.spaces.push(serde_json::from_str(
            r#"{"name":"<anonymous>","start_line":4,"end_line":4,"kind":"function","spaces":[],"metrics":{"cognitive":{"sum":1.0}}}"#,
        )?);
        let functions = source_functions(Path::new("sample.rs"), &rca)?;
        assert_eq!(functions.len(), 1);
        assert_eq!(functions[0].complexity.to_bits(), 3.0_f64.to_bits());
        assert_eq!(
            functions[0].closures[0].complexity.to_bits(),
            1.0_f64.to_bits()
        );
        rca.spaces[0].name = Some("nested".to_owned());
        let functions = source_functions(Path::new("sample.rs"), &rca)?;
        assert_eq!(functions.len(), 2);
        assert_eq!(functions[0].complexity.to_bits(), 2.0_f64.to_bits());
        assert_eq!(functions[1].complexity.to_bits(), 1.0_f64.to_bits());
        rca.spaces[0].start_line = 3;
        assert!(matches!(
            source_functions(Path::new("sample.rs"), &rca),
            Err(MeasurementError::FunctionPosition { .. })
        ));
        rca.spaces.clear();
        rca.name = Some("<anonymous>".to_owned());
        assert!(matches!(
            source_functions(Path::new("sample.rs"), &rca),
            Err(MeasurementError::FunctionPosition { .. })
        ));
        rca.name = Some("sample".to_owned());
        rca.metrics.cognitive.sum = -1.0;
        assert!(matches!(
            source_functions(Path::new("sample.rs"), &rca),
            Err(MeasurementError::Complexity)
        ));
        Ok(())
    }

    #[test]
    fn closure_regions_belong_to_named_owner() -> Result<(), Box<dyn Error>> {
        let path = Path::new("sample.rs");
        let mut owner = function();
        let mut body = copy(1);
        body.region_counts[0].span = [4, 1, 5, 2];
        let index = BTreeMap::from([
            ((path.to_owned(), 3), vec![copy(1)]),
            ((path.to_owned(), 4), vec![body]),
        ]);
        owner.closures.push(SourceClosure {
            start: 4,
            end: 5,
            complexity: 1.0,
        });
        assert!(closure_gaps(path, &owner, &index)?.is_empty());
        assert!(matches!(
            closure_gaps(path, &owner, &BTreeMap::new()),
            Err(MeasurementError::MissingCoverage { .. })
        ));
        owner.closures[0].complexity = 0.0;
        assert_eq!(closure_gaps(path, &owner, &BTreeMap::new())?, vec![[4, 5]]);
        let groups = function_instances(path, &owner, &index)?;
        assert_eq!(groups.len(), 2);
        assert_eq!(function_coverage(path, &owner, &groups)?, (3, 2));
        owner.excluded_named_functions.push([4, 5]);
        let groups = function_instances(path, &owner, &index)?;
        assert_eq!(groups.len(), 1);
        assert_eq!(function_coverage(path, &owner, &groups)?, (1, 1));
        assert!(matches!(
            function_instances(path, &owner, &BTreeMap::new()),
            Err(MeasurementError::MissingCoverage { .. })
        ));
        Ok(())
    }

    #[test]
    fn generic_source_and_invalid_filename_indices_reject()
    -> Result<(), Box<dyn Error>> {
        let path = Path::new("sample.rs");
        let mut space: RcaSpace = serde_json::from_str(
            r#"{"name":"sample","start_line":1,"end_line":1,"kind":"function","spaces":[],"metrics":{"cognitive":{"sum":0.0}}}"#,
        )?;
        reject_generics(path, "fn concrete(value: u64) {}", &space)?;
        reject_generics(path, "fn borrowed<'a>(value: &'a str) {}", &space)?;
        assert!(matches!(
            reject_generics(path, "fn generic<T>(value: T) {}", &space),
            Err(MeasurementError::GenericSource { .. })
        ));
        assert!(matches!(
            reject_generics(
                path,
                "pub(crate) fn generic<T>(value: T) {}",
                &space
            ),
            Err(MeasurementError::GenericSource { .. })
        ));
        reject_generics(path, "pub(crate) fn concrete(value: u64) {}", &space)?;
        assert!(matches!(
            reject_generics(path, "fn generic\n<T>(value: T) {}", &space),
            Err(MeasurementError::GenericSource { .. })
        ));
        space.kind = SpaceKind::Impl;
        reject_generics(path, "impl From<TowerBytes> for Element {}", &space)?;
        assert!(matches!(
            reject_generics(path, "impl<T> Holder<T> {}", &space),
            Err(MeasurementError::GenericSource { .. })
        ));
        assert!(matches!(
            reject_generics(path, "impl\n<T> Holder<T> {}", &space),
            Err(MeasurementError::GenericSource { .. })
        ));
        let llvm: CoverageDocument = serde_json::from_str(
            r#"{"data":[{"functions":[{"name":"sample","filenames":[],"regions":[[3,1,5,2,1,0,0,0]]}]}]}"#,
        )?;
        assert!(matches!(
            coverage_index(Path::new("/workspace"), &llvm),
            Err(MeasurementError::RegionFile)
        ));
        Ok(())
    }

    #[test]
    fn workspace_sources_and_hashes_are_recorded() -> Result<(), Box<dyn Error>>
    {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()?;
        let sources = rust_sources(&root)?;
        assert!(sources.contains(&root.join("crates/core/src/field.rs")));
        let hashes = command::snapshot(&root)?;
        assert!(hashes.iter().any(|identity|
            identity.path == Path::new("crates/core/tests/fixtures/tower-ghash-v1.tsv")
                && identity.sha256 == "2e2d0896b5456e1b0ad79eeb944e03bebc465e5b4963d175854924eebea8716a"
        ));
        assert_eq!(
            normalize_path(&root.join("crates/testing/../core/src/field.rs"))?,
            root.join("crates/core/src/field.rs")
        );
        assert!(matches!(
            normalize_path(Path::new("/../field.rs")),
            Err(MeasurementError::RegionFile)
        ));
        Ok(())
    }
}
