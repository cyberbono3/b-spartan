use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;
use thiserror::Error;

use crate::command::{
    self, CommandError, CommandRecord, CommandRequest, SourceIdentity,
};
use crate::policy::{
    self, Cases, FeatureMode, Finding, MEMBERS, Member, Metadata, PolicyError,
};

#[derive(Debug, Error)]
pub(crate) enum ValidationError {
    #[error(transparent)]
    Command(#[from] CommandError),
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error("validation data cannot be decoded or written")]
    Json(#[from] serde_json::Error),
    #[error("validation output directory could not be created")]
    Directory(#[from] std::io::Error),
    #[error("test output has an unsupported structure: {line}")]
    TestOutput { line: String },
    #[error("test count is invalid in {line}")]
    TestCount {
        line: String,
        #[source]
        source: std::num::ParseIntError,
    },
    #[error("validation has {count} failed checks")]
    Rejected { count: usize },
    #[error("no command result was recorded")]
    MissingCommand,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
enum TestOutcome {
    Passed,
    Failed,
    Ignored,
}

#[derive(Debug, Serialize)]
struct NamedTest {
    name: String,
    outcome: TestOutcome,
}

#[derive(Debug, Serialize)]
struct TestTarget {
    target: String,
    passed: usize,
    failed: usize,
    ignored: usize,
    measured: usize,
    filtered: usize,
    named_tests: Vec<NamedTest>,
}

#[derive(Serialize)]
struct TestReport {
    lane: String,
    expected_names: Vec<String>,
    targets: Vec<TestTarget>,
}

#[derive(Serialize)]
enum Failure {
    Command {
        label: String,
        exit_code: Option<i32>,
    },
    TestInventory {
        lane: String,
    },
    TestNames {
        lane: String,
    },
    TestCounts {
        lane: String,
        expected: usize,
        actual: usize,
    },
    SkippedTests {
        lane: String,
    },
    SourcesChanged,
}

#[derive(Serialize)]
struct Report {
    schema: &'static str,
    status: &'static str,
    commands: Vec<CommandRecord>,
    tests: Vec<TestReport>,
    failures: Vec<Failure>,
    policy_findings: Vec<Finding>,
    sources: Vec<SourceIdentity>,
    interruption: Option<String>,
}

struct Validator {
    root: PathBuf,
    output: PathBuf,
    cases: Cases,
    report: Report,
}

struct TestLane {
    label: String,
    args: Vec<String>,
    fields: bool,
    tooling: bool,
}

fn count(
    words: &[&str],
    index: usize,
    line: &str,
) -> Result<usize, ValidationError> {
    words
        .get(index)
        .ok_or_else(|| ValidationError::TestOutput {
            line: line.to_owned(),
        })?
        .parse()
        .map_err(|source| ValidationError::TestCount {
            line: line.to_owned(),
            source,
        })
}

fn summary(
    line: &str,
    target: String,
    named_tests: Vec<NamedTest>,
) -> Result<TestTarget, ValidationError> {
    let words: Vec<_> = line.split_whitespace().collect();
    Ok(TestTarget {
        target,
        passed: count(&words, 3, line)?,
        failed: count(&words, 5, line)?,
        ignored: count(&words, 7, line)?,
        measured: count(&words, 9, line)?,
        filtered: count(&words, 11, line)?,
        named_tests,
    })
}

fn named_test(line: &str) -> Result<Option<NamedTest>, ValidationError> {
    let Some((name, result)) = line
        .strip_prefix("test ")
        .and_then(|value| value.split_once(" ... "))
    else {
        return Ok(None);
    };
    let outcome = match result {
        "ok" => TestOutcome::Passed,
        "FAILED" => TestOutcome::Failed,
        value if value.starts_with("ignored") => TestOutcome::Ignored,
        _ => {
            return Err(ValidationError::TestOutput {
                line: line.to_owned(),
            });
        }
    };
    Ok(Some(NamedTest {
        name: name.to_owned(),
        outcome,
    }))
}

fn target_labels(stderr: &str) -> Vec<String> {
    let mut labels = Vec::new();
    for line in stderr.lines() {
        let line = line.trim_start();
        if let Some(label) = line
            .strip_prefix("Running ")
            .or_else(|| line.strip_prefix("Doc-tests "))
        {
            labels.push(label.to_owned());
        }
    }
    labels
}

fn parse_tests(
    record: &CommandRecord,
) -> Result<Vec<TestTarget>, ValidationError> {
    let labels = target_labels(&record.stderr);
    let mut names = Vec::new();
    let mut targets = Vec::new();
    for line in record.stdout.lines() {
        if let Some(test) = named_test(line)? {
            names.push(test);
        }
        if line.starts_with("test result: ") {
            let target = labels
                .get(targets.len())
                .ok_or_else(|| ValidationError::TestOutput {
                    line: line.to_owned(),
                })?
                .clone();
            targets.push(summary(line, target, std::mem::take(&mut names))?);
        }
    }
    if targets.is_empty() || targets.len() != labels.len() {
        return Err(ValidationError::TestOutput {
            line: record.label.clone(),
        });
    }
    Ok(targets)
}

fn expected_tests(cases: &Cases, lane: &TestLane) -> Vec<String> {
    let mut expected = Vec::new();
    if lane.fields {
        expected.extend(cases.tests.iter().cloned());
    }
    if lane.tooling {
        for tests in cases.tooling_tests.values() {
            expected.extend(tests.iter().cloned());
        }
    }
    expected.sort();
    expected
}

impl Validator {
    fn new(root: &Path, output: &Path) -> Result<Self, ValidationError> {
        Ok(Self {
            root: root.to_owned(),
            output: output.to_owned(),
            cases: Cases::default(),
            report: Report {
                schema: "core-1/s1-validation-v2",
                status: "FAIL",
                commands: Vec::new(),
                tests: Vec::new(),
                failures: Vec::new(),
                policy_findings: Vec::new(),
                sources: command::snapshot(root)?,
                interruption: None,
            },
        })
    }

    fn execute(
        &mut self,
        request: CommandRequest,
    ) -> Result<&CommandRecord, ValidationError> {
        let record = command::run(&self.root, &self.output, request)?;
        if record.exit_code != Some(0) {
            self.report.failures.push(Failure::Command {
                label: record.label.clone(),
                exit_code: record.exit_code,
            });
        }
        self.report.commands.push(record);
        self.report
            .commands
            .last()
            .ok_or(ValidationError::MissingCommand)
    }

    fn simple(
        &mut self,
        label: &str,
        args: &[&str],
    ) -> Result<(), ValidationError> {
        self.execute(CommandRequest::new(label, args))?;
        Ok(())
    }

    fn tests(&mut self, lane: TestLane) -> Result<(), ValidationError> {
        let mut inventory_args = lane.args.clone();
        inventory_args.extend(["--".to_owned(), "--list".to_owned()]);
        let inventory = self.execute(CommandRequest {
            label: format!("{}-inventory", lane.label),
            args: inventory_args,
            environment: Vec::new(),
        })?;
        let mut discovered: Vec<_> = inventory
            .stdout
            .lines()
            .filter_map(|line| line.strip_suffix(": test"))
            .map(ToString::to_string)
            .collect();
        discovered.sort();
        let expected = expected_tests(&self.cases, &lane);
        if discovered != expected {
            self.report.failures.push(Failure::TestInventory {
                lane: lane.label.clone(),
            });
        }
        let record = self.execute(CommandRequest {
            label: lane.label.clone(),
            args: lane.args,
            environment: Vec::new(),
        })?;
        let targets = parse_tests(record)?;
        self.check_test_results(&lane.label, &expected, &targets);
        self.report.tests.push(TestReport {
            lane: lane.label,
            expected_names: expected,
            targets,
        });
        Ok(())
    }

    fn check_test_results(
        &mut self,
        lane: &str,
        expected: &[String],
        targets: &[TestTarget],
    ) {
        let mut actual = Vec::new();
        let mut total = 0;
        for target in targets {
            actual.extend(
                target.named_tests.iter().map(|test| test.name.clone()),
            );
            total += target.passed + target.failed + target.ignored;
            if target.ignored != 0 || target.filtered != 0 {
                self.report.failures.push(Failure::SkippedTests {
                    lane: lane.to_owned(),
                });
            }
        }
        actual.sort();
        if actual != expected {
            self.report.failures.push(Failure::TestNames {
                lane: lane.to_owned(),
            });
        }
        if total != expected.len() {
            self.report.failures.push(Failure::TestCounts {
                lane: lane.to_owned(),
                expected: expected.len(),
                actual: total,
            });
        }
    }

    fn member_lane(
        &mut self,
        member: &Member,
        mode: FeatureMode,
    ) -> Result<(), ValidationError> {
        let lane = format!("{}-{}", member.name, mode.label());
        let mut options = vec![
            "-p".to_owned(),
            member.name.to_owned(),
            "--no-default-features".to_owned(),
            "--locked".to_owned(),
        ];
        options.extend(mode.arguments().iter().map(ToString::to_string));
        let mut args = vec!["cargo".to_owned(), "test".to_owned()];
        args.extend(options.iter().cloned());
        self.tests(TestLane {
            label: format!("test-{lane}"),
            args,
            fields: member.name == "b-spartan-core",
            tooling: mode == FeatureMode::Tooling,
        })?;
        self.member_commands(&lane, &options)?;
        let mut args = vec!["cargo".to_owned(), "tree".to_owned()];
        args.extend(options);
        args.extend([
            "--prefix".to_owned(),
            "none".to_owned(),
            "--format".to_owned(),
            "{p}\t{f}".to_owned(),
        ]);
        let record = self.execute(CommandRequest {
            label: format!("resolved-features-{lane}"),
            args,
            environment: Vec::new(),
        })?;
        let findings = policy::feature_tree(&record.stdout, member, mode);
        self.report.policy_findings.extend(findings);
        Ok(())
    }

    fn member_commands(
        &mut self,
        lane: &str,
        options: &[String],
    ) -> Result<(), ValidationError> {
        let mut clippy = vec!["cargo".to_owned(), "clippy".to_owned()];
        clippy.extend(options.iter().cloned());
        clippy.extend(
            ["--all-targets", "--", "-D", "warnings"].map(ToString::to_string),
        );
        self.execute(CommandRequest {
            label: format!("clippy-{lane}"),
            args: clippy,
            environment: Vec::new(),
        })?;
        let mut features = vec!["cargo".to_owned(), "tree".to_owned()];
        features.extend(options.iter().cloned());
        features.extend(["-e".to_owned(), "features".to_owned()]);
        self.execute(CommandRequest {
            label: format!("features-{lane}"),
            args: features,
            environment: Vec::new(),
        })?;
        Ok(())
    }

    fn routine_commands(&mut self) -> Result<(), ValidationError> {
        for (label, args) in [
            ("rustc-version", vec!["rustc", "-Vv"]),
            ("cargo-version", vec!["cargo", "-V"]),
            ("deny-version", vec!["cargo", "deny", "--version"]),
            ("build", vec!["cargo", "build"]),
            ("format", vec!["cargo", "fmt", "--all", "--", "--check"]),
            (
                "clippy",
                vec![
                    "cargo",
                    "clippy",
                    "--all-targets",
                    "--all-features",
                    "--",
                    "-D",
                    "warnings",
                ],
            ),
            (
                "clippy-workspace",
                vec![
                    "cargo",
                    "clippy",
                    "--workspace",
                    "--all-targets",
                    "--all-features",
                    "--",
                    "-D",
                    "warnings",
                ],
            ),
        ] {
            self.simple(label, &args)?;
        }
        self.tests(TestLane {
            label: "test-default-all-features".to_owned(),
            args: ["cargo", "test", "--all-features"]
                .map(ToString::to_string)
                .to_vec(),
            fields: false,
            tooling: false,
        })?;
        self.simple("deny", &["cargo", "deny", "check"])?;
        for (label, args) in [
            ("docs", vec!["cargo", "doc", "--no-deps"]),
            (
                "docs-workspace",
                vec![
                    "cargo",
                    "doc",
                    "--workspace",
                    "--all-features",
                    "--no-deps",
                    "--locked",
                ],
            ),
        ] {
            let mut request = CommandRequest::new(label, &args);
            request
                .environment
                .push(("RUSTDOCFLAGS".to_owned(), "-D warnings".to_owned()));
            self.execute(request)?;
        }
        self.simple(
            "check-verifier",
            &[
                "cargo",
                "check",
                "-p",
                "b-spartan",
                "--no-default-features",
                "--locked",
            ],
        )
    }

    fn workspace_lanes(&mut self) -> Result<(), ValidationError> {
        for (label, args, fields, tooling) in [
            (
                "test-workspace-prover",
                vec![
                    "cargo",
                    "test",
                    "--workspace",
                    "--features",
                    "b-spartan-tests/prover",
                    "--locked",
                ],
                true,
                false,
            ),
            (
                "test-workspace-all-features",
                vec![
                    "cargo",
                    "test",
                    "--workspace",
                    "--all-features",
                    "--locked",
                ],
                true,
                true,
            ),
            (
                "doctests-workspace",
                vec![
                    "cargo",
                    "test",
                    "--workspace",
                    "--all-features",
                    "--doc",
                    "--locked",
                ],
                false,
                false,
            ),
        ] {
            self.tests(TestLane {
                label: label.to_owned(),
                args: args.iter().map(ToString::to_string).collect(),
                fields,
                tooling,
            })?;
        }
        self.simple("duplicates", &["cargo", "tree", "--duplicates"])?;
        let record = self.execute(CommandRequest::new(
            "metadata",
            &[
                "cargo",
                "metadata",
                "--format-version",
                "1",
                "--all-features",
                "--locked",
            ],
        ))?;
        let metadata: Metadata = serde_json::from_str(&record.stdout)?;
        self.report.policy_findings.extend(policy::inspect(
            &self.root,
            &metadata,
            &self.cases,
        )?);
        Ok(())
    }

    fn check_lockfile(&mut self) -> Result<(), ValidationError> {
        let record = self.execute(CommandRequest::new(
            "tracked-lockfile",
            &["git", "ls-files", "--error-unmatch", "Cargo.lock"],
        ))?;
        if record.exit_code != Some(0) {
            return Err(ValidationError::Rejected { count: 1 });
        }
        Ok(())
    }

    fn perform(&mut self) -> Result<(), ValidationError> {
        self.check_lockfile()?;
        self.routine_commands()?;
        for member in &MEMBERS {
            self.member_lane(member, FeatureMode::Verifier)?;
            if member.name != "b-spartan-core" {
                self.member_lane(member, FeatureMode::Prover)?;
            }
        }
        self.member_lane(&MEMBERS[3], FeatureMode::Tooling)?;
        self.workspace_lanes()
    }
}

pub(crate) fn run(root: &Path, output: &Path) -> Result<(), ValidationError> {
    fs::create_dir_all(output)?;
    let mut validator = Validator::new(root, output)?;
    let result = validator.perform();
    validator.report.interruption =
        result.as_ref().err().map(ToString::to_string);
    if command::snapshot(root)? != validator.report.sources {
        validator.report.failures.push(Failure::SourcesChanged);
    }
    let count = validator.report.failures.len()
        + validator.report.policy_findings.len();
    if result.is_ok() && count == 0 {
        validator.report.status = "PASS";
    }
    command::write_bytes(
        &output.join("validation.json"),
        &serde_json::to_vec_pretty(&validator.report)?,
    )?;
    result?;
    if count != 0 {
        return Err(ValidationError::Rejected { count });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        CommandRecord, Failure, TestLane, TestOutcome, ValidationError,
        Validator, expected_tests, named_test, parse_tests, run, summary,
        target_labels,
    };
    use crate::command::{CommandError, digest};
    use std::error::Error;
    use std::fs;
    use std::path::{Path, PathBuf};

    fn output_record(stdout: &str, stderr: &str) -> CommandRecord {
        CommandRecord {
            label: "parser-control".to_owned(),
            command: vec!["fixture".to_owned()],
            environment: Vec::new(),
            exit_code: Some(0),
            output: PathBuf::from("fixture.txt"),
            output_sha256: digest(stdout.as_bytes()),
            stdout: stdout.to_owned(),
            stderr: stderr.to_owned(),
        }
    }

    #[test]
    fn test_output_preserves_counts_and_failures() -> Result<(), Box<dyn Error>>
    {
        let parsed = summary(
            "test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out",
            "field".to_owned(),
            Vec::new(),
        )?;
        assert_eq!(parsed.passed, 7);
        assert_eq!(parsed.failed, 0);
        assert!(
            matches!(named_test("test changed ... FAILED")?, Some(test) if test.outcome == TestOutcome::Failed)
        );
        assert!(
            matches!(named_test("test skipped ... ignored")?, Some(test) if test.outcome == TestOutcome::Ignored)
        );
        assert!(matches!(
            summary(
                "test result: ok. huge passed",
                "invalid".to_owned(),
                Vec::new()
            ),
            Err(ValidationError::TestCount { .. })
        ));
        assert!(matches!(
            summary("test result:", "invalid".to_owned(), Vec::new()),
            Err(ValidationError::TestOutput { .. })
        ));
        assert_eq!(
            target_labels(
                " Running tests/field.rs\n Doc-tests b_spartan_core\n"
            ),
            ["tests/field.rs", "b_spartan_core"]
        );
        Ok(())
    }

    #[test]
    fn test_inventory_and_skips_fail_closed() -> Result<(), Box<dyn Error>> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()?;
        let mut validator = Validator::new(&root, &root.join("target"))?;
        validator.cases.tests = vec!["accepted".to_owned()];
        validator.cases.tooling_tests.clear();
        validator
            .cases
            .tooling_tests
            .insert("s1".to_owned(), vec!["tool".to_owned()]);
        let lane = TestLane {
            label: "control".to_owned(),
            args: Vec::new(),
            fields: true,
            tooling: true,
        };
        assert_eq!(
            expected_tests(&validator.cases, &lane),
            ["accepted", "tool"]
        );
        let accepted = output_record(
            "test accepted ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n",
            " Running field\n",
        );
        let mut targets = parse_tests(&accepted)?;
        validator.check_test_results(
            "control",
            &["accepted".to_owned()],
            &targets,
        );
        assert!(validator.report.failures.is_empty());
        targets[0].ignored = 1;
        targets[0].named_tests[0].name = "changed".to_owned();
        validator.check_test_results(
            "negative",
            &["accepted".to_owned()],
            &targets,
        );
        assert!(
            validator
                .report
                .failures
                .iter()
                .any(|failure| matches!(failure, Failure::SkippedTests { .. }))
        );
        assert!(
            validator
                .report
                .failures
                .iter()
                .any(|failure| matches!(failure, Failure::TestNames { .. }))
        );
        assert!(
            validator
                .report
                .failures
                .iter()
                .any(|failure| matches!(failure, Failure::TestCounts { .. }))
        );
        assert!(matches!(
            parse_tests(&output_record(&accepted.stdout, "")),
            Err(ValidationError::TestOutput { .. })
        ));
        Ok(())
    }

    #[test]
    fn validation_rejects_missing_workspace_sources()
    -> Result<(), Box<dyn Error>> {
        let root = std::env::temp_dir()
            .join(format!("s1-missing-sources-{}", std::process::id()));
        fs::create_dir(&root)?;
        assert!(matches!(
            run(&root, &root.join("output")),
            Err(ValidationError::Command(CommandError::File { path, source }))
                if path == root.join("crates")
                    && source.kind() == std::io::ErrorKind::NotFound
        ));
        fs::remove_dir_all(root)?;
        Ok(())
    }
}
