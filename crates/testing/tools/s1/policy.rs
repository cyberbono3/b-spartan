use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use toml::{Table, Value};

use crate::command::{self, CommandError};

const P3_REVISION: &str = "f09676cc247dca9ab257314ed89ae9284540a03f";
const P3_URL: &str = "https://github.com/cyberbono3/Plonky3";
const TOOLING: [&str; 5] = ["serde", "serde_json", "sha2", "thiserror", "toml"];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FeatureMode {
    Verifier,
    Prover,
    Tooling,
}

impl FeatureMode {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Verifier => "verifier",
            Self::Prover => "prover",
            Self::Tooling => "tooling",
        }
    }

    pub(crate) fn arguments(self) -> &'static [&'static str] {
        match self {
            Self::Verifier => &[],
            Self::Prover => &["--features", "prover"],
            Self::Tooling => &["--features", "tooling"],
        }
    }
}

pub(crate) struct Member {
    pub(crate) name: &'static str,
    pub(crate) directory: &'static str,
    dependencies: &'static [&'static str],
    prover: &'static [&'static str],
}

pub(crate) const MEMBERS: [Member; 4] = [
    Member {
        name: "b-spartan-core",
        directory: "crates/core",
        dependencies: &[],
        prover: &[],
    },
    Member {
        name: "b-spartan-pcs",
        directory: "crates/pcs",
        dependencies: &["b-spartan-core"],
        prover: &[],
    },
    Member {
        name: "b-spartan",
        directory: "crates/protocol",
        dependencies: &["b-spartan-core", "b-spartan-pcs"],
        prover: &["b-spartan-pcs/prover"],
    },
    Member {
        name: "b-spartan-tests",
        directory: "crates/testing",
        dependencies: &["b-spartan", "b-spartan-core", "b-spartan-pcs"],
        prover: &["b-spartan/prover", "b-spartan-pcs/prover"],
    },
];

pub(crate) struct Cases {
    pub(crate) tests: Vec<String>,
    pub(crate) tooling_tests: BTreeMap<String, Vec<String>>,
    fixture: Fixture,
}

struct Fixture {
    path: PathBuf,
    bytes: usize,
    sha256: String,
}

impl Default for Cases {
    fn default() -> Self {
        Self {
            tests: [
                "canonical_basis_bytes_match_frozen_vectors",
                "generator_orientation_satisfies_tower_relations",
                "every_basis_pair_preserves_addition_and_multiplication",
                "edge_patterns_preserve_bytes_and_arithmetic",
                "polynomial_oracle_matches_fixed_products",
                "interpolation_nodes_are_selected_in_the_tower",
                "incorrect_representation_controls_remain_distinguishable",
            ]
            .map(str::to_owned)
            .into(),
            tooling_tests: BTreeMap::from([
                (
                    "field-vectors".to_owned(),
                    [
                        "tests::generated_bytes_match_frozen_vectors",
                        "tests::output_argument_is_explicit_and_unique",
                        "tests::existing_output_is_preserved",
                    ]
                    .map(str::to_owned)
                    .into(),
                ),
                (
                    "s1".to_owned(),
                    [
                        "command::tests::command_status_and_output_are_preserved",
                        "command::tests::command_boundary_errors_are_structured",
                        "command::tests::source_snapshot_covers_fields_and_tooling",
                        "policy::tests::private_external_and_wrong_pins_are_rejected",
                        "policy::tests::lint_inheritance_and_feature_forwarding_are_checked",
                        "policy::tests::current_workspace_policy_has_an_accepted_control",
                        "validate::tests::test_output_preserves_counts_and_failures",
                        "validate::tests::test_inventory_and_skips_fail_closed",
                        "validate::tests::validation_rejects_missing_workspace_sources",
                        "measure::tests::duplicate_binary_regions_union_without_function_hit_inflation",
                        "measure::tests::incompatible_or_missing_regions_fail_closed",
                        "measure::tests::typed_llvm_and_rca_inputs_preserve_function_boundaries",
                        "measure::tests::generic_source_and_invalid_filename_indices_reject",
                        "measure::tests::workspace_sources_and_hashes_are_recorded",
                        "measure::tests::closure_regions_belong_to_named_owner",
                    ]
                    .map(str::to_owned)
                    .into(),
                ),
            ]),
            fixture: Fixture {
                path: PathBuf::from(
                    "crates/core/tests/fixtures/tower-ghash-v1.tsv",
                ),
                bytes: 13_125,
                sha256:
                    "2e2d0896b5456e1b0ad79eeb944e03bebc465e5b4963d175854924eebea8716a"
                        .to_owned(),
            },
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct Metadata {
    packages: Vec<Package>,
    workspace_members: Vec<String>,
    workspace_default_members: Vec<String>,
    target_directory: PathBuf,
}

#[derive(Deserialize)]
struct Package {
    id: String,
    name: String,
    source: Option<String>,
    publish: Option<Vec<String>>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub(crate) enum Rule {
    Workspace,
    InheritedLints,
    Dependencies,
    Features,
    PrivateDependency,
    P3Pin,
    DuplicateP3,
    ForbiddenDependency,
    Fixture,
    LicensePolicy,
    SourcePolicy,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub(crate) struct Finding {
    rule: Rule,
    subject: String,
}

#[derive(Debug, Error)]
pub(crate) enum PolicyError {
    #[error(transparent)]
    Command(#[from] CommandError),
    #[error("manifest {path} is not UTF-8")]
    Encoding {
        path: PathBuf,
        #[source]
        source: std::string::FromUtf8Error,
    },
    #[error("manifest {path} cannot be decoded")]
    Manifest {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
}

fn read_manifest(path: &Path) -> Result<Table, PolicyError> {
    let text =
        String::from_utf8(command::read_bytes(path)?).map_err(|source| {
            PolicyError::Encoding {
                path: path.to_owned(),
                source,
            }
        })?;
    toml::from_str(&text).map_err(|source| PolicyError::Manifest {
        path: path.to_owned(),
        source,
    })
}

fn value<'a>(table: &'a Table, path: &[&str]) -> Option<&'a Value> {
    let (first, remaining) = path.split_first()?;
    let mut current = table.get(*first)?;
    for key in remaining {
        current = current.as_table()?.get(*key)?;
    }
    Some(current)
}

fn strings(value: Option<&Value>) -> Option<Vec<&str>> {
    value?.as_array()?.iter().map(Value::as_str).collect()
}

fn require(
    findings: &mut Vec<Finding>,
    condition: bool,
    rule: Rule,
    subject: &str,
) {
    if !condition {
        findings.push(Finding {
            rule,
            subject: subject.to_owned(),
        });
    }
}

fn root_structure(
    root: &Path,
    manifest: &Table,
    metadata: &Metadata,
    findings: &mut Vec<Finding>,
) {
    require(
        findings,
        !manifest.contains_key("package")
            && !manifest.contains_key("patch")
            && !manifest.contains_key("replace"),
        Rule::Workspace,
        "virtual root without overrides",
    );
    require(
        findings,
        value(manifest, &["workspace", "resolver"]).and_then(Value::as_str)
            == Some("3"),
        Rule::Workspace,
        "resolver",
    );
    require(
        findings,
        strings(value(manifest, &["workspace", "members"]))
            == Some(MEMBERS.iter().map(|member| member.directory).collect()),
        Rule::Workspace,
        "members",
    );
    require(
        findings,
        strings(value(manifest, &["workspace", "default-members"]))
            == Some(vec!["crates/protocol"]),
        Rule::Workspace,
        "default member",
    );
    require(
        findings,
        metadata.target_directory == root.join("target"),
        Rule::Workspace,
        "build directory",
    );
    require(
        findings,
        value(manifest, &["workspace", "package", "version"])
            .and_then(Value::as_str)
            == Some("0.1.0")
            && value(manifest, &["workspace", "package", "edition"])
                .and_then(Value::as_str)
                == Some("2024")
            && value(manifest, &["workspace", "package", "publish"])
                .and_then(Value::as_bool)
                == Some(false),
        Rule::Workspace,
        "shared package",
    );
}

fn root_lints(manifest: &Table, findings: &mut Vec<Finding>) {
    require(
        findings,
        value(manifest, &["workspace", "lints", "rust"])
            .and_then(Value::as_table)
            .is_some_and(|table| table.len() == 1)
            && value(manifest, &["workspace", "lints", "clippy"])
                .and_then(Value::as_table)
                .is_some_and(|table| table.len() == 10),
        Rule::InheritedLints,
        "canonical lint table sizes",
    );
    require(
        findings,
        value(manifest, &["workspace", "lints", "rust", "unsafe_code"])
            .and_then(Value::as_str)
            == Some("forbid"),
        Rule::InheritedLints,
        "unsafe_code",
    );
    for lint in [
        "unwrap_used",
        "expect_used",
        "panic",
        "todo",
        "unimplemented",
        "dbg_macro",
        "print_stdout",
        "await_holding_lock",
        "allow_attributes",
    ] {
        require(
            findings,
            value(manifest, &["workspace", "lints", "clippy", lint])
                .and_then(Value::as_str)
                == Some("deny"),
            Rule::InheritedLints,
            lint,
        );
    }
    require(
        findings,
        value(
            manifest,
            &["workspace", "lints", "clippy", "pedantic", "level"],
        )
        .and_then(Value::as_str)
            == Some("warn")
            && value(
                manifest,
                &["workspace", "lints", "clippy", "pedantic", "priority"],
            )
            .and_then(Value::as_integer)
                == Some(-1),
        Rule::InheritedLints,
        "pedantic",
    );
}

fn member_structure(
    member: &Member,
    manifest: &Table,
    findings: &mut Vec<Finding>,
) {
    require(
        findings,
        value(manifest, &["package", "name"]).and_then(Value::as_str)
            == Some(member.name),
        Rule::Workspace,
        member.name,
    );
    for field in ["edition", "version", "publish"] {
        require(
            findings,
            value(manifest, &["package", field, "workspace"])
                .and_then(Value::as_bool)
                == Some(true),
            Rule::Workspace,
            member.name,
        );
    }
    for field in ["autobenches", "autoexamples"] {
        require(
            findings,
            value(manifest, &["package", field]).and_then(Value::as_bool)
                == Some(false),
            Rule::Workspace,
            member.name,
        );
    }
    require(
        findings,
        value(manifest, &["lints", "workspace"]).and_then(Value::as_bool)
            == Some(true)
            && value(manifest, &["lints"])
                .and_then(Value::as_table)
                .is_some_and(|table| table.len() == 1),
        Rule::InheritedLints,
        member.name,
    );
    require(
        findings,
        !manifest.contains_key("target")
            && !manifest.contains_key("build-dependencies"),
        Rule::Dependencies,
        member.name,
    );
    require(
        findings,
        value(manifest, &["package", "license"]).is_none()
            && value(manifest, &["package", "license-file"]).is_none(),
        Rule::LicensePolicy,
        member.name,
    );
}

fn member_features(
    member: &Member,
    manifest: &Table,
    findings: &mut Vec<Finding>,
) {
    require(
        findings,
        strings(value(manifest, &["features", "default"])) == Some(Vec::new()),
        Rule::Features,
        member.name,
    );
    if member.name != "b-spartan-core" {
        require(
            findings,
            strings(value(manifest, &["features", "prover"]))
                == Some(member.prover.to_vec()),
            Rule::Features,
            member.name,
        );
    }
    let expected_count = match member.name {
        "b-spartan-core" => 1,
        "b-spartan-tests" => 3,
        _ => 2,
    };
    require(
        findings,
        value(manifest, &["features"])
            .and_then(Value::as_table)
            .is_some_and(|table| table.len() == expected_count),
        Rule::Features,
        member.name,
    );
    if member.name == "b-spartan-tests" {
        require(
            findings,
            strings(value(manifest, &["features", "tooling"]))
                == Some(vec![
                    "dep:serde",
                    "dep:serde_json",
                    "dep:sha2",
                    "dep:thiserror",
                    "dep:toml",
                ]),
            Rule::Features,
            "testing tooling",
        );
    }
}

fn dependency_names(member: &Member, development: bool) -> BTreeSet<&str> {
    if development {
        return match member.name {
            "b-spartan-core" => BTreeSet::from(["p3-field", "p3-challenger"]),
            _ => BTreeSet::new(),
        };
    }
    let mut expected: BTreeSet<_> =
        member.dependencies.iter().copied().collect();
    match member.name {
        "b-spartan-core" => {
            expected.insert("p3-binary-field");
        }
        "b-spartan-tests" => expected.extend(TOOLING),
        _ => {}
    }
    expected
}

fn member_dependencies(
    member: &Member,
    manifest: &Table,
    findings: &mut Vec<Finding>,
) {
    for (section, development) in
        [("dependencies", false), ("dev-dependencies", true)]
    {
        let empty = Table::new();
        let dependencies = value(manifest, &[section])
            .and_then(Value::as_table)
            .unwrap_or(&empty);
        let names = dependencies.keys().map(String::as_str).collect();
        require(
            findings,
            dependency_names(member, development) == names,
            Rule::Dependencies,
            member.name,
        );
        for (name, dependency) in dependencies {
            let optional = member.name == "b-spartan-tests"
                && TOOLING.contains(&name.as_str());
            let table = dependency.as_table();
            require(
                findings,
                table
                    .and_then(|entry| entry.get("workspace"))
                    .and_then(Value::as_bool)
                    == Some(true)
                    && table.is_some_and(|entry| {
                        entry.len() == if optional { 2 } else { 1 }
                    }),
                Rule::Dependencies,
                name,
            );
            require(
                findings,
                table
                    .and_then(|entry| entry.get("optional"))
                    .and_then(Value::as_bool)
                    == optional.then_some(true),
                Rule::Dependencies,
                name,
            );
        }
    }
}

fn shared_dependencies(manifest: &Table, findings: &mut Vec<Finding>) {
    let empty = Table::new();
    let dependencies = value(manifest, &["workspace", "dependencies"])
        .and_then(Value::as_table)
        .unwrap_or(&empty);
    for (name, dependency) in dependencies {
        let table = dependency.as_table();
        require(
            findings,
            table
                .and_then(|entry| entry.get("default-features"))
                .and_then(Value::as_bool)
                == Some(false),
            Rule::Dependencies,
            name,
        );
        if name.starts_with("p3-") {
            require(
                findings,
                table
                    .and_then(|entry| entry.get("git"))
                    .and_then(Value::as_str)
                    == Some(P3_URL)
                    && table
                        .and_then(|entry| entry.get("rev"))
                        .and_then(Value::as_str)
                        == Some(P3_REVISION),
                Rule::P3Pin,
                name,
            );
        }
    }
}

fn resolved_packages(metadata: &Metadata, findings: &mut Vec<Finding>) {
    let mut names = BTreeSet::new();
    let expected = format!("git+{P3_URL}?rev={P3_REVISION}#{P3_REVISION}");
    for package in &metadata.packages {
        if !metadata.workspace_members.contains(&package.id) {
            require(
                findings,
                package
                    .publish
                    .as_ref()
                    .is_none_or(|registries| !registries.is_empty()),
                Rule::PrivateDependency,
                &package.name,
            );
        }
        if package.name.starts_with("p3-") {
            require(
                findings,
                package.source.as_deref() == Some(expected.as_str()),
                Rule::P3Pin,
                &package.name,
            );
            require(
                findings,
                names.insert(&package.name),
                Rule::DuplicateP3,
                &package.name,
            );
        }
        require(
            findings,
            !package.name.starts_with("ark-")
                && ![
                    "ligerito",
                    "binary-fields",
                    "reed-solomon",
                    "merkle",
                    "spongefish",
                ]
                .contains(&package.name.as_str()),
            Rule::ForbiddenDependency,
            &package.name,
        );
    }
    let defaults: Vec<_> = metadata
        .packages
        .iter()
        .filter(|package| {
            metadata.workspace_default_members.contains(&package.id)
        })
        .map(|package| package.name.as_str())
        .collect();
    require(
        findings,
        defaults == ["b-spartan"],
        Rule::Workspace,
        "resolved default member",
    );
    require(
        findings,
        metadata.workspace_members.len() == 4,
        Rule::Workspace,
        "resolved members",
    );
}

fn license_policy(root: &Path, manifest: &Table, findings: &mut Vec<Finding>) {
    require(
        findings,
        value(manifest, &["bans", "multiple-versions"]).and_then(Value::as_str)
            == Some("deny")
            && value(manifest, &["bans", "wildcards"]).and_then(Value::as_str)
                == Some("deny"),
        Rule::SourcePolicy,
        "dependency bans",
    );
    require(
        findings,
        value(manifest, &["licenses", "private", "ignore"])
            .and_then(Value::as_bool)
            == Some(true)
            && value(manifest, &["licenses", "private"])
                .and_then(Value::as_table)
                .is_some_and(|table| table.len() == 1),
        Rule::LicensePolicy,
        "private workspace only",
    );
    for field in ["include-dev", "include-build"] {
        require(
            findings,
            value(manifest, &["licenses", field]).and_then(Value::as_bool)
                == Some(true),
            Rule::LicensePolicy,
            field,
        );
    }
    for field in ["exceptions", "clarify"] {
        require(
            findings,
            value(manifest, &["licenses", field]).is_none(),
            Rule::LicensePolicy,
            field,
        );
    }
    for path in [
        "deny.exceptions.toml",
        ".deny.exceptions.toml",
        ".cargo/deny.exceptions.toml",
    ] {
        require(
            findings,
            !root.join(path).exists(),
            Rule::LicensePolicy,
            path,
        );
    }
    require(
        findings,
        value(manifest, &["graph", "all-features"]).and_then(Value::as_bool)
            == Some(true),
        Rule::SourcePolicy,
        "all features",
    );
    for field in ["unknown-git", "unknown-registry"] {
        require(
            findings,
            value(manifest, &["sources", field]).and_then(Value::as_str)
                == Some("deny"),
            Rule::SourcePolicy,
            field,
        );
    }
    require(
        findings,
        value(manifest, &["sources", "required-git-spec"])
            .and_then(Value::as_str)
            == Some("rev"),
        Rule::SourcePolicy,
        "immutable Git specification",
    );
}

pub(crate) fn inspect(
    root: &Path,
    metadata: &Metadata,
    cases: &Cases,
) -> Result<Vec<Finding>, PolicyError> {
    let mut findings = Vec::new();
    let manifest = read_manifest(&root.join("Cargo.toml"))?;
    root_structure(root, &manifest, metadata, &mut findings);
    root_lints(&manifest, &mut findings);
    shared_dependencies(&manifest, &mut findings);
    for member in &MEMBERS {
        let manifest =
            read_manifest(&root.join(member.directory).join("Cargo.toml"))?;
        member_structure(member, &manifest, &mut findings);
        member_features(member, &manifest, &mut findings);
        member_dependencies(member, &manifest, &mut findings);
    }
    resolved_packages(metadata, &mut findings);
    license_policy(
        root,
        &read_manifest(&root.join("deny.toml"))?,
        &mut findings,
    );
    let fixture = command::read_bytes(&root.join(&cases.fixture.path))?;
    require(
        &mut findings,
        fixture.len() == cases.fixture.bytes
            && command::digest(&fixture) == cases.fixture.sha256,
        Rule::Fixture,
        "frozen field vector identity",
    );
    require(
        &mut findings,
        cases.tests.len() == 7,
        Rule::Fixture,
        "case inventory",
    );
    Ok(findings)
}

pub(crate) fn feature_tree(
    output: &str,
    member: &Member,
    mode: FeatureMode,
) -> Vec<Finding> {
    let mut observed = BTreeMap::new();
    for line in output.lines() {
        if let Some((package, features)) = line.split_once('\t') {
            let name = package.split_whitespace().next().unwrap_or("");
            if MEMBERS.iter().any(|candidate| candidate.name == name) {
                observed.insert(
                    name,
                    features
                        .trim_end_matches(" (*)")
                        .split(',')
                        .filter(|feature| !feature.is_empty())
                        .collect::<BTreeSet<_>>(),
                );
            }
        }
    }
    let mut findings = Vec::new();
    let mut expected: BTreeSet<_> =
        member.dependencies.iter().copied().collect();
    expected.insert(member.name);
    require(
        &mut findings,
        observed.keys().copied().collect::<BTreeSet<_>>() == expected,
        Rule::Features,
        "resolved member set",
    );
    for (name, features) in observed {
        let mut expected = BTreeSet::new();
        if mode == FeatureMode::Prover && name != "b-spartan-core" {
            expected.insert("prover");
        }
        if mode == FeatureMode::Tooling && name == "b-spartan-tests" {
            expected.insert("tooling");
        }
        require(&mut findings, features == expected, Rule::Features, name);
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::{
        Cases, FeatureMode, MEMBERS, Metadata, Package, Rule, feature_tree,
        inspect, member_structure, resolved_packages,
    };
    use std::error::Error;
    use std::path::Path;

    #[test]
    fn private_external_and_wrong_pins_are_rejected()
    -> Result<(), Box<dyn Error>> {
        let metadata: Metadata = serde_json::from_str(
            r#"{"packages":[{"id":"local","name":"b-spartan","source":null,"publish":[]},{"id":"external","name":"p3-field","source":"git+wrong","publish":[]}],"workspace_members":["local"],"workspace_default_members":["local"],"target_directory":"target"}"#,
        )?;
        let mut findings = Vec::new();
        resolved_packages(&metadata, &mut findings);
        assert!(
            findings
                .iter()
                .any(|finding| finding.rule == Rule::PrivateDependency)
        );
        assert!(findings.iter().any(|finding| finding.rule == Rule::P3Pin));
        Ok(())
    }

    #[test]
    fn lint_inheritance_and_feature_forwarding_are_checked()
    -> Result<(), Box<dyn Error>> {
        let manifest = toml::from_str(
            "[package]\nname='b-spartan-core'\nversion.workspace=true\nedition.workspace=true\npublish.workspace=true\nautobenches=false\nautoexamples=false\n[lints]\nworkspace=true\n",
        )?;
        let mut findings = Vec::new();
        member_structure(&MEMBERS[0], &manifest, &mut findings);
        assert!(findings.is_empty());
        let malformed = toml::from_str(
            "[package]\nname='bad'\n[lints]\nworkspace=false\n",
        )?;
        member_structure(&MEMBERS[0], &malformed, &mut findings);
        assert!(
            findings
                .iter()
                .any(|finding| finding.rule == Rule::InheritedLints)
        );
        assert!(
            feature_tree(
                "b-spartan-pcs v0.1.0\tprover\nb-spartan-core v0.1.0\t\n",
                &MEMBERS[1],
                FeatureMode::Prover
            )
            .is_empty()
        );
        assert!(
            !feature_tree(
                "b-spartan-pcs v0.1.0\tprover\nb-spartan-core v0.1.0\t\n",
                &MEMBERS[1],
                FeatureMode::Verifier
            )
            .is_empty()
        );
        Ok(())
    }

    #[test]
    fn current_workspace_policy_has_an_accepted_control()
    -> Result<(), Box<dyn Error>> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()?;
        let mut packages = Vec::new();
        let mut ids = Vec::new();
        for member in &MEMBERS {
            packages.push(Package {
                id: member.name.to_owned(),
                name: member.name.to_owned(),
                source: None,
                publish: Some(Vec::new()),
            });
            ids.push(member.name.to_owned());
        }
        let metadata = Metadata {
            packages,
            workspace_members: ids,
            workspace_default_members: vec!["b-spartan".to_owned()],
            target_directory: root.join("target"),
        };
        assert!(inspect(&root, &metadata, &Cases::default())?.is_empty());
        Ok(())
    }
}
