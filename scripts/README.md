# Component checks

Run the [pre-PR checks](../.agents/skills/RUST-RULES.md#before-a-pr) and applicable
[isolated feature lanes](../AGENTS.md#commands-and-validation) with Rust 1.98.1.
Core has field, layout, packed claim, transcript and codec tests. PCS has candidate geometry,
resource-count and admission tests. Testing's explicit `prover` feature runs canonical private
PCS commitment, opening, functional, transcript and recovery controls. Protocol has ring,
frontend, caller-policy and Spartan sumcheck components; composed proving remains pending.
Testing also owns the explicit prover-gated `b1_fixturegen` maintenance binary described in its
[README](../crates/testing/README.md). There is no `tooling` feature. No Python or Node source is required.

## GitHub Actions

[CI](../.github/workflows/ci.yml) runs on pull requests, pushes to `master`, and manual dispatch.
It uses Ubuntu 24.04 and the toolchain in `rust-toolchain.toml`. Actions are pinned by commit;
the workflow has read-only repository permissions, job timeouts, and cancellation of superseded
runs. Test matrices finish their remaining lanes after a failure, while the workflow still fails.

| Job | Coverage |
| --- | --- |
| Quality | Build, formatting, default-member and workspace Clippy, rustdoc, duplicate diagnostics. |
| Verifier tests | Each of the four packages separately with defaults disabled; facade check. |
| Prover tests | PCS, protocol and testing with their own `prover`; explicit ownership doctest. |
| Workspace tests | Default-member all-features tests; workspace tests with testing's `prover`. |
| Guard controls | Accepted and rejected feature graphs and dependency-license metadata. |
| Dependency policy | External-private-package guard and cargo-deny 0.21.0. |

All test commands retain doctests. Testing's default lane currently runs zero tests and supplies
feature-isolation evidence only; its explicit `prover` lane runs the integration suite. Verifier
lanes check the resolved graph for accidental first-party/native prover activation. The guard
controls also generate real prover-enabled graphs and require rejection for that specific cause.
The license guard rejects external dependencies with `publish = []`, which cargo-deny's private
package exemption could otherwise omit. Private workspace members remain permitted.

Run the guards locally from the repository root with Bash, Cargo and jq available:

```sh
bash scripts/ci/check-feature-isolation.sh b-spartan-pcs
bash scripts/ci/check-feature-isolation.sh b-spartan
bash scripts/ci/check-feature-isolation.sh b-spartan-tests
bash scripts/ci/check-license-policy.sh
bash scripts/ci/test-guards.sh
```

Dependency-policy success is not a prerequisite for test jobs. The foldhash/Zlib conflict tracked
in [#34](https://github.com/cyberbono3/b-spartan/issues/34) remains a failing required check until
an authorized remedy lands; workflow installation does not resolve that policy decision.
Commands, tool versions, source identity and test outcomes appear in job logs. Caches retain only
Cargo dependencies and build output, not local reports. Fixtures are read without regeneration;
ignored research records and fixture-generation inputs are not uploaded.

CI covers current component targets. E2E, named slow tests, examples and benchmarks remain pending
until their targets exist; large native acceptance work is tracked in
[#36](https://github.com/cyberbono3/b-spartan/issues/36). Per-function coverage/complexity review,
runtime profile approval and B1–B3 technical acceptance remain separate requirements. A workflow
file or successful component run does not establish those properties or a merge-protection rule.

## Local measurements

Install the qualified tools locally:

```sh
cargo install cargo-deny --version 0.21.0 --locked --root target/tooling
cargo install rust-code-analysis-cli --version 0.0.25 --locked --root target/tooling
cargo install cargo-llvm-cov --version 0.6.8 --locked --root target/tooling
rustup component add llvm-tools-preview --toolchain 1.98.1
export PATH="$PWD/target/tooling/bin:$PATH"
mkdir -p target/s1
```

Record commands, exit codes, tool versions, source hashes and test counts locally. Review
manifest lint inheritance and the resolved graph, including separate verifier-only lanes.
All P3 packages must resolve to the approved immutable fork revision. Global duplicate-version
rejection is not required. Unpublished first-party packages have no selected project license;
check that no external package has `publish = []`, since cargo-deny's private-package setting
would otherwise exclude its license. Advisory failures block delivery.

```sh
cargo metadata --format-version 1 --all-features --locked > target/s1/metadata.json
jq -e '.workspace_members as $members | [.packages[] |
  select(.publish == [] and (.id as $id | $members | index($id) == null))] |
  length == 0' target/s1/metadata.json
cargo llvm-cov --workspace --all-features --locked --json --output-path target/s1/coverage.json
rust-code-analysis-cli -m -p crates/core/src/field.rs -O json > target/s1/field-complexity.json
rust-code-analysis-cli -m -p crates/core/tests/field.rs -O json > target/s1/tests-complexity.json
rust-code-analysis-cli -m -p crates/core/src/layout.rs -O json > target/s1/layout-complexity.json
rust-code-analysis-cli -m -p crates/core/src/claim.rs -O json > target/s1/claim-complexity.json
rust-code-analysis-cli -m -p crates/core/tests/layout.rs -O json > target/s1/layout-tests-complexity.json
rust-code-analysis-cli -m -p crates/core/tests/claim.rs -O json > target/s1/claim-tests-complexity.json
rust-code-analysis-cli -m -p crates/core/src/transcript.rs -O json > target/s1/transcript-complexity.json
rust-code-analysis-cli -m -p crates/core/tests/transcript.rs -O json > target/s1/transcript-tests-complexity.json
rust-code-analysis-cli -m -p crates/core/tests/transcript/framing.rs -O json > target/s1/transcript-framing-complexity.json
rust-code-analysis-cli -m -p crates/core/src/codec.rs -O json > target/s1/codec-complexity.json
rust-code-analysis-cli -m -p crates/core/tests/codec.rs -O json > target/s1/codec-tests-complexity.json
rust-code-analysis-cli -m -p crates/core/tests/codec/properties.rs -O json > target/s1/codec-properties-complexity.json
rust-code-analysis-cli -m -p crates/pcs/src/params.rs -O json > target/s1/pcs-params-complexity.json
rust-code-analysis-cli -m -p crates/pcs/tests/params.rs -O json > target/s1/pcs-params-tests-complexity.json
rust-code-analysis-cli -m -p crates/pcs/tests/params_public.rs -O json > target/s1/pcs-params-public-tests-complexity.json
```

Measure every changed named function, including the test helpers. Use RCA 0.0.25 cognitive complexity
and LLVM executed/total CodeRegions matched by source coordinates, joining equivalent compiled
copies. Include anonymous closures once in their named owner and exclude separately measured
nested named functions. Record instrumentation gaps; missing or ambiguous measurements fail.
Calculate `C*C*(1-coverage)^3+C` per function; every score must be at most 15.
RCA does not expand macros or detect recursive-call complexity; review those limits separately.
Field, layout and claim functions were introduced as new contracts. These commands produce
raw inputs; their success alone does not establish the per-function acceptance result.

The frozen `tower-ghash-v1.tsv` fixture contains 128 basis records (13,125 bytes), with SHA256
`2e2d0896b5456e1b0ad79eeb944e03bebc465e5b4963d175854924eebea8716a`.
Tests load it directly and independently check its arithmetic. Fixture regeneration is not part
of validation; any replacement needs explicit maintenance and review of bytes and provenance.
Keep reports under ignored `target/`; local plans and review records also remain unpublished.
These measurements do not establish runtime profile approval or composed protocol correctness.
Native component evidence requires the explicitly enabled testing suite; CI covers the jobs above.
