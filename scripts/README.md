# S1 validation

Run from the repository root with the pinned Rust toolchain. Maintenance binaries belong
to the existing testing package and require its explicit `tooling` feature. This feature
does not enable proving. No Python or Node source is needed or delivered.

Install the exact qualified tools locally:

```sh
cargo install cargo-deny --version 0.21.0 --locked --root target/tooling
cargo install rust-code-analysis-cli --version 0.0.25 --locked --root target/tooling
cargo install cargo-llvm-cov --version 0.6.8 --locked --root target/tooling
rustup component add llvm-tools-preview --toolchain 1.98.1
```

Stage the intended usable lockfile before acceptance commands. Run:

```sh
cargo run -p b-spartan-tests --no-default-features --features tooling --locked --bin s1 -- validate
cargo run -p b-spartan-tests --no-default-features --features tooling --locked --bin s1 -- measure
```

The tools prepend `target/tooling/bin` to PATH, return failure for failed checks and save
typed reports with raw command outputs under `target/s1/`. Reports are local generated output
and stay ignored. Validation inputs are checked-in source, manifests and the field fixture;
no `.codex/` files are required. The expected test inventory is curated typed data in
`crates/testing/tools/s1/policy.rs`, independent of Cargo's discovered test list.
An optional output-directory argument preserves another run. Review source identities,
commands, target/feature counts and raw results before accepting the reports.
An advisory failure is a delivery blocker unless an explicit governing decision resolves it.

Validation covers required pre-PR checks, inherited lints, exact dependency pins, canonical
fixture hashes, workspace ownership and separate feature lanes. Empty scaffold targets are
recorded as zero behavior cases. A resolved metadata guard rejects private non-workspace
packages: cargo-deny's private-package option alone could otherwise exempt their licenses.
The unpublished first-party packages have no selected project license.

Measurements cover every Rust function under `crates/`, including helper and test functions.
RCA 0.0.25 supplies cognitive complexity. LLVM CodeRegions supply per-function executed/total
coverage; a function-hit count or aggregate file percentage is insufficient. Equivalent compiled
copies are joined by source region coordinates with topology validation. Missing or ambiguous
mappings fail. The cutoff is `C*C*(1-coverage)^3+C <= 15` for each changed function.
The report preserves source hashes, tool versions, exact commands and raw measurement inputs.

Each measured unit is a named Rust function. Its cognitive complexity includes anonymous
closures once and excludes separately measured nested named functions. Available closure-body
CodeRegions belong to that owner, preserving their exact counters. The report lists anonymous
source spans and zero-complexity closures lacking separate instrumentation; it invents no
counters for them. Missing named-function or nonzero-complexity closure instrumentation fails,
as do orphan closures without a named owner. Nested named-function regions are excluded from
the owner's score.

RCA does not expand macro bodies or detect recursive-call complexity. Review those limits
against the actual code; do not hide handwritten algorithms in macros or unmeasured recursion.
All S1 functions are new; the removed starter has no surviving function to compare.
This tooling establishes no CI enforcement, native isolation or performance improvement.

Field-vector replacement is an explicit maintenance action, never part of verification:

```sh
cargo run -p b-spartan-tests --no-default-features --features tooling --locked \
  --bin field-vectors -- --output /tmp/new-field-vectors.tsv
```

The output path must not exist. Compare candidate bytes with the immutable field fixture,
review the change and provenance, and only then replace a fixture deliberately. The owning
source is `crates/core/tools/field_vectors.rs`; its independent arithmetic is tested against
the existing vectors. Whole-proof fixture generation remains future work.
