# S1 validation record

S1 is implemented locally on `feat/core-1-01-foundation`, based on
`04810a3dce7f9d4b44fefa147c012df6b04481c4` (`master`). The user approved the
[S1-D12 dependency remediation](../paste-remediation/adoption.md). All 62 checks now pass,
including the unchanged mandatory advisory policy. Final review and delivery status belong
in `reviews.md` and `stages/S1.md`; passing checks alone do not establish delivery.

## Scope, sources and environment

The owner is workspace/core. The four libraries expose only the core field contract;
PCS, protocol and testing libraries are empty scaffolds. The former starter binary is
removed. All functions in the new sources are new, so there is no surviving legacy function
whose complexity score can regress. The starter supplied no comparable local field pattern;
the implementation reused the selected P3 constructors, conversions and field APIs.

P3 uses `https://github.com/cyberbono3/Plonky3` at
`f09676cc247dca9ab257314ed89ae9284540a03f`, with defaults disabled. The single lockfile and
owning manifests record all resolved/direct versions. The optional testing `tooling` feature
owns maintenance dependencies and does not enable proving. P3 already uses some helper
packages transitively; isolation checks therefore inspect dependency edges and features.
No native extension or runtime profile is selected by S1.

The pinned toolchain is Rust 1.98.1, rustc commit
`48a229ceaefd4985c50990b14116b6d856af0985`, cargo 1.98.1, LLVM 22.1.8,
host `aarch64-apple-darwin`. Execution used Darwin 25.1.0, Apple M1 Pro, 10 logical CPUs,
16 GiB RAM and ordinary debug/coverage profiles without forced CPU flags. Qualified tools
are cargo-deny 0.21.0, cargo-llvm-cov 0.6.8 and rust-code-analysis-cli 0.0.25. Clippy,
rustfmt, rust-src and llvm-tools-preview are installed. Exact command outputs and executable
identities accompany the final receipts. No CI or MSRV/no_std qualification is claimed.

Governing source identities and historical plan updates are in the B3 `sources.json`;
`source-excerpts.md` preserves relevant ignored inputs without publishing unrelated research.
The final command reports hash every source, manifest, lockfile, fixture, case inventory
and maintenance README they consume, and reject source changes during execution.

The historical `raw/manifest-whitespace.txt` records an earlier manifest whitespace cleanup.
The adopted-graph validation hashes the current manifest directly; it requires no whitespace
equivalence exception. Historical receipts retain their original source identities.

## Current execution

Final adopted-graph Rust validation executed 62 commands, all with exit 0. The validator
exited 0 with no policy findings, failed/missing/skipped tests, source drift or interruption.
Its authoritative report is `raw/paste-adoption/validation/validation.json`, SHA256
`a7e48e2e6d417c41a576e38ae6f224e80cf43c2c17367113a614491639577333`.
The previous `raw/rust-final-validation-2/validation.json` retains its 61/62 result and
old-pin advisory failure as historical evidence; it is superseded for current acceptance.
An even earlier validation attempt exhausted disk space and was not acceptance evidence.

Earlier
files directly under `raw/` and `raw/attempt-1/` are historical, superseded evidence and
are excluded from the delivery allowlist except specifically identified provenance records.
Their PASS fields must not be used as current-source acceptance evidence.

The reproducible entry points are:

```sh
cargo run -p b-spartan-tests --no-default-features --features tooling --locked --bin s1 -- validate .codex/reports/core-1-implementation/raw/paste-adoption/validation
cargo run -p b-spartan-tests --no-default-features --features tooling --locked --bin s1 -- measure .codex/reports/core-1-implementation/raw/paste-adoption/measure
```

`scripts/README.md` gives exact tool installation and field-vector maintenance commands.
The Rust validator records every command, environment override, exit code, output path/hash,
discovered test inventory and per-target result. It continues ordinary failed checks and
returns failure if any check fails. Empty scaffold suites are explicitly zero behavior cases.

Some raw Cargo receipts contain significant trailing tabs for empty feature columns or
upstream advisory whitespace. Their delivered form is gzip without timestamps; no raw bytes
were stripped. `raw/compressed-logs.tsv` maps original report paths/hashes to compressed
delivery paths/hashes. `gzip -dc` reproduces each original output hash. The staged whitespace
check passes with those byte-preserving artifacts and the manifest cleanup above.

| Command group | Exit / outcome |
| --- | --- |
| Required root build, fmt, Clippy, test and rustdoc | 0 / PASS; default protocol test target has zero tests |
| Workspace all-target/all-feature Clippy and rustdoc with denied warnings | 0 / PASS |
| Eight separate member/feature lanes, Clippy and feature trees | 0 / PASS; core verifier; PCS/protocol/testing verifier and prover; testing tooling |
| Facade verifier-only check, locked metadata and duplicate inspection | 0 / PASS; no policy findings or duplicate versions |
| Workspace explicit testing prover, workspace all features and doctests | 0 / PASS; target counts below |
| `cargo deny check` | 0 / PASS: advisories, bans, licenses and sources all pass; no advisory exception |

| Runtime target / feature mode | Expected / passed | Failed / ignored / filtered |
| --- | --- | --- |
| Core `field`, isolated verifier | 7 / 7 | 0 / 0 / 0 |
| Core `field`, workspace testing prover | 7 / 7 | 0 / 0 / 0 |
| Core `field`, workspace all features | 7 / 7 | 0 / 0 / 0 |
| `field-vectors`, isolated tooling and workspace all features, each | 3 / 3 | 0 / 0 / 0 |
| `s1`, isolated tooling and workspace all features, each | 15 / 15 | 0 / 0 / 0 |
| Each library unit suite / each executed feature mode | 0 / 0 | 0 / 0 / 0 |
| Each library doctest suite / each executed feature mode | 0 / 0 | 0 / 0 / 0 |

The 25 distinct tests comprise seven field tests, three generator tests and fifteen validation/
measurement tests. Their frozen names and detailed subcase counts are in `cases.json`.
Positive field coverage includes all 128 basis vectors and 16,384 basis products; deliberate
wrong-byte/wrong-basis and interpolation controls are semantic mismatches, not invalid fields.
Tooling tests exercise accepted and rejected policy, command, inventory and measurement inputs.
These counts are separate from the absent whole-proof positive/negative suites.

The Rust generator also executed through its real CLI into
`target/s1-vector.fpFxn4/candidate.tsv`: generation exited 0, `cmp` against the frozen fixture
exited 0, and a repeated `target/debug/field-vectors --output` returned structured
`Io(AlreadyExists)` with exit 1. `target/debug/s1 $'\xff'` returned `Arguments`, exit 1,
without a panic. Receipts are `raw/field-runtime.txt` and `raw/cli-invalid-argument.txt`.
These maintenance processes do not run as part of core verification.

## Measurements and line accounting

Each named Rust function is a measurement unit, including tests, helper functions and the
fixture generator. Cognitive complexity is RCA 0.0.25's sum, with nested named functions
subtracted and measured separately. Anonymous closures belong to their named owner and
their cognitive complexity is retained exactly once. Available LLVM CodeRegions are joined
by source coordinates, including compiled closure bodies; equivalent binary copies require
matching topology before their executed regions are unioned. No entry-hit proxy or invented
closure counter is used. Missing named mappings, ambiguous mappings, orphan closures and
unsupported type/const generics fail. Any uninstrumented zero-complexity closure spans are
listed explicitly; nonzero-complexity closure gaps fail. Lifetimes do not create separate
codegen instances. The per-function report retains raw counters and source spans.

The score is `C*C*(1-coverage)^3+C`, where coverage is executed/total LLVM CodeRegions,
with cutoff 15. RCA does not expand macros or detect recursive-call complexity; source review
found no hidden handwritten algorithm in a macro or recursive implementation in this scope.
Coverage is for `cargo llvm-cov --workspace --all-features --locked --json` and is runtime
evidence for this source scope, not a protocol/security or performance measurement.

Final measurement exited 0: **112 named functions PASS**, with 58 anonymous spans owned by
those functions. Eight zero-complexity projection/error-constructor closures lack separate
LLVM records and are explicitly listed. No nonzero-complexity gap exists. Maximum CRAP is
**13.06718463769591**, for `policy::feature_tree` (C=13, 63/68 regions covered).
`raw/paste-adoption/measure/measurements.json` records every function, source identity and counter;
SHA256 `b5cf83ff963eab665c25d9807029ff11cf23e5c8b47e768a1a6fad3b9e923d82`.
The measurement's coverage execution independently passed all 25 tests, none ignored.
The raw LLVM export is delivered as `raw/paste-adoption/measure/coverage.json.gz` (gzip without
timestamps), SHA256 `07858620b4e3e91a115c8e0150f04fbf4136a3b84092ad5146c6ff3df153f867`.
`gzip -dc` reproduces the JSON with SHA256
`509e253b13c831a26a109a022c63c378ba4945b28a1171f6c3433177a1f889db`.
The prior `raw/rust-final-measure/` report remains historical; the adopted-graph rerun has
the same per-function scores. The outer execution used the already-validated maintenance
binary; its hash and command are recorded in `raw/paste-adoption/qualification.md`.

The same qualification record preserves the separate focused upstream harness: 41 tests
passed across vectorized operations, BinaryField128, GF(2) integer conversions, GHASH and
serialization. The selected field groups executed 18 of 254 compiled field tests; the
other 236 were not executed. This is not a full upstream workspace run or protocol evidence.

Physical LOC counts include blank lines and formatting. Count Rust files with `wc -l`;
split inline test modules at the exact `#[cfg(test)]` line, assigning that line and the
remaining file to tests. Public integration test files are all tests. Generator/maintenance
code before that delimiter is helper code. Count the frozen TSV separately as fixture data.
There is no generated Rust source. Final counts and the exact inventory are retained in
`raw/loc.txt`; manifests, prose and raw measurement data are not Rust LOC.

| Physical lines | Before | After |
| --- | --- | --- |
| Production Rust including empty module files | 3 | 36 |
| Tests including inline modules | 0 | 899 |
| Maintenance/generator Rust excluding inline tests | 0 | 2,516 |
| Generated Rust | 0 | 0 |
| Field fixture TSV | 0 | 129 |

The substantial maintenance code supplies mandatory typed validation receipts, dependency
policy checks, feature/test inventories and the per-function RCA/LLVM join. It is feature
gated in testing and contributes no core runtime API. Arithmetic remains reused from P3;
local field production code is only the four fixed-width conversions.

## R0–R8 reconciliation

| Item | Result and evidence scope |
| --- | --- |
| R0 | PASS: baseline/default branch, ownership, selected APIs and exact pins inspected; initial working tree clean; source records retained |
| R1 | PASS: all four manifests inherit canonical lints; root/workspace all-target all-feature and isolated Clippy lanes pass; four narrow Result-test expectations reviewed |
| R2 | PASS: fixed-array field conversions are total and allocation-free; maintenance tools preserve typed error sources and reject missing configuration; parser and CLI failure controls included |
| R3 | PASS: private `TowerBytes` role, exact LE tower bytes and real P3 BE typed-codec tests; no native bytecast; provisional ID `core-1/s1-fields-v1` |
| R4 | PASS: library maps, narrow exports, owner-local/public tests and comment policy reviewed; no new runtime tracing operation requires a span |
| R5 | N/A for concurrency/cache/retry/queue obligations: runtime is fixed-width conversion; maintenance commands execute sequentially with no shared cache, asynchronous queue or retry loop |
| R6 | PASS: 25 distinct tests, 112 named functions with CRAP at most 13.0672; independent polynomial oracle and immutable field fixtures; no proof acceptance claim |
| R7 | PASS for ownership review: fields/arrays are copied by value, generator output is bounded and create-new; no workspace/native state yet; no performance claim or timing comparison |
| R8 | Commands PASS, including mandatory cargo-deny; final independent review and delivery receipts are separate gates |

No offline query metadata facility exists, so that conditional check is N/A. Benchmark targets,
examples, the demo CLI, native PCS/runtime branches, four future whole-proof test targets,
verifier proof fixtures and named slow E2E cases do not yet exist: their execution is NOT_RUN
for later stages, not successful S1 behavior evidence. Local `prover` feature forwarding
does not establish native proving or upstream verifier-only isolation.

## Failure and replacement history

Initial dependency-policy runs found wildcard requirements, a missing declared third-party
CC0 allowance and duplicate dependency versions. Explicit requirements, the actual tiny-keccak
license and compatible initial lock selections fixed those failures without weakening checks.
Optional Rust tooling uses SHA2 0.11.1 to share the resolved cpufeatures version. The remaining
paste advisory blocked the old pin. The explicit S1-D12 decision changes the dependency
identity to the minimal fork and removes `paste` from the graph; no suppression is used.
The advisory reports maintenance status; it is not by itself a demonstrated exploit.

The user required no Python source in pushed changes, then required Rust instead of Node.
Temporary helpers were removed. The Rust generator preserves the original 13,125-byte fixture,
SHA256 `2e2d0896b5456e1b0ad79eeb944e03bebc465e5b4963d175854924eebea8716a`.
Historical generation language/version remains provenance data only. Existing unrelated
ignored research is preserved and excluded from the delivery allowlist.

Earlier coverage attempts exposed duplicate libtest/integration instances, a multiline closure
join and anonymous expressions without standalone LLVM records. Those attempts are not final
acceptance evidence. The final named-function method retains the cognitive cost, exact available
counter provenance and fail-closed conditions above. Review findings S1-IMPL-001 (isolated
inventory test), S1-IMPL-002 (non-UTF8 command arguments) and S1-IMPL-003 (restricted-visibility
generic guard) are tracked in `reviews.md` with their correction and rerun evidence.
