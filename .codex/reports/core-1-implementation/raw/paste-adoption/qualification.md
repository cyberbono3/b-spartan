# Adopted P3 dependency qualification

Date: 2026-11-18. Decision: S1-D12. All commands ran at the repository root with the
pinned Rust 1.98.1 toolchain on aarch64-apple-darwin. These checks qualify the exercised
dependency paths, not a composed protocol, native PCS, MSRV or universal macro equivalence.

## Immutable source and application graph

`fork-commit.json` and `fork-ref.json` record remote readback of
`cyberbono3/Plonky3`, branch `fix/pastey-0.2.3`, commit
`f09676cc247dca9ab257314ed89ae9284540a03f`. Its parent is the exact previous pin
`0d803737b681774186cd283b1fd2d8e493655c82`. Independent Git tree comparison found only
the root manifest's replacement of `paste` with the `pastey =0.2.3` package alias.
The application lock changes only seven P3 source identities and that registry package.
All three direct P3 requirements, the source allowlist and validator constants agree.
There is no local patch or advisory ignore. Published pastey archive checksum:
`2ee67f1008b1ba2321834326597b8e186293b049a023cdef258527550b9935b4`.

`validation/validation.json` records the full application run: 62/62 commands exited 0,
25 distinct tests passed, no failed/ignored/filtered cases or policy findings. Its SHA-256
is `a7e48e2e6d417c41a576e38ae6f224e80cf43c2c17367113a614491639577333`.
The advisory database revision is `472a4c9a785030434f15d7da84964d60fbe789ab`.
The complete command list, features, per-target counts and source hashes are in that report.

## Focused upstream tests

Four unmodified upstream test files were extracted from the adopted Git object. Their
hashes are in `upstream-test-sources.sha256`; the harness manifest and independent lock
are `upstream-harness.toml.txt` and `upstream-harness.lock.txt`. The isolated harness is
not a workspace member and does not change the application lock or dependency policy.
Its extra upstream test dependencies are for this qualification only. No upstream Rust
test source is copied into application deliverables. Reconstruct the harness with:

```sh
mkdir -p target/paste-adoption/upstream-tests
git -C target/paste-adoption/repository archive f09676cc247dca9ab257314ed89ae9284540a03f \
  field/tests/vectorized_tests.rs binary-field/tests/field.rs \
  binary-field/tests/ghash.rs binary-field/tests/serialization.rs |
  tar -x -C target/paste-adoption/upstream-tests
cp .codex/reports/core-1-implementation/raw/paste-adoption/upstream-harness.toml.txt \
  target/paste-adoption/upstream-tests/Cargo.toml
cp .codex/reports/core-1-implementation/raw/paste-adoption/upstream-harness.lock.txt \
  target/paste-adoption/upstream-tests/Cargo.lock
```

The source repository must contain the named immutable object; no test silently fetches or
regenerates fixtures. Each test command below had this explicit environment, chosen only
to reduce temporary debug-artifact disk use:

```sh
export CARGO_TARGET_DIR="$PWD/target"
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0
export PROPTEST_RNG_SEED=42
cargo test --manifest-path target/paste-adoption/upstream-tests/Cargo.toml --locked --test vectorized
cargo test --manifest-path target/paste-adoption/upstream-tests/Cargo.toml --locked --test field binary_field_128::
cargo test --manifest-path target/paste-adoption/upstream-tests/Cargo.toml --locked --test field gf2_prime_field::
cargo test --manifest-path target/paste-adoption/upstream-tests/Cargo.toml --locked --test ghash
cargo test --manifest-path target/paste-adoption/upstream-tests/Cargo.toml --locked --test serialization
```

| Target/filter | Exit | Passed | Failed / ignored | Filtered | Receipt |
| --- | --- | --- | --- | --- | --- |
| vectorized | 0 | 14 | 0 / 0 | 0 | upstream-vectorized-rerun.txt |
| field / binary_field_128:: | 0 | 17 | 0 / 0 | 237 | upstream-field-128.txt |
| field / gf2_prime_field:: | 0 | 1 | 0 / 0 | 253 | upstream-gf2.txt |
| ghash | 0 | 4 | 0 / 0 | 0 | upstream-ghash.txt |
| serialization | 0 | 5 | 0 / 0 | 0 | upstream-serialization.txt |

These are 41 distinct passing upstream tests. The two selected field groups cover 18 of
254 compiled field tests; the other 236 were not executed. This is a focused harness,
not a full upstream workspace test run. Upstream expected-panic tests exercise their
existing contracts and do not establish the application's malformed-proof rejection behavior.

The initial harness manifest incorrectly requested rand's removed `small_rng` feature;
resolution exited 101 (`upstream-lock-resolution.txt`). Removing that feature produced
the retained lock (`upstream-lock-resolution-corrected.txt`, exit 0). An initial vectorized
build exited 101 with disk exhaustion and invalid generated metadata
(`upstream-vectorized.txt`). `cargo clean --profile dev` removed only generated debug
artifacts; the complete locked rerun above passed. Neither failed attempt is positive evidence.

## Measurement execution

To avoid rebuilding already-qualified maintenance binaries while disk space was tight,
the validated `target/debug/s1` was copied to `target/tooling/bin/s1-validated` before
cleaning debug artifacts. Its SHA-256 is
`7f6a63cb33df5e389202046b2e4ef27a4aa968595f40c32b9712bd7e1456dcac`.
The actual outer command was:

```sh
target/tooling/bin/s1-validated measure .codex/reports/core-1-implementation/raw/paste-adoption/measure
```

It uses the same ordinary coverage command and source identity checks as the documented
`cargo run ... --bin s1 -- measure` entry point. The upstream-harness environment overrides
were scoped to their individual commands and were absent from this measurement execution.
`measure/measurements.json` is authoritative for outcomes and individual function counters.
