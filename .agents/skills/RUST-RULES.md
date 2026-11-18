# Rust conventions

This is the canonical source for general Rust rules. Read and follow it before writing,
refactoring or reviewing Rust, including libraries, binaries, tests, fixture generators,
benchmarks, examples and helpers. Other guidance links here and adds only its specific
implementation or evidence requirements.

For protocol work, follow [Spec.md](../../.codex/Spec.md), including its readiness gates.
Planned architecture and prescribed checks are not evidence of implementation or enforcement.

## Lints

Configure these lints at the planned virtual workspace root:

```toml
[workspace.lints.rust]
unsafe_code = "forbid"

[workspace.lints.clippy]
pedantic = { level = "warn", priority = -1 }
unwrap_used = "deny"
expect_used = "deny"
panic = "deny"
todo = "deny"
unimplemented = "deny"
dbg_macro = "deny"
print_stdout = "deny"
await_holding_lock = "deny"
allow_attributes = "deny"
```

Every member, including testing and CLI, must inherit them:

```toml
[lints]
workspace = true
```

- Verify inheritance and target/feature coverage; root declarations alone do not enforce
  member lints. Do not override the policy through manifests, source, configuration or
  command-line flags. CLI presentation and benchmark reporting create no stdout exemption.
- Run the Clippy checks in [Before a PR](#before-a-pr). Every warning fails, tests included.
- Suppress with `#[expect(lint, reason = "...")]` at the smallest scope, never
  `#[allow]`. Never silence `dead_code`: delete the code. Never silence
  `too_many_arguments`: a long parameter list is a missing type. An expectation cannot
  waive a prohibited code pattern or a protocol obligation.

## Errors

- No `unwrap`, `expect` or `panic!` in production code. Tests return `Result`
  and use `?`.
- Errors are typed `thiserror` enums beside their owning contracts, with structured fields.
  No `format!()` payloads, and no meaning that callers must parse out of a string. Preserve source
  errors and distinguish input, policy, decoding, and protocol failures.
- Never `let _ =` a `Result`. Propagate it, match it, or log it. Best-effort
  cleanup still logs its failure. Do not erase failure information with `.ok()`.
  Handle only the expected recoverable variants.
- Fail closed on missing config, overflow and unknown input. Parsers return
  errors, never panic.
- Use checked arithmetic for dimensions, offsets, lengths, and allocation sizes,
  and fallible conversions when values may not fit. Apply trusted limits before
  allocation, iteration, or dependency calls that can assert.
  Do not catch panics as a malformed-input rejection strategy.
- Remove a repeated check only when the same validated type and trusted context
  guarantee it at that boundary. Dependency validation does not establish the
  caller's expected statement, profile, root, or claim.

## Types

- Make illegal states unrepresentable: sum types, status-specific data on the
  variant, and newtypes for ids, units and constrained values.
- Give different roles that share a primitive distinct types, even with one caller.
- Parse at the boundary; inside, only validated types.
- Match exhaustively over enums we own. No `_ =>` convenience arm; list
  variants with `A | B | C`. Use a catch-all only over open or external sets.
- Convert with `From`/`TryFrom` (or `Display`/`FromStr`), not free
  `to_x`/`x_to_y` helpers. Encode/decode logic lives on the type.
- Use named constructors where construction validates something.
- Derive enum `Display`/`FromStr` with `strum`.
- Serialize typed structs, not `serde_json::Value`/`json!`. Use opaque JSON
  only for payloads that are deliberately opaque.
- No stringly typed identifiers.
- Use the narrowest visibility (`pub(crate)`). No unused public items.
- Keep validated state behind private fields. Expose only the accessors callers
  need; delegation and `Deref` must not bypass validation or erase role boundaries.
- Required trait behavior needs an implementation that fulfills its contract.
  A default method must not turn validation or protocol obligations into successful
  no-ops.
- Preserve canonical fixed-width wire integers; convert to checked collection sizes
  after validation. A nontruncating cast must still preserve field and encoding semantics.
- Check compatibility when changing serialized public types. Protocol encodings and
  version changes follow Spec.md; correctness-required versioning needs no performance
  justification.

## Structure

- `lib.rs` is a map: `mod` and `pub use` only. Types live in named modules.
- Unit tests sit inline in `#[cfg(test)] mod tests` at the bottom of the
  owning file. Public integration tests go in the owning `tests/` suite.
- Use `#[tracing::instrument]` for spans.
- Match existing style: read two or three similar functions first. Touch only
  what the change needs, and leave touched code compliant.
- Search local code and the selected dependency APIs before writing a utility.
  Reuse applicable constructors, conversions, and decoders after checking their
  semantic and resource contracts.
- Names identify roles, representations, and effects. Use clear import aliases
  where needed to distinguish representations; update names when meanings change
  and avoid unrelated renames.
- Follow Spec.md's crate ownership when implementing the planned workspace.
  Re-export needed caller-facing types without exposing native implementation
  types or widening APIs for tests.
- Named helper crates do not select dependency versions. Preserve exact pins and add
  needed dependencies only through the owning manifest and shared dependency policy.

## Concurrency and IO

- No `Mutex`/`RwLock` for shared mutable state. Use atomics, `DashMap`,
  channels or actors, and never hold a lock across `.await`.
- Caches are bounded and TTL'd.
- Retries use bounded, jittered backoff through a shared driver. No
  hand-rolled loops.
- Bound queues and retained work when present. Async waits observe deadlines and
  shutdown; do not introduce an async runtime merely to apply these rules.

## Complexity: CRAP

- `CRAP = complexity² × (1 − coverage)³ + complexity`, scored per changed
  function (cognitive complexity, function-level `cargo llvm-cov` coverage as a fraction
  in [0,1]). Include changed test, generator, benchmark, example and helper functions.
- **Cutoff 15.** A new or changed function must score 15 or less. Legacy code
  must not regress.
- Fix it with tests first. Split the function only when coverage alone cannot
  get it under 15.
- Record the complexity tool/version and method, coverage command/features, per-function
  values and comparable legacy baseline. Aggregate coverage or estimates cannot replace
  these measurements. Missing tools, instrumentation or measurements leave validation
  incomplete and block completion of the affected implementation milestone.

## Comments

- Write no comments. The exceptions:
  - a one-line *why* on surprising logic;
  - `///` on types that generate a published API;
  - `TODO(#issue)`.
- Inline comments are capped at 12 words. No commented-out code, no banners,
  no history.
- When moving or changing code, preserve or update only explanations permitted
  by these rules.
- Document other public-interface behavior in external documentation.

## Tests

- Cover changed behavior and relevant failure/recovery paths with focused tests
  in the owner or integration suite. Follow the existing test placement and
  Result-returning rules.
- Assert structured error variants or a narrow expected category, not only
  `is_err()` or full debug strings. Isolate later checks locally when an earlier
  rejection can mask them.
- Keep accepted controls, expected roots/claims, and fixture provenance coherent.
  Verifier-only fixture suites load bounded checked-in fixtures; fixture regeneration is
  explicit maintenance. Parser rejection proves parser coverage, not that an
  algebraic check ran.
- Put timing comparisons in benchmarks. Execute Spec.md's named `slow_` resource
  cases in their separate lane before claiming the required suite passed. Do not
  ignore ordinary correctness tests to hide incomplete behavior.

## Performance

- Borrow large values for inspection and avoid needless cloning, repeated
  computation, and eager construction of optional data. Buffer transfers must
  preserve live proof/state ownership.
- Follow Spec.md's workspace compatibility and capacity-reuse contracts. Do not
  reuse per-proof claims, commitments, or transcript state across calls. Measure
  conversion, retained memory, native allocations, and cold/reused calls before
  making performance claims.

## Before a PR

Run these from the repository root using [the pinned toolchain](../../rust-toolchain.toml),
currently Rust 1.98.1 with Clippy, rustfmt and rust-src:

```sh
cargo build
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo deny check
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
```

The rustdoc assignment uses Bash/Zsh syntax; set the environment variable appropriately
in other shells. After the workspace exists, also cover its nondefault members:

```sh
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

- Install `cargo-deny` for dependency checks. Inspect the actual toolchain, dependency-policy
  configuration and validation automation; prescribed commands do not establish their presence.
- Include doctests, feature-gated suites, affected feature combinations and resolved feature
  graphs. Run the [project's future validation lanes](../../AGENTS.md#commands-and-validation)
  once their named workspace, targets, features and usable checked-in lockfile exist.
  Keep isolated verifier-only checks and named slow lanes separate; all-features or workspace
  success does not establish prover-feature absence. Execute required examples and benchmarks.
- Use `--locked` only after a usable lockfile is checked in. Run the offline query-metadata
  check if the crate uses one; otherwise record why it is inapplicable.
- Never weaken a check to get green, including suppression lists, unexplained ignores,
  loosened lints and skipped required tests.
- Review the final diff for task scope and preserve unrelated user work. Explain
  intentional behavior, API, protocol, and encoding changes separately from
  behavior-preserving refactors.
- Report exact commands, outcomes/exit codes, test counts, tool versions, source/pin identities,
  environment and missing tooling/configuration. Preserve required checks even when the
  scaffold does not configure them. Zero-test success is not behavior coverage. Do not claim
  configured enforcement, a tested MSRV, `no_std` support, CI or protocol properties without
  evidence. Documentation, dependency compilation and utility probes do not approve B1–B3.
