# Component tests

The `integration` target runs PCS commitment/state, field-conversion, native-functional,
arbitrary-point opening, transcript and consuming-state recovery controls.
It also runs independent frontend tests from `tests/frontend.rs` against the actual protocol
dependency. Those use Boolean truth tables, dense GF(2) rows and explicit equality-product MLEs;
they do not include frontend implementation source. Canonical circuit revision-1 bytes are
hand-derived, with original dimensions and matrix entries encoded in the literal cases.
Their Keccak expected digest was independently computed with RustCrypto `sha3 0.10.9` over
the domain and canonical bytes documented by protocol; no oracle dependency or fixture
regeneration runs in the test target. These controls supply frontend evidence only.
PR2 policy controls in `tests/pr2_policy.rs` also call the actual protocol dependency. They
separate successful context diagnostics from rejected application admission, mutate trusted
context fields, exercise resource/budget boundaries and compare all 29 candidate geometries
with literal conditional counts reconstructed independently. These controls establish neither
positive application admission nor a composed security bound.

The policy literal inventory uses O2 geometry and draft profile
`ligerito-native-gf128-extension-v2`, with layout/basis IDs 1 and the selected GF(2^128) field.
It was reconstructed without randomness or production/calculator imports from the constraints
at `9070c9aed9a9f5173ac09e4a3ab11be0915e84e6`. Each case has one empty matrix row, no public
or private bits, `b=B=2^n_p`, `H=128`, `M=1`, `d_t=n_p`, `d_x=0` and `d_y=8`.
The literal triples are `(field_total, pcs, tensor_proximity)`: `field_total=6*n_p+25+pcs`.
For recursive geometry, `pcs=1+2*sum(folds)+160*(levels-1)` and proximity is the sum of
`encoded_rows*fold_variables`; direct PCS contributions are zero. The separate event literals
count initial coefficients, product rounds, query events, queried rows, row batches and beta
glues in that order. These are arithmetic controls, with no witness, root or proof fixture.

Enable this crate's own `prover` feature:

```sh
cargo test -p b-spartan-tests --no-default-features --features prover --locked
cargo test -p b-spartan-tests --no-default-features --features prover --locked --doc
```

To select the relocated private PCS controls explicitly, run:

```sh
cargo +1.98.1 test -p b-spartan-tests --no-default-features --features prover --locked --test integration
cargo +1.98.1 test -p b-spartan-tests --no-default-features --features prover --locked --doc
```

PCS `--lib` does not run these relocated controls. Retain separate actual-dependency lanes:

```sh
cargo +1.98.1 test -p b-spartan-pcs --no-default-features --locked \
    --test contracts --test negative --test verifier_fixtures
cargo +1.98.1 test -p b-spartan-pcs --no-default-features --features prover --locked --test opening
```

For acceptance, map each obligation to its command, target, features, case IDs and expected
counts. Distinguish actual-dependency tests, relocated private controls, doctests and compile
checks; record executed counts, including cases inside loops. Missing independent verifier
targets and unresolved API-isolation checks remain pending. Other passing lanes do not replace
them. Required large-resource execution remains separate from routine component tests.

The target includes the canonical PCS component source files as private modules,
then loads test bodies from `tests/pcs/`. This preserves private state assertions without
public native accessors, a test bypass feature, or copied implementation files. These are
source-equivalent component tests. Their positive commitment controls do not call through an
approved cross-crate PCS API; runtime profile admission remains closed. The admission test also
calls the actual PCS dependency. The ownership doctest in `tests/pcs/ownership.md` checks that
dependency's public API; crate documentation includes it only with testing's own `prover` feature.
The test executable re-exports scratch/state, opaque proof and transcript-limit types to preserve
the canonical source's public-item lint behavior. The testing library shares its independent
byte-challenger reference with the maintenance generator under its own `prover` feature.

Native test dependencies are optional, use the workspace's exact pins and become available only
with testing's `prover`. No application library depends on testing. Enabling another member's
prover feature does not enable this test target. Inspect isolated defaults with:

```sh
cargo test -p b-spartan-tests --no-default-features --locked
cargo tree -p b-spartan-tests --no-default-features -e features --locked
```

This crate registers `aggregate_fixtures` and `aggregate_negative` without a prover requirement.
They load the bounded checked-in `tests/fixtures/aggregate-v1/` corpus through the actual protocol
component API. These are aggregate component consumers, separate from PCS geometry, admission
and verifier-only fixture targets in PCS. Run them separately with:

```sh
cargo test -p b-spartan-tests --no-default-features --locked --test aggregate_fixtures
cargo test -p b-spartan-tests --no-default-features --locked --test aggregate_negative
```

The full application `integration`/`e2e`/`negative`/`verifier_fixtures` quartet remains downstream
SIP-F01/G3 work. Only component `integration` exists under that name today; the other three
application targets and `spartan_fixturegen`/`spartan_fixturecheck` are absent. Generation requires
the API-ready facade, approved profile, reviewed inputs and fixture destination. Existing component
fixtures and `b1_fixturegen` do not supply those application deliverables. Standalone ring fixture
installation and independent verifier-only ring acceptance also remain pending.

The prover-gated opening controls use the full selected
query schedule and include 511 native unit encodings, four independent direct-root vectors and
54 three-mode positive cases at dimensions 0 through 17. They isolate both recursive terminal
checks and cover typed callback failures, current limits and fresh/reused recovery. These
component results do not approve application profiles or establish composed security.

The private recovery suite also covers final work-budget exhaustion after all opening callbacks
at dimensions 0, 9 and 17. It checks the exact final charge, dropped unreleased capacity, latched
budget failure, matching diagnostic continuation and changed-input recovery while an earlier
proof remains valid. Diagnostic sampling does not resume the failed attempt. These controls
establish cleanup behavior, not allocation counts or runtime-profile acceptance.

For matched ordinary/passive lifecycle observations, set `B_SPARTAN_PCS_LIFECYCLE_DIR` to an
existing empty absolute directory and run one exact recovery test with `--test-threads=1`.
The owner-private helper writes at most 64 numbered attempt directories after the existing
opening and continuation operations. Each records the table digest, point/root, geometry,
current limits, actual scratch capacities, configured fault/script, callback/sample checkpoints
and continuation. Successful attempts include canonical proof bytes capped at 1 MiB; errors
use a bounded 8 KiB diagnostic representation while the tests retain their typed assertions.
Callback/sample/script sequences are capped at 20,000 entries. A final `COMPLETE` marker is
written only after every file succeeds; partial attempts cannot be accepted as captures.
The manual post-driver failure also captures its already-required diagnostic continuation.
Use a new output directory for each run. Attribute helper encoding, hashing, file I/O and
retained diagnostic probes separately from PCS operation/allocation measurements. These
optional artifacts add no application error API, runtime admission or memory-reuse guarantee.

Nine private checks load the installed full-field opening fixtures at dimensions 9, 16 and 17.
Each accepts the canonical decoded proof before separately testing query association, the final
row relation and the residual identity. They reuse the canonical owner implementation and its
replay helpers; their scope remains distinct from the public verifier fixture suite.

The integration target registers five ignored large-resource cases through the actual PCS
dependency: `slow_pcs_n20`, `slow_pcs_n22`, `slow_pcs_n24`, `slow_pcs_n25` and `slow_pcs_n28`.
Each commits before deriving the opening point, checks an independent dense MLE, accepts the
opening and rejects changed expected root, point and value claims. Four routine tests cover
the dimension-9 control, oracle ordering, geometry preflight and runner metadata. These are PCS
component controls; they do not supply continuous application traces or profile approval.

Build and discover the exact large-case inventory before scheduling resource execution:

```sh
cargo +1.98.1 test -p b-spartan-tests --release --no-default-features \
    --features prover --locked --test integration slow_pcs_ -- --list
```

Require all five names in the list. For each scheduled lane, require exactly one executed test
and its accepted opening plus three rejection controls. Require the requested test name in
the passing output as well as the one-test summary; a successful zero-test filter or a different
passing test fails qualification. Record the source, executable, features and discovered/executed
counts. Listing tests does not execute them or establish resource acceptance.

Select the current integration executable from Cargo's compiler-artifact output, bind its hash
to the source, lockfile, target and resolved features, and repeat the inventory against that
exact executable. Check the executable and launcher hashes before and after each job. Keep
live artifacts stable rather than selecting a binary by directory order or modification time.

| Case | Minimum host RAM | Maximum RSS | Deadline |
| --- | ---: | ---: | ---: |
| `slow_pcs_n20`, `slow_pcs_n22`, `slow_pcs_n24` | 16 GiB | 8 GiB | 4 hours |
| `slow_pcs_n25` | 32 GiB | 12 GiB | 8 hours |
| `slow_pcs_n28` | 96 GiB | 64 GiB | 72 hours |

Large-resource acceptance requires a separately qualified runner. Qualify OS, architecture,
endianness/native layout, toolchain and monitor as well as measured RAM.
The existing local measurement launcher uses macOS `sysctl hw.memsize`, BSD `time -l`, final
maximum RSS in bytes and sampled `ps` RSS in KiB; it is not distributed in this repository.
Another OS requires a separately qualified launcher. Check bounded success, nonzero failure,
timeout, cancellation and memory-limit controls, measurement units, process-group cleanup,
final peak/time checks and exact test selection. Qualify final-RSS rejection after a short job
exits and final-deadline rejection after cleanup; sampled-limit rejection alone does not exercise
those checks. Synthetic qualification limits remain separate from the fixed native-case limits.

Check the job's process group after its leader exits, including successful exits with surviving
children. Use bounded termination and wait steps, and retain an explicit empty-group receipt.
Qualify supervisor cleanup when the launcher itself stalls or dies, including children that
ignore termination. Unknown or incomplete cleanup cannot produce an accepted run. Record job
process identities and persistent log paths so reconnecting observes the existing job without
relaunching it or resetting its deadline.

Record source, launcher, executable and tool identities with the results. A different
host/platform or changed monitor requires serial dimension-20/22 calibration there before
larger cases. Resource metadata alone does not install monitoring. Sampled RSS guards can
overshoot between samples; acceptance also requires final peak RSS and elapsed time within
the selected limits. Record sampled process-group RSS and the final platform peak with their
actual units and measurement scopes. The current macOS measurements establish neither a
continuous whole-group peak nor allocation events. Preserve the selected query schedule and
branch geometry.

The qualified launcher supplies `B_SPARTAN_PCS_RESOURCE_RUNNER=host_bytes:rss_bytes:seconds`
from measured host capacity and enforced limits. Missing or incompatible metadata rejects before
dense allocation; the value alone cannot enforce monitoring. Execute admitted cases serially
with the exact test name, `--ignored --exact --test-threads=1`, retaining the selected limits.
Hosts below the table's capacity leave the corresponding cases outstanding.

Local dimension-20/22 calibration does not qualify another host or replace either three-level
case. Both dimension-25 and dimension-28 runs need accepted semantic, resource and cleanup
receipts with independent review. The valid opening exercises the selected levels; the current
root, point and value mutations reject at level 0, round 0, without establishing adversarial
coverage of later recursive or terminal checks.

The prover-gated `b1_fixturegen` binary maintains PCS opening fixtures through the actual PCS
component API. Its only generation options are `--input PATH --output PATH`; `--help` is a
standalone alternative. It accepts the reviewed strict TSV inventory at
`.codex/reports/b1-finalization/fixture-inputs/pcs-opening-v1/generation.tsv` and its adjacent
`limits.tsv`, and creates the candidate directory
`.codex/reports/b1-finalization/fixture-candidates/pcs-opening-v1`.
Existing candidates are never overwritten. Generation and installation require review of the
source identity, finite limits, independent oracle outputs and complete asset hashes.

After preparing and reviewing those maintenance inputs, the exact PCS command is:

```sh
cargo +1.98.1 run -p b-spartan-tests --no-default-features --features prover --locked \
    --bin b1_fixturegen -- \
    --input .codex/reports/b1-finalization/fixture-inputs/pcs-opening-v1/generation.tsv \
    --output .codex/reports/b1-finalization/fixture-candidates/pcs-opening-v1
```

The generator requires Rust 1.98.1 on `aarch64-apple-darwin` with a little-endian 64-bit target.
Keep fixture maintenance on that path unless its provenance/layout contract is separately
qualified for another platform. Planned large PCS runs generate proofs directly and do not
require porting the fixture generator. Input inspection and `--help` do not generate or install
fixtures.

The same binary also accepts the matching `ring-opening-v1` input/output path pair for explicit
candidate generation: 14 positive controls and 18 targeted negatives in 28 proof assets.
The positives cover dimensions 0, 1, 8 and 9 in three modes, plus full-field controls at 16
and 17. Its unit tests construct proofs in memory through the actual protocol dependency,
independently evaluate Boolean and packed claims, and check typed/byte verification and
canonical roundtrips. No ring corpus is installed or loaded by these tests. Private protocol
controls separately exercise sampled zero/one challenges and the mandatory PCS opening when
the ring terminal factor is zero.

Ring maintenance uses its own permitted pair after the required scope and interface reviews;
the command itself does not authorize restoring the removed corpus or default test targets:

```sh
cargo +1.98.1 run -p b-spartan-tests --no-default-features --features prover --locked \
    --bin b1_fixturegen -- \
    --input .codex/reports/b1-finalization/fixture-inputs/ring-opening-v1/generation.tsv \
    --output .codex/reports/b1-finalization/fixture-candidates/ring-opening-v1
```

Ring generation checks roots and evaluations with the existing independent polynomial-field
and native-encoder oracle. A separate byte challenger reconstructs the ring domain seeds,
frames and challenge schedule, then continues into the PCS oracle without restarting. The
candidate manifest binds source, dependencies, feature graphs, finite limits and event evidence.
Malformed headers establish codec rejection; semantic PCS mutations establish the recorded
direct-root or first-round identity rejection, not isolated recursive terminal checks.
These prover-enabled component controls do not supply immutable verifier-only ring acceptance,
full Spartan composition or runtime profile approval.

Fixture maintenance and PCS verifier tests include the shared caps, metadata lexer and outcome
schema from `crates/pcs/tests/support/fixture_{data,format,outcome}.rs`. The private checkpoint
tests include only the cap data. This source sharing adds no library dependency or public API;
wire, transcript and cryptographic oracle implementations remain independent. These Rust files
enter the generator's tracked-source manifest when committed. The installed corpus retains its
original generator revision and hashes until separately reviewed regeneration.
Regeneration inputs must name the finalized clean source revision and tree. Source-manifest
hashes and elapsed time belong to that run and need not match historical output.
Generator metadata errors now identify the exact record line and column for missing records
and fixed-value mismatches; their error categories and accepted inputs are unchanged.

```sh
cargo run -p b-spartan-tests --no-default-features --features prover --locked \
    --bin b1_fixturegen -- --help
```

The PCS `contracts`, `verifier_fixtures` and `negative` targets use the actual dependency with
empty default features; `opening` explicitly requires `prover`. Verification reads checked-in
bounded assets and never regenerates them. Generator inputs and witnesses stay separate from
the verifier corpus. Component access preserves current resource and protocol checks while
ordinary application profile admission remains closed.

Private capture controls support ordinary-versus-passive observer comparisons. Set
`B_SPARTAN_PCS_CAPTURE_DIR` to a new absolute directory when selecting exactly
`opening::tests::continuation::s4_unscripted_verifier_retains_core_n9` or its `n17` counterpart
in the prover-enabled `integration` target. The control writes `context.bin`, canonical V1
`proof.bin`, observed `samples.bin` and four diagnostic fields in `continuation.bin` only
after its existing reference checks pass. Context identifies the fresh core prefix, dimension,
SHA-256 of the deterministic FullField tower input, original root, MSB point and value.
Field files use 16-byte little-endian tower values. Proof output is capped at 1 MiB.

For the protocol library's separately admitted ignored test
`envelope::tests::portable_capture::raw_n18_aggregate_matches_independent_mles_and_replays`,
`B_SPARTAN_AG18_IDENTITY_DIR` selects a new directory containing the canonical envelope,
bounded `identity.tsv` and a final `COMPLETE` marker. Its metadata binds actual circuit,
public-input, witness and batch identities, genuine claims and the same four existing
continuation checks. Both capture paths preserve create-new semantics and add no production
interface. Run identical inputs and binary under bounded ordinary and passive executions,
then compare every artifact; equal bytes alone do not establish allocation noninterference.
