# Phase 4 draft: integration, adversarial evidence and verifier fixtures

Status: implementation-plan draft, 2026-11-18. No tests, fixtures, crates or CI are
implemented by this document. The inspected repository still has a dependency-free
Rust 2024 starter binary; `crates/testing/` and the planned test targets do not exist.

Research integration: 2026-11-18. The [integration report](
../reports/b1-b2-b3-implementation-integration.md) maps adopted requirements to independent
oracles, component/facade evidence and resource lanes. No runtime test result is added here.

## Mandatory Rust gate

Every task and exit in this plan must satisfy the complete
[RUST-RULES.md](../../.agents/skills/RUST-RULES.md) and the shared
[implementation evidence checklist](rust-rules.md). This includes test bodies,
oracles, mutation helpers, fixture loaders/generators and maintenance commands. Required
checks and review evidence are completion gates; missing tooling or evidence leaves the
affected work incomplete. This document does not configure or demonstrate enforcement.

## Source and sequencing

Read this together with [core](core-1.md), [PCS](pcs-2.md),
[protocol](protcol-3.md) and [benchmarks](benches-5.md). Requirements come from
[Spec §§4.5, 8 and 9.1](../Spec.md), [Architecture §§9–11](../../Architecture.md)
and [AGENTS.md](../../AGENTS.md). Existing upstream inspections and utility probes
are evidence about those components, not an implemented Binary Spartan test suite.

**ENGINEERING CHOICE:** retain this as the fourth delivery workstream, but start
owner-local tests with the first implementation change. Core/PCS/protocol owners
must not defer their contract tests until this phase. Scaffold the testing member
with the workspace; implement its independent oracle helpers as soon as the frontend
exists, then complete cross-crate suites when the real native path is available.

**DERIVED CONSEQUENCE:** the dependency direction is `testing -> protocol/pcs/core`;
assuming the selected crate boundaries, application crates and benchmark/example
targets cannot share helpers by depending back on testing, even through dev-dependencies.

**OPEN QUESTION / acceptance gate:** B1, B2 and B3 are resolved in the decision
register through plan adoption, while technical acceptance remains pending. Positive
full-protocol fixtures require the reviewed immutable native extension, approved
branch/profile, security policy and frozen B3 grammar. Unapproved branches remain
rejection-only and their positive cases remain outstanding. Do not create a bypass,
weaker fixture policy, mock acceptance path or fabricated extension revision.

## Ownership and proposed files

All paths in this section are future files. New test implementation is **new
application code**; reused P3/native algorithms remain in their existing owners.
Adopt testing methods from inspected references, not their prime-field/WHIR protocol.

| Path | Responsibility |
| --- | --- |
| `crates/testing/Cargo.toml` | Unpublished package `b-spartan-tests`, explicit targets and feature forwarding. |
| `crates/testing/src/lib.rs` | Minimal module root; no helper API consumed by applications. |
| `crates/testing/tests/common/cases.rs` | Synthetic circuits, deterministic seeds and bounded input generation. |
| `crates/testing/tests/common/oracles.rs` | Independent bit R1CS, dense matrix and tiny MLE calculations. |
| `crates/testing/tests/common/fixtures.rs` | Bounded fixture loading, typed manifest and provenance checks. |
| `crates/testing/tests/common/mutations.rs` | Single-property changes and structured expected rejection categories. |
| `crates/testing/tests/verifier_fixtures.rs` | Always-enabled positive and negative whole-proof fixtures. |
| `crates/testing/tests/negative.rs` | Always-enabled fixture mutations; generated cases gated by `prover`. |
| `crates/testing/tests/integration.rs` | Prover-gated cross-layer contracts and real PCS lifecycle. |
| `crates/testing/tests/e2e.rs` | Prover-gated public facade, bytes, workspace and named slow cases. |
| `crates/testing/fixtures/` | Synthetic whole-proof bytes and trusted-context/provenance manifests. |

Keep private field/native representation checks, internal terminal-check isolation,
retained-buffer misuse and allocation counters in owner-local unit tests. Keep public
component suites and component fixtures in their owning library. Do not expose native
types or invalid constructors to make this central suite convenient.

Apply the shared [structure](../../.agents/skills/RUST-RULES.md#structure) and
[error contracts](../../.agents/skills/RUST-RULES.md#errors) to test bodies, helpers and
fixture maintenance. A failed fixture load must not become a skipped test or successful
empty suite.

## T0 — Register the consumer and establish isolation

Dependency: workspace bootstrap and the three library manifests. This milestone starts
before full proof construction, alongside the core/PCS/protocol workstreams.

- [ ] Set `publish = false`, empty default features, inherited edition/version and
  `autotests = false`, `autobenches = false`, `autoexamples = false`.
- [ ] Apply the [workspace lint policy](../../.agents/skills/RUST-RULES.md#lints) and
  record inheritance and coverage for every test, helper and generator target.
- [ ] Depend on the three libraries with defaults disabled. Define testing's own
  `prover = ["b-spartan/prover", "b-spartan-pcs/prover"]` explicitly.
- [ ] Register all four named test targets. Only `integration` and `e2e` require
  `prover`; generated helpers/negative cases use matching `cfg(feature = "prover")`.
- [ ] Set the helper library target's `test`, `doctest` and `bench` to false as in
  Spec §4.5. This does not disable library doctests in core, PCS or protocol.
- [ ] Keep test tools in this member's dev-dependencies, without implicit proving.
  Inspect the resolved graph in isolated invocations; CLI feature unification is not
  evidence of testing's own feature gate or a verifier-only build.

Exit: manifest/feature checks establish the downward dependency graph. Report missing
fixtures and pending execution explicitly; an empty suite does not complete Phase 4.

The adopted B1 plan also needs a limited independent component consumer before full
runtime approval. Implement that scoped ring/PCS consumer and component fixtures against
the reviewed provisional B1/B3 contract; record them separately from whole-proof targets.
It supplies acceptance evidence without exposing a public profile bypass or claiming R1CS E2E.

**T0/S — component inventory before facade work.** Testing owns the independent-consumer
`case-inventory` and coverage matrix, keyed to B1 R1–R7 and B3 C8/C9, contract/revision,
branch, oracle, feature mode, expected counts and resource cap. Enumerate native C1,
first-party C2, explicit fixture C3, parser C4, heavy C5 and project-check C6 lanes from
the adopted B1 plan; C0 supplies source prerequisites. Scaffold only real component targets
needed at that stage. Later four-target registration and whole-proof evidence remain tracked
separately, with no empty E2E target counted as component acceptance.

## T1 — Build independent input and algebra oracles

Dependency: validated core layout and protocol frontend. No approved PCS is needed
to test direct Boolean semantics, canonicalization or independent tiny calculations.

- [ ] Enumerate AND/XOR truth tables and `(x+y)*1=0` at `(1,1)` over GF(2).
  Reject non-bit coefficients and assignments; do not use odd-prime satisfiability.
- [ ] Independently check every generated assignment row by row before proving.
  Compare canonical sparse products with tiny dense calculations; never call the
  production summand or matrix evaluator as the oracle for itself.
- [ ] Cover duplicate parity/cancellation, constant mapping, input order, explicit
  zero handling, normalized construction versus canonical-decoding rejection,
  non-power-of-two shapes, ordered batches and zero padding.
- [ ] Cover singleton/multiple batches, zero public/private lengths and empty/zero-row
  rejection. A valid frontend shape does not imply an approved PCS branch.
- [ ] Check basis vectors across bit/byte/128-bit boundaries, direct MLEs, MSB point
  order, low-seven-bit packing and field-isomorphism arithmetic through public APIs.
- [ ] Apply the shared error-boundary rules to case dimensions, offsets, lengths and
  resource limits before generation. Keep valid controls separate from malformed mutations;
  invalid test data never authorizes unchecked production constructors or trait no-ops.

Exit: deterministic oracle cases fail when each targeted semantic mistake is introduced;
record coverage separately from eventual proof acceptance.

**T1/A — independent accounting and oracle preparation.** Field/MLE/native-convention
oracle design and PR2-R4 scalar formula reconstruction start from source/shape contracts;
they do not wait for the R1CS frontend needed by Boolean cases. Reconstruct O2 geometry,
query/round/batch/glue counts and conditional arithmetic independently. Deliberate omitted
terms and fictitious direct/final events must fail the accounting comparison. This validates
the calculator, not candidate fixing or a security theorem. Keep private/native oracles and
instrumentation with PCS; the consumer uses public component contracts.

## T2 — Integrate real reduction and native lifecycle checks

Dependency: owner-local reduction tests and the reviewed PCS implementation. Early B1/B3
ring/PCS consumer checks use the reviewed provisional component contract and remain separate
from application acceptance. Full outer/inner/facade integration waits for the approved
runtime branch/profile. Component vectors stay with PCS/core; this consumer supplies
independent cross-crate replay and reports its narrower scope explicitly.

| Boundary | Required evidence |
| --- | --- |
| Outer/inner sumchecks | Exact degree-three/two rounds, expected initial sums, all terminal identities, zero outer rounds and zero factors without division. |
| Ring handoff | Whole tensor bound before seven challenges; exact incoming witness claim and outgoing packed point/value; scalar ring still opens. |
| Packing/native conversion | Independent tiny MLE agreement at zero, one and general GF128 coordinates; preserve flat table order and reverse coordinates only at the native fold boundary. |
| Real PCS | Fix original commitment before choosing point; open retained state; reject changed root/point/value; independently exercise final row/fold and residual-table checks. |
| Transcript | Replay hand-derived frozen B3 bytes/challenges across layers, changed context and stage order; detect resets and duplicate absorbs. |
| Ownership | Owner-local counters prove conversion/encoding behavior and no live-state buffer recycling; public tests exercise consumed/dropped states through allowed APIs. |

Do not infer cryptographic check coverage from parser rejection. Demonstrate successful
decoding and valid shape for semantic mutations; isolate inaccessible late checks locally.
Use an independent native unnormalized-basis oracle in PCS, not P3's normalized encoder.
Allow zero challenges and record any legitimate exceptional cancellations; do not reseed
tests or claim universal rejection from a probabilistic check.

**T2/E — acceptance evidence routing.** Supply independently derived expected roots,
claims and checkpoints to PCS-5/G and CORE-6/F, never bless implementation-generated outputs
as their own oracle. Isolate final authenticated row/fold and residual-table failures
independently after valid shape/decoding. Add PR4/P Boolean-prefix cases, fallible sampler
exhaustion/recovery and changed-input retained-state controls. Record conversion, initial
encoding/tree and clone counters separately from timing; small recursive intermediate
commitments are required work, not accidental recommits of the original table.

## T3 — Exercise the public facade and workspace

Dependency: protocol typed/byte APIs, checked workspace and approved native branches.

- [ ] For each accepted control, independently validate the Boolean relation, call
  `prove`, `verify`, canonical encoding/decoding and `verify_bytes`, and require equal
  canonical re-encoding. Verification must execute without a witness.
- [ ] Exercise all approved branch families and `n_p=8/9`, `16/17` transitions, `P=1`
  and a larger recursive input. Record unapproved positives as pending and test their
  rejection before native calls; reject the unselected one-commitment profile.
- [ ] Compare fresh `prove` with `prove_with_workspace` at the same circuit/shape/profile
  under the fixed transcript contract. Change public inputs, batch identity and witness
  values; prove that statements are rebound and commitments/claims recomputed.
- [ ] Run valid–invalid–valid sequences; test circuit/shape/profile incompatibility and
  tightened limits including retained capacity before buffer use. Compare valid recovery
  with a fresh workspace and check eligible allocation reuse separately with owner tests.
- [ ] Include ordinary bounded recursive coverage, with larger resource cases in explicitly
  named `slow_` tests. Keep simple CLI process tests in CLI; cross-package process tests
  need a built executable path, not an assumed sibling `CARGO_BIN_EXE_*` variable.
- [ ] Keep timing comparisons in the benchmark workstream. Correctness and recovery
  assertions must establish behavior independently of noisy timing thresholds.

Exit: real typed and byte paths pass on approved cases, with deterministic expected outcomes.
No dummy backend, ignored ordinary test or `Unimplemented` outcome counts as success.

## T4 — Establish adversarial rejection evidence

Dependency: accepted controls from T2/T3, with fixture forms available after T5.
Change one property at a time and apply the shared
[test assertion rules](../../.agents/skills/RUST-RULES.md#tests) to each rejection family.

| Family | Cases and required oracle |
| --- | --- |
| Trusted context | Valid-but-different circuit/public statement/order/batch identity, stale digest, wrong layout/basis/dimensions and unapproved profile reject against caller-owned context. Show acceptance under the replacement's own approved context when one exists. |
| Algebra | Well-shaped round messages, outer triple, witness value, ring tensor and incoming/outgoing claims reject; isolate expected initial/terminal and zero-case failures locally. |
| PCS | Alter rows, in-range indices, valid-sized sibling hashes, original root, terminal entries and residuals; independently show both terminal obligations are enforced. |
| Challenge order | Construct compensating false claims for premature batching, swapped stage order or transcript restart, tied to the actual reviewed native alpha/beta schedule. |
| Canonical bytes | Wrong counts, unknown versions/flags, malformed field lengths, truncation at field/nested boundaries and trailing bytes reject without panic. All 128-bit patterns are valid GF128 values; no out-of-modulus test. |
| Resources | Tiny payloads advertising enormous levels/rows/paths/allocations, checked-integer overflow and cumulative outer-plus-PCS budget exhaustion reject before allocation or native calls. |
| Workspace | Changed inputs with reused capacity, failed proof recovery and stricter capacity limits reject or recover according to the contract without stale state. |

Persist minimized seeded mutation/parser regressions. Longer fuzz runs have explicit
byte/allocation/work/time bounds and a separately reported seed/corpus/tool configuration.
Compile-fail tests for hidden state/native types and absent prover APIs are supplementary;
choose and pin any optional dev tool explicitly, and test API absence in isolation.

## T5 — Freeze and generate verifier-only fixtures

Dependency for whole-proof fixtures: B1–B3 technical acceptance for the exact profile/branch
and a reviewed maintenance command registered with `required-features = ["prover"]`.
Earlier immutable component fixtures follow the adopted B1/B3 reviewed provisional contract
and help establish that acceptance; they do not require an approved full-facade profile.
Keep their fixture namespace, provenance and coverage distinct and reconcile them against
the final frozen contract/revision before claiming compatibility.

- [ ] Define a typed manifest recording fixture/schema version, generator revision/seed,
  exact dependency pins, field/basis/layout/profile IDs, original/padded dimensions,
  canonical circuit/public inputs/batch identity, root/claims, lengths/hashes and outcome.
- [ ] Apply the shared [type contracts](../../.agents/skills/RUST-RULES.md#types) to the
  manifest and its outcome/error enums; record compatibility decisions for manifest and
  public byte-format changes.
- [ ] Use P3 revision `f09676cc247dca9ab257314ed89ae9284540a03f` from
  `https://github.com/cyberbono3/Plonky3`, as adopted by
  [S1-D12](../reports/paste-remediation/adoption.md). This supersedes the earlier normative
  pin `0d803737b681774186cd283b1fd2d8e493655c82`, retained as the upstream parent and
  historical research identity. Only the root manifest's `paste` dependency changes to
  exact `pastey 0.2.3` under the same alias. Preserve existing fixture/evidence pins and
  hashes; record fresh executions against their actual dependency identity. Record the
  actual reviewed native extension pin when available. Stock Ligerito provenance is not that pin.
- [ ] Generate synthetic controls and negative fixtures explicitly; require independent
  oracle checks and review byte/file diffs. Keep optional private generation inputs separate.
- [ ] Load bounded checked-in assets in the applicable PCS/component and whole-proof
  verifier-only suites without
  proving, fetching, regeneration or external witness tools. Missing/stale/hash-mismatched
  fixtures fail, including when a fixture is intentionally malformed.
- [ ] Record expected nonzero positive and negative counts by profile/branch. Replacement
  fixtures require reviewed compatibility/version decisions, not automatic regeneration.

Exit: isolated suites verify accepted fixtures and reject targeted mutations without witness
data or prover features. Component fixtures stay in PCS; whole-proof fixtures stay here.

**T5/P — immutable provenance handoff.** Distinguish reviewed provisional component assets,
final frozen compatibility assets and later full-facade assets by contract/revision/namespace.
The independent consumer may load owner component fixtures under the adopted bounded-loading
contract without copying them into whole-proof provenance. Reconcile final source hashes and
review replacement byte diffs explicitly; never regenerate during a verifier-only run.
Record exact source/lock/feature identities, original/padded shapes, trusted context, seeds,
lengths/hashes, expected errors and independent oracle identity for intentional negatives too.

## T6 — Execute feature lanes and close evidence gaps

**T6/G — resource and closure evidence.** Before mandatory B1 large proofs, the runner
operator and PCS owner freeze the `n_p=24/25/28` case inventory, seed/contract, memory/work/time
budget, expected counts and serial commands from B1 C5/§7. Calibrate bounded smaller cases
and provision an adequate runner; unavailable resources keep those cases outstanding.
Neither geometry enumeration nor a smaller fixture substitutes for the required proof.
Preserve B1's explicit minimums: 511 tiny unit encodings; 54 native positives for
`n_p=0..17` in three point modes; 12 real ring controls for `n_p=0/1/8/9`; at least
100000 seeded parser mutations; and separate `n_p=20/22` resource calibration before
24/25/28. Each large size needs a full-field accepted proof plus wrong-root/point/value
outcomes and an independent bounded MLE oracle. Use the adopted C4/C5 budgets and host
admission requirements, not freshly invented limits or automatic omission on this machine.
Collect separate nonzero PCS and independent-consumer verifier-only positive/negative counts,
native prover/API absence, parser stress and routine/project checks. Supply results to
PCS-5/G, CORE-6/F and PR2-R5 with executed/unrun/failed/skipped status; do not rerun expensive
native proofs merely to validate scalar security arithmetic.

These are future commands, run from the repository root only after the named targets,
features and a usable checked-in lockfile exist. Current documentation work runs none.

```sh
cargo check -p b-spartan --no-default-features --locked
cargo test -p b-spartan-core --no-default-features --locked
cargo test -p b-spartan-pcs --no-default-features --locked
cargo test -p b-spartan --no-default-features --locked
cargo test -p b-spartan-pcs --no-default-features --features prover --locked
cargo test -p b-spartan --no-default-features --features prover --locked
cargo test -p b-spartan-tests --no-default-features --locked
cargo test -p b-spartan-tests --no-default-features --features prover --locked
cargo test --workspace --features b-spartan-tests/prover --locked
cargo tree -p b-spartan-pcs --no-default-features -e features --locked
cargo tree -p b-spartan --no-default-features -e features --locked
cargo tree -p b-spartan-tests --no-default-features -e features --locked
cargo tree --duplicates
cargo test -p b-spartan-tests --no-default-features --features prover --locked \
    --test e2e slow_ -- --ignored --test-threads=1
```

Inspect native/facade/PCS prover-feature absence; an empty upstream verifier-only marker
does not disable defaults. All-features and workspace builds do not replace isolated lanes.
Run the shared [pre-PR checks](../../.agents/skills/RUST-RULES.md#before-a-pr),
library-owner checks, both root examples and the benchmark lanes in [benches-5.md](benches-5.md).
Complete the [R8 evidence record](rust-rules.md#r8--required-checks-and-completion-evidence)
for every target, including resource limits and passed/failed/skipped counts. Include
test/helper/generator functions in the
[R6 measurement evidence](rust-rules.md#r6--test-behavior-and-measure-every-changed-function).

Phase completion requires nonzero real-backend integration/E2E, isolated verifier positives
and negatives, independent oracles, frozen fixture provenance, resource/error regressions
and completed owner checks. Missing native approval, fixture coverage, CI configuration,
dependency-policy configuration or measurement evidence must remain explicit. Test success
does not establish zero knowledge, extraction, a composed 100-bit bound or production readiness.
