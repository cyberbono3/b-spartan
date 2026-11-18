# Core 1 staged implementation plan

Status: S1 is DELIVERED as [draft PR #2](https://github.com/cyberbono3/b-spartan/pull/2).
S1-D12, current checks and independent reviews are accepted. S2–S5 are unstarted.
Prepared 2026-11-18 from the local workstream and the user's staged-delivery requirements.
Delivery constraint updated 2026-11-18 during S1: the user requires no Python code in
pushed changes. This applies to implementation, generators, validation and evidence helpers.
The user subsequently required Rust replacements, superseding the temporary Node approach.
The inspected application is the starter package at
`04810a3dce7f9d4b44fefa147c012df6b04481c4`; recheck that baseline before execution.

This plan replaces the single-delivery workflow previously specified in
[the implementation prompt](../prompts/implement-core-1.md). It organizes
[the Core 1 workstream](../impl/core-1.md), CORE-0 through CORE-7, into five separate
implementation branches and draft PRs. Each stage has its own deliverables, acceptance
evidence and independent reviews before any push. This planning update does not execute
the stages or create their branches, commits or PRs.

## 1. Governing sources and scope

Before implementation, read:

- [AGENTS.md](../../AGENTS.md), [CONTRIBUTING.md](../../CONTRIBUTING.md),
  [Architecture.md](../../Architecture.md) and applicable nested instructions.
- [RUST-RULES.md](../../.agents/skills/RUST-RULES.md) in full and the mandatory
  [R0–R8 evidence checklist](../impl/rust-rules.md).
- [Core 1](../impl/core-1.md) in full, including CORE-1/H, CORE-2/R, CORE-4/E,
  CORE-5/C and CORE-6/F, plus relevant [Spec](../Spec.md) sections and current §10.2 decisions.
- The adopted [B1 component plan](b1-req-finalize.md),
  [B2 security plan](b2-security-model-unblock-plan.md),
  [B3 contract plan](b3-transcript-wire-unblock-plan.md),
  [integration evidence index](../reports/b1-b2-b3-implementation-integration.md) and
  [Core 1 paper audit](../audits/core-1-paper-audit.md).
- The [PCS](../impl/pcs-2.md), [protocol](../impl/protcol-3.md),
  [testing](../impl/testing-4.md) and [benchmark](../impl/benches-5.md) handoffs.
- The [shared reviewer contract](../agents/CONTRACT.md),
  [plan reviewer](../agents/plan-reviewer.md),
  [implementation reviewer](../agents/code-reviewer.md),
  [staff reviewer](../agents/my/code-reviewer.md) and
  [security reviewer](../agents/my/security-reviewer.md).

Inspect actual source, dependencies, toolchain, configuration and installed tools.
Record source revisions/hashes and existing work, including untracked and ignored inputs.
Historical checks are inherited evidence, not newly executed results. Preserve unrelated work.

B1/B2/B3 plans are adopted; technical acceptance remains pending until supported by reviewed
evidence. Record the permitted component scope and provisional contracts before executable
consumers. No stage authorizes a runtime profile, invented dependency pin or full protocol
implementation beyond its scope. Report direct policy conflicts with both source locations.

Use PAPER REQUIREMENT, DERIVED CONSEQUENCE with assumptions, ENGINEERING CHOICE and
OPEN QUESTION accurately. Classify work as direct reuse, adapter, external extension, new
application code, inactive alternative or deferred utility. The stage/branch organization
in this document is an ENGINEERING CHOICE.

## 2. Stage order and branches

| Stage | Scope | Separate branch |
| --- | --- | --- |
| S1 | Workspace, interfaces and core field representations | `feat/core-1-01-foundation` |
| S2 | Checked layouts and packed claims | `feat/core-1-02-layout-claims` |
| S3 | Shared transcript and provisional event contract | `feat/core-1-03-transcript` |
| S4 | Bounded codecs, shared budgets and initial core handoff | `feat/core-1-04-codecs` |
| S5 | Real component conformance and final core acceptance | `test/core-1-05-conformance` |

Execute S1 → S2 → S3 → S4. S5 follows only when its real PCS/ring/schema dependencies exist.
Independent research and contract review can proceed concurrently; runtime orchestration
remains sequential. Do not implement all stages on one branch or open a cumulative single PR.

Resolve the repository and actual default branch from its configured remote. A maintainer's
explicit integration base takes precedence. Create each branch before editing its stage.
Use a unique suffix if the prescribed branch name already belongs to unrelated work.

For S1, use the selected default/integration base. For later stages:

- If prerequisite code has landed, branch from the selected base containing that code.
- Otherwise, use an explicitly recorded stack: branch from the accepted predecessor head
  and target that predecessor branch in the stage PR. Record the parent PR and base SHA.
  The predecessor must have passed its own stage gate and been delivered first.
- S5's base must contain accepted S1–S4 code and the actual adapter/schema prerequisites.
  Record the reviewed integration base; do not silently import unrelated work or fabricate
  a branch containing missing dependencies.

Review each stage's own delta against its recorded base, plus inherited contracts affected
by the change. Never merge or mark a PR ready automatically. After a parent lands or its
history changes, rebase/retarget deliberately, verify prerequisite identities, and refresh
affected tests/reviews before another push. Do not rewrite shared history without authorization.

## 3. Shared deliverables and acceptance rules

Create one cumulative evidence set during execution:

- `.codex/reports/core-1-implementation/acceptance.md`: every requirement, source, owner,
  stage, deliverable, oracle, evidence identity, outcome and status.
- `.codex/reports/core-1-implementation/validation.md`: source/toolchain/dependency inventory,
  exact commands, features, exit codes, test counts, R0–R8 records and LOC/CRAP measurements.
- `.codex/reports/core-1-implementation/reviews.md`: role handoffs, stable finding IDs,
  dispositions, re-reviews and the exact revisions or snapshots reviewed for each stage.
- `.codex/reports/core-1-implementation/stages/S1.md` through `S5.md`: stage scope, prerequisite
  identities, criterion results, artifact manifest/hashes, branch/base/head, reviewer verdicts
  and, after publication, remote identity and draft PR URL. Create records when their work starts.
- Core-owned B3 artifacts under `.codex/reports/b3-transcript-wire-evidence/`, as assigned below.
  Reference other owners' authoritative artifacts without duplicating their definitions.

Every acceptance row uses PASS, FAIL, BLOCKED or NOT_RUN. N/A is allowed only for a genuinely
conditional rule with a reason. Unavailable tools, missing measurements and unfinished
implementation are not N/A. Record expected/actual positive, negative, failed and skipped
case counts by target and feature mode. A zero-test run is not behavior coverage.

All stages inherit these gates:

- **G1 — scope and ownership:** each changed file/API has an owner and criterion; all
  prerequisite decisions are recorded; unrelated changes and invariant bypasses are absent.
- **G2 — implementation and behavior:** every current-stage criterion and code/test/evidence
  deliverable passes its independent oracle or direct inspection. No successful placeholders.
- **G3 — Rust and tooling:** applicable R0–R8 checks, required commands and per-function
  measurements pass. Missing current-stage tooling or evidence blocks the gate.
- **G4 — minimality:** necessary APIs/dependencies only; reproducible LOC accounting and
  ownership review demonstrate why local code is needed. No weakened checks to reduce LOC.
- **G5 — review:** all required agents have reviewed the final applicable stage scope and
  returned APPROVED; no unresolved BLOCKER/MAJOR findings or missing required review evidence.
- **G6 — delivery integrity:** intended files and evidence are present in the staged snapshot,
  all new commit subjects comply, and the branch/base/diff match the reviewed scope.

G1–G6 plus the stage's acceptance criteria establish **READY_TO_PUSH**. Push and PR creation
then establish **DELIVERED** after remote readback. A PR URL is not a pre-push prerequisite.
Delivery receipts record reviewed source identities without self-referential evidence hashes.

Do not push a stage or open its draft PR while a current-stage gate is FAIL, BLOCKED or
NOT_RUN. Resolve failures, review again, then publish. Named future-stage requirements remain
open without blocking an earlier valid handoff. An external blocker does not justify dropping
criteria; continue independent work and report its owner/input. S4 delivery is the initial
core handoff. Full Core 1 acceptance requires S5 as well.

### Ignored files, worktrees and published evidence

The current `.gitignore` excludes `/.codex/`. Ordinary staging and new worktrees do not
automatically include these plans, reviewer instructions or evidence.

Before using a separate worktree, enumerate the exact required ignored inputs and either
copy a hash-checked snapshot into it or provide explicit read-only source paths to workers.
Record identities and keep authored outputs separate from those source snapshots. Do not
copy or publish the entire ignored directory.

For each delivery, record an exact file allowlist covering code, the plan and required stage
evidence. Selectively stage intended ignored artifacts with explicit paths, using
`git add -f -- <exact-paths>` when necessary; do not broadly unignore or force-add `.codex/`.
Include the source snapshots or immutable references necessary to interpret that evidence.
Check staged contents and, after push, remote artifact presence. Validation that needs local
files must be reproducible from the delivered files; it must not depend on an ignored-only
helper or silently fetch/regenerate verifier fixtures.

**User delivery constraint (2026-11-18): no Python code may be pushed.** Remove temporary
Python helpers before push, including fixture generators and validation scripts. Replace any
helper needed to reproduce delivered validation with a non-Python implementation, and rerun
the affected checks and independent reviews. Do not omit required automation or leave its
only implementation in ignored local files. Review the exact staging allowlist and complete
base-to-head file set for Python source, including embedded Python in scripts or documents;
file extensions alone are insufficient. Preserve historical tool/result provenance as data,
without publishing Python source. The selected replacement tooling and its versions belong
in S1's validation record. A failed or missing check still blocks delivery.

Use Rust for the replacement helpers; do not deliver Node.js alternatives. Register maintenance
binaries in the existing testing package behind an explicit `tooling` feature that does not
enable `prover`. Keep core field-vector sources/fixtures with core, and register the maintenance
source path explicitly. This retains four members, one lockfile and one build directory.
Tool dependencies are optional and owned by testing; normal library/verifier feature lanes
must exclude them. Include every new Rust helper and test function in lint, behavioral and
per-function complexity/coverage evidence. Preserve the exact field fixture bytes during
generator replacement. Review and rerun affected evidence before any push.

## 4. S1 — foundation, interfaces and fields

**Owner:** workspace/core maintainer, with PCS/protocol contract reviewers.
**Mapping:** CORE-0, CORE-1/H and the core-owned part of CORE-2/R.
**Branch:** `feat/core-1-01-foundation`.

**Entry:** baseline inventory, component-scope review and provisional interface decisions.
Read-only contract research can precede compilation. Locate the existing scope issue or open
the concise issue required for this larger change before implementation. This execution plan
includes that necessary issue workflow; no maintainer approval may be invented.

**Implementation and deliverables:**

- Root virtual workspace manifest, shared dependency policy, usable `Cargo.lock`, inherited
  lints and required validation/measurement automation. Record any license-policy decision;
  never invent license metadata merely to make `cargo deny` pass.
- The reviewed four-member component scaffold: core, PCS, protocol and testing. Keep the CLI
  in its later protocol phase; unfinished members expose no successful proof APIs.
- `crates/core/src/lib.rs` as a module/re-export map, `src/field.rs`, owner-local field tests
  and independent arithmetic/representation vectors. Errors stay with the field contract.
- B3 `contract-handoff.md`, provisional contract ID and the core-owned portion of
  `representations.md`; source/decision records required by the adopted B3 plan.
- S1's shared evidence records, including interface/ownership matrix and tool inventory.

**Acceptance criteria:**

- [x] **S1.A1:** resolver 3, protocol default member, inherited edition/version, one build
  directory and one usable checked-in lockfile. Each member inherits canonical lints and
  disables automatic benchmark/example discovery. Library/testing defaults are empty.
- [x] **S1.A2:** available local proving-feature forwarding is explicit; dev-dependencies
  do not enable proving. Missing native functionality is identified rather than hidden
  behind an empty feature or presented as established native isolation.
- [x] **S1.A3:** the interface matrix records constructor, validator, owner, borrower,
  consumer, error propagation and resource assumptions for fields, shapes, claims,
  transcript and budgets. Provisional decisions have source identities and reviewers.
- [x] **S1.A4:** P3 dependencies use revision `f09676cc247dca9ab257314ed89ae9284540a03f`
  from `https://github.com/cyberbono3/Plonky3`, as adopted in
  [S1-D12](../reports/paste-remediation/adoption.md), with defaults disabled and only
  required owner dependencies. No duplicate P3 ecosystem or
  native/alternative PCS dependency enters core.
- [x] **S1.A5:** canonical outer fields are 16 little-endian tower bytes; P3 typed big-endian
  codecs, challenger observation and native memory representations remain distinct.
  Reuse tower/GHASH isomorphisms and select distinct interpolation nodes in the tower field.
- [x] **S1.A6:** nonzero tests cover all 128 basis vectors, zero/one, asymmetric/high-bit
  patterns, byte boundaries and roundtrips. Addition/multiplication agree with an independent
  GHASH bit-polynomial oracle; roundtrip success alone is insufficient.
- [x] **S1.A7:** G1–G6 pass, including inherited-lint evidence and changed-function CRAP.

**Deferred explicitly:** PCS native conversion/layout qualification and final CORE-2/R
reconciliation belong to S5 with PCS evidence. S1 establishes no native equivalence or profile
approval. Full implementation of later interface contracts remains assigned to S2–S4.

## 5. S2 — checked layouts and packed claims

**Owner:** core layout maintainer with protocol input-contract reviewer.
**Mapping:** CORE-3. **Branch:** `feat/core-1-02-layout-claims`.
**Entry:** S1 delivered; reviewed original/padded dimension and caller-limit contracts.

**Implementation and deliverables:**

- `crates/core/src/layout.rs` and `src/claim.rs`, their owning errors, minimal needed exports
  and owner-local/public contract tests. Keep circuit data and profile admission outside core.
- Independent hand-calculated geometry, ordering and packing vectors; representation updates
  and S2's shared evidence records. Reuse P3 points/packing rather than ring-switch algorithms.

**Acceptance criteria:**

- [ ] **S2.A1:** checked derivation implements `B=next_power_of_two(b)`,
  `M=next_power_of_two(m)`, `H=next_power_of_two(max(128,l+1,v))`, `N=2*H`,
  `P=B*H/128` and every dimension symbol defined by the governing workstream.
- [ ] **S2.A2:** invalid original dimensions, overflow and caller-limit violations reject
  before padding/allocation or dependency calls that can assert. Shape derivation allocates
  no witness table and grants no PCS branch approval.
- [ ] **S2.A3:** witness address `t*H+k`, LSB-first byte bits, MSB-first point coordinates
  and low-seven-index-bit packing agree with independent expected cases. Point reversal
  remains exclusively at the PCS native fold boundary.
- [ ] **S2.A4:** packed point length equals `n_p`; P=1 accepts the empty point. Claims hold
  full field elements and do not claim to validate Boolean witnesses. Private fields and
  checked construction prevent typed/public mutable bypasses.
- [ ] **S2.A5:** tests cover singleton/non-power-of-two shapes, zero public/private lengths,
  empty batches/zero rows, exact powers and one-over cases, overflow, wrong point lengths
  and exact/over limits without huge allocations. Errors are asserted structurally.
- [ ] **S2.A6:** G1–G6 pass with S2 tests, measurements and all reviewer verdicts.

## 6. S3 — shared transcript and event contract

**Owner:** core transcript maintainer with protocol/PCS/B3 reviewers.
**Mapping:** core-owned CORE-4/E. **Branch:** `feat/core-1-03-transcript`.
**Entry:** S1–S2 delivered; reviewed provisional observation/draw/adapter contract. Resolve
deterministic rejection sampling versus I/O retry rules without introducing jitter entropy.

**Implementation and deliverables:**

- `crates/core/src/transcript.rs`, owning errors and minimal P3 challenger delegation.
- Independent framing/observation/extraction vectors and real P3 driver contract tests.
- Core-owned B3 `events.json`, representation updates and S3 evidence. Reference PCS's
  `native-call-map.md`/adapter contract; identify provisional or unavailable contributions.

**Acceptance criteria:**

- [ ] **S3.A1:** one fresh mutable P3/Keccak engine per proof; PCS can borrow the same
  state. Circuit and Fiat–Shamir domains are separate. No mid-proof reset, second seed,
  unchecked cloning, skipped trait behavior or successful no-op.
- [ ] **S3.A2:** checked framing is
  `u32_le(label_length)||label||u64_le(payload_length)||payload`, then tower
  `TranscriptField::observe_seed`, including its additional length/padded-chunk encoding.
  Pinned field/digest paths and buffered challenger behavior are preserved.
- [ ] **S3.A3:** independent vectors cover lengths 0,1,15,16,17,31,32,33, empty versus
  absent messages, prefix-related labels, full-width fields, partial output, invalidation,
  reverse byte extraction and crossing digest boundaries. Challenges include zero.
- [ ] **S3.A4:** candidate event entries identify branch/level, owner, source/call, input
  provenance, operation/label, representation, count, prior checks, bytes, draw consumption,
  wire/derived status, next event and resource charge; distinguish prover/verifier timing.
  Driver-owned observations are not absorbed twice. Output bytes are not hash-call counts.
- [ ] **S3.A5:** core exposes only reviewed fallible operations needed by consumers;
  native geometry/sampling belongs with PCS/B3. Sampler uniformity, failure propagation,
  completeness and abort semantics remain explicit handoffs. The 4096-draw cap is a candidate.
- [ ] **S3.A6:** G1–G6 pass for this core slice; no final native call-map or B3 freeze claim.

**Deferred explicitly:** final native mapping, branch grammar/sampler ratification and
full CORE-4/E reconciliation require the real consumers in S5. A provisional contract change
invalidates its affected tests/vectors/evidence until rechecked.

## 7. S4 — bounded codecs and initial core handoff

**Owner:** core codec maintainer with PCS/protocol wire-contract reviewers.
**Mapping:** CORE-5 primitives and available CORE-7 isolation checks.
**Branch:** `feat/core-1-04-codecs`. **Entry:** S1–S3 delivered and budget semantics reviewed.

**Implementation and deliverables:**

- `crates/core/src/codec.rs`, owning errors, bounded cursor/writer, fixed-width operations
  and shared budget types. Keep envelope/PCS grammar and top-level consumption with owners.
- Owner-local/public codec and budget tests, typed-path checks and bounded deterministic
  malformed-input regressions. Preserve source/seed/case provenance.
- Updated contract handoff and S4 evidence, including resolved feature/dependency graphs
  and an explicit initial-handoff record listing all still-open S5 obligations.

**Acceptance criteria:**

- [ ] **S4.A1:** field/digest/integer reads and writes use canonical fixed widths, checked
  offsets/counts/conversions and fallible allocation. Counts are trusted or bounded by
  caller-derived expectations before work or collection materialization.
- [ ] **S4.A2:** nested decoders share aggregate byte/allocation/work budgets. Cumulative
  versus live/retained accounting, failure persistence and buffer charging are explicit;
  nesting cannot reset allowances, hide work or accidentally double-charge.
- [ ] **S4.A3:** valid controls and negatives exercise short inputs with huge counts,
  zero-byte element hazards, sibling/nested exhaustion, exact/over caps, conversion overflow,
  truncation at every primitive boundary and continued use after failure. No malformed-input
  panic or catch-panic rejection strategy. Typed paths enforce equivalent applicable bounds.
- [ ] **S4.A4:** owning error categories distinguish input, decoding and resource failures.
  Core enables complete-consumption checks without taking ownership of whole-proof grammar.
  No unmeasured utility candidate is adopted or used to replace the transcript.
- [ ] **S4.A5:** nonzero core tests and isolated graphs establish the implemented boundaries:
  no native imports into core, duplicate P3 ecosystem, reversed testing dependency or
  unintended prover activation. Report exactly which downstream suites do not yet exist.
- [ ] **S4.A6:** G1–G6 pass and the initial core contracts are usable by scoped consumers.

**Deferred explicitly:** CORE-5/C is not complete. Its identical branch/envelope schema and
corpus come from PCS-4/PR5. The required utility comparison and real cross-layer acceptance
remain S5 work; S4 cannot mark all CORE-5 or CORE-7 complete.

## 8. S5 — real integration and final core acceptance

**Owner:** B3 conformance lead with core, PCS, protocol and fixture owners.
**Mapping:** CORE-5/C, remaining CORE-2/R and CORE-4/E handoffs, CORE-6/F and final CORE-7.
**Branch:** `test/core-1-05-conformance`.

**Entry:** accepted S1–S4 code, real PCS/ring adapters, their reviewed source/contract
identities, the external extension's reviewed immutable pin, PCS-4/PR5 schema/corpus and
required B1/B2 handoffs. Scoped component execution must be permitted by reviewed contracts;
unapproved runtime branches remain rejected. Missing entry evidence blocks this stage,
without retroactively invalidating the accurately scoped initial handoff.

**Implementation and deliverables:**

- Owner-local integration vectors/tests and the permitted real replay harnesses; fix core
  contract defects in their owners. Keep whole-proof fixtures with testing and native code
  with PCS/external extension. Do not implement missing downstream engines in this stage.
- B3 `codec-comparison.md`, completed `representations.md`/`events.json` with PCS contributions,
  `closure-matrix.md`, `revision-reconciliation.md` and `review-record.md`.
- Identified disposable comparison harnesses, exact manifests/locks, command/result inventory
  and immutable fixture manifests. The harness/corpus dependencies must be reproducible.
- Evidence-supported proposed Spec/guidance reconciliation for the later B3 documentation
  step, plus the final core handoff and S5 evidence. Preserve adopted decision status.

**Acceptance criteria:**

- [ ] **S5.A1:** compare local primitives, `ark-serialize 0.6.0` primitive/DTO plumbing and
  reader-only `spongefish 0.9.0` using identical schema/corpus/caps. Record bytes, allocations,
  copies, live/retained storage, work, code volume, dependencies/features and build/binary
  costs. Include huge/zero-byte counts, EOF and sibling/budget exhaustion. Reject changed
  bytes/schema, lost contextual limits or whole-proof copying. Recommendation is not adoption.
- [ ] **S5.A2:** independently derived traces match actual context → outer → inner → ring →
  PCS continuation for scalar, other direct, small two-commitment and larger recursive
  branches. Real ring→PCS openings are exercised. Synthetic outer/inner messages establish
  contract traces only, not Boolean-R1CS E2E correctness.
- [ ] **S5.A3:** native representation/layout and call mapping are reconciled at exact
  revisions. Direct PCS introduces no PCS query/alpha/beta draws; recursive traces preserve
  original-root binding, query retries and both terminal obligations in the required order.
- [ ] **S5.A4:** checked-in bounded fixtures record schema/contract/profile/basis/layout,
  dimensions, source pins, oracle/generator identity, hashes, bytes and expected outcomes.
  Verification never fetches, regenerates or silently skips them. Missing/stale data fails.
  Replacement is explicit reviewed maintenance; parser rejection is not algebraic evidence.
- [ ] **S5.A5:** C1–C11 are individually assessed against actual branch evidence and B1/B2
  handoffs. Final registry/grammar/sampler/layout/version mapping is ratified only with
  reviewed evidence; incompatible changes receive explicit version/profile treatment.
- [ ] **S5.A6:** downstream consumers use core contracts without bypasses. Run applicable
  isolated verifier, prover, integration, fixture, slow, example and benchmark lanes with
  recorded prerequisites/resources/counts. Missing required final-core evidence stays open.
- [ ] **S5.A7:** G1–G6 pass, all Core 1 obligations are reconciled, and full core acceptance
  is distinguished from separate B1/B2 acceptance and runtime/security-profile approval.

## 9. Rust ownership, minimality and validation in every stage

The canonical Rust rules apply to production, tests, generators, helpers, examples and benches.
Search selected dependency APIs before adding utilities. Core owns fields/layouts/claims,
transcript and bounded byte/budget primitives; protocol owns circuits/policy/stage order;
PCS owns native types/conversion/geometry/openings/state/scratch and its borrowed adapter.
Keep `protocol -> pcs -> core` plus `protocol -> core`. Testing consumes the libraries;
application/benchmark/example targets never depend back on testing.

Use private validated state, narrow visibility, typed owner-local errors and real trait
implementations. No unsafe code, unwrap/expect/panic shortcuts, swallowed Results, unused
public APIs, successful placeholders, generic backend framework or extra facade/errors crate.
Follow all remaining canonical rules, including comments, conversions, test placement and
structured failure assertions; this summary grants no exception. Prevalidate dependency
assertion conditions and enforce caller-owned limits independently of dependency checks.

Minimize handwritten LOC through reuse and removing unnecessary state, APIs and duplication.
Record before/after production, test, helper, generated and fixture lines with a reproducible
method. Preserve readable formatting and required evidence. Do not hide code in macros,
delete tests, weaken checks or add temporary abstractions to meet a line target. Reuse buffers
only under validated ownership/initialization/capacity contracts. No performance claim is
established by fewer lines; no deferred parallelism or hardware tuning is introduced.

Run the root pre-PR commands using the pinned toolchain for every implementation stage:

```sh
cargo build
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo deny check
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
```

Once the workspace exists, also run:

```sh
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

Once core and a usable checked-in lockfile exist, run the owner lanes:

```sh
cargo test -p b-spartan-core --no-default-features --locked
cargo tree -p b-spartan-core --no-default-features -e features --locked
cargo tree --duplicates
```

Cover doctests, all affected targets/features and the governing workstreams' additional
lanes when their prerequisites exist. Whole-workspace/all-features success does not establish
verifier-only isolation. Examples must execute and verify; benchmarks and named serial slow
cases require actual execution when applicable. Never waive current-stage checks as future work.

Measure every changed function's cognitive complexity and function-level `cargo llvm-cov`
coverage, including tests/helpers, and calculate
`CRAP = complexity² × (1 − coverage)³ + complexity`. The cutoff is 15. Record tools/versions,
method, commands/features and comparable baselines; aggregate coverage or estimates do not
satisfy this requirement. Fix coverage first and split functions only as the canonical rule
permits. Missing required tools/measurements block stage acceptance.

## 10. Review agents after every stage and before push

Before implementation, use the plan reviewer to assess the selected stage's detailed scope,
interfaces and prerequisite decisions. This does not replace post-implementation review.

After each stage's implementation and checks, invoke all three read-only roles:

1. `.codex/agents/code-reviewer.md`: criteria, deliverables, correctness and validation.
2. `.codex/agents/my/code-reviewer.md`: ownership, API design, minimality and resource costs.
3. `.codex/agents/my/security-reviewer.md`: adversarial boundaries and protocol invariants.

Enumerate `.codex/agents/my/` and apply any additional relevant roles. Supply the shared
contract, complete Rust rules, this plan, stage IDs, explicit base/head or snapshot, changed
files including untracked/ignored content, evidence and known downstream exclusions. Agents
inherit model settings. Run independent reviews concurrently when available; no parallel
writers share files. A self-review is not an independent agent review.

Collect each `VERDICT:` and structured JSON handoff. Fix established BLOCKER/MAJOR findings,
record lower-severity dispositions, rerun affected checks and request re-review. Require
APPROVED for each required role's complete stage scope. INCOMPLETE or unavailable independent
review blocks G5 and the push; do not turn it into approval because the PR is a draft.

Review the final stage content after rebasing onto its recorded base. Changes to code,
contracts, dependencies, fixtures or applicable evidence invalidate affected checks/reviews.
Repeat the stage review gate before pushing those changes. Review agents must also examine
follow-up documentation changes before their push; do not reserve all review for S5.

## 11. Commits, publication and draft PRs

Each stage has its own coherent commits. Every new commit subject must have a concrete prefix,
one space and an informative description, for example:

```text
feat: implement checked core layouts
fix: reject nested budget exhaustion
perf: remove measured redundant field conversions
refactor: simplify core ownership
test: add independent transcript vectors
docs: record stage acceptance evidence
build: configure workspace lint inheritance
ci: enforce core validation lanes
chore: maintain validation tooling
```

Validate every new subject in the recorded base-to-head range with this pattern and semantic
review; checking only HEAD is insufficient:

```text
^(feat|fix|perf|refactor|test|docs|build|ci|chore): \S(?:.*\S)?$
```

Use `perf:` only for substantiated performance changes. No empty placeholder, `WIP` or
unsquashed `fixup!` messages. Squash fixups/correct unpublished messages before the initial
push. Coordinate before rewriting shared commits; no unauthorized force-push or auto-merge.

For every stage, in order:

1. Complete code, tests, documentation and acceptance/evidence deliverables. Update meaningful
   user-visible changes under Unreleased with migration impact when breaking.
2. Fetch/reconcile the recorded base, finalize the stage delta, run applicable validation
   and execute all reviewer agents. Resolve findings until G1–G5 and stage criteria pass.
3. Check commit subjects, the exact staging allowlist, file contents, whitespace and evidence
   identities. Confirm no unrelated files or unsupported completion claims. Establish G6.
4. Only at READY_TO_PUSH, push this stage branch with upstream tracking. Check that the
   remote head and delivered artifact identities match the reviewed snapshot.
5. Open one draft PR for this stage against its recorded default/integration/stacked base.
   Use an accurate conventional title, e.g. `feat: implement core layouts and claims`.
6. Read back draft status, base/head, title, body and commit identity. Record the PR URL and
   remote delivery receipt. Only then mark the stage DELIVERED. If publication fails, preserve
   local work and report the failure; do not claim a branch/PR exists.

Use exactly this PR body structure with concise factual bullets:

```markdown
## Changes

- <Implemented behavior and its purpose.>
- <Relevant interface or ownership change.>
- <Parent PR or related issue and material scope boundary, when applicable.>
```

The caption is `Changes`. No Verification/Testing section, command results, test counts or
verification narrative belongs in the PR description. This explicit user format supersedes
the repository's generic validation-in-description request; all validation remains mandatory
and recorded in the delivery artifacts. Use structured tool arguments or a `--body-file` for
the multiline body. Do not publish placeholder bullets.

If a changelog PR link or delivery receipt must be committed after PR creation, keep that
follow-up scoped, use the required commit prefix, have the reviewer agents assess its delta
and perform applicable documentation checks before pushing. It must not silently change the
reviewed implementation. Final remote readback must include the follow-up commit.

## 12. Stage and final handoff

After every delivered stage, report its branch/base/head, draft PR URL, acceptance results,
deliverable/evidence links, actual validation, reviewer verdicts and LOC changes. List remaining
future-stage requirements separately. Never label required unrun work as passed.

After S4, report **initial core handoff delivered; final acceptance pending S5**. After S5,
reconcile every CORE-0–7 and R0–R8 obligation against actual evidence before reporting full
Core 1 acceptance. No stage or review establishes production readiness, an audit, zero
knowledge, extraction/knowledge soundness, end-to-end 100-bit or quantum security.

Implementation-stage status updated 2026-11-18. Execution evidence and current reviews are
recorded in [S1's stage record](../reports/core-1-implementation/stages/S1.md).

| Stage | State | Outstanding prerequisite |
| --- | --- | --- |
| S1 | DELIVERED | [Draft PR #2](https://github.com/cyberbono3/b-spartan/pull/2); all S1 checks/reviews accepted; remote identity recorded in the stage record |
| S2 | NOT_STARTED | Delivered S1 contracts |
| S3 | NOT_STARTED | Delivered S1–S2 and reviewed provisional transcript contract |
| S4 | NOT_STARTED | Delivered S1–S3 and reviewed budget contract |
| S5 | NOT_STARTED | Accepted S1–S4 plus real external/PCS/ring/schema and reviewed evidence |
