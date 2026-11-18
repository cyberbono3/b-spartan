# Phase 1 draft — core contracts and workspace foundation

Status: planned, not implemented or validated. Prepared 2026-11-18 from the local
specification. This document orders future work; it approves no runtime profile,
dependency change, transcript freeze or security claim.

Research integration: 2026-11-18. The [requirement/evidence index](
../reports/b1-b2-b3-implementation-integration.md) maps adopted B1/B2/B3 obligations
to the tasks below. Source inspection is recorded there; implementation exits remain open.

## Mandatory Rust rules

[RUST-RULES.md](../../.agents/skills/RUST-RULES.md) and the shared
[enforcement checklist](rust-rules.md) are mandatory for every task, milestone exit and
handoff below. Apply R0–R8 to implementation, tests and helpers; omitted local reminders
are not exemptions. Do not mark a milestone complete while applicable lint, manual
review, test or per-function measurement evidence is missing. These are requirements,
not a claim that the current scaffold enforces them.

## Source and sequencing decisions

Read [Spec §§2–4, 6, 8–11](../Spec.md), [AGENTS](../../AGENTS.md),
[Architecture §§2–3, 7](../../Architecture.md), the adopted
[B1 component plan](../plans/b1-req-finalize.md) and
[B3 contract plan](../plans/b3-transcript-wire-unblock-plan.md).
Current Spec §10.2 supersedes older plans' open/closed terminology: B1, B2 and B3
are resolved through plan adoption, while their technical acceptance remains pending.
Historical probe results are inherited evidence, not tests executed for this draft.

ENGINEERING CHOICE: implement core as phase 1 and PCS as phase 2, following `pcs -> core`.
Bootstrap the workspace and implement the minimal field, claim, layout, transcript
and budget contracts before their PCS users. Review PCS extension requirements during
core design so those interfaces fit the native adapter. Final B3 conformance requires
real PCS and ring adapters, so CORE-6/7 finish during cross-layer integration after the
initial core handoff; phase 2 does not wait for every core acceptance item to finish.

| Implementation phase | Execution relationship |
| --- | --- |
| 1 — core | Bootstrap the workspace and shared contracts; review PCS requirements alongside their design and reconcile vectors after real adapters exist. |
| [2 — PCS](pcs-2.md) | Implement the external extension and adapter against core contracts. Runtime acceptance waits for B1/B2/B3 evidence. |
| [3 — protocol](protcol-3.md) | Contribute the early ring handoff component; complete Boolean facade after technical gates. Includes the thin CLI and root examples. |
| [4 — testing](testing-4.md) | Start owner-local tests and fixture design immediately; complete independent cross-crate/E2E evidence later. |
| [5 — benches](benches-5.md) | Prepare measurement contracts early; measure only implemented, verified paths under accepted parameters. No additional crate. |

Recommended execution: source/contract review → workspace and minimum core → external
PCS plus core conformance and real ring handoff → B1/B2/B3 technical acceptance → full
protocol/CLI → complete testing evidence → reproducible benchmark report. Component
tests accompany every step; phase 4 is not the beginning of testing. The adopted B1
plan permits a proposed four-member component stage, adding CLI in phase 3. Preserve
its explicit component-scope review before execution; a draft plan is no permission
to bypass the full-implementation gate.

## Scope, types and reuse

Core owns small shared contracts and no R1CS, native backend, PCS implementation,
complete proof, CLI, or testing dependency. Apply the shared
[structure rules](../../.agents/skills/RUST-RULES.md#structure) to these modules.
The following names are implementation candidates, not frozen APIs; publish a type
only when a real cross-crate consumer needs it.

| Planned path under `crates/core/` | Responsibility / candidate boundary | Classification |
| --- | --- | --- |
| `src/field.rs` | Public `BinaryField128`, explicit canonical tower bytes; reuse tower/GHASH isomorphisms. | Direct reuse plus byte adapter. |
| `src/layout.rs` | Checked original/padded dimensions, layout/basis identifiers and packed shape; no circuit data. | New application contracts. |
| `src/claim.rs` | Validated MSB-order packed point/value tied to packed dimension; empty point valid for P=1. | P3 `Point` reuse plus new validation. |
| `src/transcript.rs` | One mutable P3/Keccak challenger, checked frame observation and required challenger delegation. | Reuse plus application framing adapter. |
| `src/codec.rs` | Checked fixed-width reads/writes and shared byte/allocation/work budget primitives. | New bounded contract; primitive reader reuse remains conditional. |
| `tests/` | Public field/layout/claim/codec vectors; private invariants remain inline with owners. | New independent tests. |

Keep errors alongside these contracts under the shared
[error rules](../../.agents/skills/RUST-RULES.md#errors).
Protocol owns circuit identity, policy and stage ordering; PCS
owns native conversion, branch geometry and the borrowed native transcript adapter.
Core does not choose supported security profiles or decide whether a circuit is valid.
Protocol passes validated numeric dimensions to core and enforces relation-specific
constraints. PCS validates its own geometry against the resulting packed shape.

Preserve P3 revision `f09676cc247dca9ab257314ed89ae9284540a03f` from the common Git source
`https://github.com/cyberbono3/Plonky3`, with defaults disabled, as adopted by
[S1-D12](../reports/paste-remediation/adoption.md). This supersedes the earlier normative
pin `0d803737b681774186cd283b1fd2d8e493655c82`, which remains the upstream parent and
historical research identity. The fork changes only the root manifest's `paste` dependency
to exact `pastey 0.2.3` under the same alias; preserve original evidence pins and hashes.
Add only used field/point/challenger/hash dependencies.
Do not add the inactive P3 PCS encoder/MMCS stack, native Ligerito, Arkworks field
replacements or a second transcript engine to core. `ark-serialize` and reader-only
Spongefish remain measured candidates pending B3; neither supplies complete bounds.

## Milestones

Every item below is future work. Each milestone must be a focused change with its owner
tests, source references, R0–R8 compliance record and explicit acceptance evidence.

### CORE-0 — establish workspace and validation infrastructure

Owner: workspace maintainer; dependency: source inventory and agreed component scope.

- [ ] Recheck manifests, toolchain, working tree and existing evidence. Preserve
  unrelated/untracked files; record source hashes before a structural migration.
- [ ] Convert the root into a virtual resolver-3 workspace with protocol as default
  member, inherited Rust 2024/version 0.1.0, one build directory and one lockfile.
  Start the adopted four-member component stage if appropriate; add CLI in phase 3
  to reach the specified five-member workspace. Unfinished components expose no
  successful placeholder proof API. The old starter is not a protocol implementation.
- [ ] Centralize actual dependency pins at the root. Do not invent the missing
  external extension revision or convert a local patch into reproducibility evidence.
  Create/check in a usable lockfile when real dependencies resolve; only then use
  `--locked` in acceptance commands. Keep deliberate development patches at root.
- [ ] Give libraries/testing empty defaults; forward PCS/facade/testing proving
  explicitly. Disable automatic benchmark/example discovery in every member.
  Root benchmark/example registration belongs to phase 3/5, not the virtual root.
- [ ] Configure the canonical [workspace lint policy](../../.agents/skills/RUST-RULES.md#lints)
  for every member, including testing and later CLI. Collect the inheritance and target
  evidence required by [R1](rust-rules.md#r1--configure-and-verify-inherited-lints).
- [ ] Establish dependency policy for `cargo deny` and required validation automation.
  Inventory installed `cargo-deny`, `cargo-llvm-cov` and cognitive-complexity tooling
  before recording availability; previous reports do not establish today's state.
- [ ] Establish reporting for the [complexity policy](../../.agents/skills/RUST-RULES.md#complexity-crap)
  and its per-function evidence in [R6](rust-rules.md#r6--test-behavior-and-measure-every-changed-function).

Exit: a buildable, accurately described component scaffold and reproducible tool/
dependency inventory. A scaffold with zero protocol tests supplies no protocol evidence.

### CORE-1 — agree shared contracts before implementing consumers

Owner: core with PCS/protocol/B3 maintainers; dependency: CORE-0 scope review.

- [ ] Write an interface matrix specifying who constructs, validates, owns and borrows
  fields, packed shapes/claims, transcripts and budgets, including error propagation.
- [ ] Separate caller-owned limits/policy from derived geometry and proof echoes.
  Apply the [type rules](../../.agents/skills/RUST-RULES.md#types) to dimensions,
  claims, IDs and budgets. No unchecked public test constructors or mutable
  invariant bypasses.
- [ ] Implement owner-local failures under the [error rules](../../.agents/skills/RUST-RULES.md#errors)
  and record the boundary review in [R2](rust-rules.md#r2--enforce-fallible-boundaries-and-structured-errors).
- [ ] Record a provisional contract identifier for the B1/B3 component harness.
  Pin each event/schema assumption to a source revision and owner. Final freeze
  follows real replay; changing a provisional contract invalidates affected evidence.
- [ ] Specify one mutable budget shared by outer and PCS parsing and one exclusive
  transcript borrowed throughout a proof. Describe ownership and lifetimes without
  introducing a generic backend framework or mandatory boxed dispatch.

Exit: PCS can implement its adapter against explicit core signatures; protocol can
implement ring handoff without importing native types. Unsettled labels/bytes have
named B3 tasks rather than invented compatibility promises.

**CORE-1/H — provisional contract handoff.** Before executable consumers, core owns
`contract-handoff.md` and the candidate contract ID in the B3 dossier. PCS supplies B1
D1–D6 decisions and protocol supplies the PR2 research experiment/event requirements.
Record producer, consumer, review status and exact revisions for every contract. Resolve
the deterministic sampler versus I/O retry-rule interpretation explicitly: sampling
must not gain clock/jitter entropy. A literal policy conflict blocks that dependent step.
Exit: independent contract review permits the scoped component work; it does not freeze
B3 or approve a runtime profile. CORE-0 compilation and PR1 are not prerequisites for
this read-only contract research.

### CORE-2 — field and byte representation contracts

Owner: core field maintainer; dependency: CORE-1.

- [ ] Reuse `BinaryField128` arithmetic and existing `From` isomorphisms to `Ghash128`.
  Preserve beta_j tower coordinates, beta_0=1 and GHASH modulus
  `x^128+x^7+x^2+x+1`. Native `BinaryElem128` conversion stays in PCS.
- [ ] Define canonical outer field bytes as 16 little-endian tower bytes. Keep this
  separate from P3 typed `TranscriptField::encode/decode` big-endian bytes, challenger
  little-endian observations and native commitment memory bytes. No raw bitcasts.
- [ ] Select characteristic-two interpolation nodes using the public tower field's
  distinct-node APIs; convert to GHASH afterward. Do not use integer addition of one
  or independently choose the same raw node number in another basis.
- [ ] Test all 128 basis vectors, high/non-symmetric bit patterns, zero/one, byte
  boundaries, roundtrips, and add/multiply preservation through the isomorphism.
  Use an independent small bit-polynomial GHASH oracle for arithmetic comparisons;
  a conversion roundtrip alone cannot establish multiplicative compatibility.

Exit: independent field/byte fixtures agree with pinned dependency behavior. PCS
receives explicit public representation semantics, not a claim of native equivalence.

**CORE-2/R — representation dossier.** Produce B3 `representations.md`, jointly with
PCS-3's native conversion/layout qualification. Include high-bit/non-symmetric values,
empty points, all basis vectors and exact before/after bytes; trace field/digest/seed
observation separately. Independent GHASH arithmetic and hand-derived packing checks
are acceptance oracles. CORE-4, PCS-3 and CORE-6 consume the same versioned representation
matrix; a roundtrip alone is insufficient and native layout remains PCS-owned.

### CORE-3 — checked shape, order and packed claim

Owner: core layout maintainer with protocol input owner; dependency: CORE-1/2.

- [ ] Implement checked derivation from b>=1, m>=1, l>=0, v>=0:
  `B=next_power_of_two(b)`, `M=next_power_of_two(m)`,
  `H=next_power_of_two(max(128,l+1,v))`, `N=2*H`, `P=B*H/128`;
  derive d_t, d_x, d_y, ell and n_p without unchecked shifts/overflow.
- [ ] Check caller limits before padding, multiplication, allocation or native calls.
  Include original/public/witness lengths and padded tables in formula checks, while
  leaving actual circuit/nonzero validation to protocol and PCS schedules to PCS.
- [ ] Preserve W address `t*H+k`, LSB-first bits per byte, MSB point order and packing
  of the low seven table-index bits/last seven point coordinates. Reuse P3 packing
  where needed by consumers; core does not reproduce ring-switch tensor algebra.
- [ ] Validate packed point length equals n_p, including an empty scalar point.
  Keep coordinate reversal exclusively at the PCS native fold boundary. Values in
  claims are full field elements; this type does not validate Boolean witnesses.
- [ ] Test hand-calculated shapes, exact power boundaries and one-over boundaries,
  zero public/private dimensions, singleton batch, rejected empty/zero rows,
  checked-overflow cases and all budget boundaries without huge allocations.

Exit: callers can derive geometry from trusted input without allocating witness tables.
Shape validity does not imply approval of the selected PCS branch.

### CORE-4 — shared transcript engine and event contract

Owner: core transcript maintainer with protocol/PCS/B3 owners; dependency: CORE-1/2.

- [ ] Reuse compatible P3 challenger traits and Keccak256. Separate circuit hash and
  Fiat–Shamir domains. Create fresh state per proof; no mid-proof reset, independent
  native initialization, unvalidated transcript cloning or skipped trait behavior.
- [ ] Frame application messages exactly as
  `u32_le(label_length)||label||u64_le(payload_length)||payload` with checked lengths,
  then call tower `TranscriptField::observe_seed`. Include its extra padded 16-byte
  length field and padded 16-byte chunks in the contract and expected vectors.
- [ ] Preserve pinned field/digest observation paths and buffered challenger semantics.
  Sample full 128-bit challenges allowing zero. Protocol owns context/root/outer/
  inner/ring sequencing; PCS borrows this state and maps native calls. Inventory
  driver-owned observations to prevent double absorption of shape/initial claims.
- [ ] Implement every required challenger operation; no successful default no-ops.
- [ ] Agree the minimal safe/fallible native adapter operations with PCS. Specify
  bounded unbiased distinct-query sampling through B3; do not move native geometry
  into core. The adopted plans' 4096-total-draw candidate is not a frozen rule.
- [ ] Test hand-derived framing at lengths 0,1,15,16,17,31,32,33, empty versus absent
  observations, prefix-related labels, full-width fields, partial challenger outputs
  and samples crossing digest boundaries. Compare independently derived bytes and
  extraction checkpoints, not two wrappers invoking the same implementation.

Exit: real P3 drivers can use one state and PCS can borrow it. Component consistency
does not yet freeze the complete B3 grammar or demonstrate composed soundness.

**CORE-4/E — event registry and draw accounting.** Produce B3 `events.json` with
protocol/PCS contributions and `native-call-map.md` from PCS-3. Each event records branch,
level, source revision/call, input provenance, operation/label, representation, count,
required prior checks, actual observation bytes, draw consumption, wire/derived status,
next event and resource charge. Distinguish prover/verifier timing. Include buffered
output invalidation, reverse byte extraction and crossing a hash-output boundary.
Review full-field draws and native failure propagation before implementation; independent
traces feed CORE-6 and actual hash/draw counts feed PR2-R2/R3. Output-byte counts alone
are not hash-call counts. Record sampler uniformity, completeness and abort semantics
under one candidate contract shared with PCS-3; final ratification requires replay.

### CORE-5 — bounded byte operations and shared budgets

Owner: core codec maintainer with PCS/protocol wire owners; dependency: CORE-1/3/4.

- [ ] Implement checked fixed-width field/digest/integer operations and bounded cursor/
  writer behavior. Use trusted expected counts or shape-derived maxima, checked
  conversion to usize and fallible allocation before materializing collections.
  Apply the shared [type and wire rules](../../.agents/skills/RUST-RULES.md#types)
  to primitive representations and serialized records.
- [ ] Track aggregate bytes, allocation and work across nested decoders through a
  shared budget. Document cumulative versus live/retained measures; a subdecoder
  cannot reset allowances, double-charge accidentally, or hide work behind buffering.
- [ ] Keep profile IDs, complete envelope order and PCS grammar with their owners.
  Core supplies primitives for unknown/noncanonical/truncated/overflow errors;
  the top-level owner enforces complete consumption and forbids trailing bytes.
- [ ] Test short inputs advertising huge counts, nested cap exhaustion, exact limits
  and one-over limits, integer conversion overflow, truncation at every primitive
  boundary, and failure persistence. Typed paths must enforce the corresponding
  semantic/resource bounds even when no decoder runs.
- [ ] Under B3, compare local primitives with the narrow ark-serialize and reader-only
  Spongefish candidates on the same schema and limits. Select no utility by assumption;
  a full Spongefish transcript requires a different reviewed profile.

Exit: PCS/protocol can delegate parsing without trusting proof-selected allocations.
Its fallible boundary review must satisfy [R2](rust-rules.md#r2--enforce-fallible-boundaries-and-structured-errors).

**CORE-5/C — bounded codec selection evidence.** Core owns B3 `codec-comparison.md`;
PCS-4 and PR5 supply the identical branch/envelope schema and corpus. Compare a local
cursor/writer, `ark-serialize 0.6.0` primitive/DTO plumbing and `spongefish 0.9.0`
reader/codecs in disposable, identified harnesses. Record bytes, allocations/copies,
live/retained storage, work, code volume, dependency/features and build/binary costs.
Include zero-byte element hazards, huge counts, EOF and sibling/budget exhaustion.
Reject schema changes, whole-proof copying or lost contextual limits; retain the local
cursor if measured utility benefits are immaterial. Selection is a reviewed recommendation,
not dependency adoption. Existing utility probes cannot satisfy this comparison.

### CORE-6 — reconcile independent vectors with real components

Owner: B3 vector reviewer with core/PCS/protocol owners; dependency: CORE-2..5 and real
external/PCS/ring adapters from phase 2 and the early phase-3 component slice.

- [ ] Join hand-derived expected traces to actual context → outer → inner → ring →
  PCS replay for scalar, other direct, small two-commitment and larger recursive
  branches. Real ring→PCS openings are required; synthetic outer/inner messages in
  a scoped harness only establish those contract traces, not Boolean-R1CS E2E.
- [ ] Confirm direct paths introduce no PCS query/alpha/beta draws and recursive
  paths preserve original-root binding, query retries and terminal event order.
- [ ] Preserve component fixtures with their owners; hand off whole-proof fixtures
  to testing after the facade exists. Record source/pin/contract IDs, hashes, bytes,
  expected checkpoints and independent oracle identity. Never regenerate on test load.
- [ ] Review final B3 registry/bytes against B1 recurrence and B2 event/budget mapping.
  Incompatible changes require explicit version/profile treatment and replacement
  vectors. Draft IDs research-v1/native-extension-v2 alone establish no compatibility.

Exit: core obligations have reviewed evidence in the B3 dossier. Full B1/B2 acceptance
and runtime-profile approval remain separate requirements.

**CORE-6/F — final compatibility assessment.** With PR5 component replay, PCS-5 revisions
and T5 provenance, assemble B3 `closure-matrix.md`, `revision-reconciliation.md` and
`review-record.md`. Check C1–C11 individually, including a continuous full-stage contract
trace for each branch and independent expected outputs. Synthetic outer/inner inputs
remain contract evidence only. Ratify the normative registry/grammar/sampler/layout and
version mapping only after actual evidence; unresolved items retain their named gates.
Prepare the evidence-supported Spec/guidance patch for later documentation maintenance
(B3 M8), without reopening adopted decision status or claiming global security approval.

### CORE-7 — validate isolation and hand off

Owner: core/workspace maintainer; dependency: earlier milestones and recorded evidence.

- [ ] Run nonzero public contract tests and private invariant tests, doctests and
  the checks in [R6](rust-rules.md#r6--test-behavior-and-measure-every-changed-function).
  Apply the [test rules](../../.agents/skills/RUST-RULES.md#tests) within core's
  owner-local suite; no reversed dependency on testing.
- [ ] Inspect dependency/feature graphs for duplicate P3 ecosystems, native imports
  into core and accidental prover activation. Do not infer isolation from all-features.
- [ ] Complete the shared checklist's manual and automated review, attaching the
  [R8 evidence](rust-rules.md#r8--required-checks-and-completion-evidence) to the core handoff,
  including expected/actual case counts.

Future commands after members and a usable checked-in lockfile exist:

```sh
cargo test -p b-spartan-core --no-default-features --locked
cargo tree -p b-spartan-core --no-default-features -e features --locked
cargo tree --duplicates
```

Run the canonical [PR checks](../../.agents/skills/RUST-RULES.md#before-a-pr), including
the whole-workspace Clippy check when applicable. Execute the feature/workspace/slow
lanes in [testing-4.md](testing-4.md), plus the actual example and benchmark lanes in
[benches-5.md](benches-5.md) when their prerequisites exist. Record completion and
outstanding requirements under [R8](rust-rules.md#r8--required-checks-and-completion-evidence).
No Rust commands ran for this draft.

## Remaining decisions and completion boundary

OPEN QUESTION: final B3 event registry, native call mapping, sampler bytes/cap, utility
selection, numeric resource budgets and qualified native target/layout remain reviewed
handoffs, not defaults this plan can invent. PCS must supply the external extension
revision and B1 evidence; B2 must approve the precise property/model/dimensions/budgets.
Report any direct instruction conflict before dependent implementation instead of
silently weakening either contract.

Core is complete only when its contracts, owner tests, independent vectors and tooling
evidence meet the milestone exits, R0–R8 pass with recorded evidence, and downstream
consumers use the contracts without bypasses.
PAPER REQUIREMENT and DERIVED CONSEQUENCE labels belong only on sourced paper claims
and explicit mathematical deductions; the crate/module sequencing here is an
ENGINEERING CHOICE. This experimental non-ZK plan establishes no confidentiality,
production readiness, audit, knowledge-soundness, quantum or end-to-end 100-bit claim.
