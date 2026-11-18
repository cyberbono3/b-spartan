# Phase 2 draft: PCS crate and external native extension

Status: implementation-plan draft, 2026-11-18. No implementation or acceptance is claimed.
Target: `crates/pcs`, package `b-spartan-pcs`, plus its required external extension.

Research integration: 2026-11-18. The [requirement/evidence index](
../reports/b1-b2-b3-implementation-integration.md) records fresh pinned-source findings
and full adopted-plan mappings. All implementation and technical acceptance exits remain open.

## Mandatory Rust compliance

Read and enforce [RUST-RULES.md](../../.agents/skills/RUST-RULES.md) and the
[shared implementation gate](rust-rules.md) for every task and exit below, including
new or changed external-extension code, adapters, codecs, tests and measurement helpers.
These are mandatory acceptance criteria; a local checklist cannot narrow them. Missing
rule compliance, required checks or measurement evidence leaves the affected milestone
incomplete. Documentation is not configured enforcement, implementation evidence or
B1–B3 technical acceptance. Report direct policy conflicts without silently relaxing a rule.

## Scope, ordering and readiness

**ENGINEERING CHOICE:** implement PCS as phase 2 after the phase-1 core foundation,
following `pcs -> core`. Use the workspace and minimal field/layout/claim/transcript/byte
contracts from [core-1.md](core-1.md): CORE-0/1 and the needed CORE-2–5 slices. Review
external recurrence/API requirements during core design, then implement the native extension
and PCS adapter against those contracts. Do not duplicate core contracts in PCS or introduce
a reverse dependency. Final core reconciliation at CORE-6/7 follows real PCS/ring integration
and is not a prerequisite for starting phase 2.

The practical order is core foundation, external PCS/adapter implementation with core
conformance, real ring-to-PCS component integration, then full protocol composition. The ring slice
belongs to [protcol-3.md](protcol-3.md) and must arrive before final B1 component acceptance.
Owner-local tests start with each implementation slice; [testing-4.md](testing-4.md) adds
cross-crate acceptance rather than postponing correctness work until phase 4.

B1, B2 and B3 are **resolved in the decision register through plan adoption**. Their technical
acceptance remains pending. No runtime profile is approved. This draft schedules their
remaining work; it neither reopens their decision status nor treats adoption as evidence.
The system remains experimental and non-zero-knowledge, without a composed security claim.

Preapproval work includes source review, independent oracles, contract review and external
component development. Under the adopted B1 plan, reviewed provisional component contracts
support scoped conformance tests; they do not enable a public runtime profile. Normal PCS
entry points must reject unapproved profiles before native calls. Resolve any disputed scope
explicitly; never add a test-only policy bypass or weaken the 160-query schedule.

## Inputs and ownership

Use [Spec §§4–7, 9–11](../Spec.md), [Architecture §§2–5](../../Architecture.md), and
[AGENTS.md](../../AGENTS.md) as current requirements. The adopted detailed execution plans are:

- [B1 implementation, M0–M8 and R1–R7](../plans/b1-req-finalize.md).
- [B1 closure follow-up, F1–F5](../plans/b1-spec-unblock-follow-up.md).
- [B2 model/security, M0–M8 and C1–C9](../plans/b2-security-model-unblock-plan.md).
- [B3 transcript/wire, M0–M8 and C1–C11](../plans/b3-transcript-wire-unblock-plan.md).

Preserve the evidence identities in those records. Older instructions to change B1/B2/B3
from open to resolved are superseded by Spec §10.2's adoption decision; their substantive
technical acceptance checklists still apply. This draft is an implementation index, not
a replacement for the research evidence or the complete adopted checklists.

| Work | Classification and owner |
| --- | --- |
| Native GF128, additive RS, generators, recursive driver, row batching, Merkle | Direct reuse in the external Ligerito extension. |
| Arbitrary-point recurrence, retained state, fallible typed transcript, direct verification | External extension; review and pin separately. |
| Tower/GHASH/native conversion, native point order, borrowed transcript | PCS adapters over core contracts. |
| Validated geometry/profile, bounded opening codec, opaque ownership/errors | New local PCS application code. |
| Tower field, public claim, framing engine, shared resource-budget primitives | Core ownership; PCS consumes them. |
| Complete P3 bit reduction and exact ring claim handoff | Protocol adapter; component slice needed during B1. |
| P3-only PCS, BaseFold, WHIR, Arkworks replacements | Inactive/unselected; do not implement as substitutes. |
| Parallelism, hardware tuning, advanced folding optimizations | Deferred utilities, outside this baseline. |

All P3 dependencies retain revision `f09676cc247dca9ab257314ed89ae9284540a03f` from
`https://github.com/cyberbono3/Plonky3`, with defaults disabled, as adopted by
[S1-D12](../reports/paste-remediation/adoption.md). This supersedes the earlier normative
pin `0d803737b681774186cd283b1fd2d8e493655c82`, retained as the upstream parent and
historical research identity. Only the root manifest's `paste` dependency changes to
exact `pastey 0.2.3` under the same alias; original evidence pins and hashes stay intact.
The audited native baseline is `ligerito 0.8.0`, with binary-fields 0.7.2,
reed-solomon 0.7.0 and merkle 0.7.1. Stock indexed claims do not satisfy this API.
The extension's immutable revision is **missing**; neither a placeholder revision nor a
local path override is a reproducible pin. Recheck source/archive identities before edits.

## Intended first-party files and boundaries

| Path beneath `crates/pcs/` | Planned responsibility |
| --- | --- |
| `Cargo.toml` | Empty defaults, explicit `prover`, owner dependencies, explicit benchmark. |
| `src/lib.rs` | Module declarations and minimum required re-exports only. |
| `src/params.rs` | Checked O2 geometry and profile admission; typed parameter/policy errors. |
| `src/adapter.rs` | Native field/point conversion and concrete commit/open/verify operations. |
| `src/state.rs`, if warranted | Opaque non-cloneable retained state and PCS scratch ownership. |
| `src/transcript.rs` | Native trait implementation borrowing core's single mutable engine. |
| `src/wire.rs` | Checked opening representation and bounded canonical codec. |
| `tests/` | Public PCS lifecycle, field/conversion, wire and verifier-only fixtures. |
| `benches/pcs.rs` | Later measurements defined in [benches-5.md](benches-5.md). |

Keep errors beside the owning PCS contract under the shared
[error rules](../../.agents/skills/RUST-RULES.md#errors); add no errors crate or generic
backend layer.
Public type names remain design sketches until reviewed. Expose only the needed equivalents
of validated parameters, commitment root, opening proof, and prover-only state/scratch.
Use a typed request/context object instead of oversized parameter lists. Verification takes
approved parameters, original expected root, exact packed claim, shared transcript and limits;
opening additionally consumes retained state, following the adopted B1 ownership design.
No native field/proof type, circuit type or whole application statement crosses this boundary.

Apply the shared [type rules](../../.agents/skills/RUST-RULES.md#types) to PCS
representations, branch/status data and codecs.
Required native/transcript trait methods must fulfill their contracts, never succeed as no-ops.

## Milestones and exit criteria

### PCS-0 — Establish source identity and shared contracts

Owner: PCS maintainer with core and external-extension maintainers. Dependencies: none for
research/source inventory; core bootstrap for first-party executable adapters.

- [ ] Snapshot existing files, source revisions/checksums and evidence; preserve untracked work.
  Record the wrapper/helper inspection required by
  [R0](rust-rules.md#r0--inspect-before-changing-code).
- [ ] Establish a separate external checkout from the audited baseline. Review sibling package
  identities and licenses. Never edit Cargo's registry cache or copy the engine into PCS.
- [ ] Agree a reviewed component contract with core/protocol: field representations, point
  order, claim dimensions, original-root ownership, borrowed transcript and aggregate budgets.
- [ ] Map B1/B2/B3 handoffs to source functions and event IDs. Keep provisional contracts,
  final byte freeze and runtime/profile approval as separate statuses.
- [ ] Let the core workstream own virtual-workspace bootstrap and shared pins/lints. A staged
  four-member bootstrap is permitted by the adopted B1 plan; the complete target still has
  five members, with CLI delivery assigned to the protocol workstream.
- [ ] Verify PCS inherits the [canonical lint policy](../../.agents/skills/RUST-RULES.md#lints),
  including tests and benchmarks. Collect [R1 evidence](rust-rules.md#r1--configure-and-verify-inherited-lints)
  separately for PCS and changed external-extension code.

Exit: reproducible baseline inventory, reviewed API/event contract and named unresolved items.
No compiling stub may return successful proof verification as a substitute for implementation.

**PCS-0/S — source and component review package.** Own B1 `source-manifest.json`,
`component-contract.md` and `algebra-review.md`. Compare the four packaged native trees
against their archives and Git siblings, preserving license and generated-manifest evidence.
Record the external distribution path, independent reviewer and large-runner availability
as dependencies, not assumed approvals. Review D1–D6 with CORE-1/H and PR2-R0/R1.
Source/oracle research starts before workspace bootstrap; execution and final pinning keep
their existing gates. B1 F1 navigational reconciliation becomes an evidence/status handoff,
not an instruction to undo Spec's adopted-plan decision.

### PCS-1 — Specify every selected geometry and admission check

Owner: PCS maintainer. Dependencies: PCS-0 and core checked shape/limits.

| `n_p = log2(P)` | Exact candidate branch |
| --- | --- |
| 0–8 | Direct reveal: `R=P`, `C=1`, `4P` encoded rows; reveal `P` values, including scalar `P=1`. |
| 9–16 | Two committed levels; folds `[n_p-8,1]`; domains 1024 and 512; reveal 128 values. |
| 17–28 | At each level fold `min(8,n_i-8)` variables until eight remain; reveal 256 values. |

- [ ] Derive shapes with checked arithmetic from trusted `P`, never native autosizing or proof
  echoes. Recursive levels use rate 1/4 and exactly 160 distinct sorted row indices.
- [ ] Enumerate all 29 geometries, including `n_p=28` folds `[8,8,4]`, row domains
  `[2^22,2^14,2^10]`, and the native counter excluding the initial commitment.
- [ ] Reject unknown/unapproved profiles, `P>2^28`, non-power-of-two tables, overflow,
  invalid query/domain counts and unsupported zero-variable recursive terminal folds.
- [ ] Preserve the small branch's committed 256-element intermediate table. It must not
  redispatch into the top-level direct branch or the unselected one-commitment alternative.
- [ ] Validate row widths, tree depths, lengths, aggregate allocation/work and qualified
  little-endian native layout before allocation, iteration or native calls under the
  shared [fallible-boundary rules](../../.agents/skills/RUST-RULES.md#errors).
  Geometry feasibility is not approval.

Exit: independent schedule/count checks and precise rejection categories; runtime remains
fail-closed until the branch's technical/profile approval exists.

**PCS-1/L — geometry-to-event handoff.** Produce `geometry.json` and the native slice
of B2 `events.json` for all 29 candidate dimensions. Record each input/row/column dimension,
encoded row domain, query event, round, nonfinal batch/glue, terminal size and byte bound.
Independently reconstruct these counts in PR2-R4. For recursive levels use `L` commitments,
`K=sum(c_i)`, one initial coefficient, `L-1` row batches and `L-1` beta glues; the conditional
field numerator is `1+2*K+160*(L-1)`. Direct has no randomized PCS events. Reconcile the
historical 361 versus conservative 521 allowance from actual calls, not the nicer total.
This artifact feeds PR2-R2, PCS-4 count bounds and T6 resource admission, not profile approval.

### PCS-2 — Extend native ownership, algebra and original-root opening

Owner: external-extension maintainer and independent algebra reviewer. Dependencies: PCS-0/1.

- [ ] Add fallible commit returning non-cloneable owned state tied to root, geometry and native
  table/encoding/tree. Adapt the existing driver to open that state without initial recommit.
- [ ] Preserve native unnormalized novel-basis encoding and `from_bits(q)` domains. Treat the
  message as MLE evaluations for the sumcheck and novel coefficients for encoding; no inverse
  NTT. Validate generator factors `(1,s_k(from_bits(q)))` independently.
- [ ] Implement full-field equality pairs `(1-z_i,z_i)`, including zero/one, and the independent
  recursive initial coefficient `Q_0=alpha_eval*eq(z,.)`, `claim_0=alpha_eval*t`.
- [ ] At each level use `X[row,col]=f[col+C*row]`, a degree-two partial product sumcheck,
  and restrict the existing functional with exactly the same challenges exactly once.
- [ ] Keep verifier generator-row and equality functionals factored; never materialize
  full generator rows or recursive witness/equality tables. Bound verifier storage to
  queries, claims and terminal data. Separately bound direct reconstruction to `P<=256`
  and at most 1024 encoded symbols, with resource checks before allocation.
- [ ] Bind the next root or complete terminal table before querying the previous root.
  Authenticate complete rows and check their fold inner products.
- [ ] Preserve powers of one alpha for nonfinal row batches. Compute and absorb combined
  scalar `s` once, then sample beta: `B_next=B_restricted+beta*b` and
  `claim_next=claim_restricted+beta*s`. Retain the initial equality term through every level.
  Record prover/verifier timing without adding a transmitted `s` or duplicate absorption.
- [ ] At termination check each final authenticated row/fold relation and the residual inner
  product against the revealed table. No final row batch/glue and no unrelated replacement root.
- [ ] Implement direct/scalar root reconstruction with the actual native commitment encoder
  plus prescribed MLE check; no PCS queries or recursive challenges. Factor shared helpers
  behind the adopted `direct-verifier` feature proposal, without enabling native prover APIs.

Exit: independently reviewed recurrence and deterministic algebra controls through real native
paths. A standalone MLE sumcheck plus no-claim PCS proof does not meet this milestone.

**PCS-2/I — invariant and feature evidence.** Produce B1 `recurrence-map.md`, linking
each fold/glue to the exact source call and invariant, plus direct/scalar injectivity and
native root-map arguments. Separate deterministic algebra from decoded-candidate/proximity
and hash premises; missing local premises remain B1 tasks for the algebra reviewer.
Independent unit-vector/vanishing-product and streaming MLE oracles must cover general
pairs, zero coefficients and both terminal identities. Stock indexed claims and its two
existing terminal checks are reuse evidence, not arbitrary-point extension acceptance.
Specify the proposed `direct-verifier` feature's encoder/shared-helper closure and test
native prover API absence separately; encoder availability alone does not imply proving.
Add a regression distinguishing the actual commitment encoder from the misleading
`utils::encode_non_systematic` helper that calls systematic encoding, and distinguish
`eq_table_lsb` from the other equality-table order. Preserve inherited counterexamples
as inputs and rerun independent unit-vector checks against final call sites.

### PCS-3 — Implement safe conversions, state wrapper and borrowed transcript

Owner: PCS/core maintainers. Dependencies: PCS-2 stable APIs and core contract implementation.

- [ ] Convert tower -> GHASH -> native by tested field isomorphism; no raw bitcast. Reverse
  coordinates only at the native LSB-fold boundary; keep the flat table unchanged. Use safe
  local representation wrappers and clear import aliases to distinguish all three fields.
- [ ] Convert the packed input once per commitment. Retain original native encoding/tree;
  moving the state handle must not clone large buffers. Charge fallback re-encoding explicitly.
- [ ] Implement the extension's safe, field-typed, fallible transcript interface locally in
  PCS by exclusively borrowing core's engine. No independent seed/reset or generic field cast.
- [ ] Preserve full 128-bit challenges and exact event order. Application frames go through
  `TranscriptField::observe_seed`; they are not absorbed as raw frame bytes. Separate P3 typed
  big-endian bytes, outer little-endian bytes, challenger observations and native memory bytes.
- [ ] Finalize bounded unbiased distinct-query sampling with B3/B2. The adopted plans propose
  one tower-field draw per candidate, low-u32 masking and 4096 total draws per event; this is
  still an unfrozen candidate. Record the chosen cap, draw consumption, uniformity assumptions,
  sorted output and typed exhaustion. No jitter, hidden restart or incomplete query set.
- [ ] Revalidate scratch compatibility/current limits, including retained capacity. Initialize
  reused storage, invalidate per-call state on errors, and recycle only uniquely owned buffers
  released by reviewed native hooks. Never reuse buffers belonging to a live proof/state.
- [ ] Review adapter instrumentation under the shared
  [structure rules](../../.agents/skills/RUST-RULES.md#structure); it must not change
  the transcript or expose native APIs. Record ownership and allocation findings under
  [R7](rust-rules.md#r7--review-ownership-and-substantiate-performance-claims).

Exit: arithmetic and ordering vectors, transcript continuation replay and owner-local ownership
instrumentation pass. Core owns the engine; protocol still owns complete stage order.

**PCS-3/A — fallible adapter and sampler contract.** Supply B3 `adapter-contract.md`,
`native-call-map.md`, `layout-qualification.json` and `sampler.md`. The stock generic
field callbacks and infallible/clamping sampler require external API changes; do not
emulate failure through a latch that can later permit success. Record chosen draw width,
mask/domain, duplicate handling, sorting, cap and exact success-on-last-draw semantics.
Under an explicit IID model derive uniformity conditional on success and a separate abort
bound, then pass actual buffering/restart semantics to PR2-R3. Test full-width conversion,
duplicates/exhaustion, fresh-state recovery and all native callers' error propagation.
Qualify little-endian layout before raw native hashing; core outer bytes cannot do that.

### PCS-4 — Implement bounded opening bytes and real component integration

Owner: PCS maintainer with core codec, protocol ring and testing maintainers.
Dependencies: PCS-1–3 and reviewed B3 grammar; final compatibility evidence requires byte freeze.

- [ ] Preserve native roots and batched authentication: prehash a full row with
  `SHA256(u32_le(row_len)||native_bytes(row))`, then BLAKE3 leaves and ordered child digests.
  Add no alternative leaf/node prefixes. Validate target layout and every u32 conversion.
- [ ] Implement direct/recursive opening types and canonical bytes with exact trusted counts.
  Consume the same aggregate byte/allocation/work budget as the eventual outer decoder.
  Reject malformed counts, wrong geometry, truncation, noncanonical forms and trailing bytes.
  Apply the shared [type and wire rules](../../.agents/skills/RUST-RULES.md#types)
  and Spec.md's compatibility/version requirements.
- [ ] Validate typed proofs as well as decoded proofs; expected points/indices remain
  authoritative. Prevalidate asserting dependencies; panic catching is not rejection logic.
- [ ] Integrate the complete P3 ring component via protocol: commit before its incoming point,
  bind incoming root/point/value, run the full tensor reduction, then open exactly its returned
  packed claim under the same original root/transcript. No R1CS implementation is implied yet.
- [ ] Produce independently derived direct/scalar and recursive transcript/commitment vectors.
  Generate immutable component fixtures through an explicit reviewed maintenance command;
  verification never fetches, regenerates or silently skips missing fixtures.

Exit: real component positive/negative cases, canonical byte checks and nonzero isolated
verifier-only fixtures. Final vectors and fixture provenance must name the reviewed revision.

**PCS-4/W — canonical branch and commitment dossier.** Own B3 `native-commitment.md`
and the PCS portion of `wire-schema.md`, `limits.md` and `validation-order.md`; protocol
PR5 owns the envelope and core owns budget primitives. Bound provisional multiproof paths
before their indices are derived, then require exact query-derived sibling consumption.
The next root/terminal table precedes queries; authenticated rows precede verifier alpha;
locally derived `s` is absorbed once, not transmitted; final rows have no new batch/glue.
Replay the four inherited direct-root vectors independently and add full-width, scalar,
small/larger recursive and failure traces. Provisional component fixtures remain immutable
within their identified contract; final compatibility requires reviewed reconciliation.

### PCS-5 — Complete independent acceptance, pinning and handoff

Owner: independent reviewers, PCS/testing maintainers and runner operator.
Dependencies: PCS-0–4, B1 R1–R7 evidence and required B2/B3 contract work.

- [ ] Test tiny native encodings against unit-vector and independent vanishing-product/GHASH
  oracles; use a separate dense/streaming MLE oracle, not the production generator itself.
- [ ] Exercise zero/one/arbitrary coordinates, scalar/direct roots, branch boundaries 8/9 and
  16/17, recursive terminal checks independently, and large `n_p=24/25/28` real-native lanes.
  Provision adequate runners; an omitted mandatory size is incomplete acceptance.
- [ ] Start semantic mutations from accepted controls: root/point/value, authenticated rows,
  in-range indices, valid-sized sibling digests, terminal values, residuals and premature
  batching/cancellation. Isolate later invariants locally when transcript failure masks them.
  Apply the [test evidence rules](../../.agents/skills/RUST-RULES.md#tests) separately
  to parser, algebra and authentication cases.
- [ ] Verify changed-input fresh/reused equivalence, valid–invalid–valid recovery, tighter
  retained-capacity limits, one initial encoding/tree per commit and no hidden initial clones.
- [ ] Reconcile native events with B2: initial coefficient, each product round, every nonfinal
  `(queries-1)/2^128` alpha batch and beta glue, each queried-level decoding/proximity term,
  and separate direct-root binding. No final batching term; no field-size security conclusion.
- [ ] Review final external and adapter revisions, licenses, source/feature graph, fixture
  hashes and findings. Replace temporary overrides with a real retrievable immutable pin and
  replay mandatory checks from clean source resolution. Preserve the original probe evidence.
- [ ] Record remaining B2 composition/hash/FS and B3 freeze obligations. Only actual approved
  branch/profile records may enable normal runtime APIs; deliver readiness facts to protocol.

Exit: documented B1 technical acceptance with exact evidence scope, or an explicit remaining
acceptance list. Decision-register status remains resolved-by-adoption in either case.

**PCS-5/G — closure and downstream decision package.** Own B1's literal closure matrix
and F2–F5 dossier: requirement evidence, independent final-code review, source/license/lock
identities, retrievable immutable external revision, clean-resolution replay, expected/actual
case counts and proposed documentation reconciliation. T6 supplies C0–C6 command/resource
evidence; CORE-6/F supplies B3 compatibility handoffs; PR2 research supplies the relevant
local/global distinction. Do not require completed global B2 acceptance for a B1-local
assessment, or treat B1 closure as global approval. Spec/AGENTS/Architecture/CHANGELOG changes
belong to later evidence-supported maintenance, with adopted status preserved. Missing
reviewer, pin, source premise or mandatory case leaves technical acceptance incomplete.
Keep the final tested code/contract/fixture identity separate from the later documentation
revision; a documentation-only reconciliation does not require a new large-proof run.

## Validation and evidence to collect during execution

Commands below are future lanes, after packages/features/targets and a usable lockfile exist:

```sh
cargo test -p b-spartan-core --no-default-features --locked
cargo test -p b-spartan-pcs --no-default-features --locked
cargo test -p b-spartan-pcs --no-default-features --features prover --locked
cargo tree -p b-spartan-pcs --no-default-features -e features --locked
cargo tree --duplicates
```

Run the adopted B1 plan's C1–C6 external/component/parser/large-size lanes as their targets
exist. Run the canonical [PR checks](../../.agents/skills/RUST-RULES.md#before-a-pr) and
the separate named `slow_` lanes. Inspect the resolved native graph: a verifier marker
does not disable defaults, and direct-verifier encoder availability must not expose proving.

Attach the shared checklist's [R6 measurements](rust-rules.md#r6--test-behavior-and-measure-every-changed-function)
and [R8 evidence](rust-rules.md#r8--required-checks-and-completion-evidence), including
source/lock hashes, resource limits and observed memory. Owner unit tests and external
conformance tests remain distinct from whole-system acceptance. Preserve the original
research evidence throughout implementation and review.

## Remaining decisions and downstream handoff

**OPEN QUESTION:** external distribution location/reviewer and final immutable extension pin;
qualified native layouts; final sampler/byte/event freeze; exact security property and model;
complete source-level theorem premises; and resources for mandatory large acceptance lanes.
Do not choose an easier profile or replace research evidence to make these disappear.

Deliver to core: exact field/transcript/budget interface requirements and representation vectors.
Deliver to protocol: checked root/claim/opening boundary, approved-status information, retained
state lifecycle, bounded decoder and error mapping. Deliver to testing: public component
fixtures and traceable case inventory. Deliver to benches: reviewed ownership counters and
measurement boundaries, without exposing native internals or introducing test dependencies.
