# Phase 3 draft — protocol crate, facade, CLI and examples

Status: implementation plan only, prepared 2026-11-18. No milestone below is complete.
The requested filename `protcol-3.md` is preserved; the crate directory is `crates/protocol`.
The current repository contains a dependency-free starter binary, not this workspace.

Research integration: 2026-11-18. See the [integration report](
../reports/b1-b2-b3-implementation-integration.md) for primary-source findings, the complete
adopted requirement matrix and artifact handoffs. No implementation milestone is completed.

Every task and exit below must satisfy [RUST-RULES.md](../../.agents/skills/RUST-RULES.md)
and the [shared evidence checklist](rust-rules.md), including CLI, examples and tests.
Record compliance and validation evidence per milestone; violations or missing required evidence
block completion. The source rules apply in full, including requirements not repeated here.
This plan neither configures their enforcement nor supplies B1–B3 technical acceptance.

## Basis, sequence and acceptance boundary

Sources: [Spec §§2–4](../Spec.md#2-mathematical-statement-and-conventions),
[Spec §§5–7](../Spec.md#5-ring-switching-and-the-ligerito-pcs-boundary),
[Spec §9](../Spec.md#9-validation-and-batch-scaling-cost-contracts),
[Spec §10.2](../Spec.md#102-blocking-decisions), [Architecture](../../Architecture.md),
[agent rules](../../AGENTS.md), the [B1 follow-up](../plans/b1-spec-unblock-follow-up.md),
[B2 plan](../plans/b2-security-model-unblock-plan.md), and
[B3 plan](../plans/b3-transcript-wire-unblock-plan.md).

ENGINEERING CHOICE: retain the four requested crate workstreams and assign the otherwise
omitted CLI member and root examples here. The [benchmarks workstream](benches-5.md) owns
measurement sources; the [testing workstream](testing-4.md) owns whole-proof suites.
The implementation order is [core foundation in phase 1](core-1.md), then
[PCS integration in phase 2](pcs-2.md), followed by protocol composition here.
Protocol depends on PCS and core, and PCS depends on core. Review PCS requirements during
core design and complete core cross-layer conformance once real PCS/ring adapters exist.
Use CORE-0/CORE-1 for workspace and shared contracts, CORE-2/CORE-3 for fields/layout/claims,
and CORE-4/CORE-5 for transcript and bounded bytes. CORE-6 reconciles cross-layer vectors;
CORE-7 supplies the validated core handoff. CLI completion here extends the staged scaffold
to all five planned members.

Frontend constructors, independent Boolean oracles, resource formulas and component driver
conformance can progress before backend acceptance. Complete proving, accepted proof fixtures
and branch-enabled runtime policy depend on B1–B3 technical acceptance. Their decision-register
status is **resolved through plan adoption**; the required correctness, security and byte
evidence remains pending. A mock backend or public test bypass cannot discharge those gates.

PAPER REQUIREMENT: GF(2^128), the GHASH modulus, 128-bit packing and unique decoding without
grinding, as recorded in Spec §1. ENGINEERING CHOICE: the shared-matrix application/layout,
ordinary sumchecks and sequential orchestration form the selected baseline.
DERIVED CONSEQUENCE: Boolean extraction additionally requires binding and sound ring switching;
checking honest input bits does not establish the malicious-proof property.
OPEN QUESTION: approved security/model limits and interoperable B3 grammar are still missing.
This remains experimental non-zero-knowledge work with no end-to-end 100-bit claim.

## Ownership, modules and dependency reuse

The library package is `b-spartan`, under `crates/protocol`. Its dependencies point to
`b-spartan-core`, `b-spartan-pcs` and the selected P3 primitives. Apply the shared
[structure rules](../../.agents/skills/RUST-RULES.md#structure).
The following is a module plan, not existing API.

| Module | Responsibility and boundary |
| --- | --- |
| `r1cs.rs` | Canonical immutable sparse circuit, validated statement and witness inputs. |
| `params.rs` | Caller policy, application limits and composition of the reviewed security ledger. |
| `sumcheck.rs` | Spartan `RoundProver` states; prefix binding and caller-owned initial claims. |
| `protocol.rs` | Single stage order and all cross-stage initial/terminal checks. |
| `ring_switch.rs` | Complete P3 bit-reduction adapter and exact packed-claim handoff. |
| `proof.rs` | Aggregate owned proof messages and context-derived structural validation. |
| `wire.rs` | Whole-envelope codec; delegate PCS bytes using the same resource budget. |
| `prover.rs` | Proving entry points, compatibility key and reusable protocol/PCS scratch. |

Keep errors beside their contracts and map structured causes at the facade; add no errors
crate, backend framework, native type exports or testing dependencies. The CLI owns only
arguments, I/O and presentation. Benchmarks and examples consume the public facade.
Facade mappings must preserve the shared [error contracts](../../.agents/skills/RUST-RULES.md#errors).

| Classification | Planned use |
| --- | --- |
| Direct reuse | P3 `Poly`, `Point`, `SplitEq`, equality utilities and product sumcheck primitives. |
| Adapter | Generic degree-three/two drivers and the complete P3 bit ring-switch reduction. |
| New application code | Boolean frontend, Spartan summands, policy, stage checks, workspace and codecs. |
| External extension | Arbitrary-point native opening and retained state, delivered through PCS. |
| Inactive alternative | P3-only PCS, BaseFold, WHIR and prime-field R1CS replacement engines. |
| Deferred utility | Optional security-report helpers, advanced equality optimizations and parallelism. |

Keep all P3 dependencies at `f09676cc247dca9ab257314ed89ae9284540a03f` from
`https://github.com/cyberbono3/Plonky3`, defaults disabled, inherited from root pins and
declared only by the owner that uses them. [S1-D12](../reports/paste-remediation/adoption.md)
supersedes the earlier normative pin `0d803737b681774186cd283b1fd2d8e493655c82`, which
remains the upstream parent and historical research identity. Only the root manifest's
`paste` dependency changes to exact `pastey 0.2.3` under the same alias; preserve original
evidence pins and hashes. Native dependencies
remain behind PCS. The reviewed external extension revision is an acceptance input, not a
placeholder to invent. Arkworks codecs and Spongefish readers remain unselected candidates.

## Proposed facade contracts

Names below follow Spec §4.1 and remain reviewable API sketches. Expose only used contracts.

| Contract | Required behavior |
| --- | --- |
| `Circuit` | Validate and normalize construction inputs; own one immutable A/B/C set and identity. |
| `Statement<'a>` | Borrow the expected circuit; validate ordered public bits and batch identity. |
| `WitnessBatch<'a>` | Borrow checked Boolean witness input without changing statement authority. |
| `VerifierPolicy` | Carry allowed version/profile, approved model/minimum and current limits. |
| `Proof` | Own messages with private representation; typed input receives full semantic preflight. |
| `verify(statement, policy, proof)` | Verify without a witness or full private-table allocation. |
| `verify_bytes(statement, policy, bytes)` | Bounded canonical decoding followed by the same checks. |
| `prove(statement, witness, policy)` | Under `prover`, create scratch and delegate to workspace proving. |
| `ProverWorkspace::new(statement, policy)` | Validate compatibility and allocation limits. |
| `prove_with_workspace(statement, witness, policy, workspace)` | Recheck compatibility and limits. |

Apply the shared [type contracts](../../.agents/skills/RUST-RULES.md#types) to facade inputs
and proof representations. Typed proof construction must not bypass domain validation.
No proof echo selects a circuit, weaker profile, security minimum or larger allocation cap.

## Milestones

### PR0 — Confirm dependency and feature handoffs

Owner: protocol maintainer with core and PCS owners. Entry: shared workspace scaffold and
provisional field/layout/claim/transcript/budget contracts; no approved backend is assumed.

- [ ] Establish `protocol -> pcs -> core` and `protocol -> core`; keep default features empty.
  Gate prover modules, entry points and workspace types on `prover`, forwarding PCS proving.
- [ ] Apply the [workspace lint policy](../../.agents/skills/RUST-RULES.md#lints) to protocol
  and CLI; record inheritance and coverage for every target, including examples and tests.
- [ ] Inspect the pinned selected APIs under the shared structure rules before implementing
  adapters. Record expected claims, interpolation nodes, message counts and assertion hazards.
- [ ] Agree core/PCS handoffs for trusted shape, borrowed transcript, approved parameters,
  opaque root/opening/state and one aggregate resource budget. Keep B3 proposals marked draft.
- [ ] Build a requirement-to-owner matrix for stage ordering, errors, evidence and limits.

Exit: boundaries compile once their dependencies exist; isolated feature graphs show no CLI
or testing back-edge. Compilation establishes API fit only, not protocol correctness.

### PR1 — Canonical Boolean circuit and statement frontend

Owner: protocol/frontend maintainer. Entry: core checked shape/bit/layout contracts.

- [ ] Store shared A/B/C with contiguous row offsets and indices. Constructor input duplicates
  cancel by parity; remove zero entries and sort each row. Canonical decoding instead rejects
  duplicate, unsorted and explicit-zero encodings. Reject invalid indices and non-bit values.
- [ ] Validate `m>=1`, `b>=1`, public/private lengths and checked `1+l+v`, public bit counts,
  nonzero counts and all allocation limits before constructing padded data.
- [ ] Use core-derived `B`, `M`, `H`, `N`, `P`, `d_t`, `d_x`, `d_y` and `n_p`. Map constant/public
  wires into the first H columns and private wires into the second H. Keep one matrix set.
- [ ] Bind circuit identity to versioned `m,l,v`, A/B/C row lengths and normalized indices,
  then layout/basis IDs. Bind ordered public inputs and batch identity separately.
- [ ] Test AND/XOR truth tables, `(x+y)*1=0` at `(1,1)`, parity cancellation, constant mapping,
  non-power-of-two padding, singleton/multiple batches and `l=0`/`v=0`. Reject empty inputs.

Exit: direct Boolean and independent dense oracles agree with sparse evaluation and identity
canonicalization. Shape validity does not enable an unapproved PCS branch. Honest zero padding
is initialized; no claim is made that unconstrained private padding is proved zero.

### PR2 — Caller policy and context preflight

Owner: protocol/policy maintainer with B2 and B3 reviewers. Implementation entry: PR1 and
PCS profile contracts. The research track below starts from pinned sources and the expected
mathematical protocol, before PR1, a workspace or approved profiles exist. Its owner is the
protocol security researcher; core/PCS contribute contracts without taking global proof ownership.

#### PR2-R0 — Security experiment and primary-source applicability

- [ ] Produce B2 `scope-model.md`, `sources.json` and `theorem-obligations.md`
  covering the exact claimed property, classical model, candidate dimensions, budgets,
  Boolean interpretation and each theorem's hypotheses/revision. Start with current Spec
  and PCS-0/S; unavailable exact ring revisions remain named source gates.
- [ ] Separate the local BinarySpartan PDF, Ligerito reduction, ring construction and
  proposed Fiat–Shamir theorem. Neither similar terminology nor field size establishes
  applicability; document source sign/constants discrepancies without silently repairing them.
  Include Diamond–Gruen's RS/interleaving/tensor theorems as an additional primary source,
  preserving their code/metric/distance hypotheses; they do not replace the pinned ring paper.

Exit: an independent source reviewer can identify every supported hypothesis and missing lemma.
Consumers: PR2-R1/R3, PCS-2/I local premise review and CORE-1/H candidate contracts.

#### PR2-R1 — Candidate fixing and adaptive composition

- [ ] Using PR2-R0 and B1's provisional recurrence, write `algebraic-composition.md`.
  Establish a fixed candidate before dependent challenges, or a proved adaptive alternative;
  account for extraction/reduction failures and the packed table's Boolean interpretation.
- [ ] Prove the causal composition of residual evaluation, outer sumcheck, terminal triple,
  rho, inner sumcheck, witness claim, ring and original-root opening, including direct/scalar,
  zero rounds and zero factors. Separate B1-local root/encoder premises from global premises.

Exit: reviewed arguments or precise missing hypotheses; tests are conformance evidence only.
Consumers: PR2-R2/R5. Do not wait for full B1 closure to analyze the candidate contract.

#### PR2-R2 — Exact executed-event ledger

- [ ] Join PCS-1/L counts and CORE-4/E events into B2 `events.json` and `event-ledger.csv`.
  Tag each term with branch, source call, degree, conditioning history and theorem premise.
  Keep residual `D/F`, outer `3D/F`, rho `2/F`, inner `2*d_y/F`, and ring
  `(2*n_p+7)/F` separate, with `F=2^128`; retain both small-branch queried levels.
- [ ] Count every initial coefficient/product round, nonfinal powers-of-alpha batch/beta
  glue and queried-level consistency/proximity test once. Direct root binding has its own
  argument and no invented randomized PCS terms. Reconcile 361 versus 521 from actual events.

Exit: independent event-to-formula review; conditional terms remain conditional.
Consumers: PR2-R3/R4/R5, PCS-5/G and future runtime policy checks.

#### PR2-R3 — Hash domains and concrete Fiat–Shamir budgets

- [ ] From PR2-R0/R1/R2 and B3's candidate byte registry, produce `hash-fs-composition.md`.
  Analyze actual SHA256 row prehash, BLAKE3 leaf/node maps and Keccak circuit/FS domains
  separately. Specify budgets, proof attempts/restarts, buffering, challenge extraction,
  abort semantics and concrete transformation losses under the selected classical model.
- [ ] Check the proposed theorem's round-by-round/extraction hypotheses for this exact
  composition. A FRI-specific theorem or polynomial loss is not automatically a concrete
  guarantee for native Ligerito plus Spartan/ring. Keep unsupported reductions explicit.
  In particular, the inspected FRI corollary requires a nontrivial power-of-two multiplicative
  subgroup, unavailable in this binary field; use an applicable reduction, not that formula.

Exit: independently reviewed applicability and budgets, or a precise model/proof gap.
Consumers: PCS-3/A sampler contract, PR2-R4/R5. Sampler abort is a completeness/resource
event, not automatically a false-acceptance term; deterministic transcript draws gain no jitter.

#### PR2-R4 — Coupled-shape accounting and independent replay

- [ ] Produce B2's scalar calculator, inputs, outputs and replay instructions from
  PCS-1/L, PR2-R2 and reviewed PR2-R3 premises. Sweep all 29 candidate n_p geometries and
  coupled `d_t,d_h,d_x` constraints; proposed caps such as `D<=64` remain unapproved inputs.
- [ ] Use exact rational arithmetic where possible and controlled rounding otherwise.
  Compare in probability space, publish intermediate terms and separate conditional totals
  from complete-model bounds. Independently reconstruct formulas and include negatives:
  omitted residual/rho, omitted small level, extra final glue/direct coefficient and rounding.

Exit: a reproducible bound assessment or a named shape/budget not certified by it. A loose
upper bound above target is not an attack or proof of impossibility. No witnesses are needed.
Consumers: PR2-R5 and the independent T1 accounting oracle; preserve mandatory native tests.

#### PR2-R5 — Final review and admission handoff

- [ ] After R0–R4, reconcile proof/ledger/model against the final reviewed external revision
  and relevant B3 bytes/vectors. Do not require unrelated facade completion. Produce B2
  `closure-review.md`, C1–C9 evidence status and a proposed Spec/documentation patch.
- [ ] Review source/candidate proofs, hash/FS model and arithmetic independently. Record
  artifact hashes, findings and exact property/dimension/budget scope. Distinguish closure-ready,
  conditional progress, target not certified and established infeasibility with evidence.

Exit: PR2 implementation receives a reviewed admission decision or continues to reject;
documentation adoption never supplies missing mathematics. B2 M8 documentation maintenance
follows an evidence-supported decision and preserves B1/B3 restrictions. All R0–R5 are pending.

#### PR2 implementation and validation

- [ ] Derive geometry, round counts, circuit digest and context exclusively from caller-owned
  inputs. Validate proof/header echoes against them and reject unsupported IDs before native calls.
- [ ] Compose the reviewed PCS profile with application dimensions and byte/allocation/work
  limits. Check public-input processing, nonzeros, padded tables, transcript buffering and
  retained workspace capacity. No native autosizing or proof-selected security downgrade.
- [ ] Apply the shared error-boundary rules to policy dimensions, offsets, lengths and
  allocations; record the trusted invariants supporting any removed boundary check.
- [ ] Build a ledger keyed to actual events: residual `D/2^128`, outer `3D/2^128`, rho `2/2^128`,
  inner `2*d_y/2^128`, ring `(2*n_p+7)/2^128`, plus the reviewed branch-specific PCS events.
  Keep direct root binding separate from recursive random checks. Count each event once.
- [ ] Require B2 evidence for candidate fixing, adaptive composition, dimensions, claimed
  property and distinct SHA256/BLAKE3/Keccak/Fiat–Shamir budgets before runtime admission.

Exit: invalid, absent and unapproved configurations fail closed. Conditional arithmetic and
128-bit challenges cannot authorize a profile. Numeric policy choices remain explicit review
inputs; do not silently adopt a proposed `D` cap or reduce the selected candidate range.

### PR3 — Spartan driver adapters and terminal identities

Owner: protocol/algebra maintainer. Entry: PR1, core field/transcript contracts and pinned P3.
Component conformance may proceed before full runtime approval, with that scope recorded.

- [ ] Compute `a(t,x)`, `b(t,x)` and `c(t,x)` from shared matrices and padded assignments.
  Implement the outer summand `eq(tau,(t,x))*(a*b+c)` with prefix order batch then row.
  Its expected initial sum is zero and it has exactly `D=d_t+d_x` degree-three rounds.
- [ ] Absorb `(a_star,b_star,c_star)` and check the terminal value against
  `eq(tau,r)*(a_star*b_star+c_star)` before sampling rho.
- [ ] Form `K(y)=A(r_x,y)+rho*B(r_x,y)+rho^2*C(r_x,y)`. Run exactly `d_y` degree-two inner
  rounds for `K(y)*Z(r_t,y)`, with expected sum `a_star+rho*b_star+rho^2*c_star`.
- [ ] At `r_y=(h,u)`, evaluate K directly from the expected sparse matrices and X from ordered
  public inputs. Absorb w and check `K(r_y)*((1-h)*X(r_t,u)+h*w)` against the terminal claim.
- [ ] Validate initial claims, exact degrees/counts, zero grinding witnesses and every
  `g(0)+g(1)=running_sum` identity. Select distinct interpolation nodes in the tower field
  through P3 APIs before GHASH conversion; integer conversion is not interpolation.
- [ ] Test zero outer rounds, zero eq/h/K factors, false initial and terminal claims, wrong
  round shapes and compensating false triples with premature rho. Never divide by these factors.

Exit: independent tiny dense/MLE calculations match prover and verifier stage claims. Private
checks are tested locally so an earlier transcript rejection cannot hide a missing terminal check.

### PR4 — Complete ring handoff and native PCS composition

Owner: protocol/ring maintainer with PCS owner. Execute this milestone in two slices.
The early component slice depends on CORE-2..5, PCS-2/3 and the PCS-4 codec/contract slice;
PCS-4 and PR4 ring integration are co-developed against a reviewed provisional contract.
It does not require PR1/PR3 or a complete R1CS facade. Its real ring-to-PCS
controls and independent consumer fixtures supply B1/B3 evidence. The later full composition
slice depends on PR3, B1–B3 technical acceptance and an approved runtime branch/profile.
Early controls supply a prescribed witness claim after fixing its commitment; the full
composition additionally derives that claim from the Spartan stages below.

- [ ] Pack witness bits LSB-first into tower-basis T, preserving MSB point order. Commit once
  before tau and retain the original root and opaque commitment state for opening.
- [ ] Pass exactly `W(r_t,u)=w` into the pinned complete `BitRingSwitch` path. Bind the original
  root and incoming point/value, then the full tensor before seven tensor-batching challenges.
  Verify tensor consistency, the degree-two product sumcheck and its terminal factor.
- [ ] Consume exactly the returned MSB-order `T(z)=t`; PCS alone reverses coordinates at its
  native LSB-fold boundary. Open against the original root using retained state and the same
  borrowed transcript. Do not repack partial evaluations or recommit to another table.
- [ ] Exercise scalar `P=1`, zero ring rounds and zero/one coordinates. The outgoing opening
  remains mandatory. Direct reveal adds no PCS random queries or recursive sumchecks.
- [ ] Test root/point/value handoff and branch boundaries `n_p=8/9`, `16/17`. Until a branch
  is approved, its facade tests are rejection-only and positive cases remain outstanding.

Early component exit: real ring-to-PCS paths and handoff/tensor/terminal controls pass under
the reviewed component contract, with no claim of approved facade behavior. Full composition
exit: real native paths accept approved facade controls and reject targeted mutations.
Neither a dummy backend nor separate evaluation/no-claim proofs establishes either exit.
Retain tower T while ring switching needs it; charge conversion.

**PR4/P — pinned ring-prefix contract.** Inspect the selected driver's retained Boolean
prefix handling when computing actual product-sumcheck rounds and outgoing point length.
The driver can remove leading 0/1 coordinates from the kept point and restore them in its
returned MSB-order point. Cover empty, partial and complete Boolean prefixes with hand-derived
claims; do not reject these full-field challenges or blindly require n_p product rounds.
This preserves pinned driver behavior rather than introducing deferred skipping. Keep the
conservative ring ledger separate until PR2 research justifies any accounting refinement.

### PR5 — Aggregate proof, canonical bytes and shared transcript

Owner: protocol/codec maintainer with core, PCS and B3 owners. Entry: reviewed provisional B3
schema and the early PR4 component integration. Component traces/vectors feed the final B3 freeze;
they do not require or establish an already approved full facade, avoiding a circular gate.

- [ ] Bind context, original root, outer messages/triple, inner messages/w, ring messages and
  PCS messages in the reviewed order. Every proof starts one fresh core transcript; PCS borrows
  it. Respect driver-owned absorbs and stage prefixes without duplicating messages.
- [ ] Implement the whole envelope around owner-local codecs. Derive exact or bounded counts
  from trusted shape and charge one shared budget before reads, reservations and native work.
  Apply the shared type and compatibility contracts to the envelope and owner codecs.
- [ ] Preserve outer tower fields as 16 little-endian bytes, digests as 32 raw bytes and
  fixed-width little-endian integers. Distinguish P3 typed big-endian fields, challenger
  observations and native memory bytes. Execute the driver schedule after decoding fields.
- [ ] Apply the same shape/semantic/resource preflight to typed proofs and bytes. Bound
  provisional authentication paths before allocation, then require exact derived-query
  consumption when challenges become available. Reject missing/extra siblings and trailing bytes.
- [ ] Replay hand-derived B3 vectors for context, root, stage handoffs, zero rounds and all
  admitted branches. Mutate context, stage order and transcript restarts independently.

Exit: typed and byte verification agree; canonical roundtrips, bounded malformed input and
cross-layer vectors pass. Draft IDs do not become compatibility claims through serialization.

**PR5/V — full-stage contract and validation dossier.** Protocol owns the envelope parts
of B3 `wire-schema.md`, `limits.md` and `validation-order.md`; CORE-5 supplies shared budgets
and PCS-4 supplies branch counts/authentication grammar. Cover exact reserved/tag/version
rules, derived echoes, buffered transcript memory and early preflight of typed proofs.
With CORE-6 and real PR4 components, provide one continuous context→outer→inner→ring→PCS
trace per selected branch, including PR4/P prefixes. Separate synthetic outer/inner contract
traces from later facade proofs. Independent byte/hash derivation and actual checkpoints
feed CORE-6/F; schema-only agreement or separate component traces cannot replace continuation.

### PR6 — Caller-owned prover workspace and failure lifecycle

Owner: protocol/prover maintainer with PCS ownership reviewer. Entry: PR4–PR5 and reviewed hooks.

- [ ] Make `prove` delegate to `prove_with_workspace`. Record canonical circuit identity,
  original/padded shape, field/layout and full profile in the compatibility key.
- [ ] Revalidate compatibility and current limits, including retained capacity, before use.
  Reject mismatches; allow changed public inputs, batch identity and witness values within shape.
- [ ] Rebind inputs, rerun witness-dependent algebra and initialize scratch every call. Retain
  only eligible capacity and approved immutable precomputations; keep no valid old transcript.
- [ ] Keep live proof/commitment buffers out of scratch. Return only uniquely owned storage
  through reviewed consuming/release hooks; invalidate per-call state on every error.
- [ ] Keep sequential orchestration and separate workspaces, with no global cache or async
  runtime. Apply the shared [concurrency](../../.agents/skills/RUST-RULES.md#concurrency-and-io) and
  [performance](../../.agents/skills/RUST-RULES.md#performance) rules to scratch and transfers.
- [ ] Test fresh versus reused output with changed inputs, valid–invalid–valid calls,
  incompatible circuit/shape/profile and tightened limits. Check allocation reuse separately
  from correctness; account for conversion, native allocations and fallback re-encoding.

Exit: no stale-state acceptance or buffer aliasing; ownership and eligible allocation evidence
is explicit. Concurrent proofs use separate workspaces. No allocation-free/erasure guarantee.

### PR7 — Thin CLI, executable examples and integration handoff

Owner: protocol/CLI maintainer and testing owner. Entry: approved PR4–PR6 facade path.

- [ ] Complete `crates/cli` as `b-spartan-cli`, depending on the facade with `prover`.
  Keep command parsing, file I/O and presentation out of libraries; propagate verification errors.
- [ ] Record CLI/example lint and fallible I/O/cleanup evidence in the shared checklist.
- [ ] Register `../../examples/boolean_batch.rs` and `../../examples/reuse_workspace.rs` in
  protocol with `required-features=["prover"]`; disable automatic benchmark/example discovery.
  Both examples use the facade and verify produced proofs. Choose only approved fixture shapes.
- [ ] Supply the testing owner exact context/schema/pin/fixture requirements. Keep private
  invariant tests with owners; add no helper/native-type exports just for downstream tests.
- [ ] Document experimental disclosure, API/encoding assumptions, supported approved shapes
  and measured limitations. Add an Unreleased entry only for delivered user-visible behavior.

Exit: both examples execute successfully and fail on verification errors; CLI process tests use
an explicitly built executable path. Whole-proof suites and benchmarks remain separate gates.

## Validation and completion evidence

These commands are future checks, not results of this planning change. Run locked lanes only
after the workspace, features, targets and checked-in usable lockfile exist. Use Rust 1.98.1.

```sh
cargo check -p b-spartan --no-default-features --locked
cargo test -p b-spartan --no-default-features --locked
cargo test -p b-spartan --no-default-features --features prover --locked
cargo tree -p b-spartan --no-default-features -e features --locked
cargo tree -p b-spartan-pcs --no-default-features -e features --locked
cargo tree --duplicates
cargo run -p b-spartan --example boolean_batch --no-default-features --features prover --locked
cargo run -p b-spartan --example reuse_workspace --no-default-features --features prover --locked
```

Run isolated verifier-only invocations separately from CLI/workspace builds; additive features
can enable library proving through the CLI without enabling testing's own `prover` feature.
Inspect native prover-feature absence and run nonzero fixture cases; compilation alone is not
isolation or behavior coverage. Supplement runtime evidence with API absence checks if useful.

Run the shared [pre-PR checks](../../.agents/skills/RUST-RULES.md#before-a-pr) and record
the [R6 measurement evidence](rust-rules.md#r6--test-behavior-and-measure-every-changed-function)
for CLI, examples and test helpers as well as library functions. Complete the
[R8 evidence record](rust-rules.md#r8--required-checks-and-completion-evidence), including
protocol target counts and resource limits. Protocol acceptance additionally requires the
[testing plan](testing-4.md), including its separate named `slow_` lane; timing claims
require the [benchmarks plan](benches-5.md).

The unresolved external pin, B2 property/model/dimension approval and B3 byte/profile freeze
must each have evidence and an owner. PR2-R0–R5 schedule security research producers as well
as their consumers; their tasks remain unexecuted. Stock indexed-claim probes do not establish
a composed Boolean R1CS implementation.
