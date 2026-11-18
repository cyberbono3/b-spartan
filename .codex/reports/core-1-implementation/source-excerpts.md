# S1 governing source excerpts

These exact excerpts preserve the S1-relevant portions of ignored research inputs.
The staged plan/workstream retain their original links; for original files not delivered,
use this artifact and `../b3-transcript-wire-evidence/sources.json`. Full source hashes
identify the original documents; excerpt hashes identify the reproduced byte ranges.
Older open/closed wording is superseded by current Spec §10.2 as reproduced below.
This is a source snapshot, not new research evidence or modified acceptance requirements.

## .codex/Spec.md:151–176

Full SHA-256: `5fffd6401fa5b9e1243354f969aad6897c59db098936013d9e8a3af12b570a38`.
Excerpt SHA-256: `b3eb70ee7162db0e82a2222cb066897c966b4da26dac4af2260792e927f3ee35`.

````markdown
### 2.3 Field representation and Booleanity

ENGINEERING CHOICE: public arithmetic/packing/encoding/transcript boundaries use
`p3_binary_field::BinaryField128`. Its 128 GF(2) coordinate vectors form the packing
basis `beta_j`, with `beta_0=1`. Use the pinned `From` isomorphisms to `Ghash128`
inside mixed-representation APIs such as `BitRingSwitch::prove::<Ghash128>`.
`Ghash128` implements the paper's polynomial modulus, but lacks the pinned
`TranscriptField` and `EncodableLevel` implementations needed for an all-GHASH route.
No foreign-trait implementation or new field backend is proposed.

The packed table is `T[q] = sum_{j=0}^{127} beta_j * W[128*q+j]`. Raw tower bits and
raw GHASH polynomial bits name different bases. Conversion is an isomorphism, not
reinterpretation of the same `u128`. This is an explicit representation choice with
future basis/roundtrip tests, not evidence of matching the paper's exact byte layout.
[P3 GHASH conversions][p3-ghash], [packing and reduction][p3-ring].

DERIVED CONSEQUENCE: every committed element of F has a unique 128-bit coordinate
decomposition. With a binding PCS over F and a sound ring-switch reduction in this
basis, the witness extracted from the committed table is Boolean. Prover-side bit
validation alone does not establish Booleanity against a malicious prover.

Use `eq(a,b)=product_i((1-a_i)*(1-b_i)+a_i*b_i)` and the ordinary multilinear
extension of a Boolean table. Minus equals plus in F. Never aggregate row failures
by plain XOR: two nonzero failures could cancel. The randomized test in §3 prevents
that deterministic cancellation.

````

## .codex/Spec.md:637–685

Full SHA-256: `5fffd6401fa5b9e1243354f969aad6897c59db098936013d9e8a3af12b570a38`.
Excerpt SHA-256: `962e2394e4f960f608f9d348250dce86634bc58eb0a61529afa773eaa3fd9369`.

````markdown
### 4.5 Workspace manifest, features, and build profiles

Keep one root `Cargo.lock`, one target directory and the existing root toolchain pin.
The root virtual manifest explicitly uses resolver 3; member dependencies inherit
shared pins with `workspace = true`. Profiles and any upstream patch belong at the
root. This layout is proposed, not applied to the current starter manifest.
[Cargo workspace rules][cargo-workspaces].

```toml
# Proposed root Cargo.toml structure; no crate directories exist yet.
[workspace]
resolver = "3"
members = [
    "crates/core",
    "crates/pcs",
    "crates/protocol",
    "crates/cli",
    "crates/testing",
]
default-members = ["crates/protocol"]

[workspace.package]
edition = "2024"
version = "0.1.0"

[workspace.dependencies]
b-spartan-core = { path = "crates/core", default-features = false }
b-spartan-pcs = { path = "crates/pcs", default-features = false }
b-spartan = { path = "crates/protocol", default-features = false }
# Centralize all actual P3/native pins here as they are selected.
# The audited ligerito 0.8.0 release lacks the required arbitrary-point API.
# Do not invent an extension revision or treat the stock release as complete.

[profile.perf]
inherits = "release"
lto = "thin"
codegen-units = 1
debug = "line-tables-only"
```

Members explicitly inherit `edition.workspace = true` and `version.workspace = true`;
each sets `[package].name` to the §4.1 mapping and declares only dependencies it
actually uses. Preserve Rust 1.98.1 as the tested
toolchain without asserting a newly tested minimum compiler version. A reviewed
Ligerito extension needs a real immutable revision recorded here and in the lockfile,
or an exact future release; the stock 0.8.0 checksum remains audit provenance only.
Use a root `[patch.crates-io]` only when it is the intentional, recorded override.

The virtual root owns no Cargo targets. Register PCS benchmark sources from
````

## .codex/Spec.md:1035–1124

Full SHA-256: `5fffd6401fa5b9e1243354f969aad6897c59db098936013d9e8a3af12b570a38`.
Excerpt SHA-256: `a88a729f5f5826054b4029a6cf5e2ff5dc6d7d2279fc4d34040f9c248256c30d`.

````markdown
## 6. Transcript and proof format

ENGINEERING CHOICE: protocol ID `binary-spartan/research-v1`, explicit layout/basis
and profile IDs; the O2 draft profile is `ligerito-native-gf128-extension-v2`.
This version records the selected small-input schedule change from the earlier v1
draft; it does not freeze the wire grammar, approve a runtime profile or pin an
external implementation. B3 must supply matching vectors before use. All changes to
its schedule or commitment map require a new version. Keccak256 remains
the proposed circuit/Fiat–Shamir hash in `b-spartan-core`; PCS commitments use the
native SHA256/BLAKE3 composition in §5.2. A borrowed transcript adapter carries the
same core state through Ligerito, replacing its standalone transcript initializer.
Choosing the native commitment does not select a second SHA256 Fiat–Shamir transcript.
Application frames use
`u32_le(label_length) || label || u64_le(payload_length) || payload`; integers are
fixed-width little-endian, with checked conversion to `usize`. Separate circuit and
FS domains; bind PCS profile/level/geometry in transcript frames. Native leaf/node
hash inputs remain exactly those of §5.2, without assumed P3 domain-prefix adapters.
Native row hashing uses in-memory field bytes: initially restrict this backend to
validated little-endian `BinaryElem128` layouts and check `u32` row lengths before
entry. Portable canonicalization would require a matching prover/verifier revision
and new commitment vectors, not just a change to outer serialization.

Inactive P3-only alternative: a separately reviewed profile could use normalized
Cantor encoding, independent row coefficients and tagged Keccak MMCS with
`DomainHash`, `SerializingHasher`, `CompressionFunctionFromHasher` and zero cap height.
Those adapters and their untested domain prefixes do not belong to the selected
native workspace backend. Its transcript, root format and ledger cannot inherit
the native profile ID or be selected by a runtime switch.

`BinaryChallenger` does not expose raw byte observation for these application frames.
ENGINEERING CHOICE: feed each frame through
`<BinaryField128 as TranscriptField>::observe_seed(&mut challenger, &frame)`.
At the pinned revision this adds a length in one padded 16-byte field, then padded
16-byte chunks; it is not literal raw-frame absorption. Field messages and digest
observations retain their native pinned absorption paths. Include this additional
seed encoding in the B3 transcript vectors.

Top-level order and labels:

| Order | Absorb before sampling | Next challenges / check |
| --- | --- | --- |
| 0 | `context`: protocol/layout/basis, complete profile, canonical circuit digest, original and padded dimensions, batch identity, ordered public inputs | Validate policy and geometry before any proof-dependent allocation. |
| 1 | `witness/root` | `outer/tau`: D full-field values. |
| 2 | `outer`: pinned generic-degree shape, expected sum zero, each round polynomial | Per-round full-field challenges; terminal r in §2 order. |
| 3 | `outer/abc`: three claimed values | Check terminal identity, then `inner/rho`. |
| 4 | `inner`: pinned shape, computed expected sum, each round polynomial | `d_y` full-field challenges. |
| 5 | `witness/eval`: w; bind the derived point through the stage context | Check public/private terminal identity. |
| 6 | `ring`: original root, incoming point/value, then pinned ring-switch message schedule | Tensor batching and product-sumcheck challenges; check outgoing point/value. |
| 7 | `pcs/start`: original root, derived point/value, complete geometry | Independent initial claim coefficient, then initial evaluation product sumcheck. |
| 8 | `pcs/level/i`: round messages, next root or complete terminal table | Previous-level row indices; authenticate rows. |
| 9 | Nonfinal `pcs/claims/i`: root-bound row claims; after alpha, absorb their combined value | Powers-of-alpha row batch; fresh beta glues it to the restricted residual, then the next partial sumcheck. |
| 10 | Remaining final-row checks and terminal residual identity | Accept only on success and end of input. |

P3 generic sumcheck binds its shape and initial claim itself. Do not absorb a second
copy at a different point on one side. Stage prefixes separate otherwise identical
drivers. Use full 128-bit field challenges; zero is permitted. No grinding.
Rows 7–9 summarize native recursive causal dependencies; they are not an instruction to add
duplicate absorbs around the driver's existing calls. Freeze the exact native
call-to-core mapping, labels, field conversion and challenge extraction under B3.
Final rows are checked individually and do not add a fictitious next row batch/glue.
The proposed direct-reveal branch needs separate B3 vectors; it has no PCS challenge
or sumcheck steps and instead reconstructs the original root and checks the exact MLE.

The proposed outer wire encoding stores tower fields in 16 little-endian bytes and
digests in 32 raw bytes. P3 `BinaryChallenger` absorbs/samples field values using
little-endian bytes, but **`TranscriptField::encode/decode` uses big-endian bytes**.
The generic sumcheck driver observes field values; it does not imply that its typed
codec is the outer wire codec. Decode canonical outer bytes to fields, then call the
pinned driver. Never substitute hashing the outer proof byte stream for that schedule.
[Binary challenger][p3-challenger], [typed field codec][p3-transcript].

Proof envelope, in order: version/profile/circuit/batch echoes; witness root; outer
round data and terminal triple; inner round data and witness evaluation; ring tensor,
round data and packed evaluation; PCS level roots/messages/authenticated rows/paths;
terminal table. Points and query indices are derived, not authoritative proof fields.
Any redundant field must equal its derived value. Sumcheck proof initial sums are
checked even if retained for dependency compatibility.

All lengths must be exact or capped by a shape-derived upper bound, including total
bytes, batch/public bits, nonzeros, padded tables, tensor dimensions, roots, rounds,
query rows and path depths. Reject unsupported versions, weaker/unapproved profiles,
noncanonical encodings, wrong counts, overflow, truncation and trailing bytes.
Proof allocation must never be driven solely by a serialized vector length.

OPEN QUESTION, tracked by the
[B3 implementation plan](plans/b3-transcript-wire-unblock-plan.md): freeze the
exact native PCS/claim/glue/query grammar, borrowed transcript adapter, native commitment
byte contract and cross-layer test vectors, reconciled with the final B1 extension.
The table above fixes causal order; it does not pretend to be an interoperable final
wire specification. B3's decision-register resolution does not freeze these contracts.
````

## .codex/Spec.md:1555–1616

Full SHA-256: `5fffd6401fa5b9e1243354f969aad6897c59db098936013d9e8a3af12b570a38`.
Excerpt SHA-256: `55dc07f791a17e53846cda83f8579e3246a9556cce540b27cc8b5db789c89e69`.

````markdown
### 10.2 Blocking decisions

ENGINEERING CHOICE, selected by the user on 2026-11-17: adopt **O2 — preserve two
committed levels for small recursive inputs** from the
[decision report](reports/blocking-decisions-deep-research.md). For
`9<=n_p<=16`, use folds `[n_p-8,1]` and a seven-variable terminal table; keep the
direct/scalar branch for `n_p<=8` and the existing recursive schedule for
`17<=n_p<=28` (§7.3). This reduces new driver-branch work while preserving the local
paper's at-most-eight-variable terminal requirement. O1's one-commitment branch and
O3's wider-row schedule are not selected.

This selects the remediation route, not a runtime/security profile or a completed
implementation. **B1, B2 and B3 are resolved in this decision register through plan adoption.**

ENGINEERING CHOICE, requested by the user on 2026-11-17: record B1 as resolved through
adoption of its reviewed [implementation plan](plans/b1-req-finalize.md) and
[closure follow-up plan](plans/b1-spec-unblock-follow-up.md). Follow the parent's
M0–M8 milestones and R1–R7 requirements, with F1–F5 governing evidence assessment and
final documentation reconciliation. Implementation, independent implementation review,
immutable extension pinning and acceptance checks remain unexecuted; their technical
requirements still gate runtime/profile approval. This status decision supersedes the
plans' open/closed terminology only. It does not establish PCS correctness, a delivered
external extension or completed acceptance evidence.

ENGINEERING CHOICE, requested by the user on 2026-11-17: record B2 as resolved through
adoption of its internally reviewed resolution plan. The plan's research, proof and closure
checks remain unexecuted; its technical security requirements still gate runtime/profile
approval. This status decision does not establish a composed security bound.
It supersedes the plan's open/closed terminology only; C1–C9 remain the technical
acceptance checklist.

ENGINEERING CHOICE, requested by the user on 2026-11-17: record B3 as resolved through
adoption of its internally reviewed
[implementation plan](plans/b3-transcript-wire-unblock-plan.md), milestones M0–M8
and technical closure checklist C1–C11. Contract freezing, implementation and acceptance
checks remain unexecuted; their technical requirements still gate runtime/profile approval.
This status decision supersedes the plan's open/closed terminology only. It does not
establish frozen transcript/wire/commitment contracts or completed conformance evidence.

Preserve the external native extension route, GF128 field/basis conventions,
unique decoding without grinding, original-root
binding, native SHA256/BLAKE3 commitment and one borrowed transcript. The new O2
draft profile version in §6 requires reviewed contracts and vectors before use.

| ID | Decision status and affected component | Technical acceptance requirements |
| --- | --- | --- |
| B1 | **Resolved — implementation and closure plans adopted.** Follow the [B1 implementation plan](plans/b1-req-finalize.md), M0–M8 and R1–R7, and the [closure follow-up](plans/b1-spec-unblock-follow-up.md), F1–F5. This is the decision-register status; arbitrary-point correctness, exact encoder/tensor correspondence, retained-state APIs and direct/scalar branch correctness still require implementation and acceptance evidence. Stock indexed claims do not supply the required opening. | Remaining technical acceptance requirements: review complete per-level induction/pseudocode for the unnormalized generator, general equality pairs, initial claim coefficient, powers-of-alpha rows and beta glues. Establish original-root binding for every branch: exact native-root reconstruction and MLE checking for direct/scalar inputs, and both native terminal checks for small two-commitment and larger recursive inputs. Deliver a reviewed external arbitrary-point/retained-state extension with an immutable pin and independent real-path positive/adversarial tests. Plan adoption does not satisfy these checks. |
| B2 | **Resolved — resolution plan adopted.** Follow the [B2 resolution plan](plans/b2-security-model-unblock-plan.md), milestones M0–M8 and closure checklist C1–C9. This is the decision-register status; fixed-candidate binding/extraction, theorem applicability, adaptive composition and concrete hash/FS work remain pending execution. | Remaining technical acceptance requirements: validate O2 against pinned theorem revisions and map every executed event, including separate residual `D/2^128`, rho `2/2^128`, and extra small-input row-query/proximity/batch/glue/round terms. Approve the precise claimed property, supported dimensions and hash/FS assumptions/budgets; justify composition and recompute the bound. No overall 100-bit claim follows from the status change, plan review or conditional arithmetic. |
| B3 | **Resolved — implementation plan adopted.** Follow the [B3 implementation plan](plans/b3-transcript-wire-unblock-plan.md), milestones M0–M8 and technical closure checklist C1–C11. This is the decision-register status; O2's branch grammar, bounded sampler, borrowed transcript mapping, field conversion and native commitment byte contract remain unfrozen. Typed P3, native and outer codecs remain distinct. | Remaining technical acceptance requirements: freeze O2 messages/labels/encodings and profile/version mapping consistently with B1/B2; retain native SHA256/BLAKE3 and the validated little-endian layout guard. Enforce caller-owned statement/policy, trusted shape and aggregate resource limits for both typed and decoded proofs before allocations/native calls. Specify bounded unbiased distinct-query sampling and give hand-derived cross-layer transcript/commitment vectors for every selected branch before readiness. Any hash/domain-map change requires separate profile review. Plan adoption does not satisfy these checks. |

The report supplies supporting derivations and reproducible finite arithmetic, not
closure evidence for these gates. Follow its O2 review milestones: agree scope/model,
review the recurrence and security argument, freeze the B3 contracts, review and pin
the external extension, then assess closure. The selected route does not authorize
full implementation while these conditions remain unmet.

Remaining future semantic and adversarial tests do not count as completed evidence.
The compile gate passed for the selected adjacent primitive types, but it did not
validate a PCS encoding theorem, instantiate the shared native transcript adapter,
or implement Spartan/Ligerito. Arkworks arithmetic/PCS replacements remain unselected;
narrow tested codec candidates remain subject to B3, not an assumed field bridge.

````

## .codex/plans/b1-req-finalize.md:95–140

Full SHA-256: `6fe949af97828cf974fa177e94ae3dd78bf936f796fcd6a707e3821c7e93a501`.
Excerpt SHA-256: `1c9e93c7e17c51627e53578be08db1b927161668735b97ef31412ca574bbcfdc`.

````markdown
until the later CLI migration. Do not pretend it is an implemented CLI.

| Owner | Planned files and implemented responsibility |
| --- | --- |
| `core` / `b-spartan-core` | `src/field.rs`, `layout.rs`, `claim.rs`, `transcript.rs`, `codec.rs`, `error.rs`; checked field/shape/claim, shared transcript and bounded byte primitives. No native dependency or R1CS. |
| `pcs` / `b-spartan-pcs` | `src/params.rs`, `adapter.rs`, `state.rs`, `transcript.rs`, `wire.rs`, `error.rs`; O2 geometry, expected-root opening API, private native state, scratch, borrowed transcript and bounded opening codec. |
| `protocol` / `b-spartan` | `src/ring_switch.rs`, `packed_claim.rs`, `error.rs`; complete pinned P3 bit reduction and exact claim-to-PCS handoff, exposed as a narrowly named component API. No successful placeholder R1CS `prove`/`verify`. |
| `testing` / `b-spartan-tests` | `tests/common/`, `integration.rs`, `negative.rs`, `verifier_fixtures.rs`, `fixtures/`; independent public consumer of all three libraries. No application dependency back on it. |
| Root | Workspace manifest/lock, prescribed lint configuration, `deny.toml`, evidence tooling; no Rust root target. Only explicit root example registrations where needed for fixture maintenance. |

Every library `lib.rs` contains module declarations/re-exports, with private tests at
their invariant owner. Native types remain inside PCS. All new members inherit Rust
rules and disable automatic examples/benches; testing also uses explicit test targets.
Default features are empty. `protocol/prover` forwards `pcs/prover`; testing's `prover`
forwards both and gates integration/generated negatives. No implicit dev-dependency
may enable proving in verifier-only lanes.

Select a new native `direct-verifier` feature for bounded direct reconstruction.
It enables the existing RS encoding/shared commitment helpers without enabling native
prover APIs, randomness or recursive proving. PCS verification enables only native
`std,direct-verifier`; PCS `prover` additionally enables native `prover`. RS presence
is legitimate in direct verification; absence of native proving must be checked separately.
Keep the shared reconstruction helpers private; commit/open and `ProverState` remain
prover-gated even when direct verification is enabled.

Defer CLI, outer/inner Spartan, Boolean R1CS facade, whole-proof codec/E2E, application
examples and performance tuning. Their future Spec lanes remain unexecuted and cannot
be represented by empty targets or relabelled component tests.

## 3. Requirement-to-evidence matrix

All artifacts below are future outputs under `.codex/reports/b1-finalization/` unless
another owner is named. Review means a recorded assessment independent of the author,
not an assumed security audit or an automatically approved agent result.

| ID / B1 obligation | Implementation / milestone | Acceptance oracle and artifact | Reviewer scope |
| --- | --- | --- | --- |
| R1 Exact encoder/tensor and field/order correspondence | Preserve native encoding; core/PCS conversion; M1/M3/M4 | Independent vanishing-product and bitwise-GHASH oracles, unit encodings, matrix folds; `algebra-review.md` and results. | Encoder/basis derivation and final call sites. |
| R2 Complete arbitrary-point recurrence | Native claims, general tensor pairs, integrated driver; M2/M3 | Full-field proofs, initial claim, fold/glue preservation, exceptional challenges; `recurrence-map.md`. | Per-level invariant, source correspondence and both terminal checks. |
| R3 Direct/scalar original-root binding | Native shared reconstruction and PCS dispatch; M3/M4 | Native-map root vectors, direct MLE, wrong root/value/dimension, verifier-only positives. | Injectivity plus actual hash/layout contract, no recursive scalar entry. |
| R4 Small/larger O2 correctness | Trusted profiles/shape checks; M3/M6 | All 29 geometries, real boundary proofs including 24/25/28, isolated terminal failures. | Counts, branch dispatch, authentication and reductions. |
| R5 Retained-state API | Native owned state, PCS scratch; M2/M4/M6 | Precommit-before-point, zero extra initial encodings/clones, valid–invalid–valid recovery and caps. | Ownership, error paths and measured counters. |
| R6 External reviewed extension and immutable pin | External implementation, review and lock; M0/M7 | Exact external/adapter revisions, baseline diff, license/source manifests, clean replay. | Actual final code, dependencies and test evidence. |
| R7 Ring/transcript/codec and B2/B3 prerequisites | Core transcript, native fallible interface, ring adapter, codec; M1/M4/M5 | Exact shared-state handoff, event vectors, bounded sampling, typed/byte mutations. | Component-contract applicability; unresolved system obligations remain explicit. |

## 4. Resolve component contracts before acceptance, without circular gates
````

## .codex/plans/b1-req-finalize.md:163–207

Full SHA-256: `6fe949af97828cf974fa177e94ae3dd78bf936f796fcd6a707e3821c7e93a501`.
Excerpt SHA-256: `d84285ee2055ae865ac8b96afe61a18728b1b9dce8afa3fba7dc19469ef5dc2d`.

````markdown
theorem claim needs the exact primary revision; do not replace it silently. A missing
component lemma/contract stays an open dependency with a falsifiable check. An explicit
conditional algebra result cannot be presented as proving a malicious root is a codeword.

## 5. Ordered milestones and exit gates

Command groups C0–C6 are defined in §6. They are **future commands** after the named
targets and usable lockfiles exist. All milestone checkboxes are currently unchecked.

### M0 — Preserve inputs and establish external development source

Owner: implementation maintainer. Dependencies: none.

- [ ] Snapshot existing tracked/untracked files, source pins and repository status.
  Establish isolated external branch; compare the four native packages with the archive
  hashes and audit generated-vs-original manifests and sibling path dependencies.
- [ ] Record `source-manifest.json`: baseline hashes/revisions, P3 revision, source
  locations, toolchain, temporary override and precise planned source changes. Treat
  new upstream commits as alternatives requiring review, not automatic updates.
- [ ] Locate an independent reviewer and a candidate larger runner; record availability
  honestly. These do not block local implementation, but missing final review/resource
  evidence blocks closure. Identify a durable external revision distribution path.
- [ ] Plan explicit allowlists for first-party commits in this unborn repository;
  preserve unrelated work and keep the native engine outside first-party files.

Validation: C0 identity/archive checks; existing report probe replay is optional baseline
diagnosis, never new arbitrary-point evidence. Exit: reproducible starting sources and
recorded staging strategy, with unresolved reviewer/runner/distribution dependencies named.
M1 and independent oracle preparation may proceed in parallel after source identity is fixed.

### M1 — Review and freeze the B1 component contract for implementation

Owner: protocol designer plus independent mathematical reviewer. Dependencies: M0.

- [ ] Resolve D1–D6 with source/function references and expected observations/checks.
  Write per-branch prover/verifier contracts and a requirement table linking R1–R7.
- [ ] Reconcile `alpha_eval`, exact degree-two messages, residual equality, beta orientation,
  locally recomputed `s`, terminal ordering and the source helpers against the report.
  No division by a zero-capable factor; empty factors represent a scalar.
- [ ] Record the event counters: initial alpha 1, rounds `K`, row batches/glues `L-1`,
  query events `L`; conditional PCS algebra numerator `1+2K+160(L-1)`. Direct has none
  of those random events. Preserve the separate B2 residual/rho/outer/ring/hash/FS terms.
- [ ] Specify exact grammar counts/byte rules, scoped experimental caller policy and
  sampler failure propagation. Draft hand-calculated scalar/direct and traced recursive
  event vectors before relying on implementation-generated fixtures.
````

## .codex/plans/b2-security-model-unblock-plan.md:60–101

Full SHA-256: `40594edbe8a743122f2da09b42c1db9fa37800e38dcbc4d0d518050cc8198c3f`.
Excerpt SHA-256: `eb27c564af5ca36cb7ac6bf2e4ec8f5ddf91786120bc0945f736826cd28c2335`.

````markdown
| Parameter admission | Candidate P<=2^28 and illustrative arithmetic | Coupled dimension limits, resource-policy correspondence and a bound for every admitted shape. |

## 3. Fixed scope and contract dependencies

PAPER REQUIREMENT: GF(2^128), 128 packed witness bits, the 100-bit target, unique
decoding without grinding and terminal polynomials of at most eight variables.
ENGINEERING CHOICE: preserve ordinary sumcheck, sequential orchestration and O2.

| Packed dimension n_p | Selected branch | Required ledger distinction |
| --- | --- | --- |
| 0..8 | Direct reveal; R=P, C=1, M_code=4P; include P=1 explicitly | Exact native-root reconstruction and MLE evaluation; zero randomized PCS events. |
| 9..16 | Two committed levels; folds [n_p-8,1]; domains 1024 and 512; reveal 128 values | Both queried levels, one nonfinal row batch/glue, and both terminal checks. |
| 17..28 | c_i=min(8,n_i-8) until eight variables remain; reveal 256 values | Every actual fold, queried level and nonfinal batch/glue. |

Recursive levels retain rate 1/4 and 160 distinct queries. Preserve the external native
extension, unnormalized encoder, tower/GHASH/native isomorphisms, original-root binding,
native SHA256 row prehash/BLAKE3 tree, qualified little-endian layout and one borrowed
transcript. Keep `ligerito-native-gf128-extension-v2` as a draft identity; any required
contract/version change needs the Spec's explicit decision and matching vectors.
Do not reopen O1/O2/O3, add another backend, reduce the query count, adopt grinding,
or silently reduce the candidate range to obtain a passing bound.

Use concrete artifacts as dependencies instead of requiring another blocker to be
declared closed before any work can begin:

| Owner | Required handoff | Scope boundary |
| --- | --- | --- |
| B1 | Reviewed per-branch recurrence, encoder correspondence, local original-root premises and component contract; final external immutable revision and relevant acceptance evidence | B1 plan D2 retains extension-specific applicability and every local premise needed for original-root soundness. An unsupported local theorem remains a B1 gap. |
| B2 | Source applicability, global candidate/extraction and adaptive composition arguments, hash/FS model and total budgets | Cannot assume a malicious committed oracle is a codeword or use B1's conditional acceptance statement as proof of its own premise. |
| B3 | Versioned security-relevant event/byte registry, field/challenge map, bounded sampler contract and matching vectors | Exact encodings and causal order must match the theorem. Remaining codec/resource tasks are separately tracked; B2 does not declare B3 closed. |

Jointly review a provisional component/event contract first. B1 can implement/test that
scoped contract while B2 proves properties of it and B3 develops vectors. Reconcile the
proof with final revisions and security-relevant contracts before B2 closure; any change
invalidates the affected proof/ledger/vector entries until rereviewed. This permits
progress without asserting circular approvals or authorizing the full application.

## 4. Ordered milestones and acceptance gates

All checkboxes below describe future execution. Owner names indicate roles, not assigned
people or evidence that independent review has already occurred.

````

## .codex/plans/b3-transcript-wire-unblock-plan.md:66–180

Full SHA-256: `92abbf6da9f8f0c7f1a8e25d721871c454cc36b7402438478123fe3d7a8362ec`.
Excerpt SHA-256: `717bbe3103a894cd998345f6b8064f56c4db628e2b9b53b761e50823dd66f885`.

````markdown
at most eight terminal variables and the 100-bit target as an obligation.
ENGINEERING CHOICE: retain ordinary sumcheck, sequential orchestration, the external
native extension, unnormalized encoding and the selected O2 route.

| Packed dimension | Selected branch | Required distinction |
| --- | --- | --- |
| `n_p=0..8` | Direct reveal; `R=P`, `C=1`, `M_code=4P` | Reveal exactly P fields, rebuild original native root and check prescribed MLE. No randomized PCS events. `P=1` has an empty point and four identical encoded symbols. |
| `n_p=9..16` | Two commitments; folds `[n_p-8,1]`; reveal 128 fields | Query domains 1024 and 512; one nonfinal row batch/glue. The 256-element intermediate table stays recursive. |
| `n_p=17..28` | Repeatedly fold `min(8,n_i-8)`; reveal 256 fields | Two commitments through 24; three from 25. Maximum folds `[8,8,4]`. |

Recursive queried levels retain rate 1/4 and 160 sorted distinct queries. Preserve
original-root binding and both terminal checks. Do not reopen O1/O2/O3, select a second
backend, add grinding or reduce the policy to make vectors affordable. Candidate sizes
are not approved runtime support. Protocol ID `binary-spartan/research-v1` and profile
`ligerito-native-gf128-extension-v2` remain draft identities pending the required review.

| Owner | Supplies to B3 | Receives from B3 |
| --- | --- | --- |
| B1 | Reviewed per-branch recurrence, exact native calls, field/encoder correspondence, local original-root premises, external adapter/API and final immutable revision | Provisional then final event/byte/sampler/grammar contracts and vectors for D3–D6 and real component tests. |
| B2 | Required event/model hypotheses, hash/FS budgets and constraints on admissible changes | Registry with exact draw/observation counts, sampler failure semantics, native byte domains and final-revision correspondence for C5/C6/C8. |
| Protocol owner | Caller-owned statement/policy, canonical circuit representation, outer/inner and complete ring stage composition | Whole-envelope and stage contracts, validated-shape/budget interfaces and later integration obligations. |

Use three stages: reviewed provisional contracts; scoped implementation/conformance;
final reconciliation and freeze. B1 component work and B2 analysis consume the same
provisional contract identifier. A changed contract invalidates affected vectors, code
results and proof/ledger entries until rechecked. Neither entire blocker must be marked
closed before its specific handoff can be reviewed.

B3 specifies the whole application envelope and schedule, but its pre-readiness evidence
uses narrowly scoped real primitive/adapter harnesses and independently derived traces.
Synthetic outer/inner messages establish contract behavior only. Real complete ring→PCS
arbitrary-point openings and actual direct/recursive native paths remain required.
The full Boolean-R1CS facade, CLI and end-to-end implementation remain later Spec §§8–9
work; do not use a dummy backend or claim that event replay proves composed correctness.

Record this limited harness scope in M0 alongside B1's existing staged proposal. If an
interpretation of the implementation gate forbids even that component work, identify the
exact conflict and required scope decision before executing it. This plan grants no new
implementation permission and does not silently weaken the gate.

## 4. Ordered milestones and acceptance gates

All checkboxes are future work. Owners are roles, not assigned people or completed reviews.
Future evidence belongs under `.codex/reports/b3-transcript-wire-evidence/`; those files
are not created by this planning task.

### M0 — Establish evidence, scope and ownership

Owner: contract lead with B1/B2 and repository maintainers. Dependencies: none.

- [ ] Snapshot source inputs, file hashes, exact dependencies and existing evidence.
  Record unavailable sources separately; preserve Spec §10.1's revision provenance.
- [ ] Create a requirement matrix covering every B3 clause, component owner, missing
  artifact, B1/B2 handoff, acceptance oracle and status.
- [ ] Record scoped conformance work versus the blocked full application, available
  test targets versus proposed ones, and the platform/resource-policy decisions in §7.
- [ ] Resolve the applicability of the Rust rule requiring jittered retry backoff:
  transcript rejection sampling is a deterministic protocol operation, not an I/O retry.
  Recommend explicitly recording that distinction; never add clock/jitter entropy.
  If that rule is intended to cover sampling literally, report the direct conflict
  with Spec's frozen deterministic stream before implementation, without editing either rule.

Deliverables: `sources.json`, `requirements.md`, `contract-handoff.md`, `decisions.md`.
Exit: every requirement and disputed assumption has an owner; the permitted component
scope is explicit. Unknown platform/limit values remain named decisions, not invented defaults.

### M1 — Specify the full event registry and native adapter interface

Owner: core transcript, protocol composition and external PCS maintainers, with B2 review.
Dependencies: M0 and B1's reviewed candidate recurrence; M2–M4 can refine the draft in parallel.

- [ ] Define `events.json` entries containing event ID, branch/level, owner, exact source
  revision/call, input provenance, operation/label, representation, count formula,
  required prior checks, observation bytes, draw consumption, wire/derived-only status,
  next event and resource charge. Map prover and verifier timing separately.
- [ ] Specify canonical circuit identity and separate circuit/FS domains, exact context
  order and batch/public-input encoding. Normalize raw duplicate matrix entries by parity;
  canonical serialized circuits reject alternate encodings. Bind caller-owned context,
  original/padded dimensions, basis/layout/profile and witness root before tau.
- [ ] Expand every outer/inner driver event, including expected initial sums, exact
  rounds/degrees, terminal claims before rho, witness evaluation and zero-round checks.
  Preserve P3's own shape/initial-claim observations without convenience duplicates.
- [ ] Expand the complete pinned bit reduction, including tensor binding and product
  sumcheck, and bind its exact outgoing point/value to the original PCS root.
- [ ] For recursive PCS, record initial claim coefficient; all round messages/folds;
  next root or entire terminal table before previous-root queries; alpha after indices;
  authenticated rows before verifier alpha; locally derived s absorbed exactly once;
  and fresh beta scaling only new row terms. The prover may materialize rows after alpha
  under the committed-row premise. No extra transmitted s or final batch/glue is allowed.
- [ ] Specify direct/scalar continuation: prescribed context/root/point/value and exact
  revealed table, with no PCS query/coefficient/round draws. Check both root and MLE.
- [ ] Design one exclusive borrowed core transcript across all stages, fresh per proof.
  Inspect native `Transcript`'s `Send + Sync`, generic field methods and infallible query
  interface. Require a safe selected-GF128 conversion contract and fallible query errors
  through the external extension; generic trait bounds do not supply full-width bytes.
  Do not use raw-memory casts, truncate challenges through a u64 constructor, or satisfy
  unsupported methods with panic/no-op implementations. No default native initialization.

Deliverables: `events.json`, `native-call-map.md`, `adapter-contract.md`, provisional
contract identifier and B1/B2 signoff record. Exit: every operation/draw and failure path
has one owner, including zero-round branches; required external API work is explicit.
This freezes no bytes yet: M2–M4 specify them and M6 demonstrates actual replay.

### M2 — Specify and qualify representations and native commitments

Owner: core field/transcript and PCS adapter maintainers; independent byte/oracle reviewer.
Dependencies: M0 and draft M1; inherited B1 field/encoder evidence is an input.

- [ ] Publish a representation matrix for public tower values, GHASH polynomial values,
  native values, outer bytes, P3 typed bytes, transcript observations and hash inputs.
  Use tower→GHASH→native value isomorphisms; reverse point coordinates for native LSB
  folding and leave table indices unchanged. Record empty-point/scalar behavior.
- [ ] Specify application framing exactly as
  `u32_le(label_len)||label||u64_le(payload_len)||payload`, including conversion limits.
  Apply P3 `observe_seed`'s padded length and padded 16-byte chunks; preserve distinct
````

## .codex/reports/b1-b2-b3-implementation-integration.md:550–571

Full SHA-256: `f5db069681bea366a27f93f9e4a15f085ddcaf7786c97fbd458edf942eba8fe0`.
Excerpt SHA-256: `68b31297051c5ed0a7fd7c8c5515d6266cfe9e8a77551f57fee2a88e2599f09a`.

````markdown
generic native-field callbacks and infallible query methods. Its stock distinct-query
implementation clamps the requested count and loops until enough distinct entries exist.
The chosen profile instead requires exactly 160 queries, bounded attempts and a typed
failure propagated through native prove/verify. Stock raw-memory field construction is
not the project's safe GF128 bridge. PCS-2/3 must deliver the fallible selected-field
external interface before B3 real replay; a latch, panic, no-op or truncation is not closure.

**F3.4 — Two candidate query streams remain incompatible.** S3.2 `sample_bits` consumes
eight bytes; a full field sample consumes 16. The adopted B1/B3 candidate uses the latter,
low 32 LE bits and a power-of-two mask, with 4096 total draws proposed. An older candidate
uses eight-byte draws and 128 attempts per next unique index. They can produce different
indices and all subsequent challenges even if both are uniform under an ideal model.
PCS-3 must produce one versioned sampler record plus duplicate/last-draw/exhaustion traces;
B2 must review conditional-success symmetry, completeness and attempts/restarts. No cap
or completeness argument is approved by this research task. Deterministic rejection
sampling is not an I/O retry; adding clock/jitter would alter the protocol. Record that
scope interpretation and report any literal contrary rule interpretation as a conflict.

**F3.5 — Native hash map is confirmed; platform qualification is still a task.** S3.5 hashes
`u32_le(row_len)` followed by element memory bytes with SHA256. S3.6 BLAKE3-hashes the
32-byte digest as a leaf and ordered child digests as a parent, without added tags.
The generic source performs a narrowing cast and memory reads; PCS must validate row
````

## .codex/reports/b1-b2-b3-implementation-integration.md:671–721

Full SHA-256: `f5db069681bea366a27f93f9e4a15f085ddcaf7786c97fbd458edf942eba8fe0`.
Excerpt SHA-256: `06692619b189f33ffc9fa81ac6f6568c3bd17a8e2a709ad1fd6eab1c07a26673`.

````markdown
## 6. Phase packages, artifact ownership and staged handoffs

Artifact names inside B1, B2 and B3 matrices are future outputs in their respective adopted
plan dossiers. They were not created by this documentation task. Same-named files in different
dossiers must identify the shared contract and reference one normative producer; do not fork
incompatible registries. B3 owns the normative event/call registry; B2's events ledger annotates
that registry with security premises and counters, and B1 references its component subset.

| Phase package | Producer and artifact | Prerequisite; independent acceptance | Consumers |
| --- | --- | --- | --- |
| CORE-1/H | Core contract lead; B3 `contract-handoff.md`, candidate ID | Source baseline and PCS/B2 requirements; independent scope/interface review | All component producers |
| CORE-2/R | Core field owner; `representations.md` | Pinned conversion semantics; GHASH/packing oracle and exact bytes | CORE-4, PCS-3, CORE-6 |
| CORE-4/E | Core transcript lead, protocol/PCS contributors; B3 `events.json` | Candidate recurrence and representations; independent call/draw/flush review | PCS-3/A, PR2-R2/R3, all codecs/vectors |
| CORE-5/C | Core codec lead; `codec-comparison.md` | Same candidate schema/corpus/caps; measured bytes/copies/work/feature/build comparison | PCS-4, PR5 implementation selection |
| CORE-6/F | Independent B3 contract reviewer; closure, revision and review records | Actual PCS/PR5 replay, final source IDs; C1–C11 evidence audit | PR2-R5, PCS-5/G, later documentation/profile review |
| PCS-0/S | PCS source/math lead; B1 source/component/algebra records | Exact archives and reviewed scope; independent source/local-premise review | PCS-1/2, CORE-1/H, PR2-R0/R1 |
| PCS-1/L | PCS geometry owner; `geometry.json`, native event slice | Trusted candidate dimensions; independent all-size formula reconstruction | PR2-R2/R4, PCS-4, T6 |
| PCS-2/I | External implementer and math reviewer; recurrence/feature evidence | Reviewed local contract; native-basis/MLE and isolated terminal oracles | PCS-3/4, PR2-R1, T2 |
| PCS-3/A | External API plus PCS adapter owner; sampler/adapter/layout records | Core byte contract and actual native API; full-width/exhaustion/qualification replay | CORE-6, PR2-R3, PCS-4 |
| PCS-4/W | PCS wire owner; native map and branch schema/limits/order | Candidate geometry/API/schema; independent roots, canonical/count/mutation controls | PR5, T5, CORE-6 |
| PCS-5/G | Independent B1 reviewer with PCS/T6; R1–R7/F2–F5 closure package | Final code/pin and mandatory cases; clean replay and distinct code/docs identities | CORE-6/F, PR2-R5, later documentation and profile decisions |
| PR2-R0 | Security research lead; `scope-model.md`, sources/theorem obligations | Pinned mathematical protocol, not PR1; source/experiment quantifier review | R1/R2/R3, B1 local review |
| PR2-R1 | Soundness researcher; `algebraic-composition.md` | Candidate contract and applicable sources; independent candidate/history lemmas | R2/R3/R5 |
| PR2-R2 | Accounting researcher; B2 events annotations and `event-ledger.csv` | B3 candidate event map and PCS counts; event-to-term bijection | R3/R4/R5 |
| PR2-R3 | Security-model researcher; `hash-fs-composition.md` | R0 screening, R1 stronger property and exact calls; applicability/loss/budget review | R4/R5 and sampler contract |
| PR2-R4 | Numerical researcher plus independent checker; scripts/input/output record | Labeled candidate or final premises; independent exact arithmetic and omission negatives | R5 and future policy admission |
| PR2-R5 | Independent security reviewers; C1–C9 dossier/proposed patch | Final relevant B1/B3 IDs and R0–R4; proof/model/numeric review, no full facade prerequisite | PR2 admission and later docs reconciliation |
| PR4/P, PR5/V | Protocol ring/codec owners; prefix cases and full-stage trace/schema | Reviewed provisional components; independent expected checkpoints and actual continuation | CORE-6/F, B1/B3 acceptance |
| T0/S, T1/A, T2/E | Independent consumer/oracle owner; inventory and acceptance results | Source/core/component prerequisites by slice; distinct algebra, parser and authentication oracles | PCS-5/G, CORE-6/F, PR2 calculator review |
| T5/P, T6/G | Fixture maintainer and runner operator; immutable manifests/lane records | Reviewed contract, eligible runners and explicit maintenance; nonzero isolated suites and complete counts | B1/B3 closure and later facade tests |
| benches-5:B0/R, B2/E | Measurement owner; early counters and later performance report | Components for calibration; approved identities for timing; independent ownership/correctness controls | Resource admission and performance evidence |

Sequence and gate distinctions:

1. Source research and experiment/compiler screening can start before workspace code.
2. CORE-0 and minimum CORE-1..5 establish executable contracts. PCS source/recurrence review,
   PR2 research, oracle design and resource planning proceed alongside this foundation.
3. Reviewed provisional contracts permit the scoped external extension, PCS adapters and
   early PR4/PR5/T0 component consumers. CORE-6 final replay does not gate their creation.
4. Final immutable code, actual component vectors and relevant proof/event handoffs are
   reconciled together. B1-local review does not demand global B2 closure first; B2 final
   review needs the relevant final B1/B3 artifacts, not a complete R1CS facade.
5. Only evidence-backed technical acceptance and required profile decisions admit full
   protocol/CLI behavior. Whole-proof fixtures and final benchmarks follow those paths.
   Owner-local tests and resource counters accompany earlier slices.

Any changed contract invalidates affected proof/ledger/vector/code evidence until rechecked.
An unapproved branch remains rejection-only through normal public runtime policy; scoped
component acceptance never introduces a bypass or weakens q=160. Missing review, runner,
pin, source or lemma remains a named gate rather than an inferred approval.

````

## .codex/audits/core-1-paper-audit.md:70–191

Full SHA-256: `37558bf5f414a18f67e77dcc9a60274abc8d96555efcf34eca5363c3dfa75d00`.
Excerpt SHA-256: `e8511af857dff4e5cd9de2f256f1d5c09ee97109e228e6cd2fd9e019aa5186c8`.

````markdown
### G1 — Implementation and behavioral evidence are absent

Classification: **missing evidence**. Decision label: **OPEN QUESTION**.
Affected milestones: CORE-0 through CORE-7. Owner: core/workspace maintainers,
with protocol/PCS owners for their consumers. Severity: not defect-scored;
blocks implementation-conformance and core-completion claims.

Evidence: `Cargo.toml:1–6`, `src/main.rs:1–3`,
`core-1.md:3–5,82–113,261–284,295–297`. The plan promises checked fields, shapes,
claims, shared transcripts, budgets, and independent owner tests. The inspected
application contains `main` printing a greeting and none of those contracts.
`cargo test --all-features` freshly ran **0 passed, 0 failed, 0 ignored** tests.

Impact: there is no callable core boundary against which to test malformed inputs,
arithmetic compatibility, scalar claims, transcript continuation, or allocation caps.
Successful compilation cannot demonstrate any of them. This is one consolidated
implementation gap, not a separate defect for every unchecked milestone.

Minimal next action: execute the already specified, reviewed component scope and
CORE-0/1 plus needed CORE-2–5 slices; preserve the later real-adapter CORE-6/7 gates.
Acceptance requires nonzero owner tests using independent GHASH arithmetic,
hand-derived layout/framing cases, accepted controls and structured negative results.
For example, the scalar packed claim must accept an empty point and reject an
incorrect dimension through the real validated type. No such acceptance was tested here.

Paper basis: p.1 §1, p.3 Figure 1 and p.5 §3 describe an implemented composition;
they provide no evidence that this separate repository implements it.

### G2 — B3 contracts and cross-layer vectors remain provisional

Classification: **cross-component handoff gap / missing evidence**.
Decision label: **OPEN QUESTION**. Affected milestones: CORE-1, CORE-4–7.
Owners: core transcript/codec, PCS adapter, protocol sequencing and B3 reviewers.
Severity: not defect-scored; blocks compatibility and final core acceptance.

Evidence: `core-1.md:127–136,190–208,219–231,238–255,288–290`;
`Spec.md:1035–1124`; and
[B3 plan](../plans/b3-transcript-wire-unblock-plan.md), lines 88–104 and 205–248.
The draft correctly states framing and field encodings but does not freeze the
complete event registry, native call mapping, sampler bytes/cap, final grammar,
numeric budgets, qualified native layout, or utility selection. Real cross-layer
vectors are future work. This is explicitly acknowledged, not an accidental omission.

Concrete compatibility risk: pinned P3 full-field sampling consumes 16 bytes, whereas
its `sample_bits` path consumes eight. Two adapters choosing these different paths
for a row candidate can advance the shared transcript differently even if the
candidate indices happen to agree. B3 explicitly records competing historical
proposals; CORE-4 correctly avoids declaring the 4096-draw candidate frozen.

Minimal next action: complete the existing interface/event/sampler handoffs with a
reviewed provisional contract identifier, then ratify against final source revisions.
Acceptance requires independently derived bytes and extraction checkpoints through
actual P3 drivers and real ring→PCS paths for scalar, other direct, small recursive,
and larger recursive branches. Direct PCS paths must introduce no PCS random draws;
ring challenges and other stages still retain their own obligations. Rejection,
duplicate-draw and cap-exhaustion traces must share the same fallible state contract.

The local paper does not specify these byte-level choices. Its p.1 §1 composition
and p.5 §3 implementation are supporting context, not a transcript compatibility oracle.

### G3 — Native correctness and composed security acceptance remain pending

Classification: **cross-component handoff gap / missing evidence**.
Decision label: **OPEN QUESTION**. Affected milestones: CORE-1 and CORE-6/7 handoffs.
Owners: external native extension, PCS and B1/B2 reviewers. Severity: not defect-scored;
blocks runtime/profile approval, not independent preliminary core work.

Evidence: `core-1.md:26–47,74–78,250–255,288–301`;
[PCS plan](../impl/pcs-2.md), lines 32–41 and 69–73;
`Spec.md:1567–1603`. The reviewed inputs supply no delivered immutable extension pin
or completed evidence for arbitrary-point original-root binding, retained-state APIs,
applicable fixed-candidate arguments, adaptive composition, or the full algebra/hash/FS
ledger. Stock indexed claims and inherited utility/native-dependency probes do not
discharge these obligations.

Impact: core types and transcript consistency cannot establish that a malicious
opening is bound to the original root or that the chosen composition meets a stated
security target. The paper's reported 100-bit bound and coefficient range on p.5 §3
cannot be transferred to this extension and its new branch/byte contracts.

Minimal next action: follow the adopted B1 and B2 execution/acceptance plans without
moving native implementation or security-policy ownership into core. B1 acceptance
needs a reviewed external pin and real direct/recursive positive and adversarial paths,
including independent exercise of both recursive terminal checks. B2 must justify the
precise property, hypotheses, dimensions, executed events and separate hash/FS budgets.
CORE-6/7 must consume matching reviewed evidence and preserve outstanding system gates.

No B1/B2/B3 decision is reopened: all three remain resolved by plan adoption, with
technical acceptance pending. No production, knowledge-soundness, quantum-security,
or end-to-end 100-bit conclusion is established by this audit.

### G4 — Validation enforcement is not configured

Classification: **missing evidence / validation configuration**.
Decision label: **ENGINEERING CHOICE with pending implementation**.
Affected milestones: CORE-0 and CORE-7. Owner: workspace/tooling maintainer.
Severity: not defect-scored; blocks the applicable R0–R8 completion requirements.

Evidence: `Cargo.toml:1–6`; `core-1.md:103–110,261–283`;
[Rust rules](../../.agents/skills/RUST-RULES.md), Lints, Complexity and Before a PR;
[enforcement checklist](../impl/rust-rules.md), R1, R6 and R8. The manifest has no
workspace lint tables or member inheritance. Repository inventory found no dependency
policy, CI, coverage or cognitive-complexity configuration for the application.

Fresh Clippy success uses the starter's configured/default lints. It cannot establish
the intended policy: `src/main.rs:2` prints to stdout, while the prescribed future
policy denies `clippy::print_stdout`. No source or command-line policy was weakened
to produce the passing run; the prescribed policy simply is not installed yet.

`cargo-deny` was initially absent; the first check failed before analyzing dependencies.
After isolated installation, `cargo deny check` returned exit 4: the default license
check rejects the package because `Cargo.toml` supplies no license metadata. The tool
also warns that no configuration exists. This is a freshly observed validation failure,
not an inferred dependency vulnerability.

`cargo-llvm-cov 0.6.8` is present, but no function-level measurement was executed and
no cognitive-complexity tool was found among the searched executable names.

Minimal next action: resolve package license metadata under the intended project
licensing policy, then complete CORE-0's tooling/policy tasks and lint inheritance
in each eventual member. No license or exception was invented during this review.
Acceptance requires actual feature/target coverage, a reviewed dependency policy, independent verifier-only lanes and the
````

## .codex/impl/pcs-2.md:22–79

Full SHA-256: `3f71169fbe7ae1eccee4b5f88480e21932ba7593cfde9320164ba575368aa2e1`.
Excerpt SHA-256: `6fd0b969b01edac27578deadc30787bc006e8eb491c4a026464b36593a94f368`.

````markdown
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

All P3 dependencies retain revision `0d803737b681774186cd283b1fd2d8e493655c82` with defaults
disabled. The audited native baseline is `ligerito 0.8.0`, with binary-fields 0.7.2,
reed-solomon 0.7.0 and merkle 0.7.1. Stock indexed claims do not satisfy this API.
The extension's immutable revision is **missing**; neither a placeholder revision nor a
local path override is a reproducible pin. Recheck source/archive identities before edits.

## Intended first-party files and boundaries
````

## .codex/impl/protcol-3.md:20–80

Full SHA-256: `3714699b6a5cedcdcece1b18169b5bcc0db275a65cf551f56edac62d237456fe`.
Excerpt SHA-256: `d3688760405279624fe599edd195f14402da592518133359a2edb5cf6789f3da`.

````markdown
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
````

## .codex/impl/testing-4.md:12–69

Full SHA-256: `9febe1175b5dd8ce5f9af00b3c0e8c071550ca8f38de3b1d597fcbbf195190d2`.
Excerpt SHA-256: `4f0a119defd309eff8016ac9afd89130bd2dac641aa7ffc219a2c507da1bbfe3`.

````markdown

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

````

## .codex/impl/benches-5.md:19–79

Full SHA-256: `537d89023a06c0feefe6fac75c7fba9f4b045168c7096acad2ba14478aef99d2`.
Excerpt SHA-256: `8e5716f9d77ef3115949810230a7e88c9d7ba53892edebfc2bb7dc2283a20ff2`.

````markdown

## Role in the proposed division

**ENGINEERING CHOICE:** this is a fifth validation workstream, not a fifth library
crate. Prepare measurement boundaries during [core](core-1.md), [PCS](pcs-2.md) and
[protocol](protcol-3.md) development; execute real performance comparisons after their
correctness gates and [testing](testing-4.md) controls pass. Delaying every measurement
until the end would hide repeated native encoding and unnecessary retained buffers.

Requirements come from [Spec §§4.5, 8 and 9.2](../Spec.md),
[Architecture §§9–11](../../Architecture.md), [AGENTS.md](../../AGENTS.md), and the
completed documentation decision in [add-pcs-local-benches.md](../plans/add-pcs-local-benches.md).
The latter changed guidance only; it did not implement benchmarks.

**OPEN QUESTION / acceptance gate:** B1–B3 are resolved through plan adoption, but
technical acceptance and runtime/profile approval remain pending. Benchmark accepted
real paths only after the relevant extension/profile is approved. Before then, label
owner-local utility or rejection-path measurements narrowly; they cannot stand in for
commit/open/prove/verify results. Never weaken security policy to make a fixture small.

## B0 — Define targets, ownership and measurement contract

Dependency: workspace bootstrap and usable owner APIs. The runner and case/report code
are **new application code**; exercise selected algorithms through their public adapters.
Choose and pin any development-only measurement tool explicitly; no runner library is
selected merely by this plan.

| Future target | Owner and manifest registration |
| --- | --- |
| `crates/pcs/benches/pcs.rs` | `crates/pcs/Cargo.toml`: name `pcs`, path `benches/pcs.rs`. |
| `benches/protocol.rs` | `crates/protocol/Cargo.toml`: name `protocol`, path `../../benches/protocol.rs`. |
| `examples/boolean_batch.rs` | Protocol example path `../../examples/boolean_batch.rs`. |
| `examples/reuse_workspace.rs` | Protocol example path `../../examples/reuse_workspace.rs`. |

- [ ] Register both benchmarks with `harness = false` and `required-features = ["prover"]`.
  Use a stable-Rust runner. Prover examples also require `prover`.
- [ ] Disable automatic benchmark/example discovery in every workspace member. Keep root
  folders target-only, without their own manifests; the virtual root owns no targets.
- [ ] Keep runner dependencies in each owner's dev-dependencies without implicit proving.
  No benchmark/example may depend on `b-spartan-tests`, including indirectly for helpers.
- [ ] Apply the [workspace lint policy](../../.agents/skills/RUST-RULES.md#lints) and
  record each owning member's inheritance and coverage of runners, helpers and examples.
- [ ] PCS cases use the public PCS API; protocol cases/examples use the facade. Do not add
  public native types, unsafe allocation hooks, generic backend plugins or hidden-state
  bypasses to measure internals. Use owner-local safe counters or suitable external tools.
- [ ] Define a typed report recording revision, exact P3/native pins, fixture seed/hash,
  protocol/profile/basis/layout, original/padded dimensions, nonzeros, commands, features,
  hardware/OS, toolchain, thread settings, sample method and measurement boundaries.
- [ ] Apply the shared [type](../../.agents/skills/RUST-RULES.md#types) and
  [structure](../../.agents/skills/RUST-RULES.md#structure) contracts to reports and cases;
  record compatibility decisions for report-format changes.
- [ ] Apply the shared [error contracts](../../.agents/skills/RUST-RULES.md#errors) to
  setup, execution, validation, report I/O and cleanup.

Exit: explicit registrations resolve to the selected paths, isolated verifier builds remain
free of prover-feature leaks, and the report separates measured results from estimates.

**benches-5:B0/R — early resource handoff.** With PCS-2/3 ownership hooks and T6/G,
specify bounded resource calibration, counters and peak/live/retained storage categories
before large acceptance runs. This supports B1 resource admission, not profile approval
or published proof-speed claims. Keep native allocations, tower/native overlap and original
````
