# Changelog

## Unreleased

- Added prover-gated protocol workspace preparation with canonical context checks, retained
  capacity accounting, reusable witness/sumcheck/tower storage and opaque PCS scratch reporting.
  Split reusable reservations from transient prover allowances and charged tower reservation
  work explicitly; callers may need larger current or cumulative limits. Aggregate public
  proving and runtime profile admission remained pending.

- [BREAKING] Added a borrowed core `CapacityRequest` that shares reservation planning with
  witness packing. Added `CodecError::CapacityLimit` for native target-count limits;
  downstream exhaustive error matches must handle the new variant. Existing wire-count
  reservation diagnostics, budget charges and proof encodings remain unchanged.

- Added precharged transcript initialization and admitted aggregate context limits before
  constructing the shared transcript. Aggregate verification now includes seed initialization
  in the caller's byte, allocation and work allowances; proof bytes remained unchanged
  ([#70](https://github.com/cyberbono3/b-spartan/pull/70)).

- Reconciled B1 component readiness guidance with the reviewed local PCS implementation
  and validation, and tracked the user-deferred n25/n28 executions in
  [#69](https://github.com/cyberbono3/b-spartan/issues/69). Full technical acceptance and
  runtime admission remained open. [#68](https://github.com/cyberbono3/b-spartan/pull/68)

- Added bounded, opt-in private PCS and aggregate proof captures for passive-observer
  comparisons, lifecycle recovery evidence, and a separate accepted-fixture measurement test.
  Restored local B1 research navigation with an explicitly qualified replacement index for
  the unavailable historical appendix. Technical acceptance and runtime admission remain pending.

- [BREAKING] Consolidated the BLAKE3, SHA-256 and Keccak application packages into
  `b-spartan-hashes` with separate algorithm modules and private shared infrastructure.
  Replace imports from `b_spartan_blake3`, `b_spartan_sha256` and `b_spartan_keccak` with
  `b_spartan_hashes::{blake3,sha256,keccak}` respectively; each module retains its runner and
  error type. All three modules are available with empty default features; full proving remains gated.
  [#62](https://github.com/cyberbono3/b-spartan/pull/62)

- Added `b-spartan-sha256` with a raw SHA-256 compression circuit, bounded Boolean
  witness generation and an explicit witness-check command runner. Its candidate uses
  30,464 constraints per compression; the paper's 30,376 count remains unreproduced.
  Full proving remains gated on the public facade and an approved runtime profile.
  [#58](https://github.com/cyberbono3/b-spartan/pull/58)

- Added a PCS-owned `ligerito` example with explicit component selection, bounded deterministic
  inputs, timed commit/open/verify phases and exact component proof lengths. Runtime-profile
  admission remains closed.
  [#56](https://github.com/cyberbono3/b-spartan/pull/56)

- Added a root README covering the project design, component workflows, research references,
  and explicit work-in-progress status for application proving, performance, and runtime approval.

- Added `b-spartan-blake3` for the compression circuit, complete Boolean witnesses and
  pinned Plonky3 output oracle, with a bounded witness-check command runner.
  Full proving remains gated on the public facade and an approved runtime profile.
  [#54](https://github.com/cyberbono3/b-spartan/pull/54)

- Added checked aggregate component byte verification through one shared transcript and budget,
  with caller-owned statement and resource limits. Normal runtime/profile admission remains closed.
  [#49](https://github.com/cyberbono3/b-spartan/pull/49)

- [BREAKING] PCS and ring Length/Encode now take an immutable core `TranscriptAllocation`
  captured from the actual completed transcript. Owned component encoding can outlive the
  challenger while preserving current limits and the existing resource checks.

- Added private PR5 component envelope controls and a bounded owner-local Spartan test codec.
  The envelope continues actual sumcheck, ring and PCS drivers with one transcript and shared
  budget. Full facade bytes, independent verifier replay and runtime admission remain pending.

- Added ring-to-PCS consumer controls and independent transcript replay through the existing
  maintenance generator. Private controls cover prefix/scalar cases, branch transitions and
  sampled zero/one challenges. Ring fixture installation, verifier-only ring acceptance,
  full protocol composition and runtime profile admission remain pending.
  [#41](https://github.com/cyberbono3/b-spartan/pull/41)

- Added checked ordinary Spartan outer/inner sumchecks with shared-transcript stage ordering,
  typed claim validation and current resource limits. Verification returns the unresolved
  witness claim for later ring/PCS composition; application admission remains closed.
  [#31](https://github.com/cyberbono3/b-spartan/pull/31)

- Added caller-owned policy preflight, trusted-context comparisons and conditional event
  accounting with explicit resource limits. Application admission remained closed pending
  matching security, PCS and transcript acceptance.
  [#29](https://github.com/cyberbono3/b-spartan/pull/29)

- Added the canonical Boolean circuit frontend, borrowed ordered statements and witnesses,
  bounded candidate circuit bytes and identity, and direct GF(2)/multilinear evaluation.
  PCS admission remained closed; full proof composition remains pending.
  ([#27](https://github.com/cyberbono3/b-spartan/pull/27))

- Added a checked bit-ring component with consuming commitment state, exact native PCS
  handoff, shared-transcript verification and bounded component bytes. Runtime profile
  admission and the full Boolean R1CS protocol remain pending.
  ([#25](https://github.com/cyberbono3/b-spartan/pull/25))
- Added shared budget accounting for reusable vector capacity; PCS reservation failures now
  persist in the caller's budget. ([#24](https://github.com/cyberbono3/b-spartan/pull/24))
- [BREAKING] Added bounded PCS component bytes and a scoped component maintenance interface.
  Commit, open and verify now borrow one caller-owned `CodecBudget`; move former
  `OpeningLimits::cumulative` values to the attempt's budget constructor and supply caller-memory
  accounting and the explicit wire version. Normal application profile admission remains closed.
  ([#24](https://github.com/cyberbono3/b-spartan/pull/24))
- Added consuming native arbitrary-point PCS openings, factored verification, direct root/MLE
  checks and bounded shared-transcript callbacks with component and recovery controls.
  Runtime profiles remain closed; codecs, ring integration and B1–B3 acceptance remain pending.
- Added checked native PCS commitment and retained-state ownership with exclusive scratch reuse,
  explicit native dependency features and independent field/root controls. Runtime profiles
  remained closed; arbitrary-point opening and verification remained pending.
  ([#14](https://github.com/cyberbono3/b-spartan/pull/14))
- Added allocation-free O2 candidate PCS geometry, event counts and explicit resource caps;
  all runtime profiles remained unapproved and rejected by the separate admission check.
  ([#11](https://github.com/cyberbono3/b-spartan/pull/11))
- Added bounded core byte readers/writers and shared cumulative resource budgets with persistent
  failures, checked collection preflight and fallible reservation.
  ([#9](https://github.com/cyberbono3/b-spartan/pull/9))
- Added a provisional shared P3/Keccak transcript with checked message framing and independent
  byte/extraction and typed-driver contract tests.
  ([#7](https://github.com/cyberbono3/b-spartan/pull/7))
- Added checked core layouts with explicit caller limits and borrowed packed evaluation claims,
  including scalar points and structured dimension errors.
  ([#5](https://github.com/cyberbono3/b-spartan/pull/5))
- [BREAKING] Replaced the greeting binary with a four-member component workspace; use
  `b-spartan-core` for canonical tower-field bytes. The `b-spartan` library is a scaffold,
  and `cargo run` has no executable until the later CLI phase.
  ([#3](https://github.com/cyberbono3/b-spartan/pull/3))
- Added independent field representation and arithmetic vectors, inherited lint policy
  and dependency checks.
  ([#3](https://github.com/cyberbono3/b-spartan/pull/3))
- Adapted repository agents for ChatGPT/Codex with inherited model settings, explicit invocation,
  validated review handoffs, and standalone artifact checks.
- Updated the documented PCS benchmark layout to `crates/pcs/benches/pcs.rs`, retaining root
  protocol benchmarks and examples; benchmark implementation remains planned.
- Marked B1 resolved in Spec's decision register and linked its implementation and
  closure follow-up plans, while retaining pending implementation, review and acceptance requirements.
- Marked B3 resolved in Spec's decision register and linked its implementation plan,
  while retaining pending contract, conformance and runtime/profile approval requirements.
- Marked B2 resolved in Spec's decision register and linked its resolution plan, while
  retaining pending technical security work and runtime/profile approval requirements.
- Recorded O2 as the selected remediation route for Spec §10.2, aligned its small-input
  schedule and draft profile version, and retained the open correctness, security and
  transcript/format gates.
