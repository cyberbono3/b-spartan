# Mandatory Rust enforcement for implementation workstreams

Status: implementation requirements only. This checklist configures no lints, automation,
dependencies or tests and supplies no implementation or protocol acceptance evidence.

[RUST-RULES.md](../../.agents/skills/RUST-RULES.md) owns the mandatory general Rust rules.
Read it in full before writing, refactoring or reviewing Rust. This checklist records their
implementation and review evidence; it is not an exhaustive lint detector. Follow
[AGENTS.md](../../AGENTS.md) and [Spec.md](../Spec.md), including crate ownership and B1–B3
technical acceptance gates. Report direct conflicts with both source locations; do not
invent precedence or silently weaken either rule.

Every task, milestone exit and handoff in [core](core-1.md), [PCS](pcs-2.md),
[protocol/CLI](protcol-3.md), [testing](testing-4.md) and [benchmarks](benches-5.md)
inherits this gate for every Rust target covered by the source rules. A phase-specific
list cannot waive an omitted rule. Keep an item incomplete when required implementation,
review or measurement evidence for its scope is missing. Record downstream lanes whose
stated target/feature/branch prerequisites do not yet exist as outstanding for later
acceptance; they do not block an earlier milestone that supplies those prerequisites.
Missing a check or tool required for the current milestone still blocks its completion.
A conditional rule may be inapplicable only with a recorded reason, such as no cache or
no offline-query facility; an unavailable tool, unimplemented check or zero-test run is
not such a reason.

## R0 — Inspect before changing code

- [ ] Record the change's owner, source revision, affected functions, targets and features.
- [ ] Record the local patterns and selected APIs inspected under the
  [structure rules](../../.agents/skills/RUST-RULES.md#structure). If the starter has no
  similar functions, record that fact and inspect the selected APIs instead.
- [ ] Check dependency additions against owning manifests and the shared dependency policy;
  these requirements do not select helper-crate versions.

## R1 — Configure and verify inherited lints

- [ ] CORE-0 configures the canonical [lint tables and inheritance](../../.agents/skills/RUST-RULES.md#lints)
  at the virtual root and in every member. Record the inspected manifests and effective
  target/feature coverage, including testing and later CLI.
- [ ] Attach the required [Clippy check results](../../.agents/skills/RUST-RULES.md#before-a-pr),
  including workspace coverage after its creation and separate isolated feature evidence.
- [ ] Review each suppression and possible override against the source lint policy.

## R2 — Enforce fallible boundaries and structured errors

- [ ] Review the changed boundaries and cleanup/recovery paths against the
  [error rules](../../.agents/skills/RUST-RULES.md#errors).
- [ ] Record dependency assertion preconditions and the validated type/trusted context
  evidence for any removed repeated check. Review the owner and source chain of each error.

## R3 — Encode invariants in types and preserve wire contracts

- [ ] Review the affected type contracts and their callers against the
  [type rules](../../.agents/skills/RUST-RULES.md#types), including representation boundaries.
- [ ] Record compatibility findings for changed serialized public types and the applicable
  Spec protocol decision, encoding/version change and matching vectors.

## R4 — Review structure, names and comments

- [ ] Review changed modules, test placement, exports, names and spans against the
  [structure rules](../../.agents/skills/RUST-RULES.md#structure) and Spec's crate ownership.
- [ ] Manually review comments against the [comment rules](../../.agents/skills/RUST-RULES.md#comments).

## R5 — Bound concurrency and retained work when present

- [ ] Record applicable shared-state, cache, retry, queue and wait behavior and review it
  against the [concurrency rules](../../.agents/skills/RUST-RULES.md#concurrency-and-io).
- [ ] Preserve selected sequential orchestration and deferred parallelism. This review
  does not authorize new concurrency, caching or retry mechanisms.

## R6 — Test behavior and measure every changed function

- [ ] Attach the focused test results required by the [test rules](../../.agents/skills/RUST-RULES.md#tests),
  with accepted controls, fixture provenance and evidence for the checks exercised.
- [ ] Attach each changed function's measurement record required by the
  [complexity rules](../../.agents/skills/RUST-RULES.md#complexity-crap), including method,
  tools, coverage configuration and comparable baseline. Record unresolved measurement gaps.

## R7 — Review ownership and substantiate performance claims

- [ ] Review changed ownership and buffer transfers against the
  [performance rules](../../.agents/skills/RUST-RULES.md#performance) and Spec's workspace
  compatibility/capacity contracts. Record which storage is live, reusable or per-call.
- [ ] Attach measurements supporting any performance claim, with conversion, allocation,
  retained-memory and cold/reused-call evidence.

## R8 — Required checks and completion evidence

- [ ] Run the canonical [pre-PR checks](../../.agents/skills/RUST-RULES.md#before-a-pr) and
  attach their required command, toolchain, feature, source and outcome records.
- [ ] Inspect dependency-policy and validation configuration. Record what exists and what
  the current milestone must establish; required commands alone do not establish enforcement.
- [ ] Run the owner checks and isolated/workspace/slow lanes in [testing-4.md](testing-4.md),
  plus actual benchmark/example executions in [benches-5.md](benches-5.md), once their named
  targets, features, checked-in usable lockfile and applicable branch prerequisites exist.
  Record deferred downstream acceptance separately from checks required for this milestone.
- [ ] Attach R0–R7 review findings and measurements. List every failed, blocked or unrun
  requirement with its reason and leave the affected exit open. Record a reason for each
  inapplicable conditional check.
- [ ] Review the final diff and completion claims against the source reporting rules.
  Implementation evidence does not approve B1–B3 or establish runtime/profile correctness.
