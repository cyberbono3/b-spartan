# S1 independent reviews

Roles follow the shared contract and exact repository role prompts. All agents inherit
the session model/settings. Reviewers are separate from implementation authors; research
and implementation assistance does not itself count as final independent review.

## Prerequisite reviews

1. `/root/scope_review`, role `plan-reviewer`, **APPROVED** the S1 plan and relevant handoffs
   before field implementation. Plan SHA-256:
   `82812670358cbcfd22f8c8662c6c793709a51fbce3ee87b10796c6c98382e8ea`.
   No blocking findings. Missing implementation, real license/tool policy and final reviews
   remained execution requirements; B1/B2/B3 technical acceptance remained pending.
2. The same independent reviewer **APPROVED** concrete `core-1/s1-fields-v1` at handoff hash
   `97f245e27d0db61eaa75d5f376aa7fa60063e0cb336c13a6ff16047e013f6aef` and initial source-manifest
   hash `92a2479ffb1e7131e296e272d5747def991dde4471c68268a3a24abf85008607`.
   All 32 source hashes matched. The reviewer identified that cargo-deny's private-package
   option can also exempt private Git dependencies; the handoff requires a resolved metadata
   guard rejecting private non-workspace packages. This is implemented by the policy checker.
3. Following the user's no-Python constraint, the reviewer **APPROVED** the two-passage plan
   update at hash `829f16155ed00d05d9e0bacb6a7504a6b07549faf3df8e8eccc4a2a23a023a17`.
   Removing exactly those passages reproduces the original plan hash. Replacement tooling,
   reruns, staged-content/history inspection and final reviews remain mandatory.
4. The subsequent user requirement to replace Node with Rust was independently **APPROVED**
   at plan hash `659a4e497a1c58dc1d94d247a65eabd6e33f2677cdd7a34d242e6abe263678ae`.
   The review confirmed four-member ownership, explicit maintenance target paths, optional
   tooling dependencies and separation from proving. Isolated checks must inspect dependency
   edges/features, since P3 already needs some helper packages transitively.

These approvals permit scoped S1 work; none approves an advisory exception, publication,
runtime profile or technical B1/B2/B3 acceptance. Structured handoffs are preserved in
`raw/reviews/` with the final reviewer records.

## Historical implementation review before S1-D12

Independent code, staff and security reviewers inspected the stable Rust-only source and
final measurement report, SHA256
`913643012094758f9da191d9722c92fe8693ce94ca5cc007bf2619d47de6d46e`.
Final validation is `raw/rust-final-validation-2/validation.json`, SHA256
`562c9436f8dcef61e290c07f9dd40693941f5c42ea1c5aac47dcc9f2017e33e3`.
Structured final handoffs are in `raw/reviews/`. Reviewer verdicts apply to their stated
scope and do not waive the mandatory dependency check.

| Final role | Verdict | Receipt |
| --- | --- | --- |
| Implementation | CHANGES_REQUESTED | `raw/reviews/code.json` |
| Staff | CHANGES_REQUESTED | `raw/reviews/staff.json` |
| Security | CHANGES_REQUESTED | `raw/reviews/security.json` |

All three completed their applicable review. The sole then-unresolved finding was the same
mandatory advisory-policy blocker below; no unresolved implementation, architecture or
security defect was established. Prerequisite APPROVED receipts are separately preserved in
`raw/reviews/prerequisites.json` and do not approve the completed stage.

The final reviews inspected 160 staged paths: allowlist SHA256
`83e3ed55a4578bd0b60ee4f8b0ab7fca7943bee17c4549c2edfdf0959f8999fa`, artifact manifest SHA256
`257c4ad391ddf54ed7eef2d32e62381a649d23fb5d3f0504cf94611c6aa0f12a`.
Persisting the four returned JSON handoffs and this verdict summary adds review metadata;
the refreshed final allowlist/manifest covers those additions. Rust, manifests, fixtures,
command reports and measurement results are unchanged by this final record assembly.

| Finding | Disposition / evidence |
| --- | --- |
| S1-IMPL-001, MINOR: synthetic inventory test retained unrelated fixture inventory | Fixed by clearing the full tooling inventory before the isolated control; named regression passes in final validator/coverage runs |
| S1-IMPL-002, MINOR: non-UTF8 CLI argument could panic | Fixed with `args_os`, preserved OS output paths and typed `Arguments` rejection; real CLI control exits 1 without panic |
| S1-IMPL-003, MINOR: restricted-visibility generic signature escaped the measurement guard | Fixed by selecting the actual function declaration before parsing parameters; accepted/rejected visibility controls pass |
| S1-STAFF-POLICY-001, BLOCKER: pinned dependency fails mandatory advisory policy | Resolved by explicit S1-D12 adoption and refreshed strict cargo-deny PASS; original failure receipt preserved |

All three implementation findings are source-resolved and rerun. The named-function
measurement method was inspected independently: anonymous cognitive cost is retained once,
available counters remain exact, nested named functions remain separate, and missing named
or nonzero-complexity closure instrumentation rejects. Eight C0 projection/error-constructor
gaps are listed explicitly. No review establishes native/profile or protocol acceptance.

The plan's final status-only update is SHA256
`666a06fe4e0d834b4a9d883f912a5fa36c160d8242e798ad8a77db30c6e6610d`;
it reports local implementation/BLOCKED without changing the approved scope or criteria.
No advisory exception was authorized. At that snapshot G5 remained BLOCKED.

## Adopted dependency review

The user explicitly approved S1-D12 after reviewing the researched minimal fork remedy.
The new immutable P3 commit is `f09676cc247dca9ab257314ed89ae9284540a03f`, a direct child
of the original pin with only the root dependency alias changed. All application Rust
files are identical to the earlier reviewed snapshot except the validator's two exact
P3 source/revision constants. The application manifest, lockfile and source allowlist
move coherently; no advisory suppression, runtime profile or protocol change is introduced.

The independent implementation, staff and security reviewers approved this delta
with the preserved earlier full review. Current validation is
`raw/paste-adoption/validation/validation.json`, SHA256
`a7e48e2e6d417c41a576e38ae6f224e80cf43c2c17367113a614491639577333`;
all 62 commands pass. Current measurement is `raw/paste-adoption/measure/measurements.json`,
SHA256 `b5cf83ff963eab665c25d9807029ff11cf23e5c8b47e768a1a6fad3b9e923d82`;
all 112 functions pass with the same maximum 13.0672. The focused upstream harness passed
41 tests; its exact sources, dependency lock, scope, failed setup attempts and successful
reruns are preserved in `raw/paste-adoption/qualification.md`.

| Final adopted-graph role | Verdict | Receipt |
| --- | --- | --- |
| Implementation | APPROVED | `raw/paste-adoption/reviews/code.json` |
| Staff | APPROVED | `raw/paste-adoption/reviews/staff.json` |
| Security | APPROVED | `raw/paste-adoption/reviews/security.json` |

G5 passes. All three reviewers found no remaining defect in their scope and confirmed the
historical advisory blocker resolved. Earlier verdicts remain historical records and are
not silently rewritten as approvals. The reviewed pre-packaging snapshot had 293 paths,
allowlist SHA256 `bc2863f1923941a902d18be8270827e5a687348b7ad2401fcd795763446170c6` and
artifact-manifest SHA256 `e65e93586ba558cc1a525cbd29202a09570960a1ab59f980d6f506611b8486e1`.
The final assembly adds these returned receipts and status updates and compresses six raw
logs with trailing blank lines without changing their bytes. Final inventory/hash checks
and the bounded metadata review establish G6 separately; no Rust or dependency content changes.

All three reviewers completed that bounded packaging review with APPROVED and no findings.
The exact 296-path source delivery snapshot and checks are recorded in
`raw/paste-adoption/reviews/packaging.md`. Publication readback and the subsequent
documentation-only delivery receipt remain separately identified in `stages/S1.md`.
