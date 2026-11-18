# Core 1 implementation acceptance

Scope: S1 only. Baseline `04810a3dce7f9d4b44fefa147c012df6b04481c4`.
Plan: `../../plans/implement-core-1.md`; workstream: `../../impl/core-1.md`.
Owners are workspace/core unless stated otherwise. Evidence identities are in the raw
validation/measurement reports and the stage artifact manifest. Source requirements and
reviewed interfaces are preserved in `source-excerpts.md` and the B3 contract dossier.

| Requirement / source | Stage, deliverable and consumer | Oracle / evidence | Outcome |
| --- | --- | --- | --- |
| S1.A1; CORE-0 workspace/lints | S1 root and four member manifests, lock; all consumers | Cargo metadata, inherited-lint inspection, all-target/all-feature Clippy, isolated lanes | PASS |
| S1.A2; CORE-0 features | S1 PCS/protocol/testing local forwarding | Resolved isolated feature trees and explicit empty-scaffold disclosure | PASS for local forwarding; native functionality absent |
| S1.A3; CORE-1/H | S1 B3 `contract-handoff.md`, ID, ownership matrix and sources | Independent preimplementation plan and concrete contract review | PASS |
| S1.A4; CORE-0/2 dependency reuse | S1 shared exact P3 pins, owner-only runtime/dev dependencies | Locked metadata, duplicate and source-policy checks | PASS |
| S1.A5; CORE-2 representation | S1 `field.rs`, B3 `representations.md` | Real P3 typed codec, distinct tower nodes, source observation-path inspection | PASS for S1; native and transcript execution deferred |
| S1.A6; CORE-2/R vectors | S1 public field tests and immutable basis fixture | Seven tests; 128 basis records, 16,384 pairs, independent polynomial oracle | PASS |
| S1.A7; G1–G6 and R0–R8 | S1 complete stage evidence | Required tooling and independent final reviews | PASS; stage delivery requires remote readback |
| CORE-0 dependency-policy setup | S1 `deny.toml`, private-package metadata guard | External licenses/dev/build checked; no invented first-party license | PASS; S1-D12 replaces the flagged dependency without a policy exception |
| CORE-0 measurement infrastructure | S1 Rust maintenance binaries and qualified tools | 112 named functions, max CRAP 13.0672; exact region counters | PASS; `validation.md` and `raw/paste-adoption/measure/measurements.json` |
| CORE-1 errors/resources | S1 fixed-width infallible field contract; provisional S2–S4 matrix | No allocation/assertion boundary in four conversion methods; no unused error enum | PASS for S1 |
| CORE-2 native reconciliation | S5 with PCS-owned conversion/layout | Requires reviewed extension and native vectors | NOT_RUN; future stage |
| CORE-3 | S2 checked shapes/packed claims | Independent geometry/order and malformed-shape tests | NOT_RUN; future stage |
| CORE-4/E | S3 transcript plus S5 native reconciliation | Framing/challenger/driver vectors and real borrowed continuation | NOT_RUN; future stage |
| CORE-5 primitives | S4 codecs/shared budgets | Bounded decode/encode/resource tests | NOT_RUN; future stage |
| CORE-5/C, CORE-6/F | S5 real schema comparison and conformance | Actual PCS/ring integration, independent traces and final ratification | NOT_RUN; future stage |
| CORE-7 complete handoff | S4 initial handoff; S5 final acceptance | Full applicable downstream isolation/runtime/fixture lanes | NOT_RUN; future stage |

## Current-stage gates

| Gate | Outcome | Evidence and limit |
| --- | --- | --- |
| G1 scope/ownership | PASS | Four-member scaffold; core fields only; source and provisional interface reviews |
| G2 implementation/behavior | PASS | S1.A1–A6; no successful proof placeholders; seven field tests |
| G3 Rust/tooling | PASS | All 62 adopted-graph commands pass; 25 tests and 112 function measurements pass |
| G4 minimality | PASS | Four conversion functions, upstream arithmetic, no extra runtime helper dependency; 36 production, 899 test and 2,516 helper physical Rust lines; independent staff inspection |
| G5 review | PASS | All three independent role verdicts APPROVED; historical advisory blocker resolved by S1-D12 |
| G6 delivery integrity | PASS | Exact staging allowlist, byte-preserving artifact hashes, whitespace and source identity checks; commit subjects and remote identity rechecked during publication |

S1 is DELIVERED as draft PR #2; remote readback is in `stages/S1.md`. S2–S5 remain unstarted.
S1-D12 records explicit
authorization for the dependency change; the prior advisory conflict and failed receipts
remain historical. B1/B2/B3 plan adoption remains distinct from pending technical acceptance
and runtime/profile approval.
