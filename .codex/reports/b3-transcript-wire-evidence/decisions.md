# S1 decisions

All choices below are **ENGINEERING CHOICE**, unless marked OPEN QUESTION. This is the
S1 component slice of B3 M0; B3 adoption is preserved and technical acceptance is pending.
The governing source identities are in `sources.json`; relevant ignored-source excerpts
are preserved in `../core-1-implementation/source-excerpts.md`.

| ID | Decision and scope | Evidence / review |
| --- | --- | --- |
| S1-D1 | Use reviewed four-member component scaffold; defer CLI and all successful proof APIs | User's S1 request, plan §4, B1 staged scope; independent plan review |
| S1-D2 | `core-1/s1-fields-v1` identifies this provisional field/interface contract, not a runtime profile or B3 freeze | `contract-handoff.md`; independent prerequisite review |
| S1-D3 | Re-export tower field, add only fixed 16-byte `TowerBytes` conversions; no unnecessary error enum or new arithmetic | P3 source inspection; fixed arrays admit every pattern; S1 field tests |
| S1-D4 | Keep one exact P3 Git revision, defaults disabled; field traits and typed-codec test dependencies remain core-owned. S1-D12 selects the current revision | Root/member manifests, lock and resolved graphs; initial upstream pin retained in source history |
| S1-D5 | All first-party packages are unpublished; preserve missing license metadata; check external licenses including dev/build dependencies | Private-package policy and non-workspace-private guard; prerequisite review |
| S1-D6 | Third-party allowlist is MIT, Apache-2.0, Unicode-3.0 and CC0-1.0; no license inferred for first-party files | Actual resolved license expressions; CC0-1.0 is tiny-keccak's declared license, a transitive P3 dependency |
| S1-D7 | Initial lock selects serde/serde_core/serde_derive 1.0.228 and thiserror/thiserror-impl 2.0.18 within unchanged upstream version ranges | Latest initial resolution used syn 2 and 3; these compatible selections use one syn 2.0.119. No direct unused dependency or patch is added; duplicate ban remains enforced |
| S1-D8 | Deterministic transcript sampling is not an I/O retry; add no jitter entropy | B3 M0 interpretation; no sampler implemented in S1 |
| S1-D9 | Validation tools: cargo-deny 0.21.0, cargo-llvm-cov 0.6.8, rust-code-analysis-cli 0.0.25; Rust stays 1.98.1 | Tool qualification and actual per-function evidence; no runtime dependency |
| S1-D10 | Historical OPEN QUESTION: initial P3 pin depends on unmaintained paste 1.0.15, RustSec RUSTSEC-2024-0436; S1-D12 adopts the remediation | Initial mandatory cargo-deny failure remains preserved. No patched paste version is reported. Advisory suppression remains forbidden; S1-D12 changes the dependency through an explicit decision and requires refreshed validation |
| S1-D11 | User requires no Python code in pushed changes and subsequently requires Rust replacements; remove temporary Python/Node helpers | Updated S1 execution plan; Rust maintenance binaries belong to testing's explicit tooling feature, with core-owned field-vector source; all helper functions inherit validation/measurement rules |
| S1-D12 | User's 2026-11-18 "apply fix" adopts P3 `f09676cc247dca9ab257314ed89ae9284540a03f` from `https://github.com/cyberbono3/Plonky3`, a direct child of upstream `0d803737b681774186cd283b1fd2d8e493655c82` with only `paste = { package = "pastey", version = "=0.2.3", default-features = false }` changed in the root manifest | [Adoption and immutable provenance](../paste-remediation/adoption.md); [source mapping](sources.json). All P3 dependencies move together; source/fixture bytes and strict advisory policy are preserved. Refreshed validation and independent review remain required before S1 acceptance |

Initial policy setup also detected wildcard requirements for path/Git dependencies. Explicit
version requirements now accompany the paths and immutable Git revision; no wildcard rule
was relaxed. The initial unused BSD allowance was removed. Initial failures are recorded
separately from the final validation run.

No native source, retained-state API, branch, query sampler, schema utility, transcript label,
commitment map or security budget is approved by these decisions.
