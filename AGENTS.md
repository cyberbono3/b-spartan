# b-spartan — Agent Instructions

## Purpose and current status

Build an experimental proof system for ordered batches of Boolean R1CS assignments sharing one
sparse A/B/C matrix set. The intended composition is Spartan sumchecks, bit ring switching and
a native Ligerito polynomial commitment scheme (PCS). The verifier evaluates the shared matrices
directly.

This is non-zero-knowledge research. Commitments and proofs may expose witness-dependent data;
small instances may reveal the entire witness. Make no production, audit, knowledge-soundness,
end-to-end 100-bit security or quantum-security claims.

The repository contains the S1–S4 four component members plus one hash application member,
using Rust 2024 and version 0.1.0.
Core supplies public tower-field bytes, checked layouts, packed claims, a provisional shared
transcript, bounded codec/shared-budget primitives and component tests;
PCS supplies checked candidate O2 geometry, event counts, fail-closed profile admission and
a prover-gated native commitment/retained-state component;
Testing runs PCS component controls, independent frontend oracles and caller-policy controls.
Protocol supplies ring, canonical Boolean frontend and fail-closed caller-policy components,
including conditional event diagnostics; composed protocol operations, CLI and benchmarks remain
planned. PR1 circuit bytes/identity are a candidate component contract, not a B3 freeze.
Local proving features enable commitment and consuming arbitrary-point opening components.
Native proof verification has a local component implementation; normal profile admission stays closed.
Dependency compilation and field tests do not establish composed protocol correctness.

The user-selected `crates/hashes` / `b-spartan-hashes` application owns separate `blake3`,
`sha256` and `keccak` modules. Each module owns its circuit, witness generation, public command
runner, algorithm-specific errors and private component tests. Shared resource accounting,
argument parsing, relation-check setup and raw-row storage remain private application helpers.
Keep algorithm policy and witness state local; add no generic hash/proof backend framework.
The application's normal dependencies run to protocol/core/P3, never testing. All three algorithm
modules are available without feature flags. Defaults stay empty; `prover` explicitly forwards
facade proving. The combined package includes the pinned P3 BLAKE3 normal dependency; raw SHA-256
and Keccak oracle adapters remain test-only. Explicit witness checks supply no proof or
runtime-profile approval. Default proving remains fail-closed until the aggregate facade and
approved profile exist.

The BLAKE3 module owns the raw compression circuit. Its user-selected test layout lives in
`crates/hashes/tests/blake3/unit/`, loaded as `#[cfg(test)]` children of the owning algorithm
modules. This overrides inline test-body placement for BLAKE3 tests while preserving private
access and avoiding production test hooks.

The SHA-256 module owns an arbitrary-state raw compression circuit. Its reviewed
candidate has 30,464 rows; the paper's 30,376-row reproduction target remains unresolved.
Incoming and expected outgoing states are public; the block and intermediates are private
relation inputs, without a confidentiality guarantee. The user-selected SHA-256 test layout lives
in `crates/hashes/tests/sha256/unit/`, loaded as `#[cfg(test)]` children of the owning algorithm
modules; data fixtures stay under `tests/sha256/fixtures/`. This overrides inline test-body
placement for SHA-256 tests while preserving private access and avoiding production test hooks.
Witness checks do not approve a runtime profile or enable full proving.

Preserve these distinctions when describing decisions:

- **PAPER REQUIREMENT:** an explicit requirement of the underlying research paper.
- **DERIVED CONSEQUENCE:** a mathematical consequence with its assumptions stated.
- **ENGINEERING CHOICE:** a selected implementation convention.
- **OPEN QUESTION:** missing evidence or an unresolved technical contract.

Use current accepted decisions over superseded research plans. Source, manifests and automation
establish what exists; a requirement alone does not establish implementation or enforcement.
Preserve exact source revisions, checksums and evidence scope. Updating agent guidance does not
authorize dependency-pin changes or replacement of research evidence. Report direct policy
conflicts without silently weakening either rule or inventing precedence.

The Keccak module owns a raw Keccak-f[1600] circuit with three independent permutations per
assignment. Its candidate has
115,200 rows, 9,600 public endpoint bits and 110,400 private intermediate bits. The selected
public-endpoint layout uses 84.23% of its private padded block; the paper's 92% layout remains
an unresolved reproduction target. Defaults stay empty and raw permutation oracles are dev-only.
All Keccak-specific test logic, helpers, oracle adapters and fixtures live under
`crates/hashes/tests/keccak/`; owner modules load private tests through `#[cfg(test)]` path
declarations. This user-selected
layout overrides inline test bodies for Keccak tests without exposing production test hooks.

Algorithm-neutral test support lives under `crates/hashes/tests/support/`, loaded only through
`#[cfg(test)]`. Public command contracts belong to `crates/hashes/tests/public_api.rs`; shared
parser invariants remain with the parser. SHA-256 fixture adapters live under
`crates/hashes/tests/sha256/support/`, mounted privately beneath the input owner. Keep algorithm
oracles, endian conversions, fixture integrity checks and resource policies with their owners.
Its public command runner performs explicit witness checks; default proving remains fail-closed.
New shared-helper invariant tests use the general owner-inline test rule. Move private storage
tests with their shared owner rather than exposing fields or production mutation hooks to sibling
algorithm modules. Public runner-path controls belong in `crates/hashes/tests/public_api.rs`.

## Readiness and pending technical acceptance

B1, B2 and B3 are resolved in the decision register through plan adoption. Their technical
acceptance requirements remain pending and continue to gate runtime/profile approval and full
implementation. Preserve both facts; plan adoption does not supply implementation evidence.

Use the [current B1 component status](crates/pcs/README.md#b1-acceptance-status) for reviewed
revisions, evidence scope and outstanding work. Record implementation assessment separately
from full technical acceptance. Deferred tests remain outstanding until their results are
accepted; progress documentation does not supply execution evidence or runtime/profile approval.

- **B1 — PCS correctness and retained state:** review the complete arbitrary-point recurrence,
  native encoder/tensor correspondence, generalized equality pairs, initial claim coefficient,
  powers-of-alpha row batching and beta gluing. Establish binding to the original root for
  direct/scalar and recursive branches, including both recursive terminal checks. Deliver a
  reviewed local PCS implementation at an immutable first-party revision, with exact released
  dependency/checksum/lock/feature identities, retained-state APIs and independent positive
  and adversarial tests through real native paths.
- **B2 — security and model:** justify fixed-candidate binding/extraction, theorem applicability
  and adaptive composition. Account for every executed algebraic event and separate hash and
  Fiat–Shamir budgets. Approve the precise claimed property, dimensions, assumptions and bound.
  A 128-bit field, candidate schedule or conditional arithmetic does not establish the target.
- **B3 — transcript and bytes:** freeze the branch grammar, messages, labels, encodings, bounded
  unbiased query sampling, shared-transcript adapter, field conversion and native commitment
  layout. Require hand-derived cross-layer vectors for every selected branch and reviewed
  version/profile mapping. Typed P3, native and outer codecs remain distinct.

Start with ordinary sumcheck and sequential orchestration. Spark, zero-knowledge masking and
grinding are excluded. Skipping, chaining, advanced equality/byte-table optimizations, parallelism
and explicit hardware tuning remain deferred. These instructions do not approve a runtime profile.

The user selected local PCS ownership on 2026-11-21. Native PCS stage S2 accepts real
commitment/state behavior and reviewed future opening/transcript contracts. The S3 transferred
consuming-opening, callback, resource and recovery obligations now have accepted finite
component evidence at the recorded B1 revision. Preserve those obligations for later changes,
the historical external work and its exact acceptance limits. Contract review alone is not
runtime evidence; neither ownership reconciliation nor S2 acceptance closes B1.

## Planned architecture and dependency reuse

The workspace has five members; a separate CLI remains planned:

| Member / package | Responsibility |
| --- | --- |
| `core` / `b-spartan-core` | Field, layout, claim, transcript and bounded byte contracts. |
| `pcs` / `b-spartan-pcs` | Local native-compatible opening driver, adapter, profile, codec, retained state and scratch. |
| `protocol` / `b-spartan` | Facade, Boolean R1CS, composition, policy and prover workspace. |
| `testing` / `b-spartan-tests` | Unpublished integration, E2E, negative and verifier fixtures. |
| `hashes` / `b-spartan-hashes` | BLAKE3/SHA-256 compression and Keccak permutation components, witnesses and command runners. |
| `cli` / `b-spartan-cli` (planned) | Thin facade consumer for arguments, I/O and presentation. |

- Library dependencies run `protocol -> pcs -> core`, with `protocol -> core`. The CLI calls the
  facade. Core owns no R1CS, PCS implementation, whole proof, backend or CLI dependency. PCS never
  imports the facade, circuit or statement. Keep native field/proof types inside PCS.
- Testing consumes the three libraries. No application member or benchmark/example target
  may depend back on testing, including through dev-dependencies. Keep private invariants with
  their owner; do not expose unsafe constructors, bypass features or native types for tests.
  The user-requested PCS test relocation compiles the canonical commitment/field source files
  as private modules in testing's prover-only integration target. This preserves module privacy
  without a Cargo dependency from PCS to testing. These are source-equivalent component controls,
  not cross-crate positive calls through an approved PCS API. Test the actual dependency's
  public admission separately and run the relocated ownership doctest against the actual PCS
  dependency. Native test dependencies remain
  optional under testing's own `prover`; no production test hook or engine copy is permitted.
- Keep the facade in protocol, errors beside their owning contracts and error mapping at the
  facade. Add no separate facade/errors crate or generic backend/plugin framework.
- Use a virtual workspace with resolver 3, protocol as the default member, shared dependency pins,
  inherited edition/version, one lockfile and one build directory. Keep profiles and intentional
  development patches at the root. A local override is not a reproducible dependency pin.
- Keep PCS benchmark sources in `crates/pcs/benches/`; register `pcs.rs` in the PCS manifest
  with `path = "benches/pcs.rs"`. Keep protocol benchmarks in root `benches/` and examples in
  root `examples/`, explicitly registered by protocol. Disable automatic benchmark/example
  discovery in members. Benchmark runners use `harness = false`; prover-only targets require
  `prover`. Development dependencies must not enable proving implicitly. Examples use the
  facade and verify their produced proofs.
- Library and testing defaults are empty. Native dependencies disable defaults and explicitly
  enable `std`. PCS `prover` enables local commit/open state and `ligerito/prover`;
  facade `prover` forwards it. Testing `prover` explicitly forwards
  facade/PCS proving and enables integration/E2E. The demo CLI enables facade proving. Cargo
  features are additive: enabling the CLI does not enable testing's own `prover` feature.

Reuse selected primitives rather than rewriting their algorithms. Classify work as direct reuse,
adapter, external extension, new application code, inactive alternative or deferred utility.

- Reuse P3 binary fields and existing tower/GHASH conversions; `Poly`, `Point`, `SplitEq` and
  equality utilities; generic-degree and product sumchecks; bit packing and the complete bit
  ring-switch reduction; Keccak256 and compatible challenger interfaces. New Spartan summands,
  caller checks, canonical frontend, policy, bounded codecs and composition remain local work.
- Keep all P3 dependencies on revision `f09676cc247dca9ab257314ed89ae9284540a03f` from
  `https://github.com/cyberbono3/Plonky3` until an explicit dependency decision changes it.
  The user-approved dependency decision adopts this minimal fork of upstream
  `0d803737b681774186cd283b1fd2d8e493655c82`: only the workspace `paste` dependency changes
  to the exact `pastey 0.2.3` alias, removing the unmaintained `paste` dependency without
  an advisory exception. Disable defaults and add dependencies only to their owners.
  Do not mix Git/registry copies that create duplicate same-ecosystem field or proof types.
- The native selection reuses released `ligerito 0.8.0` and audited binary-fields 0.7.2,
  reed-solomon 0.7.0 and merkle 0.7.1 primitives. New retained-state, arbitrary-point recurrence,
  factored-verifier and integration code belongs in PCS; create or extend no Ligerito fork.
  Preserve native basis, row batching, gluing and commitment semantics; the stock private
  indexed driver is a reference, not a callable retained-opening API. Do not copy field,
  FFT/RS or Merkle engines. Review the first-party revision, exact released dependencies,
  checksums, lock/features, licenses and clean replay; do not invent an extension pin.
  Direct verification uses released RS/Merkle helpers without native `prover`. No released
  `direct-verifier` feature exists. Record the serde closure of `std` and proving's random
  dependencies; feature markers alone do not establish isolation.
- The P3-only PCS route is inactive. Do not substitute its normalized encoder, Keccak commitment,
  independent row coefficients or BaseFold accounting into the native profile. BaseFold, WHIR,
  prime-field Spartan engines and multiplicative-domain ZK encoders are not replacements.
- Arkworks field/frontend/PCS replacements are unselected. Narrow `ark-serialize` and Spongefish
  reader utilities remain candidates, not runtime dependencies or complete bounded codecs.
  A full Spongefish transcript would require a different reviewed profile. Generic security
  calculators and test helpers remain conditional; none establishes the composed bound.
- Do not add CLI, GPU, test-helper or forced native-CPU settings to library dependencies. Optional
  future parallelism shares the application's thread budget and preserves transcript order.

## Boolean relation, layout and fields

For each real assignment `z_t`, require `(A*z_t)[i]*(B*z_t)[i] + (C*z_t)[i] = 0` over GF(2).
Addition is XOR and multiplication is AND. Coefficients and assignment inputs must be bits.
Use one shared sparse matrix set and ordered assignments; odd-prime R1CS is not an equivalent
relation or an independent satisfiability oracle.

- Input order is `[1, public, private]`. Normalize construction-time duplicate indices by parity,
  remove cancellations/zero entries and sort each row. Canonical decoding requires sorted unique
  indices with no explicit zeros and rejects alternate encodings. Reject invalid indices,
  non-bit values, inconsistent lengths and overflow.
- Let `b>=1` be batch size, `m>=1` rows, `l>=0` public bits and `v>=0` private bits per instance.
  Derive `B=next_power_of_two(b)`, `M=next_power_of_two(m)`,
  `H=next_power_of_two(max(128,l+1,v))`, `N=2*H` and `P=B*H/128` with checked arithmetic.
  Set `d_t=log2(B)`, `d_x=log2(M)`, `d_y=log2(N)` and `n_p=log2(P)`.
  Reject empty batches and zero-row circuits; support singleton and zero-public/private shapes
  only through an approved PCS branch. Apply limits before padding or allocation.
- Put constant/public columns in the first H columns and private columns in the second H.
  Zero-pad matrix rows and unused columns. Public table X is `[1, public, 0...]` for real
  instances and zero for padded instances. Private table W is row-major at `t*H+k`.
  Define `Z[t,h,k]=(1-h)*X[t,k]+h*W[t,k]`. Honest private padding is zero, but unconstrained
  padding is not proved zero. Padded instances still satisfy the homogeneous relation.
- Store witness bits LSB-first within each byte. Multilinear points are MSB-first: the first
  coordinate selects the high half. Outer sumcheck binds batch then row coordinates; inner
  sumcheck binds selector then half-table coordinates. Ring switching packs the low seven index
  bits, which are the last seven point coordinates. Preserve its returned MSB-order point.
- Use public GF(2^128) `BinaryField128` tower coordinates with basis `beta_j`, `beta_0=1`, and
  `T[q]=sum_{j=0}^{127} beta_j*W[128*q+j]`. Reuse the existing isomorphism to `Ghash128`, whose
  modulus is `x^128+x^7+x^2+x+1`; implement and test conversion to native `BinaryElem128` values.
  Never reinterpret tower, GHASH and native values by raw bitcasts. Reverse point coordinates
  only at the native LSB-fold boundary; do not reorder the flat table.
- Use `eq(a,b)=product_i((1-a_i)*(1-b_i)+a_i*b_i)` and ordinary Boolean-table MLEs. Never aggregate
  row failures by plain XOR. Boolean extraction depends on binding and a sound ring reduction;
  prover-side bit validation alone does not establish it against malicious proofs.

## Verifier trust and composed reductions

The caller owns the expected canonical circuit, ordered public inputs, batch identity, allowed
version/profile, security model/minimum and resource limits. Derive the circuit digest, padded
shape, round counts, PCS geometry, challenges and opening points from trusted context. Proof
echoes cannot authorize a different statement, weaker policy or larger allocation.

Circuit identity binds versioned `m,l,v`, row lengths and normalized A/B/C indices in that order,
then layout/basis identifiers. Bind public inputs and batch identity separately in their order.
Typed proof construction must not bypass validation. Verification needs no witness and must not
allocate the full witness table. Prevalidate dependency calls that can assert; do not catch panics
as a malformed-proof rejection strategy.

Preserve the complete reduction sequence:

1. Commit to T before witness-dependent challenges. Bind the original root and public context.
2. Sample tau and run the outer degree-three sumcheck for expected sum zero over
   `eq(tau,(t,x))*(a(t,x)*b(t,x)+c(t,x))`, where a, b and c are the A/B/C products with Z.
   Require exactly `D=d_t+d_x` rounds. At `r=(r_t,r_x)`, absorb `(a_star,b_star,c_star)`
   and check `eq(tau,r)*(a_star*b_star+c_star)` against the returned terminal claim.
3. Sample rho only after that triple is fixed. Define `K(y)=A(r_x,y)+rho*B(r_x,y)+rho^2*C(r_x,y)`.
   Run the inner degree-two sumcheck for `K(y)*Z(r_t,y)`, exactly `d_y` rounds, with expected
   initial sum `a_star+rho*b_star+rho^2*c_star`.
4. At `r_y=(h,u)`, evaluate K directly from the shared sparse matrices and X from the expected
   public inputs. Absorb `w=W(r_t,u)` and check `K(r_y)*((1-h)*X(r_t,u)+h*w)`.
5. Reuse the complete P3 bit reduction for that exact witness claim. Bind its whole tensor before
   seven tensor-batching challenges; check tensor consistency, its degree-two product sumcheck
   and terminal factor. Open exactly its outgoing `T(z)=t` against the original commitment.

For every sumcheck, check the expected initial sum, exact rounds/degrees/message counts, zero
grinding witnesses, `g(0)+g(1)=running_sum`, and every terminal identity. Zero outer rounds and
the scalar ring case still require terminal checks and the outgoing opening. Never divide by
`eq(tau,r)`, h or K: each may be zero. Use P3's distinct interpolation-node APIs in characteristic
two; integer conversion or repeated addition of one gives incorrect nodes. Select nodes in the
public tower field before conversion to GHASH.

## Native PCS contract and selected branches

Keep the native unnormalized novel basis, domain `from_bits(q)` and generator factors
`(1,s_k(from_bits(q)))`. Compare them with unit-vector encodings and an independent tiny native
oracle. P3's normalized Cantor generator is not that oracle. Treat message vectors as MLE
evaluations for sumcheck and novel-basis coefficients for encoding; do not insert an inverse NTT.
Keep verifier generator-row functionals factored; do not materialize every full generator row.
Verifier storage is limited to bounded queries, claims and terminal data.

- An arbitrary-point opening uses equality pairs `(1-z_i,z_i)` without division, including zero
  and one. The recursive initial claim retains an independent coefficient:
  `Q_0=alpha_eval*eq(z,.)`, `claim_0=alpha_eval*t`. A standalone evaluation sumcheck followed by
  a no-claim PCS proof does not discharge this opening.
- At each level, reshape `X[row,col]=f[col+C*row]`, with R rows and C columns, and commit to rows
  of `G*X`. Run a partial degree-two product sumcheck over column variables, fold X and restrict
  the existing functional by the same challenges exactly once.
- Bind the next root, or the complete terminal table, before querying the previous commitment.
  Sample the configured distinct sorted row indices, authenticate complete rows, and evaluate
  their fold inner products. Duplicate indices are not independent checks.
- For nonfinal row batches, preserve powers of one alpha, absorb the combined row value s, then
  sample fresh beta and glue `B_next=B_restricted+beta*b`,
  `claim_next=claim_restricted+beta*s`. Keep the initial equality term through every fold/glue.
  Do not replace this with independent row coefficients or fold a residual twice.
- At termination, check both final authenticated row/fold relations and the residual inner
  product against the revealed table. Final rows are checked individually; add no fictitious
  next batch/glue. A new unrelated commitment cannot replace the original root.
- Preserve 32-byte roots and batched authentication. Prehash each full row as
  `SHA256(u32_le(row_len) || native_bytes(row))`; BLAKE3 hashes that digest as a leaf and ordered
  child digests internally. Check row widths, depths, indices and u32 lengths. Restrict native
  memory hashing to validated little-endian layouts. Do not add alternative leaf/node prefixes.
- The concrete PCS API takes approved parameters, original root, point, value and the borrowed
  transcript. Opening additionally takes retained commitment data. Stock indexed claims,
  autosizing and standalone transcript initialization do not satisfy this contract.

O2 is the selected remediation route, with candidate range `P<=2^28`. Its branches remain
unapproved for runtime use until their technical acceptance requirements are met:

| `n_p=log2(P)` | Selected branch |
| --- | --- |
| 0–8 | Direct reveal, including P=1: R=P, C=1, 4P encoded rows; reveal P values. |
| 9–16 | Two committed levels; folds `[n_p-8,1]`; reveal 128 terminal elements. |
| 17–28 | Fold `min(8,n_i-8)` variables per level until eight remain; reveal 256 elements. |

Direct reveal reconstructs the exact original native Merkle root and checks the MLE; it has no
PCS random queries or recursive sumchecks. Recursive levels use rate 1/4 and 160 distinct row
queries. The small recursive branch commits its 256-element intermediate table and has encoded
row domains 1024 and 512. Zero-variable native terminal folds remain unsupported. Normal
application entry points reject unapproved branches before native calls; neither the
one-commitment nor wider-row alternative is selected. Arithmetic schedule feasibility alone
does not approve a branch.

Reviewed owner-private component controls may exercise the same checked commitment/driver
functions under validated candidate geometry while application admission remains closed.
Preserve every shape, field/layout, resource, ownership and protocol check, including the exact
selected query schedule. Real commit is the sole state constructor. No approval token, public
invariant escape, bypass feature, dummy success or reduced-security fixture may enable these
controls. Report component conformance separately; later cross-crate success needs its scoped
interface review and supplies no runtime-profile approval.

## Transcript, wire format and security accounting

Core owns one mutable transcript engine; protocol owns stage order; the PCS adapter borrows the
same state. Each proof starts fresh. Never reset or independently seed another transcript within
a proof. Keccak256 is the proposed circuit/Fiat–Shamir hash; native commitments retain SHA256
and BLAKE3. Keep circuit and Fiat–Shamir domains separate.

- Draft IDs are `binary-spartan/research-v1` and `ligerito-native-gf128-extension-v2`, with
  explicit layout/basis identifiers. They do not freeze the grammar or approve runtime use.
  Hash, framing, ordering, field encoding, schedule or commitment changes need an explicit
  protocol decision, required version/profile change and matching vectors.
- Frame application messages as
  `u32_le(label_length) || label || u64_le(payload_length) || payload`.
  Feed frames through the tower field's `TranscriptField::observe_seed`: its length field and
  padded 16-byte chunks are additional encoding, not raw-frame absorption. Preserve pinned
  field/digest observation paths and include this distinction in vectors.
- Bind context, witness root, outer rounds, terminal triple, inner rounds, witness evaluation,
  ring messages and PCS messages in that order. Context includes protocol/layout/basis identifiers,
  complete profile, canonical circuit digest, original/padded dimensions, batch identity and
  ordered public inputs. Caller resource/security policy remains trusted validation input.
- At ring entry, bind the original root and incoming point/value. Before sampling `alpha_eval`,
  bind the original root, derived PCS point/value and complete geometry. Bind each native level
  before its challenges. Do not duplicate absorbs already performed by drivers.
- Use full 128-bit field challenges, allowing zero and no grinding. Freeze the exact native
  call-to-core mapping and bounded unbiased distinct-query sampling before compatibility claims.
  Direct reveal requires separate vectors and no invented PCS challenges.
- Outer fields use 16 little-endian bytes, digests 32 raw bytes and integers fixed-width
  little-endian. P3 typed `TranscriptField::encode/decode` is big-endian; challenger field
  observation is little-endian. Native memory bytes are a third contract. Decode to fields and
  execute the driver schedule; never replace it with hashing serialized proof bytes.
- Derive exact or bounded counts from trusted shape, with shared aggregate byte/allocation/work
  caps across the outer and PCS decoders. Cover public bits, nonzeros, padded tables, tensors,
  rounds, roots, query rows and paths. Reject unsupported profiles/versions, noncanonical bytes,
  overflow, wrong counts, truncation and trailing data without panics. Derived points/indices
  are authoritative; any redundant proof fields must match them.

The conditional algebraic ledger includes separate residual evaluation `D/2^128`, outer
sumcheck `3D/2^128`, rho batching `2/2^128`, inner sumcheck `2*d_y/2^128` and ring switching
`(2*n_p+7)/2^128`. Map every executed initial claim batch, product round, powers-of-alpha row
batch and beta glue to the reviewed recurrence exactly once. Native row batches cost up to
`(queries-1)/2^128`; final individually checked rows have no such batch. Include every queried
level's unique-decoding test and candidate tensor proximity term, including O2's extra small
level. Direct reveal needs separate root-binding accounting, with unchanged outer/ring duties.

These terms require fixed-candidate binding/extraction and applicable theorem hypotheses.
The native calculator is not a complete opening ledger, and BaseFold budgets do not apply.
Justify adaptive composition and separate SHA256, BLAKE3, Keccak and classical-random-oracle
Fiat–Shamir assumptions and budgets before claiming a bound. No QROM, extraction, knowledge or
100-bit conclusion follows from field size, hash size, probe success or conditional sums.

## Prover workspace and ownership

- The facade owns `ProverWorkspace`, containing protocol scratch and opaque PCS scratch.
  `prove` creates temporary storage and delegates to `prove_with_workspace`; concurrent proofs
  use separate workspaces. Avoid global or circuit-interior mutable caches.
- Record canonical circuit identity, original/padded shape, field/layout and complete profile.
  On every call, check compatibility and current limits, including retained capacity, before
  buffer use or reservation. Mismatches reject; callers explicitly construct a new workspace.
- Public inputs, batch identity and witnesses may change within a compatible shape. Rebind them,
  recompute claims and commitments and start a fresh transcript for every proof. Retain only
  eligible capacity and approved immutable precomputations scoped to circuit/profile.
- Initialize reused storage before reading. Errors invalidate per-call state before reuse.
  Buffers owned by a live proof or commitment state cannot become scratch. Return only uniquely
  owned buffers after consuming/releasing state; native recycling requires reviewed ownership
  hooks. No allocation-free or memory-erasure guarantee is implied.
- Convert the packed table once per commitment and retain the original native encoding/tree in
  opaque owned state for opening. Moving the handle must not clone its buffers. Charge any
  fallback re-encoding explicitly. Compare fresh/reused outputs with changed inputs and
  valid–invalid–valid calls; separately verify allocation reuse and absence of stale state.

## Rust development rules

Read and follow [RUST-RULES.md](.agents/skills/RUST-RULES.md) in full before writing,
refactoring or reviewing Rust. It owns the general lint, error, type, structure, concurrency,
complexity, comment, testing and performance rules for all Rust targets. Implementation
workstreams also use the [evidence checklist](.codex/impl/rust-rules.md).

Workspace members inherit the prescribed lint policy. Run applicable checks and record
measurements locally. GitHub Actions is configured for workspace build, tests and doctests;
preserve the separate required local checks. Keep general rules in the linked source and
protocol obligations here.

## Commands and validation

Run the mandatory [pre-PR checks](.agents/skills/RUST-RULES.md#before-a-pr), including their
toolchain, feature-coverage and reporting requirements.

A root lockfile, inherited manifest lints and dependency policy are checked in.
[CI](.github/workflows/ci.yml) configures workspace build, tests and doctests; it does not replace
the required lint, dependency-policy, isolated-feature or measurement lanes.
S1 checks and measurement commands are documented in `scripts/README.md`.
Record their actual scope and outcomes locally, without publishing ignored evidence.

The workspace, lockfile and component targets exist, so the following lanes apply to current
component implementation work. These commands are requirements, not execution results. Run
isolated lanes separately; whole-workspace/all-features success does not prove verifier-only
isolation:

```sh
cargo check -p b-spartan --no-default-features --locked
cargo test -p b-spartan-core --no-default-features --locked
cargo test -p b-spartan-pcs --no-default-features --locked
cargo test -p b-spartan --no-default-features --locked
cargo test -p b-spartan-pcs --no-default-features --features prover --locked
cargo test -p b-spartan --no-default-features --features prover --locked
cargo test -p b-spartan-tests --no-default-features --locked
cargo test -p b-spartan-tests --no-default-features --features prover --locked
cargo test --workspace --features b-spartan-tests/prover --locked
cargo tree -p b-spartan-pcs --no-default-features -e features --locked
cargo tree -p b-spartan --no-default-features -e features --locked
cargo tree -p b-spartan-tests --no-default-features -e features --locked
cargo tree --duplicates
```

Testing currently registers prover-gated component `integration`, plus `aggregate_fixtures`
and `aggregate_negative` without a prover requirement. PCS separately owns `negative` and
`verifier_fixtures`; those names do not establish the future application suites in testing.
The registered PCS `ligerito` example and testing's `b1_fixturegen` are component consumers.

The following targets and the root `perf` profile remain absent. Preserve these commands as
downstream requirements, applicable after their targets and accepted contracts exist:

```sh
cargo bench -p b-spartan-pcs --bench pcs --no-default-features --features prover \
    --profile release --locked
cargo bench -p b-spartan-pcs --bench pcs --no-default-features --features prover \
    --profile perf --locked
cargo bench -p b-spartan --bench protocol --no-default-features --features prover \
    --profile release --locked
cargo bench -p b-spartan --bench protocol --no-default-features --features prover \
    --profile perf --locked
cargo test -p b-spartan-tests --no-default-features --features prover --locked \
    --test e2e slow_ -- --ignored --test-threads=1
cargo run -p b-spartan --example boolean_batch --no-default-features --features prover --locked
cargo run -p b-spartan --example reuse_workspace --no-default-features --features prover --locked
```

Both examples must execute and fail on any verification error; compilation alone is insufficient.
Inspect facade/PCS/native prover-feature absence in isolated runs; an empty upstream verifier-only
marker does not disable defaults. Testing must explicitly enable its own `prover` feature.

Scope and ownership remain separate from target availability:

| Work | Owner and prerequisite |
| --- | --- |
| Live witness claim, reusable protocol workspace and aggregate application APIs | G1/G2 and SIP-F01; their existing contracts and acceptance gates remain required. |
| Application fixture producer/checker, corpus and `integration`/`e2e`/`negative`/`verifier_fixtures` coverage | G3 under SIP-F01; generation needs reviewed inputs, approved profile and API-ready facade. `spartan_fixturegen` and `spartan_fixturecheck` remain absent. |
| BLAKE3 proving consumer and the two root facade examples | SIP-F01; required downstream consumers of the accepted application path. |
| Separate CLI and PCS/protocol release/perf benchmarks | Their CLI and benchmark workstreams; no CLI member, benchmark targets or `perf` profile exists yet. |
| Allocation, retained-capacity, ownership and recovery measurements | Required in the owning component/workspace milestone; broad benchmark deferral does not defer these checks. |

Spark, masking and grinding remain excluded; the optimizations listed under readiness remain
deferred. Required parent deliverables and deferred acceptance runs retain their own gates.
Absent downstream targets do not block unrelated component or documentation disposition, and
neither an absent target nor a registered but unexecuted lane counts as a pass. Scope documentation
does not close B1–B3, approve a profile or establish performance/security results.

## Required future test coverage

Core field/layout/claim and protocol ring/frontend component tests exist; a full composed protocol
suite remains pending. Build meaningful coverage
with independent Boolean, dense and MLE oracles using matching field/encoding conventions;
do not mirror production summands or trust the generator as its own oracle. Keep runtime,
parser and compile-only evidence distinct.

- Frontend cases cover AND/XOR truth tables, `(x+y)*1=0` at `(1,1)`, duplicate parity, constant
  mapping, non-power-of-two padding, singleton/multiple batches, no public/private bits and
  rejected empties. Verify sparse/dense agreement and shared matrix ownership.
- Field/ring cases cover bit/byte/packing boundaries, isomorphism arithmetic, MSB/LSB order,
  native encoder-row agreement, arbitrary points including zero/one, exact claim handoff,
  zero rounds/factors, expected initial sums and all terminal identities.
- Use real native commit/open/verify paths with roots fixed before opening points. Exercise both
  terminal obligations independently, retained-state ownership and accidental re-encoding/cloning.
  Test branch boundaries at `n_p=8/9` and `16/17`, plus scalar and larger recursive cases.
  Unapproved branches remain rejection-only; report their positive cases as outstanding.
  Use the approved native profile; do not weaken security policy or add a bypass for small fixtures.
- Replay hand-derived transcript vectors across stages with changed circuit, layout, profile,
  batch and public inputs. Test typed verification, canonical byte roundtrips and byte verification
  through the public facade. Verification requires no witness.
- Test fresh versus reused workspaces with changed witnesses/public inputs, valid–invalid–valid
  sequences, incompatible circuit/shape/profile and tightened limits, including retained capacity.
  Verify correctness and eligible allocation reuse independently.
- Start semantic mutations from accepted controls and alter one property at a time. Include
  valid-but-different circuits, public inputs, batch order/identity and valid-but-unapproved
  profiles; demonstrate acceptance under their own approved context when one exists.
- Mutate initial/terminal claims, tensors, point/value/root, row data, in-range query indices,
  valid-sized sibling hashes, terminal entries and residuals. Test compensating false claims
  against premature batching, changed stage order and transcript restarts.
- Test malformed counts/lengths, unsupported versions/flags, oversized allocation/work claims,
  overflow, truncation and trailing bytes with bounded fuzz/mutation runs. All 128-bit patterns
  are valid field elements; do not invent an out-of-modulus scalar test. Preserve minimized,
  deterministic regressions. A panic on external malformed input is a failure.
- Apply the [test assertion rules](.agents/skills/RUST-RULES.md#tests). Show successful
  decoding/shape validation before attributing rejection to algebra or authentication;
  isolate later checks locally when earlier transcript failures can mask them.
  Dummy backends, parser rejection, ignored tests and `Unimplemented` do not prove correctness.

Keep synthetic whole-proof fixtures in testing and component vectors with their owners. Record
schema/fixture version, generator revision/seed, exact dependency pins, field/basis/layout/profile,
original/padded dimensions, canonical circuit/public/batch context, roots/claims, lengths/hashes
and expected outcomes. Verifier fixtures need no witness; keep generation inputs separate.
Generate replacements only through explicit reviewed prover-enabled maintenance after contracts
freeze, with independent oracle checks and byte diffs. Verification tests never fetch, regenerate
or silently skip fixtures, or invoke external witness generators. Missing/stale fixtures and hash
mismatches fail. Apply loading limits even to intentionally malformed fixtures.

Separate PCS and testing verifier-only suites must execute nonzero positive and negative cases.
Future full-application acceptance requires testing's `integration`, `e2e`, `negative` and
`verifier_fixtures` targets; gate generated cases/helpers on `prover`, keep fixture lanes enabled
without it and prevent dev-dependency leaks.
The selected PR49 aggregate component scope permits separate `aggregate_fixtures` and
`aggregate_negative` targets without proving features, using the checked aggregate component
API and newly reviewed nontrivial Boolean inputs. The PCS-owner suite remains separate; these
targets do not satisfy the future full-application quartet or E2E obligations. Their scope is
authorized; implementation, fixture qualification and technical acceptance remain pending.
Keep new capture support private to protocol owner tests under `prover`. Preserve the removed
ring corpus, loader and target registrations. Do not copy, relocate, embed or regenerate ignored
captures into tracked assets as a publication workaround. Newly derived inputs and their capture
contract require independent review before generation, installation or target registration.
Run named ignored `slow_` E2E cases serially with recorded dimensions, seed/profile, resource budget
and expected counts. Ordinary correctness tests must not be ignored. Report passed/failed/skipped
counts by target and feature mode. Proving-API absence checks enumerated in Spec §9.1.5 are
mandatory in isolated verifier-only mode, with successful dependency setup and paired prover
availability controls. Broader hidden-state/native-type misuse checks remain optional. Preserve
mandatory ownership doctests; compile-only evidence supplements runtime tests.
Cross-package CLI process tests need an explicitly built executable path.

## Performance and measurements

- Store one immutable shared matrix set with contiguous row-offset/index storage and borrowed
  evaluation views. Do not clone matrices per batch or stage. Use typed slices/views and owned
  buffers across crates, without serialization, RPC, boxed hot-loop dispatch or per-element
  callbacks. Crate boundaries alone provide no speedup.
- Field conversion costs O(P) and a native buffer; it is not zero-copy. Retain the tower table
  while ring switching needs it. Distinguish peak/live/retained bytes, reusable capacity, native
  allocations and commitment-state ownership. Report every repeated encoding/hash pass.
- Measure circuit normalization/preprocessing, witness generation, public-input binding,
  matrix work, each sumcheck, ring switching, conversion, commitment/opening, verification and
  proof bytes separately. Record original/padded dimensions, nonzeros, revisions, toolchain,
  features, hardware, threads, profile, commands and sampling method.
- Vary batch size with the circuit fixed, then circuit size with batch fixed. Matrix storage is
  `O(s+m+n)` for total nonzeros s and input wires n; matrix products cost `O(B*s)`. The shared
  matrix terminal evaluation can be batch-independent, but the whole verifier is not: public
  input reading, sumcheck rounds and PCS geometry still contribute. Include padding costs.
- Measure cold `prove` and repeated `prove_with_workspace` for the same circuit/shape/profile.
  Reuse reduces eligible allocations, not statement binding, changed-witness conversion or
  per-proof algebra. Keep timing comparisons in benchmarks, not flaky unit-test thresholds.
- After implementation, run both PCS and protocol benchmark targets with `prover`, under ordinary
  release and the proposed `perf` profile. The latter inherits release with thin LTO, one codegen
  unit and line-table debug info; compare runtime, peak memory, binary size and compile/link cost
  using identical fixtures and threads. Do not force unsafe casts, blanket inlining or changed
  panic behavior to compensate for crate boundaries. No speedup is implied before measurement.

## Changes, review and reporting

- Respect `.gitignore` as a publication boundary. Never use `git add -f`/`--force`,
  low-level index writes, archives or API uploads to publish ignored paths. Do not weaken
  ignore rules or relocate ignored local records to evade them. Plans, allowlists and review
  approvals do not authorize an exception; this rule supersedes contrary delivery instructions.
  Keep ignored plans, research and review records local, including `.codex/` and `docs/`.
- Before staging and before every push, check candidate paths, the index and every outgoing
  commit with Git's ignore rules, using `git check-ignore --no-index` for tracked paths too.
  Any included ignored path blocks publication, even if a later commit deletes it. Preserve
  local files when removing accidental tracking; never rely on `.gitignore` alone to hide
  files that are already tracked. Record the check locally without publishing ignored evidence.
- Keep changes focused and preserve unrelated work, including untracked files. Read and compare
  untracked deliverables directly because ordinary `git diff` can omit them; keep a temporary
  before-edit copy when needed and use `git diff --no-index` for comparison and whitespace checks.
- Discuss larger changes in an issue before implementation. Use a short kebab-case feature branch
  from the default or maintainer-selected base and submit a PR against that base. Fetch/rebase
  before review; coordinate before rewriting shared commits. Keep coherent commits, squash
  fixups and use `type(optional-scope): description`.
- Update affected documentation and meaningful behavior/recovery tests. Keep documentation within
  100 columns where practical. Explain proof meaning, verification, API, encoding, assumptions
  and performance changes separately from behavior-preserving refactors. PRs state the problem,
  resulting behavior, validation, related issue and material limitations.
- Follow Semantic Versioning; 0.1.0 interfaces are early-stage. User-visible changes need a
  concise past-tense `Unreleased` change-log entry, with a PR link when available. Prefix breaking
  entries with `[BREAKING]` and explain migration impact. Internal maintenance without user-visible
  effects needs no entry. Keep entries unreleased until release preparation.
- Bug reports include inputs/reproduction, expected/actual behavior, revision, OS, toolchain,
  diagnostics and prior investigation. Feature proposals explain the use case, desired behavior
  and alternatives.
- Distinguish prescribed rules from configured enforcement and executed checks from intended
  validation. Report failures, missing tools/configuration and deferred work explicitly. Never
  present unexecuted acceptance criteria, upstream probes or borrowed test patterns as completed
  protocol coverage.
