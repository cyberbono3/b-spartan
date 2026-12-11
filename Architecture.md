# Binary Spartan architecture

Status: **implemented research components with a planned application architecture;
full technical acceptance and runtime/profile approval remain pending**.
Derived from [Spec.md](.codex/Spec.md), with the O2 selection synchronized on 2026-11-17.
The specification governs
mathematical definitions, dependency evidence and acceptance criteria; this document
organizes them into component responsibilities and integration contracts. It does not
resolve the specification's research gates or define a final interoperable wire format.

ENGINEERING CHOICE, selected by the user on 2026-11-21: new retained-state, arbitrary-point
driver, factored-verifier and integration code belongs in PCS over published native primitives.
No Ligerito fork is created or extended. This changes ownership and implementation identity,
not the selected algebra, bytes, profile or technical acceptance requirements. Historical
external work keeps its original evidence scope.

S1 implements a four-member component workspace and the core tower-field byte contract,
with independent field tests and the existing Rust 1.98.1 toolchain pin. S2 adds allocation-free
checked layouts and borrowed packed claims, documented in [core contracts](crates/core/README.md).
S3 adds a provisional shared P3/Keccak transcript and framing/typed-driver contract tests.
S4 adds bounded byte primitives and shared cumulative byte/allocation/work budgets; whole-proof
codecs and final cross-layer conformance remain pending.
PCS adds allocation-free candidate O2 geometry, event counts and fail-closed profile admission,
documented in [PCS contracts](crates/pcs/README.md). Its prover-gated commitment/state component
reuses published native encoding and trees with checked ownership/resource boundaries.
Local arbitrary-point opening, verification and ring components exist; no runtime profile is
approved. Protocol also supplies the PR1 canonical Boolean frontend, borrowed inputs, direct
evaluations and candidate circuit bytes/identity, plus PR2 caller-policy preflight and conditional
event diagnostics. Testing runs PCS component controls, independent frontend Boolean/dense/MLE
checks and caller-policy controls. The composed proof, CLI and remaining APIs below
are target designs. B1–B3 technical acceptance remains pending.

The [B1 component status](crates/pcs/README.md#b1-acceptance-status) records the reviewed local
PCS implementation, finite contracts, transferred lifecycle obligations and completed local
validation. The user deferred the n25/n28 boundary runs to
[issue #69](https://github.com/cyberbono3/b-spartan/issues/69). Evidence assessment and progress
documentation retain that gap; full B1 acceptance still awaits those results and final review.

The `b-spartan-hashes` application member owns separate BLAKE3 and SHA-256 raw compression
modules and a Keccak-f triple-permutation module. Each retains its circuit, witness state, input
representation and public witness-check runner. Private concrete helpers share resource accounting,
argument parsing, relation-check setup and raw-row storage. The application's normal dependencies
consume protocol/core and pinned P3 primitives; its controls stay with their application owners.
All algorithm modules are always available; default features remain empty and `prover` forwards
facade proving. Combining the package also combines its normal dependency closure, including
pinned P3 BLAKE3. SHA-256 and Keccak oracle adapters remain test-only. Default proving remains
fail-closed pending the facade/profile.

**Experimental and non-zero-knowledge.** Queries and terminal data expose
witness-dependent information; private witness inputs are not guaranteed confidential.
The 100-bit target is unapproved. There is no production, audit, knowledge-soundness or
quantum-security claim.

## 1. System boundary

The library proves and verifies an ordered batch of Boolean R1CS assignments sharing
one immutable sparse matrix set. The public library is `b-spartan`; a thin CLI calls
that facade. The verifier receives its expected circuit, public inputs, batch identity
and policy from the caller, then evaluates the shared matrices directly.

The proof pipeline is:

```text
checked Boolean batch
    -> packed private table and original commitment
    -> outer Spartan sumcheck
    -> inner Spartan sumcheck and public-input identity
    -> P3 bit ring switching
    -> exact packed point/value opening in local PCS over native Ligerito primitives
```

The baseline uses GF(2^128), 128 witness bits per packed element, ordinary sumchecks,
unique decoding, no grinding and terminal tables of at most eight variables. Spark,
zero-knowledge masking, chaining, four-round skipping, parallel scheduling and explicit
hardware tuning are outside this baseline. No compatibility with the paper's proof bytes
or optimized performance is assumed. See [Spec §§1–3](.codex/Spec.md#1-purpose-scope-and-security-limitations).

## 2. Workspace and dependency direction

Arrows mean “depends on.” Published native primitive packages stay outside the workspace;
the required new PCS orchestration is local.

PCS commitment/field tests execute in the testing crate's prover-only integration target.
It includes the canonical PCS source files as private modules so private ownership assertions
need no public test API. This compiles a source-equivalent component; the public admission check
also calls the actual PCS dependency, and the relocated borrow-check doctest targets its public API.
Optional native test dependencies use the same workspace pins. No library depends on testing.

```text
b-spartan-cli
  |
  v
b-spartan (public facade)
  +--> b-spartan-core
  |      `--> P3 field, point, challenger and Keccak
  +--> b-spartan-pcs
  |      +--> b-spartan-core
  |      `--> Published Ligerito commitment helpers
  |             `--> Native binary fields, Reed-Solomon and Merkle
  `--> P3 sumcheck, MLE and bit ring switching

b-spartan-tests (unpublished; development only)
  +--> b-spartan
  +--> b-spartan-pcs
  `--> b-spartan-core

b-spartan-hashes (unpublished application)
  +--> b-spartan
  +--> b-spartan-core
  `--> P3 BLAKE3
```

| Directory / package | Responsibility | Boundary |
| --- | --- | --- |
| `crates/core` / `b-spartan-core` | Field bytes, validated layout, packed claim, transcript engine and bounded byte primitives | No circuit, whole proof, backend or CLI dependency. |
| `crates/pcs` / `b-spartan-pcs` | Local native-compatible driver, factored functional, profile, conversion, retained state, scratch and opening codec | Depends on core and reviewed native primitives; never imports the facade or R1CS. |
| `crates/protocol` / `b-spartan` | Facade, canonical R1CS, Spartan composition, ring adapter, workspace, aggregate proof and policy | Uses core and PCS contracts; native field/proof types remain hidden. |
| `crates/cli` / `b-spartan-cli` | Arguments, input/output and demonstrations | Uses the facade; contains no cryptographic protocol logic. |
| `crates/testing` / `b-spartan-tests` | Cross-crate integration, E2E, adversarial tests and whole-proof fixtures | Unpublished consumer of the three libraries; no application or development target depends back on it. |
| `crates/hashes` / `b-spartan-hashes` | Separate BLAKE3, SHA-256 and Keccak circuits, witnesses and command runners; private shared application helpers | Unpublished application consuming protocol/core/P3; never depends on testing. |

This is one concrete PCS backend. There is no generic plugin framework, runtime backend
selector, separate errors crate or extra facade crate. Keep crate-local errors with their
contracts and map them into facade errors. Only contracts needed across a boundary are public.

Proposed source map:

```text
Cargo.toml                       virtual workspace, shared pins, profiles and patches
Cargo.lock                       one application lockfile
rust-toolchain.toml              preserve Rust 1.98.1
crates/
  core/src/
    lib.rs                      module declarations and narrow re-exports
    field.rs                    BinaryField128 and canonical field bytes
    layout.rs                   checked dimensions, packing and basis identifiers
    claim.rs                    prescribed packed point/value
    transcript.rs               shared state and framing primitives
    codec.rs                    bounded byte/length operations
  pcs/
    Cargo.toml                  explicit PCS benchmark registration
    src/
      lib.rs                    concrete PCS boundary
      params.rs                 geometry, approved profile and branch selection
      adapter.rs                field/order mapping, ProverState and ProverScratch
      opening.rs                local consuming opening and verification driver
      functional.rs             factored equality/generator functional
      transcript.rs             fallible adapter borrowing core transcript
      wire.rs                   bounded native opening codec
    benches/
      pcs.rs                    conversion, commitment and retained opening
  protocol/src/
    lib.rs                      public facade and selected re-exports
    r1cs.rs                     sparse matrices, checked circuit/statement/witness
    prover.rs                   proving entry points and ProverWorkspace
    protocol.rs                 stage order and terminal identities
    sumcheck.rs                 outer/inner RoundProver adapters
    ring_switch.rs              P3 reduction and exact claim handoff
    proof.rs                    aggregate messages and shape
    params.rs                   verifier policy, limits and composed error ledger
    wire.rs                     top-level bounded encoding/decoding
  cli/src/main.rs               thin application
  hashes/
    src/lib.rs                  public algorithm modules; private shared helpers
    src/blake3/                 compression circuit, inputs, witnesses and runner
    src/sha256/                 raw compression circuit, inputs, witnesses and runner
    src/keccak/                 triple-permutation circuit, inputs, witnesses and runner
    src/resource.rs             bounded resource accounting
    src/command.rs              bounded argument parsing
    src/batch.rs                borrowed relation-check setup
    src/rows.rs                 bounded raw matrix storage
    tests/blake3/unit/          BLAKE3 owner-private tests
    tests/sha256/               SHA-256 owner-private tests and data fixtures
    tests/keccak/               Keccak owner-private tests, oracles, fixtures and tools
    tests/public_api.rs         external command-runner and error paths
  testing/
    src/lib.rs                  minimal target; no production helper API
    tests/common/               independent cases, oracles, fixtures and mutations
    tests/integration.rs        cross-layer contracts
    tests/e2e.rs                public facade, bytes and workspace lifecycle
    tests/negative.rs           fixture and generated rejection cases
    tests/verifier_fixtures.rs  verification without proving features
    fixtures/                   synthetic proofs, context and provenance manifest
benches/
  protocol.rs                   batch scaling and workspace reuse
examples/
  boolean_batch.rs              small batch through the facade
  reuse_workspace.rs            successive compatible proofs
```

Each library also has its own `tests/` directory for public component contracts and
inline unit tests for private invariants. PCS benchmark sources live in `crates/pcs/benches/`;
protocol benchmarks and examples remain in root `benches/` and `examples/`. Each target is
registered by its owning PCS/protocol member. The virtual root has no Cargo targets.
See [Spec §4.1](.codex/Spec.md#41-crate-boundaries-modules-and-public-api).

The hash application's algorithm tests retain their selected external layouts and are loaded as
private `#[cfg(test)]` children of their owning modules. Shared-helper invariants use owner-inline
tests. The public API is `b_spartan_hashes::{blake3,sha256,keccak}`; each module exports `run` and
its existing algorithm error type. No compatibility package, unified CLI or new proof API is added.

## 3. Domain model and trusted context

### 3.1 Circuit, statement and layout

`Circuit` owns one canonical A/B/C set over GF(2), dimensions and its digest. Store rows
as contiguous offsets and sorted unique column indices; nonzero coefficients are one.
Trusted input construction cancels duplicate columns by parity and removes zeros.
Canonical serialized circuits must already be normalized; their decoder rejects
duplicates, unsorted indices and explicit zeros.

Original columns are `[1, public, private]`, with `n=1+l+v`. Require `m>=1` rows and
`b>=1` instances; allow `l=0` and `v=0`. Values and coefficients must be bits. Padding is
derived with checked arithmetic under caller limits:

```text
B = next_power_of_two(b)             M = next_power_of_two(m)
H = next_power_of_two(max(128,l+1,v))  N = 2H
d_t = log2(B)                        d_x = log2(M)
d_h = log2(H)                        d_y = 1+d_h
ell = d_t+d_h                        P = B*H/128
n_p = log2(P) = ell-7                D = d_t+d_x
```

`X[t,k]` contains the constant/public half; `W[t,k]` contains the private half.
For real instances, `X=[1, public, zeros]`; padded instances have `X=0`.
The full assignment is `Z[t,h,k]=(1-h)*X[t,k]+h*W[t,k]`. A shared `M x N` matrix set
uses that mapping; matrices are never replicated per instance.

The honest prover zero-fills unused private slots and padded instances. Unused private
columns do not constrain their values; padded instances satisfy the homogeneous relation.
The proof does not certify zero padding bytes without additional constraints.

Tables use MSB coordinate order. `W[t,k]` has address `t*H+k` and point `(r_t,u)`.
Outer sumcheck binds batch then row coordinates; inner sumcheck binds selector then
half coordinates. Packing uses the last seven point coordinates, corresponding to the
low seven table-index bits. Within bytes, witness bits are LSB-first.

### 3.2 Representation boundaries

| Boundary | Representation / rule |
| --- | --- |
| Public arithmetic, claims and transcript | P3 `BinaryField128`, with tower coordinate basis `beta_j`. |
| Packed table | `T[q]=sum_j beta_j*W[128*q+j]`; `beta_0=1`. |
| Internal GHASH arithmetic | Pinned field isomorphisms to `Ghash128`, modulus `x^128+x^7+x^2+x+1`. |
| Native PCS | Convert tower values through GHASH polynomial coordinates into `BinaryElem128`. |
| Native evaluation point | Convert every coordinate and reverse MSB order to native LSB order; preserve flat table order. |
| Application field bytes | Proposed canonical 16-byte little-endian tower encoding, separate from dependency codecs. |

Tower/GHASH conversion is an isomorphism, not reinterpretation of the same `u128`.
Field conversion and coordinate reversal are separate operations. Perform the native
table conversion once per commitment, including its allocation in the cost model.

Booleanity against a malicious prover depends on PCS binding and sound ring switching:
each committed field element has a unique 128-bit coordinate decomposition. Honest
input bit checks alone do not establish this property.

### 3.3 Authority and validation

| Source | Authoritative data |
| --- | --- |
| Caller or trusted circuit registry | Expected circuit, ordered public bits, batch identity, permitted version/profile, security model/minimum and resource limits. |
| Verifier derivation | Circuit digest, padded shape, degrees/rounds, packed geometry, PCS schedule, challenges, query indices and opening points. |
| Proof | Roots, evaluations, messages, paths and terminal data; header fields are checked echoes only. |

The circuit digest binds versioned `m,l,v`, canonical row lengths/indices for A, B and C,
and layout/basis identifiers. Public inputs and batch identity are bound separately in
their declared order. An echoed digest cannot authorize a circuit or a weaker profile.

Constructors validate before exposing immutable circuit/statement data. `verify` checks
proof shape even for an in-memory `Proof`; construction is not a validation bypass.
`verify_bytes` derives nested lengths from trusted context before allocation. Verification
needs no witness and never materializes the full witness table. See
[Spec §§2–3](.codex/Spec.md#2-mathematical-statement-and-conventions).

## 4. Public interfaces and ownership

The facade re-exports the types needed by callers. These signatures are design sketches,
not implemented or stabilized interfaces:

```rust
#[cfg(feature = "prover")]
pub fn prove(
    statement: &Statement<'_>,
    witness: WitnessBatch<'_>,
    policy: &VerifierPolicy,
) -> Result<Proof, ProveError>;

#[cfg(feature = "prover")]
pub fn prove_with_workspace(
    statement: &Statement<'_>,
    witness: WitnessBatch<'_>,
    policy: &VerifierPolicy,
    workspace: &mut ProverWorkspace,
) -> Result<Proof, ProveError>;

pub fn verify(
    statement: &Statement<'_>,
    policy: &VerifierPolicy,
    proof: &Proof,
) -> Result<(), VerifyError>;

pub fn verify_bytes(
    statement: &Statement<'_>,
    policy: &VerifierPolicy,
    bytes: &[u8],
) -> Result<(), VerifyError>;
```

`Statement<'a>` borrows a checked circuit and ordered public inputs; `WitnessBatch<'a>`
borrows per-instance bits. `Proof` owns messages. `VerifierPolicy` embeds a validated PCS
profile and application limits rather than duplicating PCS geometry.

`ProverWorkspace::new(statement, policy)` validates its compatibility key and reserves
bounded storage. The key includes circuit identity, original/padded batch dimensions,
field/layout identifiers and the complete PCS profile. Every call rechecks compatibility
and current limits, including retained capacity. Changing circuit, shape or profile
requires a new workspace; public inputs, batch identity and witness values may change
within the same compatible shape.

`prove` creates temporary scratch and delegates to `prove_with_workspace`. A reusable
workspace contains Spartan/ring scratch and opaque PCS `ProverScratch`. Each proof uses
a fresh transcript, new commitments and a new PCS `ProverState`. Capacities and approved
immutable precomputations may survive; claims and transcript state do not.

PCS commitment returns an opaque owned state retaining the original native table,
encoding and tree. Opening borrows or consumes that state without cloning its buffers.
Only uniquely owned buffers released from that state may return to scratch. Buffers
owned by live states or returned proofs are unavailable for reuse. Errors invalidate
per-call state; subsequent calls initialize buffers before reading and recompute all
witness-dependent data. Concurrent proofs use separate workspaces.

Native reuse requires reviewed upstream ownership hooks; unreusable allocations are
released and measured. There is no allocation-free or memory-erasure guarantee. See
[Spec §4.1](.codex/Spec.md#41-crate-boundaries-modules-and-public-api).

## 5. Protocol orchestration

`protocol::protocol` owns stage order and all cross-stage checks. Core owns the mutable
transcript; PCS borrows it. Each stage must discharge its terminal relation before the
verifier accepts the next claim as established.

| Stage | Message / result | Mandatory verifier responsibility |
| --- | --- | --- |
| Context | Checked statement and policy | Derive shape/profile, enforce limits and bind all expected context. |
| Commit | Original root of packed `T` | Bind before any witness-dependent verification challenge. |
| Outer | Degree-three sumcheck over `(t,x)`, then `(a_star,b_star,c_star)` | Expected initial sum zero; exact `D` rounds; terminal equality against the randomized row residual. |
| Inner | Sample `rho` after the triple; degree-two sumcheck over wires | Expected sum `a_star+rho*b_star+rho²*c_star`; exact `d_y` rounds. |
| Witness claim | `w=W(r_t,u)` at `r_y=(h,u)` | Direct sparse matrix evaluation and public-input MLE establish the terminal identity. |
| Ring | Complete P3 bit reduction | Bind/check tensor, product sumcheck and final factor; obtain prescribed `T(z)=t`. |
| PCS | Opening against original root | Verify exactly the returned point/value with the approved native branch and shared transcript. |
| Finish | All identities and bytes consumed | Accept only after all algebra, authentication, policy and EOF checks pass. |

For the outer reduction, define `a=AZ`, `b=BZ`, `c=CZ`. Sample
`tau in F^D` and check the sum of `eq(tau,(t,x))*(a*b+c)` is zero. Its terminal value
must equal `eq(tau,r)*(a_star*b_star+c_star)`. Random weighting prevents deterministic XOR
cancellation of failed Boolean rows.

For the inner reduction, set `K(y)=A(r_x,y)+rho*B(r_x,y)+rho²*C(r_x,y)`.
Its terminal value must equal `K(r_y)*((1-h)*X(r_t,u)+h*w)`. The verifier computes
`K` from shared sparse matrices and `X` from expected public inputs; neither comes
from prover-selected tables.

Use P3 generic sumcheck with new degree-three/two `RoundProver` adapters. Check every
proof initial claim against the caller-computed value, round relation
`g(0)+g(1)=running_sum`, exact degree/count and terminal identity. Require zero grinding
witnesses. Choose distinct interpolation nodes through the pinned field APIs, converting
tower-selected nodes through the isomorphism for GHASH arithmetic.

Never divide by `eq(tau,r)`, `h` or `K(r_y)`; zero challenges/factors are valid.
For `B=M=1`, check the outer terminal relation even with zero rounds. For `P=1`, the
ring reduction still yields a constant claim requiring an approved PCS opening branch.

The ring adapter reuses the complete P3 reduction, including its tensor consistency
check and degree-two product sumcheck. It consumes the incoming MSB-order `(r_t,u)`
without reversal and forwards the returned packed point/value unchanged to PCS.
Only the PCS adapter converts that point into native order. See
[Spec §3.2](.codex/Spec.md#32-spartan-reductions) and
[§5.1](.codex/Spec.md#51-reuse-the-complete-bit-ring-switch-reduction).

## 6. Native PCS integration contract

The selected route implements the missing orchestration in PCS over released `ligerito 0.8.0`
and its selected native primitives. Stock indexed claims cannot open the arbitrary field point
emitted by ring switching. The local driver must generalize the initial equality functional and
factored verifier and open retained commitment state. Reuse field, RS and Merkle algorithms;
their private indexed driver is a reference, not a public arbitrary-point retained-state API.

The planned local boundary uses concrete `commit`, `open` and `verify` operations:

| Operation | Inputs / result |
| --- | --- |
| `commit` | Validated parameters, packed table and scratch; returns original commitment and opaque retained state. |
| `open` | Same parameters, original root, prescribed point/value, retained state and borrowed transcript; returns an owned opening. |
| `verify` | Trusted parameters, original root, prescribed point/value, opening and borrowed transcript; returns success or a typed error. |

The original root is fixed before the opening point is known. The adapter checks the
opening's root against it; a later commitment or standalone evaluation sumcheck followed
by a no-claim PCS proof cannot satisfy this contract.

For recursive openings, retain the native integrated claim path:

1. Initialize `Q_0=alpha_eval*eq(z,.)` and `claim_0=alpha_eval*t` after binding
   root, point and value. Equality tensor pairs are `(1-z_i,z_i)`, with no division.
2. Reshape `f` as `X[row,col]=f[col+C*row]`; partially sumcheck the product over
   column variables. Fold table and public functional by the same challenges once.
3. Bind the next root, or the complete terminal table, before querying the previous root.
4. Authenticate full rows at sorted distinct indices. Fold rows using the column
   challenges to obtain generator-row claims on the reduced table.
5. At nonfinal batching steps, retain powers-of-alpha row coefficients. Absorb the
   combined row value, then use fresh beta to glue it to the restricted residual.
   Preserve the initial equality functional through every fold and glue.
6. At termination, check both final authenticated encoded-row/fold relations and the
   residual inner product against the revealed table of at most 256 field values.

Keep the native unnormalized novel basis, domain `from_bits(q)` and generator factors
`(1,s_k(from_bits(q)))`. MLE table values also act as additive-code coefficients;
this does not require an inverse NTT. P3 normalized Cantor factors are incompatible
with this commitment map. Use factored verifier functionals instead of materializing
full generator rows.

The native commitment map is fixed for this proposed profile:

```text
row digest = SHA256(u32_le(row_length) || native_bytes(row))
leaf       = BLAKE3(row_digest)
parent     = BLAKE3(ordered child digests)
root       = 32 bytes
```

Validate little-endian `BinaryElem128` memory layout and `u32` row lengths before entry.
Outer wire canonicalization does not make native in-memory hashing portable. Geometry
and level identity are transcript-bound; adding leaf/node prefixes or changing hashes
requires a separately reviewed profile.

| Input range / branch | Proposed handling | Readiness |
| --- | --- | --- |
| `P<=256`, including `P=1` | `R=P,C=1,M_code=4P`; reveal table, rebuild exact original native root and check MLE directly. | Requires reviewed direct/scalar branch; no PCS random queries or sumchecks. |
| `9<=n_p<=16` | Selected O2: two committed levels, folds `[n_p-8,1]`, row domains 1024/512, terminal reveal of 128 elements. | Preserves native minimum recursion; local arbitrary-point implementation and branch review still required. |
| Larger recursive inputs | Native folds, rows, glues and terminal checks. | Local arbitrary-point implementation and approved geometry still required. |

Reject unsupported branches before calling native APIs that can assert or index an
empty scalar terminal. No branch becomes approved merely because its dimensions pass
the stock validator. See [Spec §5.2](.codex/Spec.md#52-selected-native-ligerito-extension-contract)
and the [reuse verdict](.codex/plans/binary-spartan-evidence/ligerito-reuse-verdict.md).

Normal application entry points stay closed without profile approval. Reviewed owner-private
component controls use real checked functions and candidate geometry with every non-policy
validation and the selected query schedule intact. Real commit alone constructs state; no
approval token, bypass feature or public invariant escape is added for tests. Report these
controls as component conformance. Cross-crate successful access needs its own interface review.

## 7. Transcript, wire format and failure handling

Core owns one Keccak-based P3 challenger. Protocol owns sequencing; one local selected-field,
fallible PCS adapter borrows the same state for the local driver. The released generic native
trait is infallible and does not satisfy this contract. Core sampling itself is infallible;
the adapter checks its work/draw limits and propagates actual framing/reservation errors.
It must not reseed or create an independent PCS transcript. Keccak circuit/FS
hashing and SHA256/BLAKE3 commitments have distinct roles and security obligations.

The proposed identifiers are `binary-spartan/research-v1` and
`ligerito-native-gf128-extension-v2`, with explicit layout/basis IDs. Draft v2 records
the O2 schedule selection; runtime approval, frozen grammar and matching vectors
remain blocked by B1–B3. A schedule or commitment-map change requires versioning.
Proposed application framing is:

```text
u32_le(label_length) || label || u64_le(payload_length) || payload
```

Feed frames through `TranscriptField::observe_seed`: the pinned implementation adds
its own padded 16-byte length field and padded chunks. This is not raw byte absorption.
Field/digest messages keep their pinned absorption paths. P3's typed field codec is
big-endian, whereas the proposed outer field codec is little-endian; decode outer bytes
to fields before invoking drivers. Hashing the proof byte stream is not a substitute.

The causal schedule is context → witness root → outer rounds → terminal triple → rho
→ inner rounds → witness evaluation → ring tensor/reduction → PCS claim and folds.
Next roots/terminal tables precede row queries; combined row claims precede fresh beta.
P3/native drivers already absorb some shapes and claims: adapters must not duplicate
those events asymmetrically. All challenges are full-field; zero is permitted.
Exact labels, extraction bytes, unbiased distinct-query sampling and direct-branch
vectors remain B3 work.

Top-level proof sections are context echoes, witness root, outer rounds/triple, inner
rounds/witness evaluation, ring tensor/rounds/packed evaluation, PCS messages/rows/paths
and terminal table. Points and queries are derived; any redundant fields must match.

`protocol::wire` owns the envelope and delegates the opening to `pcs::wire` using
verifier-derived geometry and a shared total budget. `core::codec` supplies byte
primitives, not authorization to allocate. Check exact or shape-capped counts, integer
conversions, total bytes, aggregate allocation/work, rows, path depths and terminal size.
Reject unknown versions, unapproved profiles, noncanonical encodings, overflow,
truncation and trailing bytes. The final grammar remains unfrozen under B3.

Use typed errors distinguishing invalid context/policy, incompatible workspace,
resource limits, malformed encoding, initial-claim/sumcheck failure, public identity,
ring reduction, authentication and PCS consistency. Prevalidate dependency preconditions;
panic-catching is not malformed-proof handling. Both typed and byte verification paths
enforce the same semantic checks. See [Spec §6](.codex/Spec.md#6-transcript-and-proof-format).

## 8. Policy and unresolved decisions

`pcs::params` owns PCS geometry, supported branches and native event accounting.
`protocol::params` composes it with outer/inner/ring terms, approved security model and
resource limits. Profiles come from caller policy, never proof-selected autosizing.

The selected O2 remediation schedule uses candidate range `P<=2^28`, rate 1/4 and
160 distinct queries per queried committed level. Direct/scalar inputs `n_p<=8`
have no PCS queries. For `9<=n_p<=16`, use folds `[n_p-8,1]` and terminal dimension
seven. For `17<=n_p<=28`, use `c_i=min(8,n_i-8)` until eight variables remain.
The unchanged maximum-size sequence is `28 -> 20 -> 12 -> 8`; native `initial_k=8`,
`ks=[8,4]` and `recursive_steps=2` describe three committed levels. Runtime/security
approval remains pending; selection does not enable a default or establish a 100-bit bound.

The composed ledger must include residual testing, outer/inner sumchecks, rho batching,
ring switching, initial PCS claim batching and rounds, subsequent rounds, native
`(queries_i-1)/2^128` row batches, beta glues, unique-decoding tests and proximity terms.
It also needs binding/extraction and separate hash/Fiat–Shamir composition assumptions
and budgets. The released security calculator and generic P3 reporting types cannot
establish these obligations. Direct reveal needs its own branch accounting.

| Gate | Affected owners | Evidence required before implementation readiness |
| --- | --- | --- |
| B1: complete native construction | PCS and native dependency reviewers | Local recurrence, encoder, direct/scalar, recursive and lifecycle evidence is reviewed at the recorded identity. Deferred n25/n28 results and their final acceptance remain outstanding; see the PCS status above. |
| B2: security/profile approval | PCS parameters and facade policy | Approved per-size schedule, theorem applicability, complete algebraic/binding composition, claimed property/model and hash/FS budgets. |
| B3: transcript and bytes | Core, PCS and protocol | Frozen call mapping, messages, encodings, query sampling and bounds; validated native byte layout; hand-derived cross-layer transcript/commitment vectors. |

These gates preserve [Spec §10.2](.codex/Spec.md#102-blocking-decisions). Documentation may
describe implemented components and target contracts at their actual evidence scope; it cannot
approve an application or security profile. [Spec §7](.codex/Spec.md#7-parameters-security-model-and-soundness-ledger)
remains the source for conditional calculations. The retained-state API is an additional
required integration/performance deliverable; buffer reuse alone cannot resolve B1.

## 9. Build and dependency configuration

Use a virtual workspace with resolver 3, five explicit members and
`default-members=["crates/protocol"]`. Members inherit edition 2024, version and shared
dependency pins. Keep one root lockfile/target directory, root profiles/patches and the
existing toolchain. This does not assert a tested minimum Rust version.

All P3 dependencies use revision `f09676cc247dca9ab257314ed89ae9284540a03f` from
`https://github.com/cyberbono3/Plonky3`. The user-approved dependency decision adopts this
single source: its only change from upstream
`0d803737b681774186cd283b1fd2d8e493655c82` aliases the workspace `paste` dependency to
exact `pastey 0.2.3`. The field and protocol source bytes remain unchanged; dependency
qualification remains distinct from protocol acceptance. The audited native base is
`ligerito 0.8.0`, with field 0.7.2,
Reed–Solomon 0.7.0 and Merkle 0.7.1 components. Require the reviewed immutable first-party
implementation revision plus exact native release/checksum/lock/feature identities and clean
replay. Stock dependency success is not evidence for the new local driver. A development
path patch is not a reproducible dependency identity. Native direct dependencies disable
defaults and explicitly enable `std`; inspect sibling resolution and duplicate types.

| Feature boundary | Planned behavior |
| --- | --- |
| Core | Shared native Rust contracts; no prover feature or implied `no_std` guarantee. |
| PCS, empty defaults | Verification/profile/codec path, native defaults disabled and required `std` explicit. |
| PCS `prover` | Local commit/open and state/scratch; adds `ligerito/prover` to the explicit native `std` selection. |
| Facade, empty defaults | Checked statements and verification; no proving entry points or workspace types. |
| Facade `prover` | Enables proving and forwards PCS `prover`. |
| CLI | Enables facade `prover` for demonstrations. |
| Testing, empty defaults | Nonzero verifier-fixture and fixture-negative suites. |
| Testing `prover` | Explicitly forwards facade/PCS features and enables integration/E2E/generated cases. |

Cargo feature unification can enable proving through the CLI during workspace builds.
Test verifier-only packages in separate invocations and inspect their feature graph;
the native empty `verifier-only` marker does not disable defaults. Enabling facade
proving through another package does not enable the testing member's own `prover` gate.
Direct-root verification uses published RS/Merkle helpers without native `prover`; no released
`direct-verifier` feature is assumed. Native `std` includes serde; proving adds RNG dependencies.

Register the PCS benchmark with `path = "benches/pcs.rs"` in `crates/pcs/Cargo.toml`.
Protocol uses `../../benches/protocol.rs` and `../../examples/...` in its manifest.
Keep automatic benchmark/example discovery disabled. Prover targets require `prover`;
benchmarks use stable runners with `harness = false`. Keep development tools out of runtime
dependencies. The optional root `perf` profile uses release inheritance, thin LTO, one codegen
unit and line-table debug information; measure it against release.

No Arkworks runtime dependency is selected. `ark-serialize` and standalone Spongefish
reader utilities remain B3 candidates. P3-only PCS encoding/MMCS, BaseFold, WHIR and
prime-field Spartan implementations are inactive alternatives or references. Reuse
the selected arithmetic, sumcheck, ring and native primitives rather than copying them
into application crates. See [Spec §§4.2–4.5](.codex/Spec.md#42-plonky3-reuse-inventory).

## 10. Resource and performance contracts

Use typed slices, borrowed views and owned buffers across crate boundaries. Avoid
serialization, per-element dynamic dispatch and matrix cloning inside the proof path.
Initial orchestration is sequential; any later parallel mode shares an application
thread budget and preserves transcript ordering.

For `s=nnz(A)+nnz(B)+nnz(C)` and `p=b*l`, the design budgets:

| Work / storage | Contract |
| --- | --- |
| Shared matrix storage | `O(s+m+n)`, independent of batch size. |
| Batch matrix products | `O(B*s)` bit work, with `O(B*M)` result tables. |
| Outer prover sumcheck | `O(B*M)` field work and scratch. |
| Inner preparation/sumcheck | Conservative `O(B*N+s)` field work; `O(B*N+M+N)` scratch. |
| Verifier matrix/public evaluation | Shared `K`: `O(s+M+N)`; public MLE: `O(p+B+H)`. |
| Native conversion | `O(P)` work and `16P` bytes while the tower table may remain live. |
| PCS encoding | `O(sum_i C_i*M_i*log M_i)` transform work plus row/tree hashing. |
| PCS verifier | Bounded queries, factored functionals and terminal data; no full witness or generator-row tables. |
| Terminal reveal | At most 256 elements, or 4096 field-data bytes. |

Budget original and padded sizes before allocation. Distinguish scratch, reusable
capacity and retained commitment data. An accidental second commitment pass or buffer
clone must appear in measurements; local retained opening is required work, not an
assumed stock capability.

Benchmark cold `prove` and repeated `prove_with_workspace` separately. Record phase
times, conversion/native allocations, peak live/retained bytes, proof bytes, hardware,
features, threads, dimensions and nonzeros. Separate witness generation and circuit
preparation from proving. Vary batch size with circuit fixed, then circuit size with
batch fixed. Only the shared-matrix evaluation is batch-independent; public input
reading, sumcheck rounds and PCS costs still change. Full bounds and candidate proof-size
estimates are in [Spec §9.2](.codex/Spec.md#92-cost-model).

## 11. Validation and delivery gates

| Owner / lane | Required evidence |
| --- | --- |
| Core | Basis/isomorphism arithmetic, packing/index order, checked layout/overflow, bounded primitives and frozen transcript vectors. |
| PCS | Native encoder rows against independent native-basis evaluation; arbitrary-field openings at zero/one/general coordinates; original-root enforcement, both terminal checks, branch guards and retained-buffer lifecycle. |
| Protocol | Independent Boolean/dense oracles, normalization, degree/initial/terminal identities, zero-round cases, public-input binding and typed/byte validation parity. |
| Testing integration/E2E | Real facade and native backend through commit, ring, PCS and byte paths; regular/irregular batches and every approved branch. |
| Testing negatives | Valid-but-different statements/profiles, semantic mutations, malformed lengths/paths, truncation/EOF, limits and valid–invalid–valid workspace reuse. |
| Verifier-only fixtures | Checked-in component/whole-proof fixtures with exact context, pins, generator revision, sizes and hashes; nonzero suites without prover features. |
| PCS/protocol development targets | Execute both root examples, crate-local PCS benchmarks and root protocol benchmarks; measure fresh/reused workspace behavior and release/perf costs. |

Use direct bit truth tables, including `(x+y)*1=0` at `(1,1)`, to detect accidental
odd-characteristic semantics. Cover empty rejection, singleton batches, absent
public/private bits, non-power-of-two padding, bit/byte/packing boundaries and resource
overflow. Unsupported small/scalar branches remain rejection-only until approved.

Semantic negatives start from accepted controls and must decode with valid shapes
before their rejection counts as algebra/authentication coverage. Local tests isolate
later checks that an earlier transcript failure may mask. Panics are failures. Dummy
PCS paths, empty targets and parser-only rejections do not establish protocol coverage.

Generate synthetic fixtures explicitly after B1–B3 freeze the profile. Verification
tests never regenerate or fetch them; missing/stale/hash-mismatched fixtures fail.
Keep private invariants local instead of exposing unsafe constructors or bypass features.

Representative future execution lanes, after implementation and lockfile creation:

```sh
cargo test -p b-spartan-core --no-default-features --locked
cargo test -p b-spartan-pcs --no-default-features --locked
cargo test -p b-spartan --no-default-features --locked
cargo test -p b-spartan-tests --no-default-features --locked
cargo test -p b-spartan-tests --no-default-features --features prover --locked
cargo test --workspace --features b-spartan-tests/prover --locked
cargo tree -p b-spartan-tests --no-default-features -e features --locked
cargo run -p b-spartan --example boolean_batch --features prover --locked
cargo run -p b-spartan --example reuse_workspace --features prover --locked
```

The full feature matrix, slow-test lane and benchmark commands remain in
[Spec §4.5](.codex/Spec.md#45-workspace-manifest-features-and-build-profiles) and
[§9.1](.codex/Spec.md#91-required-later-tests). Ordinary tests compile enabled examples but
do not run their `main` functions. Record actual passed/failed/skipped counts and run
verifier-only API absence checks in isolation.

Full application delivery follows [Spec §8](.codex/Spec.md#8-future-implementation-milestones):

1. Resolve B1–B3 and record an approved construction, dependency revision and profile.
2. Establish workspace/feature boundaries, shared contracts and representation vectors.
3. Implement canonical Boolean R1CS and independently checked Spartan adapters.
4. Integrate arbitrary-point native PCS, retained state and ring-to-PCS claim binding.
5. Complete facade/codec/workspace lifecycle and real cross-layer adversarial fixtures.
6. Validate resource/scaling contracts before considering deferred optimizations.

Scoped native PCS development precedes runtime approval under reviewed provisional contracts.
Its S2 accepts real commit/state behavior and reviews future opening/transcript contracts;
S3 implements the consuming driver and closes every transferred callback, resource, ownership
and recovery runtime obligation. S4 qualifies the same implementation rather than adding a
second driver. These component exits do not approve an application profile or close B1 alone.

Historical research evidence consists of source inspection, adjacent primitive compilation,
bounded native dependency tests and utility probes. Later component work adds the local
arbitrary-point driver, independent controls, finite cross-layer correspondence and scoped
resource observations; the PCS status above records their reviewed identity and limits.
`scripts/README.md` documents reproducible local checks. These results do not approve a full
application profile, complete B2/B3, or replace the deferred large-boundary runs.
