# Protocol components

## Caller policy

`params` supplies PR2's caller-owned policy preflight and conditional accounting. Construct
`VerifierPolicy` with explicit `PolicySettings` and `PolicyLimits`; there are no defaults.
The research protocol identifier is recognized, and the PCS profile must be present. A
`SecurityRequirement` states a requested model and nonzero minimum, not a certified bound.
Even a request above 128 bits can be represented; it never gains approval from field size.

`preflight` borrows the expected `Statement`, derives candidate PCS geometry from its checked
shape, rechecks current frontend and geometry limits, and returns an `ExpectedContext`.
This context exposes diagnostic resources and separate residual, outer, rho, inner, ring and
PCS field numerators. Tensor proximity and query events remain separate. Final acceptance of
candidate fixing, theorem applicability, adaptive composition, hash budgets and Fiat–Shamir
losses remains pending; neither these counters nor successful preflight establish a security bound.

`VerifierPolicy::validate_context` compares typed untrusted echoes with the caller's circuit
digest, original and padded dimensions, layout/basis identifiers, ordered public inputs,
batch identity, protocol, profile and exact security request. Model mismatches and weaker
minima have distinct errors. It borrows the inputs and needs no witness or witness table.
It performs fresh preflight with current memory on every call and returns a diagnostic context.
These echoes define no whole-proof wire format and freeze no B3 transcript grammar.

`VerifierPolicy::admit` performs preflight and echo validation, then requires PCS admission.
For a valid diagnostic context, the recognized draft profile currently returns
`PolicyError::Admission(AdmissionError::UnapprovedProfile { .. })`. The later
`PolicyError::UnapprovedApplication` guard remains in source but is unreachable while PCS
rejects. Public rejection controls establish the first guard; they do not execute the second.
Both guards remain: positive application mapping requires matching B1–B3 technical acceptance
and a separately reviewed implementation.

### Intentional admission disposition

**ENGINEERING CHOICE (SIP-I01):** successful policy construction, preflight and context validation
are diagnostic results. They do not authorize proving or verification. Recognized models and
nonzero requested minima remain representable without a certified bound, including minima
above 128 bits. An echo must match the caller's exact request: a weaker minimum returns
`SecurityDowngrade`, a changed model returns `SecurityModel`, and a stronger minimum returns
`Context { field: SecurityMinimum }`.

The caller also owns the circuit, original/padded shape, layout/basis, ordered public inputs,
batch identity, current limits and reported live/retained capacity. Echo fields cannot replace
those expectations. `ContextEcho` contains no resource-policy override. Fresh preflight checks
current limits on each call; the cumulative budget remains failed after exhaustion. These
diagnostics neither reserve future native resources nor establish whole-application memory bounds.

The existing [public policy controls](../testing/tests/pr2_policy.rs) cover diagnostic success,
ordinary admission rejection, exact security echoes, statement substitution, unknown/missing
configuration, current resource caps and cumulative-budget failure/recovery. They call the actual
protocol dependency through testing's prover-required `integration` target:

```sh
cargo test -p b-spartan-tests --no-default-features --features prover --locked \
    --test integration pr2_policy::
```

There is no standalone `pr2_policy` Cargo target; testing without its own `prover` feature does
not run these controls. The policy itself requires no proving feature. PCS has separate
[ordinary admission controls](../pcs/README.md#admission-boundary), including verifier-only
codec and verification rejection. Successful checked component verification remains component
conformance and cannot replace evidence at an ordinary admission boundary.

SIP-I01 preserves and documents this boundary. Enabling an explicitly approved application
mapping remains SIP-F01 work after its prerequisites; this disposition supplies no runtime
approval, successful application proving, B1/B2/B3 closure or security certificate.

### Conditional accounting

`ConditionalLedger` in [params/ledger.rs](src/params/ledger.rs) reports the following values
from the caller's checked shape and candidate PCS geometry. Let `D=d_t+d_x` and `n_p=log2(P)`.

| Field | Diagnostic value |
| --- | --- |
| `residual` | `D` |
| `outer` | `3*D` |
| `rho` | `2` |
| `inner` | `2*d_y` |
| `ring` | `2*n_p+7` |
| `pcs` | Selected branch's conditional PCS field numerator |
| `field_total` | Sum of the six preceding integer numerators |
| `tensor_proximity` | Separate integer numerator `sum(encoded_rows * fold_variables)` |
| `query_events` | Number of queried committed levels, with 160 distinct rows at each level |

`field_total` stores the integer numerator, not a probability or certified security level.
Field and candidate proximity numerators have the conditional denominator `2^128`.
The field total excludes `tensor_proximity`, query-test errors, candidate/binding failures,
hash losses and Fiat–Shamir losses. `query_events` counts levels rather than individual rows,
sampler draws or hash calls. See the [PCS schedule](../pcs/README.md#schedule-and-events)
for direct and recursive branch accounting, including the small recursive branch's second
committed level.

Shape limits are coupled: `P=B*H/128` and `N=2*H` imply `d_y=n_p-d_t+8`. The enclosing
residual/outer/rho/inner/ring numerator is therefore `2*d_t+4*d_x+4*n_p+25`. A cap on `P`
alone does not bound the row dimension or select a complete supported shape/resource envelope.

Security acceptance requires a precise property and model, justified coupled limits, applicable
candidate/composition arguments, final source/byte contracts, and an independently reconstructed
complete numerical certificate. Global adversarial budgets must cover preprocessing, restarts
and abandoned attempts as well as accepted proofs. Account for SHA256 row prehashing, BLAKE3
commitments and shared circuit/Fiat–Shamir Keccak at their actual interfaces. Per-call resource
limits and an honest execution trace do not establish those global budgets. Explicit adoption
of a supported proposal and the separate runtime-profile review remain required.

### Policy resource accounting

Policy preflight allocates no buffers and charges no future native commitment or opening work.
Its `context_bytes` is the existing statement-binding length plus the 32-byte circuit digest;
it is not the length of a future complete context envelope. Live accounting includes circuit
capacity, statement public/batch slices, policy/context/statement handles and storage reported
through `PolicyMemory`.
Retained accounting includes those same borrowed slices, circuit capacity, handles and reported
caller retained storage, conservatively keeping the inputs for the diagnostic context's lifetime.
Echo validation conservatively adds echo slices and handles even when they alias the statement.

Report unrelated storage, live proofs/scratch, other contexts and backing capacity beyond
the counted slices in `PolicyMemory::caller`. The transcript's actual retained buffer capacity
is included in caller live storage and also reported as `transcript_bytes`; it is not charged
twice. Report excess retained public/batch backing capacity in caller retained storage. Retained
storage and transcript bytes cannot exceed caller live storage. A borrowed diagnostic context
does not reserve resources: use a fresh preflight with current memory for each application call.
For tighter limits, construct a new policy and revalidate the existing statement.

Native peak, retained, work and transcript-buffer ceilings cannot exceed their corresponding
policy ceilings. All work uses the caller's cumulative, nonrefundable `CodecBudget`; a failed
budget remains failed. Policy preflight charges 1024 modeled scalar units for its fixed bounded
call graph: two layout derivations, fixed three-matrix capacity/count scans, at most three O2
levels and fixed-size resource/event sums. Echo comparisons charge 64 units plus the trusted
public and batch-identity lengths. These are conservative work models, not CPU or time bounds.
Context validation and admission cap the combined preflight and comparison work, charging each
phase once to the shared budget. Diagnostic context accessors do not perform policy operations.
Neither successful diagnostics nor per-operation checks establish whole-proof peak resources.

`PolicyError` preserves frontend, geometry, codec and admission causes, with structured
context, security, overflow and resource errors. Owner controls and independent public-consumer
tests cover diagnostic success separately from application rejection. The public controls run
in testing's explicitly enabled `prover` integration target; the policy itself needs no prover.

## Boolean frontend

`r1cs` supplies the PR1 circuit and ordered-input frontend. It checks the GF(2) relation
`(A*z)[i] & (B*z)[i] ^ (C*z)[i] == 0` for each real instance and row. It is a direct
relation checker and evaluation component, not a complete proof system. Normal PCS profile
admission remains closed; this frontend does not establish B1–B3 technical acceptance.

`Circuit::new` consumes a borrowed `CircuitInput` containing dimensions and A/B/C raw rows.
Original columns are `[1, public, private]`. Coefficients must be zero or one, including on
entries that cancel. Every column must be in range, including zero-coefficient entries.
Construction cancels repeated columns by parity, removes zero coefficients and sorts rows.
The circuit owns one immutable set of contiguous row offsets and indices with implicit
coefficient one. Borrowed statements never clone or expand that matrix set by batch size.
An empty row is valid; a zero-row circuit is not.

`Statement::new` borrows the expected circuit, ordered unpacked public bits and a
`BatchIdentity`. The caller explicitly supplies batch size, which must be nonzero even when
there are no public inputs. Public input length is exactly `b*l`, and every byte is zero or
one. Statement construction needs no witness and allocates no witness table. The statement
owns its checked `PackedShape`; shape validity supplies no PCS approval.

`WitnessBatch::new` borrows its statement and `b*ceil(v/8)` private bytes. Each instance has
its own packed row with the lowest bit first. Unused high bits in its last byte must be zero.
When `v=0`, a nonempty batch has zero witness bytes. Witness checks against a different
statement handle reject, including an equal-looking separately constructed statement.

`check_relation` checks every row individually and returns `Unsatisfied { instance, row }`
at the first failure. Structural validation and relation satisfaction are separate. Failed
rows are never aggregated by XOR, since two failures could cancel.

`matrix_mle` evaluates one shared matrix at separate MSB-order row and wire coordinates.
Its wire point selects the public/private half first. `public_mle` and `private_mle` take
`d_t+d_h` coordinates in batch-then-half order. Points accept every tower-field value,
including zero and one. Evaluators use the pinned equality utility without allocating dense
generator rows, matrix tables or a full private table. The original private wire `1+l+k`
maps to padded column `H+k`; the constant and public columns retain their original indices.

Packing admits storage and work from core's borrowed `CapacityRequest`, then consumes that same
reservation decision. Frontend live/work checks precede packing-loop debits and the existing
fallible `u64` count compatibility check. Reservation uses native element counts; its charges
remain with core. Actual capacity is checked before zero
initialization and row copying; failures clear active output while retaining its capacity.

Under `prover`, `WitnessBatch::pack_private_table` returns `B*H/8=16*P` LSB-first bytes for
the existing ring component. It initializes unused private slots and padded instances to
zero. Real public rows have constant one, while padded public rows have constant zero.
This honest initialization does not prove that unconstrained private padding is zero.
The witness view itself remains available without proving; a paired doctest checks that
the materialization method is unavailable without `prover` and available with it.

The allocating method shares an internal fill path with owner-local capacity reuse. That path
checks current limits against existing capacity and any overlapping growth allocation, then
initializes every active byte before copying rows. Reuse needs no new allocation allowance;
growth charges the complete new allocation through the shared budget. Errors clear the logical
output while retaining its capacity for a separately authorized retry. Inactive backing bytes
are not erased. This internal operation does not supply a public prover workspace or its
circuit/profile compatibility contract.

### Candidate circuit bytes and identity

PR1 introduces candidate circuit grammar revision 1, layout ID 1 and tower-basis ID 1.
These identify this local component contract, not an approved application profile or a
globally frozen B3 format. Circuit integers are fixed-width little-endian:

| Order | Bytes |
| --- | --- |
| Version | `u32(1)` |
| Original dimensions | `u64(m)`, `u64(l)`, `u64(v)` |
| Matrix A, then B, then C | Exactly `m` rows per matrix; each row is `u64(length)` followed by that many `u64(original_column_index)` values |
| Layout and basis | `u32(1)`, `u32(1)` |

Nonzero coefficients are implicit one. There is no separate coefficient channel or redundant
matrix row count. Encoded size is `36+24*m+8*nnz`. `encoded_len` validates current caps;
`encode_into` requires an output slice of exactly that length. `decode` validates canonical
ordering without normalization and rejects duplicate/unsorted/out-of-range columns, wrong
IDs, wrong counts, truncation and trailing data. Coefficient-bearing alternatives have no
canonical representation. Raw-input normalization is not a canonical decoding path.

`CircuitDigest` is 32 raw bytes of Keccak256 over the fixed ASCII domain
`binary-spartan/circuit/core-1-s3-v1` followed immediately by the exact canonical circuit
encoding above. The digest input is streamed using core's re-exports of the selected
`Keccak256Hash` and `CryptographicHasher`; protocol owns the schema and digest invocation.
No digest preimage buffer or Fiat–Shamir transcript is created. This raw hash input differs
from application transcript frames and the additional `observe_seed` encoding described by core.

Circuit identity excludes batch size, public inputs, batch identity and witnesses. A
statement's separate `encode_binding_into` candidate representation is `u32(1)`, `u64(b)`,
`u64(identity_length)`, identity bytes, `u64(public_length)`, public bit bytes in instance
order. `binding_len` checks its size and current limits. This representation does not repeat
the circuit digest. Later protocol stages must bind both the expected circuit identity and
this ordered public context with their complete profile and stage grammar.

### Limits and errors

Every operation takes explicit current `FrontendLimits`; operations that perform work also
borrow the caller's cumulative `CodecBudget`. There are no default limits. Core's checked
layout caps apply in addition to frontend caps for raw entries, normalized nonzeros, circuit
bytes, batch identity, live memory and work. Limits are checked before dependent loops,
sorting, reservation and hashing. Work bounds are conservative and may reject a request
whose measured execution would fit a tighter budget.

Raw entries are counted before parity cancellation. Thus many cancelling entries cannot
evade input/work limits. Normalization reserves bounded storage for raw entries and may retain
that capacity after cancellation; `storage_bytes` and subsequent live-memory checks count
actual retained capacities. Live bounds include circuit-owned capacities and borrowed inputs,
coordinates and output storage participating in that operation. Unrelated caller allocations
and backing capacity beyond a borrowed slice remain the caller's responsibility; these are
not whole-application peak-memory measurements. Core's per-table geometry caps do not replace
these aggregate frontend checks.

Callers allocate encoding buffers through the same budget before invoking `encode_into` or
`encode_binding_into`. Those methods charge byte transfers and work; they do not charge again
for caller-owned allocations. Their live checks include the supplied output slice. Reuse does
not refund earlier allocation/work charges or authorize ignoring a larger backing allocation.

Normalization charges `64*n*(floor(log2(max(n,1)))+5)` modeled units for each raw row of length
`n`, plus row discovery, allocation and digest charges. The factor covers the pinned Rust 1.98.1
integer-sort partition/fallback and small-sort bounds with slack; it is not a CPU-cycle or
wall-clock guarantee. Source-bound derivation and exact budget-boundary controls accompany
the implementation evidence. A toolchain/sort-policy change requires requalifying this model.

Canonical decoding performs one bounded validation scan before circuit allocation, followed
by one bounded fill scan. Both scans, allocation work and digest hashing are charged. Returned
allocation capacities are checked before the next reservation or population. Budget debits
are nonrefundable; a failed core budget stays failed. A frontend semantic error can leave
earlier charges consumed and requires a fresh budget for an independent retry.

`FrontendError` preserves `LayoutError` and `CodecError` causes. Structured variants distinguish
count, limit, overflow, non-bit input, bad index, canonical ordering, unsupported identifier,
nonzero tail bits, witness association and unsatisfied-row failures. There are no unchecked
public constructors, mutable canonical fields, native types or panic-catching rejection paths.

Owner frontend tests run in both protocol feature lanes. Independent Boolean/dense/MLE controls
use the actual protocol dependency in testing's existing explicitly prover-gated integration
target. They include hand-derived circuit bytes and a separately computed Keccak digest;
these are frontend controls, not native proof fixtures or composed-protocol acceptance.

```sh
cargo test -p b-spartan --no-default-features --locked
cargo test -p b-spartan --no-default-features --features prover --locked
cargo test -p b-spartan-tests --no-default-features --features prover --locked --test integration frontend
```

## Spartan sumcheck component

`sumcheck` supplies PR3's ordinary outer and inner Spartan reductions over the checked
Boolean frontend. Under `prover`, `prove_reduction` borrows a `WitnessBatch` and returns an
opaque `SpartanProof`. `verify_reduction` takes that proof and the caller's expected
`SpartanRequest`, needs no witness, and returns the remaining claim `W(r_t,u)=w` as a
`WitnessClaim`. Its point is MSB-first, batch coordinates followed by half-table coordinates;
it excludes the row coordinates and public/private selector. The claim still needs the ring
reduction and opening against the original commitment. Application admission remains closed.

The internal live prover returns a concrete proof and claim from the original execution.
It owns the supplied point buffer while the shared engine checks both terminal identities.
Preflight includes the buffer's capacity, allocation and work costs before proving; reservation
and filling with `r_t || r_y[1..]` happen only after terminal success. Sufficient capacity is
reused, growth may reallocate, and errors drop the transferred buffer. The existing bounded
allocator checks the resulting capacity for both fresh and reused storage.

The public proof-only wrapper uses the same engine without allocating a claim. A private
dispatcher selects the output contract once; the checked engine result and its terminal points
remain driver-private and are immediately consumed. No extra absorb, sample or verifier replay
is needed. The live interface is crate-private and prover-gated; it does not enable an
application profile or public aggregate API.

Owner controls exercise a zero matrix with a nonzero private witness through the live producer.
They check the independent witness MLE, seven-coordinate scalar handoff, proof-only byte
compatibility and transcript continuation. A separate control isolates claim-output work
admission before transcript observation and verifies a fresh retry at the admitted bound.
These component checks do not discharge the remaining witness opening or approve a profile.

Before either call, the caller must bind the expected public context and original witness
commitment root into the supplied transcript, before tau is sampled. This is an explicit
component precondition; these functions do not bind or validate a root or provide the full
context envelope. Component controls use a reproducible prefix. PR4 owns full composition.
Continue through every stage with the same borrowed transcript and cumulative `CodecBudget`.
An error can leave either advanced: discard that attempt's transcript and rebuild its prefix
for an independent retry. Budget charges are not refunded, and a failed budget remains failed.

The outer summand is `eq(tau,(t,x))*(a*b+c)`, with expected sum zero and exactly
`D=d_t+d_x` degree-three rounds in batch-then-row order. The terminal triple is fixed and
checked before rho. The inner summand is `K(y)*Z(r_t,y)`, where
`K=A(r_x,y)+rho*B(r_x,y)+rho^2*C(r_x,y)`, with expected sum
`a_star+rho*b_star+rho^2*c_star` and exactly `d_y` degree-two rounds. Verification evaluates
K directly from the expected shared matrices and X from the ordered public inputs. Both
terminal identities are required, including zero outer rounds and zero equality, selector or
K factors; no division by these factors is used. A/B/C remain shared across the batch.

### Component transcript call map

The component appends these six core application frames in order. Empty payloads have length
zero; fields in nonempty payloads use 16 little-endian tower bytes each.

| Frame label | Payload | Following operation |
| --- | --- | --- |
| `outer/tau` | Empty | Sample D full-field tau coordinates. |
| `outer` | Empty | Run the outer generic-degree driver. |
| `outer/abc` | `a_star`, `b_star`, `c_star` | Check `eq(tau,r)*(a_star*b_star+c_star)` against the outer terminal claim. |
| `inner/rho` | Empty | Sample rho after the triple check. |
| `inner` | Empty | Run the inner generic-degree driver from the batched expected sum. |
| `witness/eval` | w | Check `K(r_y)*((1-h)*X(r_t,u)+h*w)` and return the unresolved witness claim. |

Core frames retain their `observe_seed` length and padded-chunk encoding. Each pinned P3
generic-degree driver borrows that same engine and supplies its own shape seed, claimed-sum
observation, round messages and challenges; callers must not duplicate those observations.
Typed shapes require the expected round counts, three outer or two inner fields per round,
and no grinding witnesses. P3 reconstructs `g(1)=running_sum-g(0)` and interpolates using
distinct tower-field nodes: outer messages carry nodes 0, 2 and 3, inner messages nodes 0
and 2. This compressed round consistency still requires the final identity checks.
This call map is a scoped component contract, not a full-proof codec or final B3 freeze.

### Current limits and shared budget

Every call rechecks the statement against current `FrontendLimits` and enforces explicit
`SpartanLimits` for peak bytes, retained bytes, transcript storage, frame size/capacity and
modeled work. Bounds cover products, folded tables, points, round storage, driver setup and
transcript growth before dependent allocations or P3 calls. Verification counts actual input
proof capacities and does not allocate the full witness table. Conservative bounds can reject
a tighter request even when its measured execution would fit; they are not CPU-time or OOM
recovery guarantees.

`SpartanRequest::caller_memory` reports other live/retained storage and excess backing capacity
beyond borrowed slices. The component already counts circuit capacities, public/batch slices,
the input proof for verification or packed witness for proving, and its borrowed transcript;
do not report those again. Include separately held proofs, scratch, transcripts and private
inputs retained by a verifier. Caller retained storage cannot exceed caller live storage.
The component precharges conservative allocation/work allowances to the shared `CodecBudget`;
application frames also use its budgeted framing path. Current per-operation limits do not
replace cumulative byte/allocation/work allowances or bound the entire application.

`SpartanError` preserves frontend, codec, transcript and P3 causes and distinguishes typed
counts, initial/terminal claims, capacities, allocation, overflow and caller-memory errors.
Owner controls cover private proof mutations and isolated terminal checks; testing's existing
prover-gated integration target exercises the public API with independent GF(2), dense and MLE
oracles. These are component controls and establish no runtime profile or security bound.

## Ring component

`ring_switch` implements the reviewed S6 component over the pinned P3 bit reduction and the
existing PCS component API. This is experimental, non-zero-knowledge component functionality.
Normal PCS profile admission remains closed. It is not a complete Boolean R1CS protocol.

Create a `RingContext` from trusted checked shape, profile and current `RingLimits`. Under
`prover`, `commit_packed` consumes exactly `16P` LSB-first bytes into associated tower packing
and native commitment state, exclusively borrowing external PCS scratch. Bind the context
and original root with `bind_context` before selecting the incoming MSB point. Construct
`RingClaim`, then consume the associated state with `prove_ring_opening`. Every outcome
consumes that state; a failure requires a fresh transcript for the next attempt. Dropping
state does not promise capacity recycling. There is no state-parts constructor or cloning.

`verify_ring_opening` takes no witness and derives the outgoing packed claim afresh. The
read-only outgoing point/value on `RingOpening` supports independent evaluation checks and
encoding; it never authorizes verification. Every path uses the caller's same transcript
and shared nonrefundable `CodecBudget`. A failed budget remains failed. Zero ring rounds
still require terminal checks and the outgoing PCS opening selected by the original shape.

`decode_and_verify` reads the bounded ring prefix, replays it once, reads the unchanged PCS
suffix, requires EOF, then verifies PCS. Success returns the same opaque `RingOpening` type
as proving. There is no standalone unverified decoder. Late errors can leave the transcript
advanced. The component grammar is revision 1: a little-endian u32, 128 tower fields, the
trusted number of two-field quadratic messages, final tower value, and existing PCS bytes.
Tower fields use 16 little-endian bytes. Points, roots and round counts are trusted context,
not additional wire echoes. This component grammar is not a full-protocol byte freeze.

`encoded_len` checks prospective capacity for the complete envelope. Allocate the output
through the same budget and include its full backing capacity in caller memory before
`encode_into`. Encoding takes a core `TranscriptAllocation` captured from the actual completed proving or
verification transcript. It retains no challenger and does not replay or verify. Both methods
recheck current context and caps, including the same historical buffer and projected bounds. The caller must
report original backing capacities for borrowed subslices, unrelated live proofs and scratch;
retained memory cannot exceed live memory. During commit, include any live transcript in
caller memory. During `bind_context`, include every separately held commitment, packing or
proof, using its previously enforced PCS retained ceiling plus known protocol storage.

Retain the incoming Spartan `WitnessClaim` needed to reconstruct the current `RingRequest`.
`RingOpening`'s outgoing packed point/value describes a different claim and cannot recover
that incoming point. The original root and completed `TranscriptAllocation` are immutable
proof facts; current expected context, caller memory, limits and remaining budget still come
from the caller. Length calculation and nested writers consume that same remaining allowance.

`encode_into` borrows a fixed output slice and leaves proof data unchanged. Ring validation
and current-memory checks precede writes, but the ring prefix is written before nested PCS
encoding checks. A later PCS rejection or byte/work exhaustion can therefore leave partial
bytes, even when the error is a semantic or current-limit rejection. There is no whole-output
atomicity guarantee. The caller keeps the allocation with unchanged length and capacity and
must discard partial bytes as a proof. Recheck surviving backing capacity before a later
permitted operation; truncation does not free it or refund charges. Semantic errors end the
attempt without necessarily poisoning the budget; actual codec failures remain latched.

Ring operations add their own objects and borrowed transcript to that explicit accounting.
Opaque PCS objects retain their last successfully enforced ceiling across failed tighter
calls. To keep the nested PCS phase within ring limits, its configured peak, retained, work
and transcript-buffer ceilings must not exceed their corresponding ring ceilings. Conservative
capacity accounting can reject a tighter request even when actual allocations would be smaller.
P3/native internal allocation is infallible; checked admission is not an OOM recovery promise.

Errors preserve structured layout, resource, transcript, P3 reduction and PCS causes,
including distinct final-row and residual PCS failures. Invalid lengths, counts, context,
root associations and current limits reject before dependency work where applicable.
Typed proof structure is checked before replay. Entry messages and dependency work are
precharged before allocating P3 setup. No transcript reset, grinding, replacement encoder,
parallel feature or runtime admission bypass is introduced.

Ring and sumcheck owner tests live in `testing/ring_switch/` and `testing/sumcheck/`.
The Rust suites remain private unit-test modules of their source owners through explicit
paths; implementation logic stays in `src/`. The ownership doctest is included on
`RingCommitment` from `testing/ring_switch/ownership.md`. These requested layouts are
exceptions to the inline unit-test convention in
[RUST-RULES.md](../../.agents/skills/RUST-RULES.md#structure). Ring opening tests and the ownership
doctest require `prover`; framing, resource and wire tests also run without it. Sumcheck
algebra tests require `prover`; driver, resource, wire and table suites retain their
existing per-test and helper gates. Independent sumcheck consumer tests remain in
`crates/testing/tests/pr3_sumcheck.rs`.

The prover-only `testing/ring_switch/encoding_recovery.rs` controls begin with accepted direct
and small-recursive native openings. They check unchanged output before writing, preserved
prefixes after nested PCS rejection or budget exhaustion, and incomplete fixed output.
Recovery still charges the full allocation after its logical length shrinks, enforces current
retained limits, and preserves the proof and failed-budget latch. These are component controls;
full facade and workspace lifetime acceptance remain pending.

Run both feature lanes and the ownership doctest from the workspace root:

```sh
cargo test -p b-spartan --no-default-features --locked
cargo test -p b-spartan --no-default-features --features prover --locked
cargo test -p b-spartan --no-default-features --features prover --doc --locked
```

## Aggregate component verification

`component::verify_envelope_bytes` verifies the provisional PR5 component envelope through
one private owner implementation. It takes bytes, an `EnvelopeRequest` and the remaining
`CodecBudget`, and returns unit only after actual Spartan, ring and PCS verification.
The request explicitly selects `EnvelopeVersion::Pr5ComponentV1`, the expected checked
`Statement`, current Spartan/ring limits, native profile and external `CallerMemory`.
It carries no witness, externally supplied opening point or approval token. Proof echoes
cannot override that caller authority. Errors preserve typed codec, context, resource,
transcript and component causes.

Aggregate byte verification checks the expected context, geometry and current memory/transcript
limits against core's derived fresh allocation before constructing the transcript. It then debits
the shared budget for seed initialization before decoding proof messages: 64 observation bytes,
2048 work units and the conservative 224-byte allocation bound. Insufficient initialization
budget fails the attempt without a usable transcript. These charges also apply to the private
aggregate producer and typed controls. The component wire bytes, seed and challenge order are
unchanged; callers must include initialization in their resource allowances.

This is a component conformance API. It supplies no runtime admission or security bound;
`VerifierPolicy::admit` and PCS profile admission remain closed. There is no exported
aggregate proof, unverified decoder, encoding/proving entry point or full facade API.
The prover-enabled owner controls in `testing/envelope.rs` retain synthetic setup,
encoding and diagnostic stage points. Ordinary library builds share the checked decoder
and verifier, without the synthetic producer or test-only points.

The component prefix contains little-endian revision 1 and zero flags, the circuit digest,
the existing canonical statement binding, the original root, and Spartan messages. The
Spartan span is `16*(6 + 3*outer_rounds + 2*d_y)` bytes: outer initial sum and cubic rounds,
terminal triple, inner initial sum and quadratic rounds, then witness evaluation. Typed
round widths/counts and zero grinding are checked. The final suffix is the unchanged ring
codec; its nested PCS decoder owns exact query/path consumption and final EOF.

The `protocol/pr5-component/context` frame binds the prefix through the statement binding.
The existing ring context frame then binds profile, layout, basis, dimensions, geometry and
the original root before tau. Existing stage drivers continue once on that same transcript.
The two frames together supply the complete component context; proof bytes do not replace
driver observations. Expected context determines every prefix span, including embedded
statement lengths. Echoes are compared before semantic replay.

Synthetic zero-matrix controls use actual P3 generic-degree drivers and retain their same-run
points. An independent bit MLE supplies the witness evaluation before real ring/PCS opening.
These controls establish component behavior only. The aggregate owns the immutable allocation
snapshot captured when its actual protocol transcript completes. Encoding can run after that transcript is dropped, with all former
resource checks, current limits and shared budgets preserved. Test-only stage metadata moves
the actual P3 outer/inner points into the claim for independent checkpoint comparisons;
normal library builds retain no such diagnostic points.

The prover-only SPAI-001 controls in `testing/envelope/nonzero/` add a fixed nonzero circuit
with three assignments and three rows, padded to four of each, and four packed witness elements.
They commit the padded witness, run the real Spartan prover and continue the same transcript
through ring switching and the direct native opening. Independent dense Boolean and MLE oracles
check all four cubic outer rounds, eight quadratic inner rounds and both witness handoffs.
The controls require a nonzero cubic coefficient and transmitted sample at the fixed transcript,
predict exact outer/inner terminal failures after two deterministic mutations, and verify the
original bytes again with fresh state. The prover returns the live witness claim directly to
ring switching; separate verification remains an independent comparison after proof construction.

Run these controls with `cargo test -p b-spartan --lib --no-default-features --features prover
--locked spai_001_ -- --test-threads=1`. An optional `B_SPARTAN_SPAI_DIAGNOSTICS_DIR` selects an
existing directory for bounded, create-new TSV diagnostics; ordinary control runs write none.
These owner-private direct-branch controls do not install portable fixtures, qualify recursive
composition or raw transcript observations, or approve a runtime profile or security claim.

The private envelope encoder owns its output vector and returns it only on success. Any
failure after allocation drops that vector, including a failure after prefix writes; no partial
output is returned or cached. The borrowed envelope remains unchanged and spent allocation/work
charges remain spent. This owned-output disposition differs from the public ring and PCS slice
writers and does not specify a future facade encoder. Full facade signatures, external-memory
accounting and workspace lifetime behavior remain prerequisites to PR6 runtime implementation.

Explicit maintenance capture and the testing fixture generator supply independent context,
Spartan, ring and native continuation checks using the existing reference challenger and
field/native oracle. Captures use create-new files under an explicitly selected ignored
evidence directory; ordinary tests generate no capture files. The four final diagnostic
samples are outside the protocol schedule. The independent local verifier-only consumer uses
immutable bounded captures through the actual dependency API. Testing registers the ordinary
`aggregate_fixtures` and `aggregate_negative` consumers of the checked-in `aggregate-v1` corpus
without a prover requirement. Their scope and immutable provenance are documented in the
[fixture guide](../testing/tests/fixtures/aggregate-v1/README.md). Coordinated large protocol
vectors, workspace lifetime cases and full application facade/suite integration remain pending.
This component grammar supplies no B3 freeze, runtime-profile approval or composed-protocol/security
acceptance.

Aggregate resource accounting retains one cumulative budget through expected-header encoding,
prefix/suffix reads, transcript observation and nested verification. Byte charges for constructing
and observing the header are additional real operations; the suffix is charged by its reader.
Caller memory excludes storage counted by the operation: circuit capacities, public/batch slice
lengths, input slice length, request metadata and owned per-call proof/header/claim/transcript
storage. It includes other live/retained owners and any backing slack beyond those borrowed
slice lengths. Callers cannot use slice length to hide a larger live backing allocation.
Current retained bytes must not exceed live bytes. Aggregate preparation and context binding
use the tighter peak, retained and transcript ceilings. Each nested stage enforces its own
operation limits; a Spartan ceiling does not replace the ring/PCS ceiling. Callers imposing
one memory maximum across every phase must set both operation ceilings accordingly:

| Phase | Simultaneously accounted storage |
| --- | --- |
| Expected context | Statement, input, bounded header capacity and projected transcript/frame storage. |
| Spartan decode | Statement, header, complete input split between reader and caller accounting, transcript and bounded proof capacity. |
| Context binding | Statement, header, complete input, decoded proof and projected transcript/frame storage. |
| Spartan verify | Statement, header, complete input, decoded proof, live transcript and bounded reduction scratch/outgoing claim. |
| Ring/PCS verify | Statement, header, complete input, decoded Spartan proof and derived claim, ring messages/output, transcript and nested PCS current retained/scratch ceilings. |
| Return/error | Private messages and transcript are dropped; no borrowed input or result capacity is retained. |

Limits apply before allocation/traversal and use checked sizes and actual vector capacities.
A codec budget failure remains latched. Any semantic failure also ends the attempt even if
that budget is not latched. The staged decoder may advance its private transcript before an
EOF or native verification failure; it discards that transcript, without rollback or replay.
A separately authorized top-level retry starts fresh; nested operations never reset budgets.

## Reusable protocol workspace

With `prover`, `prover::ProverWorkspace` owns padded witness bytes, six Spartan field buffers,
a tower-packing buffer and opaque PCS scratch. `new` records the canonical circuit digest,
original and padded dimensions, protocol version, field/basis/layout convention and complete
candidate PCS geometry. `validate` rechecks the expected context and current limits, including
retained capacity. Incompatible context requires a new workspace, even when original dimensions
round to the same padded dimensions. These preparatory methods do not approve a profile or
produce an aggregate proof; public facade orchestration remains pending.

`WorkspaceRequest::caller_memory` supplies other live/retained allocations and backing slack,
excluding the workspace, its request/statement handles, circuit-owned storage and public/batch
slice lengths. `prepare_witness` additionally counts the supplied private input slice. Include
earlier live proofs, transcripts and excess caller backing capacity explicitly. `storage_bytes`
reports the workspace handle plus its currently owned backing capacities; it excludes caller
storage, proof-owned data and native input moved into a live commitment or direct proof.

`prepare_witness` validates witness association and current limits before using storage. The
frontend applies its existing `CapacityRequest` to the actual vector, with other workspace and
caller storage included in the packing check. Packing conservatively applies the tighter
enclosing peak/retained ceiling to all participating live storage. It initializes the active
length and all padding. A checked internal call guard supplies an immutable packed slice and
disjoint opaque reduction/ring/PCS borrows to the receiving prover. Dropping that guard on success
or error clears active protocol lengths while retaining eligible capacity. The public preparation
method closes its guard before returning; it primes capacity without retaining an active call.
Clearing or folding a vector does not remove its capacity from current memory accounting.

The internal Spartan path fills and reclaims A/B/C and K/Z/W through the existing polynomial
ownership APIs. P3 equality, round and interpolation allocations remain bounded transients.
Prover preflight separates these transient allowances from reusable reservations; core alone
charges full replacement capacity, returned excess and reservation work. Verifier formulas and
the live G1 claim contract remain separate. The resulting prover budget bounds differ from the
earlier all-temporary model; callers may need to update limits even though proof bytes are unchanged.

Ring commitment can borrow the exact workspace tower table until its reduction completes.
The native state exclusively borrows PCS scratch; moving either state clones no payload.
The existing owned component API uses the same execution logic. Fresh tower packing now charges
`32P+256` loop-work units plus `P` reservation-work units; sufficient-capacity reuse charges only
the loop work. The borrowed path retains tower capacity through nested PCS accounting after the
view is released. Direct opening moves native input into its proof; recursive completion can
return unique cleared input to scratch. Some error paths drop capacity instead of reclaiming it.

Every independent attempt rebinds public inputs and batch identity, recomputes witness-dependent
tables and commitments, and uses a fresh transcript and budget supplied by its orchestrator.
No transcript, root, claim or valid commitment is cached in the workspace. These ownership and
requested-buffer bounds imply neither allocation-free proving nor zero-copy conversion, erasure,
process-RSS limits or recovery from native allocator failure. Full public lifecycle acceptance
and runtime admission remain separate from owner-component controls.
