# PCS geometry, commitment and opening contracts

`CandidateGeometry::new` derives the selected O2 schedule from the caller's trusted packed table
length, normally `PackedShape::dimensions().packed_elements`. It uses fixed-size stack storage,
checks arithmetic and caller limits, and allocates no tables. A candidate is **not** runtime
approval. The prover feature supplies native commitment/state and consuming arbitrary-point
opening components. Direct and recursive component verification is available without proving.
Runtime profile approval remains pending.

Parse the expected identifier with `PcsProfile::try_from`, then call `check_admission` before
geometry-dependent work or allocation in an application path. Unknown identifiers return
`AdmissionError::UnknownProfile`; the draft `ligerito-native-gf128-extension-v2` returns
`UnapprovedProfile`. Neither a large resource limit nor the `prover` feature changes
admission. Mathematical component callers can inspect candidate schedules independently.

## Schedule and events

| Packed variables | Commitments and folds | Revealed elements |
| --- | --- | --- |
| 0–8 | One direct commitment, R=P, C=1, 4P encoded rows | P |
| 9–16 | Two commitments, folds `[n_p-8,1]`, row domains 1024 and 512 | 128 |
| 17–24 | Two commitments, folds `[8,n_p-16]` | 256 |
| 25–28 | Three commitments, folds `[8,8,n_p-24]` | 256 |

At each recursive level, `input_elements = row_count * row_width`, with `row_width = 2^fold`,
and `encoded_rows = 4 * row_count`. Each level requires 160 distinct sorted query indices.
The opening driver samples and authenticates these exact query counts. The small
branch commits its 256-element intermediate table and never redispatches into direct reveal.
The largest schedule has folds `[8,8,4]` and row domains `[2^22,2^14,2^10]`.

Reports include the original commitment. The native recursive counter excludes it: `L-1`.
For recursive branches, `K` is the total number of folded variables. Counts are one initial
coefficient, K product rounds, L query events, L-1 row batches and L-1 beta glues. Final rows
are checked individually. The conditional field numerator is `1 + 2K + 160(L-1)`; direct
reveal has no randomized PCS events. These counts require reconciliation against the actual
native calls. The value 361 at dimension 28 does not resolve the historical conservative
521 allowance, establish theorem premises or approve a security bound.

## Geometry resource model

`GeometryLimits` caps packed elements, row width, encoded rows, tree depth and the following
aggregate modeled allocation bytes and work units. These are engineering accounting conventions
for S1, **not complete native allocation, CPU-work, proof-size or peak-memory guarantees**.
All sums cover every commitment, including the original. For each level with input size I,
encoded row count E, row width C, query count q and depth d:

- Commitment payload: `16*(I+4I) + 32*(2E-1)` bytes for input/encoded fields and tree digests.
- Opening payload: `16*T + 48*K + 32*L + sum(16*q*C + 32*q*d + 4*q)` bytes, where T is
  terminal size. This includes the original root once, three fields per product round, and
  a conservative unshared authentication-path bound. Four bytes per index are accounting
  for the bounded row domains; this does not select a wire encoding. No batched scalar s is
  counted as transmitted data.
- Allocation: the sum of commitment and opening payloads, without storage reuse.
- Work: `T + 3*K + sum(I + 4I + (2E-1) + q*C + q*d + q)` element/digest/index visits.

Direct reconstruction is bounded by P<=256 and at most 1024 encoded symbols, with q=K=0.
Recursive opening payloads depend on bounded query rows and terminal data, not full generator
rows. The commitment payload describes prover storage; recursive verification does not allocate it.
Work units omit encoder butterflies, field-operation costs and hash compression work. Native
scratch, transcript buffers and retained capacity have separate opening preflights and shared-budget
charges. Allocator overhead is excluded; exact multiproof wire encoding remains future work.
Native little-endian memory layout
qualification belongs to the native commitment boundary below. Every profile stays closed
until all required contracts and technical gates are met.

`ParameterError` distinguishes non-power-of-two/empty sizes, unsupported dimensions, invalid
folds/query domains, u32 row-prefix overflow, arithmetic overflow and exact caller-cap failures.
Level reports are borrowed from a private validated candidate; constructing an unrelated report
does not create geometry or admission. Internal level validation assumes a validated nonzero
power-of-two input. Supported public sizes are 1 through 2^28; no native autosizing is used.

Tests independently enumerate all 29 schedules, including scalar and branch boundaries, and
check caps and rejection paths without allocating witness tables. Both feature modes exercise
the geometry component. Commitment/state and conversion tests execute through
`b-spartan-tests` with its own `prover` feature.
This is experimental non-zero-knowledge
research with B1–B3 technical acceptance pending, not a production or composed security claim.

Private invariant tests live in `tests/params.rs`, loaded as a unit-test child module of the
owning implementation. Public integration tests live in `tests/params_public.rs`, explicitly
registered as the `params` test target. Automatic integration-test discovery is disabled so
the private test file is not compiled as a separate crate. New integration targets must be
registered in the PCS manifest. No constructor visibility or testing feature is added.

The commitment and field controls live in `crates/testing/tests/pcs/` and execute in that
crate's explicitly registered, prover-only `integration` target. The harness includes the
canonical PCS implementation files as private modules; it does not export internals or copy
an implementation. These controls exercise a source-equivalent compilation. The admission
control also calls the actual PCS dependency. The relocated ownership compile-fail doctest
targets the PCS public API. See [testing instructions](../testing/README.md) for isolated commands.

## Commitment ownership and admission

With `prover`, `CommitmentScratch::commit` takes a `CommitmentRequest` containing the expected
profile, borrowed candidate geometry, tower-field table and current `CommitmentLimits`.
The normal entry checks profile admission before native work and currently returns
`CommitmentError::Admission(UnapprovedProfile)`. Owner-private component tests exercise the
same checked lower-level implementation without creating an application approval token.

Only successful native commitment creates `CommitmentState`. It owns the converted native
input, original column encoding and Merkle tree; it is not `Clone`. The state exclusively borrows
its originating scratch, preventing a second commitment through that scratch while its buffers
remain live. Its root is a role-specific 32-byte `CommitmentRoot`. All native types remain private.
The tower table is borrowed and stays available to its caller for the later ring reduction.

`state.release(current_limits)` consumes the state, checks current geometry, byte and release-work
limits, drops the native witness, and returns only its unique input allocation to the originating
scratch. The returned buffer is empty and fully initialized during the next conversion. Native
encoded storage is not recycled. Dropping a state or failing release drops its owned buffers;
the scratch borrow ends, without returning unvalidated capacity. An unsuccessful commit clears
per-call input and returns a typed error. Context is fixed after the first successful commitment;
incompatible geometry/profile requires a new scratch object. These operations do not erase memory.
The lease's destructor keeps the borrow live until state destruction, including after its last
explicit use. Mandatory error cleanup still deallocates owned buffers after a limit rejection;
normal-operation work caps do not prevent this bounded cleanup or cap allocator internals.

The scratch lease accounts for all states belonging to that scratch by allowing only one live
state. The caller owns aggregate accounting across independent workspaces, its tower table and
other application buffers. PCS limits describe the charged buffers of this component operation;
they are not process RSS or allocator-metadata limits.

`CommitmentError` distinguishes admission, current geometry, table-length/context mismatch,
unsupported native layout, size overflow, resource-cap failure and local reservation failure.
The native dependencies still make infallible allocations: local fallible reservation does not
promise recovery from every allocator failure. No panic-catching rejection path is used.

## Native commitment resources

Before conversion, allocation or native calls, the implementation rederives geometry under
current limits, checks exact input length, and qualifies little-endian native storage with
16-byte size and u128 alignment. The pinned native type is transparently represented over u128;
tower values are converted through P3's existing GHASH isomorphism and native typed construction.
No tower/native bitcast is used. O2 bounds imply nonzero power-of-two row domains, valid RS sizes,
u32 row prefixes and bounded native tile/index products.

Let P be input elements, R rows, C columns, E=4R encoded rows, d=log2(E), and K the greater of
required input length and actual reusable input capacity. The checked conservative storage charges
are:

- Retained: `16*(K+4P) + 32*(2E+4) + (d+1)*size_of::<Vec<[u8;32]>>()`.
- Peak: retained plus `16*(3E+R+2d+1) + 32E + 16*min(E,256)*C`.

The peak charge deliberately sums temporaries whose lifetimes can differ. It includes RS twiddle
construction's E-element buffer, E/2 work layer and E−1 return copy, plus pi/subspace buffers,
row prehashes and a hashing tile. The tree charge conservatively permits minimum four-element
capacities in collected hash layers. Actual public tree/input capacities are measured after
construction. Private encoded capacity is exactly 4P under the resolved bytemuck 1.25.2
`zeroed_vec` contract. These bounds depend on the locked dependency and Rust 1.98.1 allocation
paths; changes require requalification. They exclude allocator overhead and thread stacks.

`max_work_units` caps normalized structural work, not time, machine instructions or the algebraic
security ledger. Commitment charges
`128P + 16E(C+1)(d+1) + 4096(d+1)^2 + 64P + 64(2E-1)`.
The terms cover tower conversion bit work; encoding, filling/gathering and twiddle layer visits;
the bounded subspace/inversion setup; row payload bytes; and Merkle hash input bytes. Constants
conservatively weight the fixed-width field/hash operations and loop setup of the pinned paths.
Release checks `2*tree_layer_count+2` units before inspecting or dropping the tree: one scan and
one release per layer plus the owned buffer transfers. These commitment charges do not count
query, opening or transcript work. Opening applies separate aggregate preflights and cumulative
charges before those operations.

Commitment intentionally converts P values, copies/transposes P message elements into native
encoding, and gathers 4P encoded elements in bounded hashing tiles. RS setup also copies E−1
twiddles. Moving state transfers buffer ownership; it does not clone payloads. There is no claim
that commitment performs no copies, no allocations or no repeated hash work for later levels.

## Native dependencies

The selected released dependencies are ligerito 0.8.0, binary-fields 0.7.2, reed-solomon 0.7.0
and merkle 0.7.1, each with defaults disabled and `std` explicit. PCS `prover` additionally
enables `ligerito/prover`; the isolated verifier graph must exclude native proving, CLI,
parallel and GPU features. Native std/serde and prover/random support are expected dependencies.
No new upstream feature, fork or native engine copy is used.

## Consuming arbitrary-point openings

`CommitmentState::open` consumes the retained state and accepts an `OpeningRequest` containing
the independently expected profile, geometry, original root, packed claim and current limits.
`OpeningProof::verify` accepts the same expected context without a witness. Both borrow the
caller's existing core transcript; they never initialize a separate transcript. Both public
entry points check profile admission first and currently reject the unapproved profile.
Private component controls exercise the real checked driver with candidate geometry.

The proof exposes only its direct/recursive branch and opaque branch data. There is no native
type accessor, unchecked constructor or byte codec. Canonical opening bytes and cross-layer
compatibility remain later work. The provisional `pcs-s3-opening-v1` transcript map binds the
root, public MSB-order point, value and complete geometry before recursive challenges. Fields
convert semantically through tower/GHASH/native representations. Only point coordinates reverse
at the native LSB-fold boundary; the flat table does not reorder.

Direct openings reveal P original values, rebuild the exact native root and check their MLE.
This branch is bounded to P<=256 and uses no random PCS challenges. Recursive openings initialize
the functional and claim with the same independent evaluation coefficient, then run the prescribed
partial product sumchecks. Each existing functional restricts exactly once. The next root or
complete terminal table is bound before querying the current commitment. Complete authenticated
rows are batched with powers of one alpha, the derived value is absorbed once, and a fresh beta
glues the new generator functional to the restricted one. The final level checks each row
individually and independently checks the residual inner product. Verifier functionals stay
factored; recursive verification does not allocate a full witness or generator row.

The original converted input, encoding and tree move into opening. The driver commits only
later folded tables; it never rebuilds the original commitment. Successful direct opening moves
the input allocation into the proof, leaving no input capacity in scratch. Recursive completion
and driver errors return only the uniquely owned input allocation, cleared before reuse.
Preflight errors drop the consumed state. Proof-owned and live state buffers never become scratch.
Errors end the attempt immediately; callers start a new transcript and commitment for a new proof.

`OpeningLimits` separates current peak/retained/work caps, shared cumulative byte/allocation/work
allowances and transcript frame/buffer/draw caps. Preflight checks actual retained capacities,
current geometry and core transcript buffer history before protected work. Conservative native
and functional bounds precede allocation; callbacks charge the cumulative budget before each
operation. These are qualified requested-buffer and structural-work bounds, excluding allocator
metadata and process RSS. Released dependencies still contain infallible allocations.

The provisional sampler takes a full field draw per attempt, masks its canonical low 32 bits
to the power-of-two row domain, rejects duplicates and sorts exactly 160 distinct indices.
Each query event allows at most 4096 draws, including a successful final draw. Exhaustion and
budget failures return typed errors without partial queries, retry or transcript reset.
This engineering choice does not establish a composed security bound or final B3 grammar.

Component controls cover the native encoder oracle, 54 three-mode opening cases through
dimension 17, independent terminal failures, original-root binding, callback faults, current
limits, ownership and recovery. Source-equivalent positives remain distinct from approved
cross-crate execution. B1–B3 technical acceptance, final profile approval, codecs, ring integration
and the larger acceptance lanes remain pending.
