# PCS geometry, commitment and opening contracts

`CandidateGeometry::new` derives the selected O2 schedule from the caller's trusted packed table
length, normally `PackedShape::dimensions().packed_elements`. It uses fixed-size stack storage,
checks arithmetic and caller limits, and allocates no tables. A candidate is **not** runtime
approval. The prover feature supplies native commitment/state and consuming arbitrary-point
opening components. Direct and recursive component verification is available without proving.
Runtime profile approval remains pending.

## Admission boundary

**ENGINEERING CHOICE (SIP-I01):** ordinary application admission intentionally remains closed.
Parse the expected identifier with `PcsProfile::try_from`, then call `check_admission` before
geometry-dependent work or allocation in an application path. Unknown identifiers return
`AdmissionError::UnknownProfile`; the recognized draft `ligerito-native-gf128-extension-v2`
returns `UnapprovedProfile`. The guard depends only on the profile, so all selected O2 branches
remain unapproved. Neither larger resource limits nor the `prover` feature changes that result.

Keep these interface scopes distinct:

- `CandidateGeometry::new` checks dimensions, schedules and modeled resources. Success supplies
  diagnostics, not permission to commit, open or verify through ordinary application methods.
- Ordinary `CommitmentScratch::commit`, consuming `CommitmentState::open`, and
  `OpeningProof::{verify,decode_from,encoded_len,encode_into}` check profile admission before
  their dependent native, proof or codec work. Errors preserve the admission cause. Rejected
  consuming opening still drops its owned state; rejection is not a promise of no side effects.
- The checked public [`component` interface](src/component.rs) supports scoped conformance with
  the caller's expected root, claim, geometry and limits. Successful component operations do
  not admit the profile or make the ordinary methods accept a component-produced proof.
- Relocated owner controls compile canonical PCS sources privately in testing. Their results
  are source-equivalent component evidence; calls to the actual dependency are identified
  separately. No production approval token or new test escape is needed for this distinction.

Existing [public parameter controls](tests/params_public.rs) cover unknown identifiers,
candidate branches and closed admission in the `params` target. The `contracts` target's
[`ordinary_` controls](tests/contracts.rs) check ordinary decode, verification, length and
encoding rejection, including cursor, output, transcript and budget boundaries. The
prover-required [`opening` target](tests/opening.rs) checks ordinary commitment rejection with
a zero budget. Consuming-open rejection is covered by the relocated
[recovery control](../testing/tests/pcs/recovery.rs), at its source-equivalent scope.

The [protocol policy contract](../protocol/README.md#caller-policy) retains caller authority and
a separate application guard. Enabling an approved mapping belongs to SIP-F01 after its explicit
technical and policy prerequisites. This informational disposition supplies no profile approval,
successful application proof, B1/B2/B3 closure or security-level claim.

## B1 acceptance status

The local PCS implementation and finite component contracts were reviewed at
[`2042b6f6`](https://github.com/cyberbono3/b-spartan/commit/2042b6f6d6bfa5ee3a1f4b3b44b459e789d9fd80),
recorded in [PR #68](https://github.com/cyberbono3/b-spartan/pull/68). Accepted evidence covers
the conditional local recurrence and encoder correspondence, direct/scalar binding, both
recursive terminal obligations, consuming state, callbacks, current limits and recovery.
Finite transcript/byte correspondence and requested-buffer/structural-work reviews retain
their component scope; they do not approve B2/B3 or a runtime profile.

Local validation completed 36 ordinary lanes, three separately qualified serial coverage
lanes and seven capture selections. All 31 changed functions meet the CRAP limit of 15;
nine comparable legacy measurements do not regress. Broader unchanged PCS coverage reports
retain separate gaps and scope-specific failures. Detailed receipts remain local under the
repository publication policy; source-equivalent private controls and actual-dependency
verification remain distinct.

The user deferred `slow_pcs_n25` and `slow_pcs_n28` to
[issue #69](https://github.com/cyberbono3/b-spartan/issues/69). These cases remain unexecuted.
The implementation assessment is complete with those two deferred tests explicitly recorded.
The evidence package, status reconciliation and documentation readback preserve that distinction.
Full SIP-B1 acceptance still requires their qualified results and the subsequent ordered
acceptance review. Application admission remains closed.

## Component example

Run the deterministic commit → open → verify demonstration with explicit component selection:

```sh
cargo run -p b-spartan-pcs --release --no-default-features --features prover --locked \
    --example ligerito -- --component
cargo run -p b-spartan-pcs --release --no-default-features --features prover --locked \
    --example ligerito -- --component --num-variables 17
```

The example defaults to nine variables (512 field elements) and accepts dimensions 0 through 17.
Use standalone `--help` for usage. Missing component selection, duplicate options, unknown arguments
and invalid dimensions reject before setup. The upper bound is an example resource policy; the
library's candidate range remains 0 through 28. No dependency pins or runtime admission rules change.

The default uses two committed levels, folds `[1, 1]`, 160 distinct queries per level and a
128-element terminal reveal. Dimensions 0–8 directly reveal the table without randomized PCS
checks. Dimension 17 uses folds `[8, 1]` and reveals 256 elements. Verification receives the original
root, independently held point/value and component proof after the input polynomial, retained
commitment state, scratch and prover transcript have been dropped.

The report gives the selected geometry, successful verification, separate commitment/opening/
verification durations and exact V1 component proof bytes. Proof bytes exclude the separately
supplied root, point/value and expected context. Timing excludes input generation, MLE evaluation,
length inspection and output; one execution is not a benchmark. Computation, verification and
output errors propagate to an unsuccessful process exit.

This is experimental non-zero-knowledge component conformance. Revealed proof data may expose the
entire input. It supplies no composed Boolean R1CS proof, runtime-profile approval, B1–B3 technical
acceptance or security-level claim. The checked `PackedShape` is only a dimensional adapter for
`PackedClaim`; the arbitrary field table is not a Boolean witness for that shape.

Demo input version 1 hashes `domain || 0x00 || u64_le(index)` with core's Keccak-256, using ASCII
domains `b-spartan/pcs-example/table/v1` and `b-spartan/pcs-example/point/v1`. The first 16 digest bytes
are public little-endian tower coordinates. Table prefixes are independent of dimension. The
MSB-order point is constructed after commitment: its first two coordinates are zero and one;
later coordinates use their indexed point hash with bit 1 of byte 0 set. These deterministic
points are demonstration inputs, not unpredictable challenges. The owned P3 polynomial is folded
in place and dropped before opening.

Finite limits cap geometry at 16 MiB modeled allocation and 2^20 work units; native operations at
128 MiB peak, 64 MiB retained and 2^38 work units; transcript frames/buffers at 8/64 KiB; and each
attempt's cumulative bytes/allocation/work at 16 MiB/512 MiB/2^38 units. Recursive transcripts allow
16,384 draws; direct transcripts allow none. The prover shares one budget across setup, commitment,
opening and length inspection. Verification starts an independent transcript and budget.

Setup allocation is charged once through `CodecBudget::allocate`, including returned excess
capacity and count work. Generation charges 256 structural units per table/point element;
folding charges three units per eliminated pair (P−1 pairs). These are accounting weights, not
instruction counts or time bounds. Current caller accounting includes actual table/point
capacities and a fixed 16 KiB allowance for options, setup, stack metadata, hash buffers and stdio.
While preparing the point and folding the polynomial, it also reserves the previously enforced
64 MiB native retained ceiling. PCS calls account for their own state, proof, scratch and
transcript storage. Dropping buffers refunds no cumulative allowance. These conventions do not
bound process RSS, allocator metadata or every native allocation failure.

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
reveal has no randomized PCS events.

The `160(L-1)` contribution separates into `159(L-1)` for powers-of-alpha row batching
and `L-1` for fresh-beta gluing. It counts nonfinal transitions. The terminal level checks
each authenticated row and the residual inner product without another batch or glue. These
counts follow `PcsEventCounts` in [params](src/params.rs) and the recursive verifier in
[opening](src/opening.rs); interpreting them as soundness terms requires accepted premises.

Let `n = n_p`. The selected schedules give the following conditional numerators over `2^128`.
The proximity column is the sum of `encoded_rows * fold_variables` over queried levels;
protocol diagnostics report it separately from the PCS field numerator.

| Packed variables | Query events | Product rounds | PCS field numerator | Candidate proximity numerator |
| --- | ---: | ---: | ---: | ---: |
| 0–8 | 0 | 0 | 0 | 0 |
| 9–16 | 2 | `n-7` | `2*n+147` | `1024*(n-8)+512` |
| 17–24 | 2 | `n-8` | `2*n+145` | `2^(n-3)+1024*(n-16)` |
| 25–28 | 3 | `n-8` | `2*n+305` | `2^(n-3)+2^(n-11)+1024*(n-24)` |

For `n=28`, the field numerator is `1+40+318+2=361` and the proximity numerator is
`33,689,600`. The historical conservative `521` allowance has a different accounting scope;
these current counts do not replace its evidence or establish theorem applicability. Query
events, commitment binding, hash assumptions and Fiat–Shamir losses remain separate obligations.

Direct reveal reconstructs the original native root and checks the claimed evaluation. Its
zero randomized PCS counts do not remove root-binding assumptions or the enclosing protocol's
sumcheck, ring and hash/Fiat–Shamir obligations. None of these diagnostics approves a runtime
profile or supplies a complete security certificate.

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
charges. Allocator overhead is excluded; the component wire encoding is specified below.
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
profile, borrowed candidate geometry, tower-field table, current `CommitmentLimits` and
`CallerMemory`. Commitment also borrows the caller's cumulative `CodecBudget`.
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

`release(current_limits)` accepts neither `CallerMemory` nor a shared `CodecBudget`. Its local
checks therefore do not account for other live proofs or an enclosing operation's remaining
work allowance. A composed caller must qualify those charges before selecting explicit release.
Consuming opening and ordinary drop already provide ownership-safe exits; dropping state does
not promise input reuse, and cleanup cannot create a fresh allowance to resume a failed attempt.

The scratch lease accounts for all states belonging to that scratch by allowing only one live
state. The caller owns aggregate accounting across independent workspaces, its tower table and
other application buffers. PCS limits describe the charged buffers of this component operation;
they are not process RSS or allocator-metadata limits.

`CommitmentScratch::storage_bytes()` reports checked bytes of the input backing allocation
currently owned by that scratch. It allocates nothing and excludes the scratch handle, native
state, encoding/tree and proof-owned storage. Obtain a fresh value after consuming/releasing
state; a pre-commit snapshot cannot describe input that has moved elsewhere. The exclusive state
lease prevents inspecting or reusing the scratch while that state remains live. The report is
an accounting input, never profile admission or permission to inspect native buffers.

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

The proof exposes only its direct/recursive branch and opaque branch data. The bounded codec
constructs the same representation without exposing native fields or unchecked constructors.
Final cross-layer compatibility remains pending. The provisional `pcs-s3-opening-v1` transcript map binds the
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
Preflight errors drop the consumed state. After the driver returns a proof, opening still charges
shape-validation work and checks proof shape and current retained/peak storage. A rejection in
those final checks drops the proof and unreleased input instead of returning capacity to scratch.
Budget exhaustion remains latched even when all transcript callbacks have already completed.
Proof-owned and live state buffers never become scratch.
Errors end the attempt immediately; callers start a new transcript and commitment for a new proof.

`OpeningLimits` contains current peak/retained/work and transcript frame/buffer/draw caps.
The caller constructs one `CodecBudget` for the entire attempt and passes it through commitment,
opening and encoding, or through decoding and verification. `OpeningLimits::cumulative` has been
removed; migrate its values to that single outer budget constructor. Preflight checks actual retained capacities,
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
cross-crate application execution. B1–B3 technical acceptance, final profile approval, ring
integration and the larger acceptance lanes remain pending.

## Provisional bounded component bytes

The `component` namespace provides checked mathematical conformance operations for explicit
maintenance and verifier fixtures. `component::commit` is the sole state constructor;
`component::open` consumes that state. `component::{decode_from,encoded_len,encode_into,verify}`
remain available without `prover`. These operations preserve geometry, resource, ownership,
transcript and authentication checks. Their success does not approve an application profile.
The ordinary commitment/opening/verification and codec methods still check admission first.

`component::maximum_encoded_len` takes checked candidate geometry and an explicit
`OpeningWireVersion`. It returns a conservative encoded-byte ceiling without allocating,
requiring a proof or transcript, charging a budget, or granting profile admission. PCS codec
preflight uses the same calculation. Enclosing decoders add their own checked prefix lengths
and still validate current limits, exact proof structure and authentication. `encoded_len`
continues to return the exact length of an existing validated proof.

`OpeningRequest` adds `wire_version: OpeningWireVersion::V1` and `caller_memory: CallerMemory`.
The request carries the independently expected root, exact packed claim, checked candidate
geometry and current limits. The wire header echoes a fixed mapping; it cannot choose context:

| Offset | Encoding | Required value |
| --- | --- | --- |
| 0 | u32 little endian | revision 1 |
| 4 | u32 little endian | profile tag 1, `ligerito-native-gf128-extension-v2` |
| 8 | u32 little endian | branch 0 direct, 1 small recursive, 2 large recursive |
| 12 | u32 little endian | flags 0 |

Direct payloads contain exactly P fields. Recursive payloads contain, for each derived level,
the three coefficients of each product round, the next 32-byte root when nonfinal, 160 complete
rows in derived sorted-query order, a u64 little-endian sibling count, and those 32-byte sibling
digests in native batched traversal order. The complete terminal table follows all levels.
Fields use 16-byte little-endian public tower coordinates. There are no transmitted query
indices, geometry counts, original root, point, value, batched scalar or optional-root flags.
All 128-bit field patterns are valid; unsupported header words and alternate layouts reject.

With L recursive levels, K folded variables, widths C_i, sibling counts S_i and terminal size T:

```text
direct length = 16 + 16*P
recursive length = 16 + 48*K + 32*(L-1) + 16*160*sum(C_i)
                   + 8*L + 32*sum(S_i) + 16*T
```

Before queries exist, each S_i is bounded by `160*tree_depth_i`. The verifier later requires
the exact query-derived sibling count before row hashing and native authentication. Parsing
does not establish authentication. Native SHA256 row prehashes and BLAKE3 leaves/ordered parents
remain unchanged. Serialization order never replaces the driver's transcript observation order.

Decoding checks the current request and conservative storage/execution overlap before proof
reservation. It scans the complete component into at most three stack views, then materializes
validated field and digest blocks. Truncation therefore occurs before proof allocation or field
conversion. Requested and returned capacities are checked and charged before population. The
codec never resets a budget or observes serialized bytes as transcript messages.

`decode_from` borrows the enclosing `CodecReader` and the actual transcript immutably. It leaves
the reader positioned after one component and does not require outer EOF. The enclosing owner
calls `finish`, releases the reader borrow, and passes the same remaining budget to `verify`.
`encode_into` similarly borrows a fixed writer; its owner enforces complete output consumption.
`encoded_len` admits prospective output capacity up to twice the exact length before the caller
reserves it. Charge that reservation once through the same budget, reject excess capacity before
use, and report actual output storage to `encode_into`. Errors abort the attempt; no allowance is
refunded. The cumulative budget is distinct from current live/retained limits and process RSS.

The component writer checks the current request, reported caller buffer, proof shape and
storage before writing its header. A rejection at those checks leaves this component's output
untouched, but does not undo earlier enclosing writes or budget charges. Once writing starts,
byte/work exhaustion or insufficient output can leave a partial component. The borrowed proof
is unchanged, and the caller retains its output allocation, length and backing capacity. Discard
partial bytes as a proof; there is no whole-message rollback or erasure guarantee. Count any
surviving output capacity before the next operation, even if its logical length is cleared.
Semantic rejection ends the attempt without necessarily latching `CodecBudget`; an actual codec
budget failure stays latched across subsequent borrowers. Neither kind refunds prior charges.

Length and encoding now take `&TranscriptAllocation` instead of `&Transcript`; this is a source
API change for both `OpeningProof::{encoded_len,encode_into}` and their `component` counterparts.
Capture `let allocation = transcript.allocation_snapshot()` from the actual completed operation
before dropping its transcript. Call `component::encoded_len(&proof, &request, &allocation, budget)`
and `component::encode_into(&proof, &request, &allocation, writer)` with that retained accounting.
The enclosing proof owner retains the expected claim and this small immutable snapshot along with
its messages. Encoding requires no challenger clone, cached engine, replay or fresh placeholder.
Decode, Verify and Open continue using their actual live transcript.

The snapshot preserves pending input and high-water history exactly. Length and Encode still
check actual/projected buffer bounds, trusted geometry, frame/draw limits, work and live overlap
under the current `OpeningRequest`. Historical bounds remain conservative charges even after
the original engine is dropped; they are not current policy or evidence that limits may be
weakened. Repeated encoding revalidates current context and capacities and leaves proof data
unchanged. An enclosing attempt shares its remaining budget throughout; a separate permitted
encoding call may have a new budget. Primitive failure remains latched, and every failure ends
the attempted operation. This API change alters no proof bytes, transcript grammar or admission.

Caller memory includes input/output backing capacity, point storage, outer buffers and other
live PCS objects. Exclude only the proof/state/scratch and live or captured transcript bound
automatically counted by the current call. Include retained snapshot metadata with its owning
outer proof's storage. Retained bytes are a subset of live bytes. For another opaque object the
caller may conservatively use its previously enforced retained ceiling, keeping that ceiling
across failed calls until a successful checked transition or release. A requested tighter cap
is not evidence that old capacity shrank. In particular, a second decode counts the first proof,
and encoding counts scratch returned by an earlier consuming opening.

`OpeningCodecError` preserves `OpeningError` and core `CodecError` sources and distinguishes
header mismatch and understated caller-buffer size. Typed and decoded proofs share shape,
capacity and execution validation. Private instrumentation and fixture provenance are test
evidence; no public approval token or invariant bypass is provided.

The checked-in `tests/fixtures/opening-v1/` corpus contains 18 accepted contexts at dimensions
0, 1, 8, 9, 16 and 17, plus 41 semantic mutations. Its manifest records the immutable generator
revision, dependency identities, expected root/point/value and each asset hash. The adjacent
`opening-v1.sha256` anchors the reviewed manifest. Generation inputs are separate; tests never
regenerate fixtures. The verifier suite checks all 291,315 frozen proper-prefix offsets, including
every selected atomic/structural boundary and the bounded interior selections.

The manifest's lock hash identifies the historical capture at
`331e4d032e4fd7f4c5658040e541cd2651725a82`. It remains
`85feddb03916d412a9b89f095a88b45c4f1eb74426f0f5ed2f5ad01e94cb6d26`; it is not replaced with
the current workspace hash. The loader separately admits replay under that original lock or
the qualified BLAKE3-crate lock
`441c8c6badf642129cdde3eea459342b13320fb0241efcb189672cc40140e9b2` from
[#54](https://github.com/cyberbono3/b-spartan/pull/54).
That lock adds only the `b-spartan-blake3` and pinned `p3-blake3` package records. All 125
pre-existing package records, including the 113 reachable from PCS, are unchanged.
These counts document this specific compatibility review; the loader enforces exact
lock identities and retains the native release/checksum checks. Other workspace lock changes
require separate qualification and continue to reject. The fixture manifest, anchor, proof/cut
bytes and generator's exact capture-lock checks are unchanged. Replay qualification supplies
no feature-isolation, runtime-profile or B1–B3 acceptance claim.

The loader also admits replay under the command-example lock
`2036d324f1804432cdf0924a26d32ac78344a2251a93fe80a1cd81699b70d10f`.
Relative to the qualified BLAKE3-crate lock, only the `b-spartan` package record changes:
it adds the `b-spartan-blake3` example dev-dependency. All other 126 package records and
all 113 records reachable from PCS remain identical. The isolated PCS verifier and prover
feature graphs match both historical locks. The finite replay set preserves the exact capture
identity, native checksums and frozen fixture bytes; replacing the capture field with either
replay identity still rejects. The replay qualification ran the owner contracts, fixture,
negative, opening and parser-stress controls with the current dependency policy. It does not
approve a runtime profile or supply B1–B3 acceptance.

The SHA-256 application lock is also qualified for replay:
`7d93524e67fc131c06457f9f34994dfe5830dd7c2c41ccdfac837943dfb22bc2`.
It adds only `b-spartan-sha256`; all 127 records in the BLAKE3-crate lock and all
113 records reachable from PCS are unchanged. Isolated verifier/prover feature graphs
match the capture, BLAKE3 and command-example graphs. Contracts, frozen verifier fixtures,
negative controls, prover openings and the separate parser-stress lane pass under this
lock. The original capture field, fixture bytes and generator checks remain unchanged;
the new replay identity is rejected if substituted for the original capture identity.

The Keccak application lock is also qualified for replay:
`ebb49e5c086e2fdd1c78c07871e24c175ef2512d321a7bcb0093dea0d217cc04`.
It adds only `b-spartan-keccak`; all 128 prior package records and all 113 records
reachable from PCS remain unchanged. The isolated PCS verifier/prover feature graphs
match the qualified SHA-256 graphs exactly. Contracts, frozen verifier fixtures, negative
controls, prover openings and the separate parser-stress lane pass under this lock.
The original capture field, fixture bytes and generator checks remain unchanged.
Substituting the new replay identity into the capture field or changing the Keccak package
record to an unqualified identity still rejects. This qualification supplies no runtime-profile
approval or B1–B3 acceptance.

The consolidated hash-application lock is also qualified for replay:
`c44c54e10a4dff4588cd883a77eede522f9e1de188f4d1a09775338ca03a6753`.
Relative to the qualified Keccak lock, it replaces the three application package records with
`b-spartan-hashes`, reducing the record count from 129 to 127. All 126 retained records and all
113 PCS-reachable records are unchanged. Isolated PCS verifier/prover feature graphs match the
qualified Keccak graphs after normalizing only the checkout path. Contracts, frozen verifier
fixtures, negative controls, prover openings and the separate parser-stress lane pass under this
lock. The original capture field, fixture manifest/anchor, proof/cut bytes and generator checks
remain unchanged. The loader retains every historical replay identity; substituting the new
replay hash into the capture field or changing the unified application package record still
rejects. This qualification supplies no runtime-profile approval or B1–B3 acceptance.

```sh
cargo test -p b-spartan-pcs --release --no-default-features --locked \
    --test contracts --test verifier_fixtures --test negative -- --test-threads=1
cargo test -p b-spartan-pcs --release --no-default-features --features prover --locked \
    --test opening -- --test-threads=1
```

The separate deterministic parser-stress lane executes 100,000 byte mutations and 37,500
resource-policy variations through the actual PCS dependency without proving features. It checks
all 18 accepted fixture contexts before and after the mutations, with structured rejection and
fresh-budget recovery checks. The ordinary fixture targets also run a small smoke control.

```sh
cargo test -p b-spartan-pcs --release --no-default-features --locked \
    --test negative slow_parser_stress -- --ignored --exact --test-threads=1
```

Run this lane under the reviewed parser-stress resource limits and record actual case counts.
Its results do not replace independent aggregate verification or the large native proof lanes.

Allocation observation can select `accepted_contexts_without_prefix_sweep` in the
`verifier_fixtures` target. It executes all 18 accepted contexts, including canonical
roundtrips and typed verification, without the separate prefix sweep's allocation history.
The original fixture test continues to check every mandatory prefix. Attribute fixture loading,
decoding, roundtrip output and typed verification separately when measuring this target.

These are component codec and verifier controls. Full S5 acceptance still requires its complete
validation matrix, coverage/CRAP measurements, final reviews and cross-owner evidence handoffs.
