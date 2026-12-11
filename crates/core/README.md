# Core contracts

Core provides public tower fields and bytes, checked numeric layouts, borrowed packed
evaluation claims, a provisional shared transcript, and bounded codec primitives. These contracts
do not validate Boolean circuits, prove witness Booleanity, select a PCS branch, or approve a
security profile.
Complete proof codecs remain future work.

`PackedShape::new(OriginalDimensions, &LayoutLimits)` derives geometry without allocating.
Supply dimensions and limits from trusted caller context. Original fields are `batch_size=b`,
`rows=m`, `public_bits=l`, and `private_bits=v`. Batch size and row count must be nonzero;
public and private lengths may be zero. Arithmetic overflow rejects on the current platform.

`original()` returns the original dimensions. `dimensions()` returns an immutable numeric
snapshot with the following meanings. Constructing or editing a separate `LayoutDimensions`
value does not construct or change a validated `PackedShape`.

| Field | Meaning |
| --- | --- |
| `input_wires` | `n=1+l+v` |
| `public_bits`, `private_bits` | Original batch totals `p=b*l`, `b*v` |
| `batch_size`, `rows` | `B=next_power_of_two(b)`, `M=next_power_of_two(m)` |
| `half_width` | `H=next_power_of_two(max(128,l+1,v))` |
| `columns` | `N=2*H` |
| `witness_bits` | `B*H` |
| `row_elements`, `assignment_elements` | `B*M`, `B*N` |
| `packed_elements` | `P=B*H/128` |
| `d_t`, `d_x`, `d_h`, `d_y` | `log2(B)`, `log2(M)`, `log2(H)`, `log2(N)` |
| `ell`, `n_p`, `outer_rounds` | `log2(B*H)`, `log2(P)`, `D=log2(B*M)` |

Limits have no defaults. `max_batch_size` and `max_rows` bound both original and padded values.
`max_input_wires` bounds `n`; `max_public_bits` and `max_private_bits` bound original batch
totals. `max_table_elements` bounds each of `H`, `N`, `B*H`, `B*M`, and `B*N`.
`max_table_bytes` bounds each of the three full field-table expansions (`16*B*H`, `16*B*M`,
`16*B*N`), with checked byte arithmetic. This is a conservative geometry cap: packed witness
storage uses only `B*H/8=16*P` bytes. No table is allocated by shape construction. These are
per-table limits, not aggregate allocation/work budgets or permission for later allocations;
consumers must apply their current limits and their own storage requirements.

`LayoutError` distinguishes empty dimensions, overflow, element/count limits, field-table byte
limits, and invalid witness indices using structured quantities and values. Original lengths
are checked before padding, padded dimensions before table products, and products before use.

`witness_index(t,k)` returns `t*H+k` for padded coordinates `0<=t<B`, `0<=k<H`, rejecting
out-of-range indices. Padded positions have addresses but are not real assignments or a claim
that padding is zero. Within each byte, the lowest index is the least significant bit. The
low seven table-index bits form a block of 128 tower coordinates, with
`T[q]=sum_j beta_j*W[128*q+j]`. P3 supplies packing; core does not implement a ring reduction.

`PackedClaim::new(point, value, &shape)` borrows a
`p3_multilinear_util::point::PointView<BinaryField128>` and accepts exactly `n_p` coordinates.
It returns `ClaimError::PointLength { expected, actual }` otherwise. `P=1` accepts an empty
point even when the outer reduction has rounds. Construction allocates and copies no coordinate
buffer; `point()` and `value()` expose immutable full-field values. Zero, one, and every other
128-bit field pattern are permitted. The point remains in MSB order: its first coordinate
selects the high half. Packing consumes the last seven incoming witness-point coordinates;
the outgoing packed point is not reversed. Native fold reversal belongs to PCS.

A claim validates dimension only. Its caller must still bind the expected statement, point,
value and original commitment through the complete ring and PCS reductions. Claims sharing
a packed dimension are not evidence that their circuits or batches match.

## Provisional transcript

`Transcript::fresh()` creates one P3 `BinaryChallenger<BinaryField128,
HashChallenger<u8, Keccak256Hash, 32>>`. Its private engine has no public clone, reset, replacement,
or raw accessor. Lend `&mut Transcript` to each consumer in order. The component contract is
`core-1/s3-transcript-v1`; changing it requires reviewing affected vectors and consumers.
It does not freeze the protocol/profile grammar or supply a native adapter.

Initialization observes the fixed bytes `binary-spartan/fiat-shamir/core-1-s3-v1` through tower
`TranscriptField::observe_seed`. The separately reserved circuit-hash domain is
`binary-spartan/circuit/core-1-s3-v1`; circuit hashing and canonical circuit encoding belong to
protocol and are not implemented here. Neither domain replaces the protocol, layout, basis,
profile, statement or original-root context that protocol must subsequently bind.

`Transcript::fresh_allocation()` derives the fresh seed's immutable allocation accounting
without constructing an engine or observing bytes. Callers can use it to check their current
memory and transcript limits before initialization. It predicts 64 pending/high-water bytes
and the existing conservative 224-byte allocation bound; it is not a completed-proof snapshot.

`Transcript::fresh_budgeted(&mut CodecBudget)` charges 64 observation bytes, 2048 work units
and 224 allocation bytes before constructing the engine. A failed charge returns the structured
budget error, preserves prior debits and leaves the budget failed. A new attempt needs a new
budget. Successful construction has exactly the same seed, buffer state and challenge stream as
`fresh()`. The caller still admits its current peak/retained limits before calling it and charges
later observations and draws. `fresh()` remains the unbudgeted primitive for existing consumers.

The transcript tests pin 53 field samples across 16 independently derived cases: initialization,
empty and prefix-related labels, frame chunk boundaries, field/digest observations and cached-output
invalidation. Expected samples use a separate framing/challenger model with OpenSSL Keccak-256;
the tests do not generate expectations through the production challenger. They also distinguish
outer little-endian field bytes from P3's typed big-endian encoding. These finite core vectors
do not freeze the complete protocol/PCS grammar or establish SIP-B3 acceptance.

Core re-exports the selected `Keccak256Hash` primitive and `CryptographicHasher` trait for
protocol's domain-separated circuit digest. This stateless primitive is independent of the
mutable proof transcript; protocol owns its candidate circuit encoding and hash invocation.
The re-exports add no circuit validation, new hash algorithm or application-profile approval.

`append_message(&TranscriptLabel::from(label_bytes), payload, max_frame_bytes)` assembles
`u32_le(label_length) || label || u64_le(payload_length) || payload`, then calls the pinned tower
`observe_seed`. The cap includes both length fields (12 bytes), label and payload. It checks
integer conversions, total length, caller cap and fallible frame reservation before changing the
engine. `TranscriptError` distinguishes label/payload width, total overflow, cap and allocation
failures; allocation errors retain their source. These failures leave the transcript unchanged.
An empty message is an observation; omitting it is different. Empty labels are supported by the
framing primitive; the eventual protocol event registry must prescribe actual labels.

`TranscriptFrameSize::new(label_length, payload_length)` performs the same checked
wire-width and total-length arithmetic without allocating or observing anything.
`frame_bytes()` includes the 12-byte framing header; `observed_bytes()` adds the
seed-length block and rounds the frame up to 16-byte chunks. It returns
`TranscriptError::LengthOverflow` if that padded observation size cannot fit `usize`.
Callers retain responsibility for current frame/capacity limits and stage-specific
payload lengths; this helper neither approves a grammar nor debits a budget.

`TranscriptWork::observe(bytes)` returns the shared conservative `32 * bytes` work
bound. `TranscriptWork::draw(hash_input_bound)` returns
`64 * (hash_input_bound + 1) + 512`. Both use checked `u128` arithmetic and return
`TranscriptError::WorkOverflow` on overflow, allowing callers to retain their wide
aggregate calculations before checking platform and policy limits. These are pure
accounting primitives: borrowers still determine observed bytes, draw counts, the
input bound, and when to debit work. They do not measure CPU cycles or perform
observations, draws, frame copies, allocation, or charging.

`append_message_budgeted(label, payload, &TranscriptFrameLimits, &mut CodecBudget)`
uses the same framing and observation path. The caller supplies separate limits for
serialized frame length and actual reserved frame capacity. It checks the requested
length against both limits, charges collection work and requested allocation through
the existing budget, then charges any returned capacity excess. Actual capacity must
fit the capacity limit before frame population or transcript observation. A failed
primitive charge latches the shared budget; `TranscriptError::Budget` retains that
error as its source. `FrameCapacity` identifies a capacity-limit failure, which leaves
the transcript unchanged without itself latching the budget. Abort the attempted
operation on either error; earlier debits are never refunded.

This method meters frame assembly only: it charges no `Bytes` for observations and
does not precharge challenger growth, hashing, payload storage or field conversion.
The borrowing driver owns those separate charges and live-memory overlap checks.
It must not also charge the full-frame allocation now performed by this method.
The original unbudgeted `append_message` remains available for existing callers;
using it does not supply shared-budget evidence.

Seed observation adds a 16-byte block containing the seed length as u64 LE followed by eight
zero bytes, then the seed in 16-byte blocks with a zero-padded last block. It does not hash the
raw frame directly. Direct `CanObserve<BinaryField128>` delegates the pinned 16-byte LE field
path, and `CanObserve<Hash<BinaryField128, u8, 32>>` delegates raw digest observation without seed
framing. A driver-owned observation must occur exactly once; these paths are not interchangeable.

`CanSample<BinaryField128>` consumes exactly 16 output bytes and interprets them in tower LE
coordinates, allowing every field value including zero. P3 hashes pending input only when
output is exhausted, keeps the full digest as the next input, and extracts digest bytes in reverse
order. A nonempty observation discards unused output. Thus a field consumes half a digest;
three consecutive fields cross a digest boundary. Output-byte counts alone are not hash counts.

Real P3 `fs::ProverState` and `VerifierState` tests borrow this same state with a fixed, trusted
message/challenge pattern and `FieldToFieldCodec`. Their domain seeding observes additional
driver-owned bytes into the existing engine. It does not initialize another engine. Typed P3
wire fields are big-endian even though observations are little-endian. Drivers must be finalized;
on higher-layer rejection the owner must abort the driver and discard the proof attempt.
Pattern misuse can panic upstream, so consumers must derive and validate patterns before entry.
S3 tests use bounded literal patterns and check malformed wire errors; they do not implement
the Spartan, sumcheck, ring or native PCS adapters.

`borrow_challenger()` lends the same engine through an opaque, non-Clone
`FieldChallenger<BinaryField128> + GrindingChallenger<Witness=BinaryField128>` adapter.
It allocates nothing and exposes no reset, engine getter or parts constructor. Field
observation/sampling still use the original `Transcript` methods. The adapter's
`sample_bits(bits)` delegates the pinned native sampler: it consumes eight bytes even
for `bits=0`, and requires `bits<usize::BITS`. Drop the exclusive borrow before the next
consumer uses `Transcript`. The wider traits are not implemented on `Transcript` itself.

The adapter genuinely delegates native `grind`; zero difficulty changes neither the
engine nor accounting. Its concrete `supports_pow_bits` reports `bits<=56` and
`bits<usize::BITS`. The upstream blanket implementation on `&mut C` does not forward
that static capability query. Positive native grinding can clone/search/assert and is
outside the bounded ring execution contract. Its successful original-engine effects
are accounted once: one 16-byte witness observation and one eight-byte sample. The
default `check_witness` uses accounted observation/bit sampling and its zero-bit early
return. Unsupported native requests can assert; the caller must validate its selected
schedule before entry. Every admitted ring path uses zero difficulty and rejects
grinding witnesses. This adapter does not approve positive grinding or a runtime profile.

PCS owns conversion, geometry and bounded distinct-query sampling.
PCS uses a reviewed provisional component sampler with at most 4096 full-field candidate draws
per query event; final B3 compatibility remains pending. Sampling is deterministic protocol
computation, with no clock, jitter, hidden retries or independent native initialization.

The frame cap and fallible reservation cover temporary frame assembly only.
`allocation_bound(additional_observation_bytes)` supplies a conservative upper bound on the
engine's requested heap storage, including retained buffers and transient input reallocation.
Call it before a protected observation or sample and combine its result with the caller's other
live storage under current limits. The query does not allocate, observe, sample or change state.
Its argument counts bytes fed to the underlying byte challenger: 16 per field, 32 per digest,
or `16 + 16*ceil(frame_length/16)` for a framed message. Frame storage is separate. Zero gives
a bound for the existing engine and sampling. This query does not itself enforce a limit.

Private accounting follows every observation, including initialization, frames and borrowed
P3 drivers. Any nonempty extraction leaves the native input equal to its 32-byte chaining
digest, whether it refills output, consumes remaining output or crosses a digest boundary.
Both field and bit samples therefore set pending input length to 32 without tracking unused
output; the overflow latch remains permanent. Accounting retains the historical maximum
input length. Given that high-water length H and pending length L, the bound is
`3*max(H,L+additional_observation_bytes,32)+32`, with checked arithmetic. This deliberately
overestimates current retained storage: a tightened limit must still cover the inherited
capacity. `TranscriptError::AccountingOverflow` rejects an unrepresentable history, arithmetic
overflow or a bound above `isize::MAX`. Overflow in the infallible observation accounting
permanently invalidates subsequent bound queries; sampling cannot clear that failure. A rejected
query leaves state unchanged, so an oversized hypothetical observation does not poison it.

`Transcript::allocation_snapshot()` returns an opaque, immutable `TranscriptAllocation`.
It copies only the pending and high-water numeric accounting from that actual transcript;
it neither clones nor retains the challenger, messages, seeds, output cache or buffers.
`TranscriptAllocation::allocation_bound(additional_observation_bytes)` uses the identical
formula and overflow behavior above. The live transcript query delegates to this calculation.
A snapshot preserves poisoned accounting and remains unchanged when the original transcript
advances or is dropped. Equal zero-additional bounds do not imply equal projected bounds:
pending input and high-water history are both retained.

Capture the actual completed proof operation's snapshot before dropping its transcript when
an owning encoder requires this accounting. A fresh or unrelated transcript is not a substitute
for that history. The snapshot permits resource checks after release without replay or cached
transcript state; it does not authorize observations, supply challenges or approve a proof.
Owners account for retained snapshot metadata and other live proof/output storage, apply current
policy and pass the operation's remaining budget. The historical bound remains conservative
after the engine's buffers are released and cannot waive a tightened current limit.

The bound is qualified against pinned P3 revision
`f09676cc247dca9ab257314ed89ae9284540a03f` and Rust 1.98.1: the input `Vec<u8>` grows amortized
to at most twice the maximum input length; when it reallocates, old and new requested capacities
total less than three times the needed length. The output vector holds at most one 32-byte digest.
Keccak's selected scalar path uses fixed stack state/output. The accounting exposes no engine
state and preserves all existing observation and challenge bytes. New engine operations,
dependency revisions or toolchains require requalification before relying on this bound.

This is requested heap capacity, excluding stack, allocator metadata/physical excess and other
driver storage. It is neither exact capacity nor cumulative allocation. Shared cumulative charges
and possible hashing of inherited pending input need separate work/allocation preflight. P3's
buffers and typed-driver allocations remain infallible; generic observation/sampling callers
must apply their own limits. The codec budget below does not wrap these paths. No allocation-
failure recovery or composed resource guarantee follows from this API.

Transcript tests independently construct seed/frame bytes and hash those buffers with the
selected Keccak primitive, anchored by the known empty-message Keccak256 digest. They cover
length/padding boundaries, field/digest paths, extraction, invalidation and shared driver
continuation. A controlled zero-byte source exercises the reused binary sampler's zero result;
it is not a real Keccak zero-output fixture. No fixtures are regenerated during validation.

## Bounded codec primitives

The provisional component contract is `core-1/s4-codec-v1`. `CodecReader` borrows an input
slice; `CodecWriter` borrows a fixed output slice. Both borrow one `&mut CodecBudget`.
Pass the same reader or writer by mutable reference to nested consumers. No child budget,
reset, cloning, growable output, or implicit whole-proof copy is provided. Constructors
perform no work on the slice and do not debit it; each actual transfer is charged once.

Both cursors expose `charge_work(amount)` for additional semantic work while they
exclusively borrow the budget. This operation only debits Work and preserves the
failure latch; it does not expose or replace the budget. `buffer_len()` returns the
full borrowed slice length, unchanged as the cursor advances. It supplies a lower
bound for caller-owned live storage, not the backing allocation's capacity.

`read_u32`/`write_u32` and `read_u64`/`write_u64` use four and eight little-endian bytes.
Fields use the existing 16-byte little-endian `TowerBytes` contract; all bit patterns are valid.
Digests use 32 unchanged bytes. Raw byte operations borrow or copy exactly the requested length.
The field encoding differs from P3 typed big-endian serialization and native memory layouts.
Offsets and count products use checked arithmetic. A failed write leaves that operation's output
range unchanged; earlier successful writes remain. Discard partial output after any error.
The caller still owns the output allocation: dropping a writer neither truncates nor frees it.
The slice length and backing capacity are unchanged, including when `finish` rejects incomplete
output. Partial bytes are not a successfully encoded message. Before a later independently
permitted attempt, account for all surviving backing capacity under current limits; clearing or
truncating a caller-owned vector does not release that capacity or refund spent budget.

`CodecLimits` has no defaults. Its three `usize` caps are supplied by trusted caller policy:

| Resource | Cumulative charge |
| --- | --- |
| `Bytes` | Bytes actually read or written, including repeat processing of a slice. |
| `Allocation` | Requested usable storage before reservation, plus any returned Vec capacity excess before use. |
| `Work` | `max(byte_length,1)` per transfer, plus `max(count,1)` per admitted collection. |

Collection work admits element materialization/traversal; transfer work accounts separately
for byte processing. Do not charge either operation again in a nested consumer. Additional
semantic work must be charged explicitly with `charge(CodecResource::Work, amount)` before
execution. Byte counts are not CPU-cycle measurements. Zero-length transfers and collection
admission still consume work, including for zero-sized elements. Limits do not bound caller code
that omits these operations.

Allocation charges are cumulative and never released, even after a buffer is dropped or a
reservation fails. They are not live, peak or retained memory measurements, and exclude allocator
metadata and physical storage beyond the Vec's reported capacity. `try_reserve_exact` guarantees
at least the requested capacity, not exact physical allocation. The returned capacity is checked
with overflow-safe arithmetic; an uncovered excess latches failure and drops the empty vector
before it can be populated. Zero-sized vectors charge no allocation despite their sentinel
capacity, but still consume count work. Existing input/output buffers are borrowed and not automatically
charged as new allocations. Owners must separately admit their live/retained capacity and charge
any caller-owned new or temporary storage once before allocation. No capacity reuse or memory
erasure guarantee is supplied.

`CodecBudget::count(count, maximum)` validates a wire `u64` or typed count against a trusted
maximum, converts it to `usize`, and debits collection work before returning the loop bound.
Use it for already materialized typed collections without allocating a duplicate. The caller
must also enforce exact expected lengths and semantic invariants when its grammar requires them.
`CodecBudget::allocate::<T>(count, maximum)` performs that preflight, charges allocation and
fallibly reserves an empty `Vec<T>`; length is zero and capacity is at least `count`. Initialize
each element before use and do not grow beyond the admitted count. Do not call `count` separately
for the same allocation. For additional copies, charge their separate allocation/work.

`CodecBudget::reserve_capacity(&mut Vec<T>, count, maximum)` applies the same count validation
and reservation accounting to reusable storage. Existing length and values are preserved. If
capacity already covers `count`, no work or allocation is charged; the failure latch and count
limit are still checked. This also applies to zero-sized capacity; separately charge any element
initialization or traversal. Growth charges `max(count,1)` work and the entire replacement capacity,
including any excess, without refunding earlier allocations. Owners must admit existing capacity
and the overlap during growth separately. A failed reservation latches the shared budget, including
when PCS commitment scratch requests it. Discard the attempt after failure; allocated capacity may
have grown before an excess-capacity charge fails.

`CapacityRequest::new(&mut Vec<T>, target)` records the same reuse/growth decision for callers
that must admit storage before reservation. Construction is infallible, allocation-free and
budget-free. The request exclusively borrows the vector; its fields are private and it cannot
be cloned, copied or used to mutate the vector. Dropping it leaves storage and budgets unchanged.
`retained_elements` reports existing element capacity, `replacement_elements` reports the full
target on growth and zero on reuse, and `reservation_work` reports the corresponding work.
These accessors report planning quantities; they charge nothing and do not approve caller limits.

`reserve(self, &mut CodecBudget, maximum)` consumes the request and executes its recorded decision.
Its target and maximum are native `usize` element counts. It checks the failed-budget latch,
then rejects a target above maximum with latched `CodecError::CapacityLimit { count, maximum }`
before any reservation debit, including on reuse. This maximum bounds the requested target,
not retained vector capacity. The raw-`u64` `reserve_capacity` entry keeps its existing count
validation and `CountLimit`/`CountOverflow` diagnostics, sharing execution of the recorded decision.
`allocate` retains its separate empty/zero-sized work semantics.

`CapacityLimit` is an added public error variant; downstream exhaustive `CodecError` matches
must handle it. Existing operations retain their error behavior and proof encodings.

Callers admit retained capacity plus the requested full replacement and any owner-specific work
before consuming the request. Only consumption debits reservation work/allocation; callers charge
their separate initialization/traversal work once. Returned-capacity checks remain the caller's
responsibility before initialization or use. This requested overlap allowance does not measure
physical allocator overlap or establish an old-plus-allocator-excess peak bound.

`CodecReader::allocate::<T>(count, maximum, minimum_wire_bytes)` additionally checks that
`count * minimum_wire_bytes` can fit in the remaining input before charging or reserving.
The caller supplies the encoded minimum per element from its grammar, not `size_of::<T>()`.
Zero is permitted for zero-byte elements or when the caller already proved exact source-slice
availability using the same reader; work and count caps still apply. This preflight does
not advance the cursor or charge input bytes: subsequent reads charge the bytes once. An empty
vector is returned, so the caller retains the validated count for bounded initialization.

Every failure latches the shared budget. Later operations, including zero charges, new readers
or writers borrowing that budget, allocations and `finish`, return `CodecError::Failed`.
Earlier debits remain spent; a multi-resource operation may debit one resource before failing
on another. There is no rollback or recovery within the call. A fresh independent top-level
operation needs a fresh budget; nested consumers must never replace it after failure.

`CodecError` distinguishes input count limits/conversion, arithmetic overflow, truncated input,
short output, trailing input, incomplete output, resource exhaustion and allocation failure.
Allocation errors preserve `TryReserveError` as their source. Unknown versions, flags, profiles
and noncanonical structured records belong to PCS/protocol errors; core assigns no grammar.
The top-level owner calls `reader.finish()` to reject trailing bytes and `writer.finish()` to
require every output byte to be written. Nested consumers must not finish the whole message.

These primitives establish the initial core handoff only. S5 still requires the PCS/protocol
schema and corpus, identical-schema utility comparison, native representations and call mapping,
real ring/PCS continuation, cross-layer vectors, fixture suites and final B3 reconciliation.
Apart from `fresh_budgeted`'s seed charge, transcript operations and native allocations still
require the owning caller's resource accounting.
No whole-proof typed validation, runtime/profile approval or B1/B2/B3 technical acceptance follows.

Codec regression schema `core-codec-regressions-v1` uses hand-written 60-byte primitive and
36-byte collection controls in `tests/codec.rs`. The collection is a test-only u32 LE count of
two tower fields, with coordinates 1 and `0x80000000000000018877665544332211`; it is not a proof
envelope. There is no random seed or runtime fixture generator. The deterministic corpus flips
each of 32 count bits and 256 payload bits, checks all 36 strict prefixes and one trailing-byte
case. Samples contain at most 37 bytes and admit at most 32 collection bytes. Numeric overflow
and capacity tests reject before large allocation. Expected bytes and field coordinates are
literal or independently derived by bit position, not generated by the writer under test.

`tests/codec/properties.rs` supplements these cases with three bounded properties using pinned
`proptest 1.11.0` as a core-only development dependency (`std` without default features):
arbitrary primitive encodings against independent integer LE bytes, charge sequences against
a cumulative-spend model, and combinations of collection counts, input lengths and resource
caps. The deterministic vectors and exhaustive boundary/mutation cases remain unchanged.

Each property runs 256 cases using ChaCha with fixed seeds `0xB5A40001`, `0xB5A40002` and
`0xB5A40003`, respectively. Generated charge sequences contain at most 32 operations; collection
inputs and requested allocations are at most 256 bytes. Shrinking is limited to 2048 iterations
with no time-based cutoff. These limits and seeds are explicit rather than environment defaults.
No disk-backed failure corpus is loaded or written. A failed property reports its final shrunk
input; replay with the same source, lockfile, target and seed, then preserve it as an explicit
deterministic regression before changing the strategy or seed. The fixed sample is reproducible
coverage of these properties, not exhaustive coverage of arbitrary operation sequences.
