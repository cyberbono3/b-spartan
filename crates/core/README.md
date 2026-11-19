# Core contracts

Core provides public tower fields and bytes, checked numeric layouts, borrowed packed
evaluation claims, and a provisional shared transcript. These component contracts do not validate
Boolean circuits, prove witness Booleanity, select a PCS branch, or approve a security profile.
Bounded codecs remain future work.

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

`append_message(&TranscriptLabel::from(label_bytes), payload, max_frame_bytes)` assembles
`u32_le(label_length) || label || u64_le(payload_length) || payload`, then calls the pinned tower
`observe_seed`. The cap includes both length fields (12 bytes), label and payload. It checks
integer conversions, total length, caller cap and fallible frame reservation before changing the
engine. `TranscriptError` distinguishes label/payload width, total overflow, cap and allocation
failures; allocation errors retain their source. These failures leave the transcript unchanged.
An empty message is an observation; omitting it is different. Empty labels are supported by the
framing primitive; the eventual protocol event registry must prescribe actual labels.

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

Only observation and full-field sampling traits are implemented. Infallible bit/grinding traits
are deliberately absent: their general inputs cannot express this component's fallible contract.
The eventual sumcheck adapter must validate its configuration and implement all needed operations
without a successful stub. PCS owns conversion, geometry and bounded distinct-query sampling.
The proposed 4096 full-field candidate draws remain unratified; sampling is deterministic protocol
computation, with no clock, jitter, hidden retries or independent native initialization.

The frame cap and fallible reservation cover temporary frame assembly only. P3's internal
challenger buffers and typed-driver allocations remain infallible. Callers must bound total
observations, driver work and proof storage; shared aggregate codec budgets belong to S4.
No allocation-failure recovery or composed resource guarantee follows from this API.

Transcript tests independently construct seed/frame bytes and hash those buffers with the
selected Keccak primitive, anchored by the known empty-message Keccak256 digest. They cover
length/padding boundaries, field/digest paths, extraction, invalidation and shared driver
continuation. A controlled zero-byte source exercises the reused binary sampler's zero result;
it is not a real Keccak zero-output fixture. No fixtures are regenerated during validation.
