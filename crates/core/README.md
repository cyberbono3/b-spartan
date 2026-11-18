# Core contracts

Core provides public tower fields and bytes, checked numeric layouts, and borrowed packed
evaluation claims. These component contracts do not validate Boolean circuits, prove witness
Booleanity, select a PCS branch, or approve a security profile. Transcript and codec APIs remain
future work.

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
