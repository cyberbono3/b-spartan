# Protocol components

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

Under `prover`, `WitnessBatch::pack_private_table` returns `B*H/8=16*P` LSB-first bytes for
the existing ring component. It initializes unused private slots and padded instances to
zero. Real public rows have constant one, while padded public rows have constant zero.
This honest initialization does not prove that unconstrained private padding is zero.
The witness view itself remains available without proving; a paired doctest checks that
the materialization method is unavailable without `prover` and available with it.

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
`encode_into`. Encoding uses the current post-prove or post-verify transcript read-only and
does not replay or verify. Both methods recheck current context and caps. The caller must
report original backing capacities for borrowed subslices, unrelated live proofs and scratch;
retained memory cannot exceed live memory. During commit, include any live transcript in
caller memory. During `bind_context`, include every separately held commitment, packing or
proof, using its previously enforced PCS retained ceiling plus known protocol storage.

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

Protocol tests live in `testing/ring_switch/`. The Rust suites remain private unit-test
modules of their source owners through explicit paths; the ownership doctest is included
on `RingCommitment` from `testing/ring_switch/ownership.md`. This requested layout is an
exception to the inline unit-test convention in
[RUST-RULES.md](../../.agents/skills/RUST-RULES.md#structure). Opening tests and the ownership
doctest require `prover`; framing, resource and wire tests also run without it.

Run both feature lanes and the ownership doctest from the workspace root:

```sh
cargo test -p b-spartan --no-default-features --locked
cargo test -p b-spartan --no-default-features --features prover --locked
cargo test -p b-spartan --no-default-features --features prover --doc --locked
```
