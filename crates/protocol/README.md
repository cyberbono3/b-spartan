# Ring component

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
