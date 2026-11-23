```compile_fail
use b_spartan::ring_switch::{RingCommitment, RingRequest, prove_ring_opening};
use b_spartan_core::{CodecBudget, Transcript};
fn consume_twice(state: RingCommitment<'_>, request: &RingRequest<'_>,
    transcript: &mut Transcript, budget: &mut CodecBudget) {
    let first = prove_ring_opening(state, request, transcript, budget);
    let second = prove_ring_opening(state, request, transcript, budget);
}
```
