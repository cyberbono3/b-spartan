Each ring proving export is absent without the `prover` feature.

E8-03: ring commitment requests.

```compile_fail,E0432
use b_spartan::ring_switch::RingCommitRequest as _;
```

E8-04: retained ring commitment state.

```compile_fail,E0432
use b_spartan::ring_switch::RingCommitment as _;
```

E8-05: packed commitment.

```compile_fail,E0432
use b_spartan::ring_switch::commit_packed as _;
```

E8-06: consuming ring opening.

```compile_fail,E0432
use b_spartan::ring_switch::prove_ring_opening as _;
```
