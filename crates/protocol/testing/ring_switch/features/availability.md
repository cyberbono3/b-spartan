The same ring proving exports are available with the `prover` feature. These checks establish
symbol availability only; they neither execute a proof nor approve a runtime profile.

E8-03: ring commitment requests.

```no_run
use b_spartan::ring_switch::RingCommitRequest as _;
```

E8-04: retained ring commitment state.

```no_run
use b_spartan::ring_switch::RingCommitment as _;
```

E8-05: packed commitment.

```no_run
use b_spartan::ring_switch::commit_packed as _;
```

E8-06: consuming ring opening.

```no_run
use b_spartan::ring_switch::prove_ring_opening as _;
```
