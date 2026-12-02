Each proving export is absent without the `prover` feature.

E8-07: commitment requests.

```compile_fail,E0432
use b_spartan_pcs::CommitmentRequest as _;
```

E8-08: commitment scratch.

```compile_fail,E0432
use b_spartan_pcs::CommitmentScratch as _;
```

E8-09: retained commitment state.

```compile_fail,E0432
use b_spartan_pcs::CommitmentState as _;
```

E8-10: component commitment.

```compile_fail,E0432
use b_spartan_pcs::component::commit as _;
```

E8-11: consuming component opening.

```compile_fail,E0432
use b_spartan_pcs::component::open as _;
```
