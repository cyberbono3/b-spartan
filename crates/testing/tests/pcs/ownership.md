# Commitment ownership

A live commitment keeps its scratch borrowed through destruction, even after its last explicit use.

```compile_fail,E0499
use b_spartan_pcs::{CommitmentError, CommitmentRequest, CommitmentScratch};
use b_spartan_core::CodecBudget;
fn overlap(scratch: &mut CommitmentScratch, request: CommitmentRequest<'_>, budget: &mut CodecBudget)
    -> Result<(), CommitmentError>
{
    let first = scratch.commit(request, budget)?;
    let _root = first.root();
    let second = scratch.commit(request, budget)?;
    drop(second);
    Ok(())
}
```
