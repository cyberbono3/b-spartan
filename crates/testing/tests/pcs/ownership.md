# Commitment ownership

A live commitment keeps its scratch borrowed through destruction, even after its last explicit use.

```compile_fail,E0499
use b_spartan_pcs::{CommitmentError, CommitmentRequest, CommitmentScratch};
fn overlap(scratch: &mut CommitmentScratch, request: CommitmentRequest<'_>)
    -> Result<(), CommitmentError>
{
    let first = scratch.commit(request)?;
    let _root = first.root();
    let second = scratch.commit(request)?;
    drop(second);
    Ok(())
}
```
