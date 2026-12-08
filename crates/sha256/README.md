# SHA-256 compression application

This unpublished application owns a Boolean R1CS circuit for one raw SHA-256 compression
per ordered batch instance, complete witness generation and a bounded command runner.
It consumes the canonical protocol frontend and core resource contracts. One immutable
sparse A/B/C matrix set is shared across the batch; execution is sequential.

The implementation follows the local BinarySpartan paper's compression scope and
[FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final), §§4.1.2 and 6.2.2.
The paper at `paper/binary_spartan.pdf` has SHA-256
`50bfb0ac5531d82cb287d11e52eb04609569cfa0617cf0ebc4a496aba4db7cf0`.
It reports 30,376 rows; this candidate has **30,464**, leaving an unresolved 88-row
reproduction gap. Matching that paper count is not claimed. The paper's separate
31,656-row chained-hash construction is outside this component.

## Statement and representation

Each assignment has 512 public bits: eight incoming 32-bit state words followed by
eight caller-supplied expected outgoing words. The 64-byte message block and intermediate
results occupy 30,720 private bits. The incoming state may be arbitrary, including the
standard IV; final feed-forward adds the original state to the final working words.
The circuit binds those outputs, and generation never overwrites them to obtain success.

The statement asserts that some raw block yields the expected outgoing state. It does
not bind a separately claimed message, message length or padding. An arbitrary-state
compression output is not necessarily a full-message digest. This is experimental,
non-zero-knowledge work: private relation inputs are not guaranteed confidential.

Message bytes decode into big-endian words. Internal word bit `j` is the coefficient
of `2^j`, and private witness bits are packed LSB-first within each byte. Consequently,
the first 64 private bytes reverse the bytes within each four-byte input word; they
are not a raw copy of the message block. Public state words use the same numeric bit
order. Byte conversion of states and outputs uses big-endian words.

## Circuit ledger

| Stage | Rows | Private bits |
| --- | ---: | ---: |
| Message input | 0 | 512 |
| Schedule sigma words | 3,072 | 3,072 |
| Schedule additions | 4,608 | 4,608 |
| Round sigma words | 4,096 | 4,096 |
| Choice and majority | 4,096 | 4,096 |
| Round additions | 14,336 | 14,336 |
| Feed-forward into public outputs | 256 | 0 |
| Total | 30,464 | 30,720 |

Each addition uses 32 equations and 32 output bits without separate carry witnesses.
Over Boolean assignments, recover the incoming carry as `c[i]=a[i]+b[i]+s[i]`:

```text
(a[0]+b[0]+s[0])*1 = 0
a[0]*b[0] + a[1]+b[1]+s[1] = 0
(a[i-1]+s[i-1])*(b[i-1]+s[i-1])
  + a[i]+b[i]+s[i]+a[i-1]+b[i-1]+s[i-1] = 0  (2 <= i < 32)
```

There is no carry-out constraint, as required for wrapping addition. Sigma outputs
use one linear row per bit; rotations/shifts only select wires. Choice uses
`x*(y+z)+z+s=0`; majority uses `(x+y)*(x+z)+x+s=0`. Here addition is XOR.
The actual builder checks 944 private result recipes, 240,076 raw matrix entries
and 239,180 parity-normalized entries. Normalized A/B/C counts are
72,561 / 51,538 / 115,081. Constants remain ordinary constant columns; no artificial
rows or selectively applied optimizations tune the result toward the paper count.

The canonical input width is 31,233. For padded batch size `B`, the checked layout
has `M=H=32,768`, `N=65,536`, `P=256*B` and `n_p=8+log2(B)`. Each unpadded
private assignment uses 3,840 bytes; the padded private block uses 4,096 bytes.
Geometry feasibility is not PCS profile admission.

The candidate circuit digest under the current frontend encoding is
`ea0107ab7eccd5a24759d39a1955d76ca11bc958338fc6266e0ba56213a5ac1a`.
The frozen value detects topology and encoding changes; it is a regression control
captured from this emitter, separate from the independent arithmetic oracle.

## Ownership, resources and command behavior

The only public exports are `run` and `Sha256Error`. Circuit, recipe, input and
assignment types remain private. `run` accepts an argument iterator and caller-owned
output sink. `--check-witness` builds one circuit, generates three frozen demonstration
assignments and checks their real Boolean relations. With no mode it returns
`ProvingUnavailable`. Unknown/extra arguments and output errors are structured failures.
No executable target or complete proving facade is supplied by this crate.

Defaults are empty. `prover` forwards only when explicitly selected. Neither normal
dependencies nor dev-dependencies point back to the testing member. The pinned
`sha2 0.10.9` raw compressor is used only by tests through its `compress` feature;
normal demonstration inputs have independently qualified frozen expected outputs.

Checks apply before padding, allocation and dependent work. A cumulative `CodecBudget`
tracks allocation/work; a separate live inventory covers raw and canonical matrices,
row views, recipes, inputs, generated buffers, assignment/initialization buffers and
bounded scratch. Retained capacities and caller-supplied external live storage count
toward the current limit. Nested frontend calls receive the remaining allowance.
Recorded accounted peaks exclude allocator bookkeeping and compiler/ABI stack frames;
they are not process RSS measurements or allocation-free guarantees.

Assignment buffers reset between instances, reject reads before initialization and
duplicate writes, and require a complete assignment before packing. A failed generation
returns no partial batch. Reused program capacities are rechecked against each request;
a poisoned budget stays failed, and a new attempt uses a fresh budget.

## Component controls

Owner tests live in `tests/unit/`, loaded as `#[cfg(test)]` children of their original
modules to preserve private access. They cover emitted gadget rows, exhaustive small-width
addition prefixes, 32-bit arithmetic boundaries, actual frontend relations, deterministic
matrix identity, shared batches of 1/2/3/5/9/16, public state/output mutations, intermediate mutations,
feed-forward checks, limits and failure recovery. Public mutation tests retain packed
bytes and construct a fresh witness view bound to the new statement, so rejection
reaches the algebra rather than the frontend's witness-association check.

The 16 frozen tuples in `tests/fixtures/compression-v1.tsv` include arbitrary incoming
states, message-bit boundaries and padded empty/abc controls. Each records the outgoing
state, W16/W17/W63 and working states after rounds 0/15/63. Its SHA-256 is
`ad31e704fa590b509656550df5ffedee0057cddcee85f67ddd20792724820e57`.
Expectations were derived with an independent scalar word model and are checked against
the pinned raw-compression API in ordinary owner tests. The real circuit witness is
also checked against the schedule and round checkpoints. Normal tests load frozen
data without network access or fixture regeneration.

The oracle pin is `sha2 0.10.9`, registry checksum
`a7507d819769d01a365ab707794a4084392c824f54a7a6a7862f8c3d0892b283`.
Fixture maintenance preserves the generator/input/source identities and byte diff;
qualification artifacts and implementation validation remain in local ignored evidence.

```sh
cargo test -p b-spartan-sha256 --no-default-features --locked
cargo test -p b-spartan-sha256 --no-default-features --features prover --locked
```

These are component controls. They do not establish full-proof creation, runtime/profile
approval, B1–B3 technical acceptance, the paper's performance figures or a security bound.
