# Keccak-f permutation module

The `keccak` module of the unpublished `b-spartan-hashes` application owns a Boolean R1CS circuit
for three independent raw Keccak-f[1600] permutations per ordered assignment, witness generation
and a bounded command runner. It uses the canonical protocol frontend and core resource contracts.
One immutable sparse A/B/C matrix set serves the entire batch; execution is sequential.

The local [BinarySpartan paper](../../paper/binary_spartan.pdf) reports 38,400 constraints
per permutation, three permutations per instance and 92% padded witness utilization.
Its SHA-256 is `50bfb0ac5531d82cb287d11e52eb04609569cfa0617cf0ebc4a496aba4db7cf0`.
This candidate matches the constraint count and triple packing. The selected public
endpoints leave **84.23%** private-block utilization, so exact reproduction of the
paper's 92% layout remains open. Component delivery does not close that separate gate.

## Statement and representation

Each assignment contains three independent permutations. Each slot has a public 1,600-bit
incoming state followed by a caller-supplied public 1,600-bit expected outgoing state.
The 23 complete intermediate states in each slot are private relation inputs. Generation
checks the supplied outgoing state and never rewrites it to obtain success.

These are 24-round raw permutations. There is no sponge absorption, padding, message
length, chaining or digest truncation. The relation does not assert a SHA-3 or Keccak-256
message hash. This is experimental non-zero-knowledge work; private relation inputs have
no confidentiality guarantee.

The state is 25 little-endian u64 lanes in `x + 5*y` order. Bit `z` within each lane has
weight `2^z`. Byte conversion accepts exactly 200 bytes. Public bits use slot, endpoint,
lane, then numeric bit order. Private bits use slot, post-round state 1 through 23, lane,
then bit order, and are packed LSB-first within each byte. A triple uses 13,800 compact
private bytes; its padded private block uses 16,384 bytes.

## Circuit ledger

The linear theta/rho/pi layer is substituted directly into each chi equation. For
linear forms `L0`, `L1`, `L2` at adjacent x coordinates and output bit `o`, a row is

```text
(1 + L1) * L2 + L0 + o + round_constant_bit = 0
```

Addition is XOR and multiplication is AND. Each form contains 11 distinct input columns;
iota contributes the ordinary constant column only where its round constant has a set bit.
There are 1,600 rows per round and no separately allocated linear-layer witnesses.

| Quantity | One permutation | Three-permutation assignment |
| --- | ---: | ---: |
| Rows | 38,400 | 115,200 |
| Public bits | 3,200 | 9,600 |
| Private intermediate bits | 36,800 | 110,400 |
| A entries | 460,800 | 1,382,400 |
| B entries | 422,400 | 1,267,200 |
| C entries | 460,886 | 1,382,658 |
| Total nonzeros | 1,344,086 | 4,032,258 |

Rows are ordered by slot, round, then output bit. Canonical columns are `[1, public, private]`,
with input width 120,001. Raw and parity-normalized entry counts agree. Construction checks
both counts and preserves sorted unique canonical rows.

For padded batch size `B`, the layout has `M=H=131072`, `N=262144`, `P=1024*B`,
`d_x=17`, `d_y=18` and `n_p=10+log2(B)`. Both original and padded batches are capped at
16 triples. Geometry feasibility does not admit a PCS profile.

The canonical circuit encoding is 35,022,900 bytes, with SHA-256
`18037281facfb53e7b8031b5d677ad12c731bb18efd729f9eb6a55e10f2e6255`.
An independent forward-map encoder under `tests/keccak/tools/qualify_circuit.py` reproduces
these bytes. The frontend circuit digest is
`63180b8e8e02d586a097ddbe937094ac2809c722eb9100d55008cba6b190397d`.
These frozen identities detect changes to the selected topology and candidate encoding;
they do not freeze the composed protocol's B3 contract.

## Ownership and command behavior

The module exports `b_spartan_hashes::keccak::{run, KeccakError}`. Circuit, input and assignment
types remain private. The runner accepts an argument iterator and caller-owned output sink.
`--check-witness` constructs one circuit and checks one triple containing the zero,
ascending-byte and all-ff inputs with frozen expected outputs. No arguments returns
`ProvingUnavailable`, including with the explicit `prover` feature. `--help`, unknown or
extra arguments, and output failures have defined behavior. Parsing reads at most two
arguments. There is no executable or full application proving facade in this crate.

Defaults are empty; `prover` explicitly forwards the protocol feature. Neither normal nor
development dependencies point back to the testing member. Pinned `p3-keccak` and
`p3-symmetric` oracle dependencies and the fixture hashing helper are development-only.
Production generation is a local sequential word implementation, separate from the symbolic
row emitter and test reference implementations. The combined package also contains BLAKE3 and
SHA-256 modules and the pinned P3 BLAKE3 normal dependency. Private resource, parser, relation-check
and row-storage helpers are shared; Keccak's coordinate mapping, work charges and witness readiness
remain local.

## Resource accounting

Managed live storage is capped at 256 MiB and cumulative allocation at 512 MiB. The
shared nonrefundable budget and frontend per-operation work limit are each 4,000,000,000
modeled units. Failed budgets stay failed. The runtime witness-check path uses zero codec
bytes; separate encoding tests exercise the exact 35,022,900-byte boundary.

Preflight checks original/padded shape, raw entries, normalized nonzeros, encoded length
and frontend construction work before matrix allocation. Live accounting includes raw
entries/offsets, borrowed row views, canonical indices/offsets, structs, bounded scratch,
input triples, public/private output buffers and assignment values/initialization tracking.
Actual retained capacities, including slack and declared external storage, are rechecked
against current limits. Nested frontend calls receive the remaining live allowance.

On the selected 64-bit layouts, the matrix buffers that coexist during construction total
107,833,440 bytes before structs and scratch. This is logical accounting, not RSS.
Argument backing storage and arbitrary work/allocations inside the caller's iterator and
output sink are outside the managed inventory. Allocator bookkeeping and compiler/ABI
frames are also excluded. Computational buffers are dropped before writing the report.

The work ledger counts frontend charges and application charges once:

| Phase | Modeled work units for `b` triples |
| --- | ---: |
| Local emission, raw/view allocation and normalized-count audit | 285,251,973 |
| Frontend construction, normalization and circuit hashing | 3,189,973,477 |
| Generation, public emission, initialization and compact packing | `248400 + 9393563*b` |
| Statement/witness setup and relation check | `4097 + 4401259*b` |
| Full attempt | `3475477947 + 13794822*b` |

Local emission reserves `64*(4032258+3*115200)` units for bounded index construction and
entry writes, 4,723,461 allocation-count units, and 345,600 audit units. Generation includes
124,200 units each for allocation and initial clearing, then 23,400 allocation-count units,
157,696 public/setup units, 3,802,803 round/write units and 5,409,664 packing units per
triple. These are conservative work charges, not CPU instruction counts or timing claims.
At `b=16`, the full attempt charges 3,696,195,099 units.

Assignments reset between triples, track exactly-once initialization, reject incomplete
or non-bit values before packing and invalidate readiness before a new generation attempt.
A failed generation returns no partial batch. Reusing an immutable program with changed
inputs regenerates the full trace; no claims or per-call witness state are cached.

## Component controls

All Keccak-specific test bodies, helpers, oracle adapters, fixtures and maintenance tools live under
`tests/keccak/`. Unit files are loaded as `#[cfg(test)]` children of their algorithm owner modules
to preserve private access without production hooks. Test-only hex decoding lives under
`tests/support/`; fixture integrity, lane ordering and independent permutation oracles remain
Keccak-owned. Public command scenarios live in `tests/public_api.rs`.

Controls cover the complete canonical ledger, all 1,600 affine unit inputs, chi/iota
truth tables, byte/bit order, frozen arbitrary-state vectors and intermediate checkpoints.
Actual frontend checks cover batches 1/2/3/5/9/16, public endpoint and private-state mutations,
slot contamination, complete-slot reordering, invalid outputs, failed budgets and recovery.
Public mutation tests bind the retained packed bytes to a fresh statement so rejection
reaches the algebra. The explicit `prover` lane also checks compact-to-padded private tables.

The [fixture provenance](tests/keccak/fixtures/README.md) records immutable XKCP source identities,
the eight frozen vectors, the independent Boolean reference qualification against 240
official stage checkpoints and the pinned raw-permutation oracle. Normal tests neither
fetch nor regenerate expected values.

```sh
cargo test -p b-spartan-hashes --no-default-features --locked --lib keccak::
cargo test -p b-spartan-hashes --no-default-features --features prover --locked --lib keccak::
cargo test -p b-spartan-hashes --no-default-features --locked --test public_api keccak_
cargo test -p b-spartan-hashes --no-default-features --features prover --locked --test public_api keccak_
```

Component checks do not establish proof production, runtime/profile approval, B1–B3
technical acceptance, paper performance, exact paper witness utilization or a security bound.
