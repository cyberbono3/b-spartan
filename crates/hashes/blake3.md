# BLAKE3 compression module

The `blake3` module of the unpublished `b-spartan-hashes` application owns the raw compression
circuit, complete witness recipe, component controls and command handling. It consumes protocol/core
contracts and pinned `p3-blake3::compress_raw_xof`. Normal library dependencies run
`hashes -> protocol -> pcs -> core`. Application entry points call
`b_spartan_hashes::blake3::run`. The crate has no dependency on testing and its defaults are empty.

The module's public surface is the command runner and its typed `Blake3Error`. Circuit, witness and
recipe types remain private. The runner manages the fixed demonstration's buffers; command
argument storage and the caller-owned output sink are outside that inventory. It writes the
summary after dropping the computation's buffers. Reported accounted peaks describe logical
managed storage, not process RSS, and output errors propagate to the caller.

## Command runner

`run` accepts an iterator of command arguments and a caller-owned output sink.

`--check-witness` constructs one shared circuit, computes all sixteen output words with P3,
generates complete packed witnesses for the zero, ascending-byte and all-`ff` blocks, and checks
all real Boolean relation rows. It uses IV chaining values, counter zero, length 64 and flags 11.
Output reports only the component operation; it does not report proof creation or verification.
Without an explicit mode the command returns `Blake3Error::ProvingUnavailable`. Unknown or extra
arguments and output failures return structured errors. Full proving remains gated on the public
aggregate facade and runtime/profile acceptance. This is experimental, non-zero-knowledge work.

## Circuit and resource contracts

Each assignment exposes the eight-word chaining value, 64-bit counter, 32-bit block length,
32-bit flags and all sixteen output words as 896 public bits. The supplied 64-byte block and
all intermediate bits and carries occupy 28,848 private bits. One immutable circuit has
28,848 rows and 145,524 normalized nonzeros, shared across the ordered batch. Words use
little-endian bytes and bits are LSB-first. Context validation requires length at most 64 and
flags within `0x7f`; raw compression consumes all supplied bytes without padding or tree checks.

The generator preserves caller-provided expected outputs, initializes every private wire once,
and checks its result against those outputs. Component tests exercise the real frontend relation
for batches 1, 2, 3, 5, 9 and 16, plus independent reference vectors, gadget controls and mutations.
The component live-memory limit includes circuit, recipe, input, output and scratch storage;
nested frontend operations receive the remaining allowance. Allocation and work charges use
one cumulative `CodecBudget` per attempt. Callers account for other live owners and backing
capacity beyond borrowed input/identity slice lengths in `external_live_bytes`.
These counts cover named owners, backing buffers and explicit bounded scratch; they exclude
allocator bookkeeping and compiler/ABI stack frames. The frontend owns its normalization and
hash work checks, while local construction and generation charge their own work to the budget.
The oracle additionally reserves 192 `u32` words and 48 `usize` words of scratch. This conservative
allowance covers its block/parameter/output arrays and the pinned scalar compressor's working
vector, message/CV copies, expanded parameters, mapped parameters, result and schedule/index
temporaries, including overlapping return construction. Context and supplied block storage are
counted separately. This bound is tied to the selected scalar source and must be reviewed if
that source changes.

The eight frozen compression vectors were qualified separately with released `blake3 1.8.7`
(registry checksum `6d9e454fc11f76977dc803893aff6304ed33d6a26efae8696573bea74baa27ae`)
and an independent word-arithmetic model. The three full-block root cases also match the release's
public Hasher XOF. Inputs and full expected outputs are explicit in
`tests/blake3/unit/fixtures.rs`; they cover
counter halves, nondefault chaining values, lengths 0/1/63/64 and flags through `0x7f`.
Normal tests use those fixed constants and the selected P3 API, without regenerating vectors.

## Module ownership

| File | Responsibility |
| --- | --- |
| `src/blake3/mod.rs` | Algorithm module map and the `run` / `Blake3Error` exports. |
| `src/blake3/command.rs` | Command dispatch and output through the shared argument parser. |
| `src/blake3/error.rs` | Typed command and component errors with shared-error conversions. |
| `src/blake3/component/mod.rs` | Demonstration, compression program and batch generation. |
| `src/blake3/component/input.rs` | Validated context, message/output representation and P3 oracle. |
| `src/blake3/component/resources.rs` | Algorithm shape limits, defaults and construction policy. |
| `src/blake3/component/circuit.rs` | Wire layout, recipes and Boolean circuit construction. |
| `src/blake3/component/circuit/witness.rs` | Assignment initialization, recipe execution and packing. |

Private package helpers own shared resource mechanics, argument parsing, relation-check setup and
raw-row storage. Algorithm schedules, input interpretation, witness state and policy stay local.

The component modules remain private. The witness module is nested under circuit so its gadget
controls can inspect construction details without adding test-only production interfaces.

## Component controls

Private circuit, arithmetic, witness and resource controls live in `tests/blake3/unit/`.
The files `component.rs`, `input.rs`, `resources.rs` and `witness.rs` contain the
corresponding tests; `fixtures.rs` holds shared reference inputs and test factories. Each file
is declared as a `#[cfg(test)]` child of its owning source module through `#[path]`, preserving
private access. They compile as unit tests; `tests/public_api.rs` owns public command scenarios.
Test-only hex and independent frontend helpers live under `tests/support/`; local fixtures retain
word ordering and independent reference outputs. Shared production helper invariants stay with
the shared owner. Run the algorithm's unit and public command controls directly:

```sh
cargo test -p b-spartan-hashes --no-default-features --locked --lib blake3::
cargo test -p b-spartan-hashes --no-default-features --features prover --locked --lib blake3::
cargo test -p b-spartan-hashes --no-default-features --locked --test public_api blake3_
cargo test -p b-spartan-hashes --no-default-features --features prover --locked --test public_api blake3_
```

The `prover` feature forwards to protocol only when explicitly selected. The crate's witness/Boolean
checks also run without proving features. Native
PCS fixture provenance and B1–B3 acceptance remain separate from these component checks.
