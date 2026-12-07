# BLAKE3 compression application

This unpublished application crate owns the raw BLAKE3 compression circuit, complete witness
recipe, component controls and example command handling. It consumes the existing protocol/core
contracts and pinned `p3-blake3::compress_raw_xof`. The root example contains only `main` and is
explicitly registered by protocol. Protocol's development edge back to this crate is used only
for that example; normal library dependencies remain `blake3 -> protocol -> pcs -> core`.
The crate has no dependency on testing and its default features are empty.

The public surface is the command runner and its typed `Blake3Error`. Circuit, witness and
recipe types remain private. The runner manages the fixed demonstration's buffers; command
argument storage and the caller-owned output sink are outside that inventory. It writes the
summary after dropping the computation's buffers. Reported accounted peaks describe logical
managed storage, not process RSS, and output errors propagate to the caller.

## Running

```sh
cargo run -p b-spartan --example blake3_prove --no-default-features --features prover --locked -- --help
cargo run -p b-spartan --example blake3_prove --no-default-features --features prover --locked -- --check-witness
```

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
public Hasher XOF. Inputs and full expected outputs are explicit in `tests/unit/fixtures.rs`; they cover
counter halves, nondefault chaining values, lengths 0/1/63/64 and flags through `0x7f`.
Normal tests use those fixed constants and the selected P3 API, without regenerating vectors.

## Module ownership

| File | Responsibility |
| --- | --- |
| `src/lib.rs` | Module map and the `run` / `Blake3Error` exports. |
| `src/command.rs` | Argument parsing, command dispatch and output. |
| `src/error.rs` | Typed command and component errors. |
| `src/component/mod.rs` | Demonstration, compression program, batch generation and relation checks. |
| `src/component/input.rs` | Validated context, message/output representation and P3 oracle. |
| `src/component/resources.rs` | Shape limits, checked sizes and allocation/work accounting. |
| `src/component/circuit.rs` | Wire layout, recipes and Boolean circuit construction. |
| `src/component/circuit/witness.rs` | Assignment initialization, recipe execution and packing. |

The component modules remain private. The witness module is nested under circuit so its gadget
controls can inspect construction details without adding test-only production interfaces.

## Component controls

Private circuit, arithmetic, witness, resource and command controls live in `tests/unit/`.
The files `command.rs`, `component.rs`, `input.rs`, `resources.rs` and `witness.rs` contain the
corresponding tests; `fixtures.rs` holds shared reference inputs and test factories. Each file
is declared as a `#[cfg(test)]` child of its owning source module through `#[path]`, preserving
private access and existing test names. They compile as unit tests, with no additional Cargo
integration target or production API. The former protocol test wrapper remains removed.
Run the owner directly:

```sh
cargo test -p b-spartan-blake3 --no-default-features --locked
cargo test -p b-spartan-blake3 --no-default-features --features prover --locked
```

The `prover` feature forwards to protocol only when explicitly selected. The root example remains
prover-gated, while the crate's witness/Boolean checks also run without proving features. Native
PCS fixture provenance and B1–B3 acceptance remain separate from these component checks.
