# Hash application components

`b-spartan-hashes` is an unpublished application package containing separate BLAKE3 and SHA-256
raw compression components and a raw Keccak-f[1600] triple-permutation component. Each algorithm
owns its circuit, inputs, witness generation, command runner, errors and private controls. Private
package helpers share bounded resource accounting, argument parsing, relation-check setup and
raw-row storage.

These components check Boolean relations through the existing protocol frontend. They do not
generate or verify full application proofs. Default proving returns `ProvingUnavailable`, including
with the explicit `prover` feature. This is experimental non-zero-knowledge research; private
relation inputs have no confidentiality guarantee. Runtime-profile approval and B1–B3 technical
acceptance remain pending.

## Public modules

| Module | Public runner and error | Relation guide |
| --- | --- | --- |
| `blake3` | `b_spartan_hashes::blake3::{run, Blake3Error}` | [BLAKE3 compression](blake3.md) |
| `sha256` | `b_spartan_hashes::sha256::{run, Sha256Error}` | [SHA-256 compression](sha256.md) |
| `keccak` | `b_spartan_hashes::keccak::{run, KeccakError}` | [Keccak-f triple permutations](keccak.md) |

Each runner accepts an iterator of `OsString` arguments and a caller-owned `Write` sink.
`--check-witness` runs that algorithm's bounded demonstration and checks its Boolean relation.
`--help` describes the mode. Unknown or extra arguments and output failures return structured
errors. Algorithm command wording, batch identities, witness layouts and circuit identities are
independent of the package name. There is no shared executable, subcommand parser or full-message
digest API.

## Package migration

The former `b-spartan-blake3`, `b-spartan-sha256` and `b-spartan-keccak` packages were replaced by
`b-spartan-hashes`; no compatibility packages are retained. Update dependency declarations and
package selectors, then change imports as follows:

| Former Rust path | Current Rust path |
| --- | --- |
| `b_spartan_blake3::{run, Blake3Error}` | `b_spartan_hashes::blake3::{run, Blake3Error}` |
| `b_spartan_sha256::{run, Sha256Error}` | `b_spartan_hashes::sha256::{run, Sha256Error}` |
| `b_spartan_keccak::{run, KeccakError}` | `b_spartan_hashes::keccak::{run, KeccakError}` |

The package has empty default features, and all three modules are always available. Its `prover`
feature explicitly forwards `b-spartan/prover`; it does not approve full proving. The merger
combines the normal dependency closure, so a caller using only SHA-256 or Keccak also builds the
package containing the pinned P3 BLAKE3 dependency. No algorithm feature flags are provided.

Normal dependencies consume protocol/core, pinned P3 BLAKE3, tracing and typed errors. Raw SHA-256
and Keccak oracle adapters stay test-only. Neither normal nor development dependencies point to
the testing package. Core, PCS and protocol retain their existing ownership boundaries.

## Internal ownership and controls

Algorithm modules keep their own schedules, gadgets, endpoint mappings, byte conversion, recipes,
witness readiness and resource policy. Shared helpers are concrete private implementations;
there is no interchangeable backend or generic hash lifecycle interface. Errors remain beside
their owning contracts and map to the existing public algorithm error variants.

Private algorithm controls live under `tests/blake3/unit/`, `tests/sha256/unit/` and
`tests/keccak/unit/`, loaded as private `#[cfg(test)]` children of their owning modules. SHA-256
fixture adapters live under `tests/sha256/support/`, mounted beneath the input owner; data fixtures
remain under `tests/sha256/fixtures/`. Keccak-specific support, fixtures and maintenance tools
remain together under `tests/keccak/`. Test-only `tests/support/` owns checked hex decoding,
assignment expansion and independent frontend row checks. Algorithms retain their oracle adapters,
fixture integrity checks, byte order, row selections and resource policies. Shared production
helper invariants stay with their owner.

The external `tests/public_api.rs` target owns public command scenarios, including witness runs,
argument rejection and output-error source preservation. Shared parser invariants remain private
unit controls. No test helper becomes a production API.

Run the package's complete component controls in both feature modes:

```sh
cargo test -p b-spartan-hashes --no-default-features --locked
cargo test -p b-spartan-hashes --no-default-features --features prover --locked
```

The algorithm guides give unit-test filters. Tests use independent algorithm oracles, frozen
vectors, resource-boundary controls and failure/recovery cases. No fixture regeneration is part
of ordinary tests. Shared buffer accounting covers named live owners and actual retained
capacities; reported accounted bytes are not process RSS or an allocation-free guarantee.

These controls establish only their executed component scope. They do not establish full-proof
correctness, a security bound, paper performance or runtime/profile approval.
