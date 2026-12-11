# b-spartan

An experimental Rust implementation of Binary Spartan for ordered batches of Boolean R1CS
assignments, combining Spartan sumchecks, bit ring switching, and a native Ligerito polynomial
commitment scheme (PCS).

> **Work in progress.** Working components are available, but the public application proving facade
> and runtime profile approval remain pending. This is non-zero-knowledge research: commitments and
> proofs may expose witness-dependent information, and small instances may reveal the entire witness.
> No production readiness, audit, knowledge-soundness, end-to-end 100-bit security, or quantum-security
> claim is made.

## Overview

The intended application proves that every assignment in an ordered batch satisfies the same
Boolean circuit. One sparse matrix set is shared across the batch:

```text
public:   shared A/B/C matrices, ordered public inputs, and batch identity
private:  witness bits for each assignment
relation: (A * z_t)[i] * (B * z_t)[i] + (C * z_t)[i] = 0 for every instance t and row i
          z_t = [1, public_t, private_t]
```

The relation is over GF(2): addition is XOR and multiplication is AND. Spartan's outer and inner
sumchecks reduce it to a witness evaluation. Bit ring switching packs witness bits into GF(2^128)
elements and reduces that evaluation to a PCS opening. The verifier evaluates the shared sparse
matrices directly.

The current code provides these reductions as components, including aggregate component byte
verification. Application admission still rejects the unapproved profile. The BLAKE3, SHA-256 and
Keccak modules in `b-spartan-hashes` provide circuits, witness generation, and Boolean relation
checks; full application proving remains TODO.

The [PCS acceptance status](crates/pcs/README.md#b1-acceptance-status) records completed local
implementation reviews and validation. The two large n25/n28 runs are deferred to
[issue #69](https://github.com/cyberbono3/b-spartan/issues/69); full SIP-B1 acceptance remains open.

## Repository layout

| Path | Package | Responsibility |
| --- | --- | --- |
| [crates/core](crates/core/README.md) | `b-spartan-core` | Fields, layouts, claims, transcript, and bounded codecs. |
| [crates/pcs](crates/pcs/README.md) | `b-spartan-pcs` | Native commitment, retained state, openings, and verification. |
| [crates/protocol](crates/protocol/README.md) | `b-spartan` | Boolean R1CS, policy, sumchecks, ring switching, and aggregate component verification. |
| [crates/testing](crates/testing/README.md) | `b-spartan-tests` | Independent oracles, component controls, and verifier fixtures. |
| [crates/hashes](crates/hashes/README.md) | `b-spartan-hashes` | Separate BLAKE3/SHA-256 compression and Keccak-f triple-permutation modules with witness checkers. |

The protocol library is the default workspace member. The hash application supplies library
command runners; standalone hash examples and a separate application CLI are planned.

## Performance

**TODO — End-to-end proving time, verification time, proof size, and peak-memory benchmarks are
pending.**

Component storage accounting describes named buffers, not process peak-memory measurements.
Future results must include the source revision, toolchain, hardware, features, dimensions,
sampling method, and exact measurement scope.

## Quickstart

Run commands from the repository root. Rustup selects Rust **1.98.1**, pinned in
[rust-toolchain.toml](rust-toolchain.toml). The workspace uses Rust 2024 and a checked-in lockfile.

Build the default protocol library:

```sh
cargo build --locked
```

Run the hash application's component tests, including witness and Boolean relation checks:

```sh
cargo test -p b-spartan-hashes --no-default-features --locked
```

These tests exercise compression/permutation circuits, witness generation, resource checks, and command
handling. They do not provide full application proving.

**TODO —** Full application prove/verify commands require the public facade and an approved runtime
profile.

## Examples

The prover-gated PCS `ligerito` example exercises native commitment, arbitrary-point opening,
and verification. The [component example guide](crates/pcs/README.md#component-example)
provides its commands and resource limits. It supplies no application runtime approval.

**TODO — Standalone hash examples and the protocol `boolean_batch` and `reuse_workspace`
facade examples.** The facade examples require the aggregate application APIs and an approved
profile; the PCS component example does not fulfill that requirement.

The [BLAKE3 module guide](crates/hashes/blake3.md) documents the library runner's explicit
`--check-witness` mode. It checks raw compression witnesses and Boolean relations without generating
or verifying a proof. Default proving returns `ProvingUnavailable`.

The [PCS component guide](crates/pcs/README.md) also documents the underlying component interfaces.

## Building and testing

Run the workspace tests with default features disabled:

```sh
cargo test --workspace --no-default-features --locked
```

Enable the testing package's own proving feature to include its prover-dependent component suite:

```sh
cargo test --workspace --no-default-features --features b-spartan-tests/prover --locked
```

All workspace packages have empty default features. Component tests and examples supply no runtime
profile approval or composed security guarantee. Whole-workspace success also does not establish
isolated verifier-only dependency behavior.

[CI](.github/workflows/ci.yml) configures workspace builds, tests, and doctests with all features.
See [Contributing](CONTRIBUTING.md#local-checks) and the [component checks](scripts/README.md) for the
separate required local lint, dependency-policy, feature-isolation, and measurement lanes.

## Documentation

- [Architecture](Architecture.md) — component boundaries and proposed application design.
- [Core contracts](crates/core/README.md) — field bytes, layout, transcript, and resource budgets.
- [PCS contracts](crates/pcs/README.md) — native geometry, openings, codecs, and admission limits.
- [Protocol components](crates/protocol/README.md) — frontend, policy, reductions, and verification.
- [Hash application](crates/hashes/README.md) — public modules, migration and shared ownership.
- [BLAKE3 module](crates/hashes/blake3.md) — compression relation and witness-check usage.
- [SHA-256 module](crates/hashes/sha256.md) — raw compression, constraint ledger and witness checks.
- [Keccak module](crates/hashes/keccak.md) — triple permutations, layout and witness checks.
- [Testing](crates/testing/README.md) — component controls, independent oracles, and fixtures.
- [Contributing](CONTRIBUTING.md) and [changelog](CHANGELOG.md).

## Papers and credits

- [BinarySpartan: Spartan over binary fields](paper/binary_spartan.pdf), by Srinath Setty.
- [Ligerito: A Small and Concretely Fast Polynomial Commitment Scheme](https://eprint.iacr.org/2025/1187),
  by Andrija Novakovic and Guillermo Angeris.

The implementation reuses field, polynomial, sumcheck, ring-switching, and hashing primitives from
the [selected Plonky3 fork](https://github.com/cyberbono3/Plonky3/tree/f09676cc247dca9ab257314ed89ae9284540a03f).
PCS reuses released `ligerito 0.8.0` and its selected binary-field, Reed–Solomon, and Merkle primitives;
the retained-state and arbitrary-point opening integration is local. Exact dependency identities are
recorded in [Cargo.toml](Cargo.toml) and [Cargo.lock](Cargo.lock).

The papers describe their own constructions and results. Their security and performance claims are
not claims about this work-in-progress implementation.

## License

**TODO — Project license selection pending.**

## Implementation status

“Implemented (component scope)” describes available code, not application approval. “In progress”
means partial implementation with remaining integration or conformance work. “TODO” marks pending
functionality, measurements, or technical acceptance.

| Area | Status |
| --- | --- |
| Core fields, layouts, claims, transcript, and bounded codecs | Implemented (component scope) |
| Boolean R1CS frontend and caller-policy validation | Implemented (component scope) |
| Spartan sumchecks and bit ring switching | Implemented (component scope) |
| Native PCS commitment, opening, and verification | Implemented (component scope) |
| Aggregate component byte verification | Implemented (component scope) |
| BLAKE3 compression circuit and witness checker | Implemented (component scope) |
| Keccak-f triple-permutation circuit and witness checker | Implemented (component scope) |
| Cross-layer integration and conformance coverage | In progress |
| Public application proving facade and reusable prover workspace | TODO |
| Full application CLI and end-to-end proving examples | TODO |
| Runtime profile approval and B1–B3 technical acceptance | TODO |
| End-to-end performance benchmarks | TODO |

B1–B3 plans are adopted, while technical acceptance remains pending: B1 covers PCS correctness and
retained state, B2 covers the security model and composition, and B3 covers transcript and byte-format
contracts. Plan adoption and successful component tests do not approve a runtime profile. See the
[readiness requirements](AGENTS.md#readiness-and-pending-technical-acceptance) for the acceptance scope.
